package sanctum

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

const (
	tokenAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	tokenEntropy  = 40
)

// Tokenable is an optional interface models can implement to customize their stored tokenable_id value.
type Tokenable interface {
	TokenableID() string
}

// PersonalAccessToken represents a row in the personal access tokens table.
type PersonalAccessToken struct {
	ID            int64              `json:"id"`
	TokenableType string             `json:"tokenable_type"`
	TokenableID   string             `json:"tokenable_id"`
	Name          string             `json:"name"`
	Token         string             `json:"-"`
	Abilities     *db.JSON[[]string] `json:"abilities"`
	LastUsedAt    *time.Time         `json:"last_used_at"`
	ExpiresAt     *time.Time         `json:"expires_at"`
	CreatedAt     time.Time          `json:"created_at"`
	UpdatedAt     time.Time          `json:"updated_at"`

	transient bool
}

// TableName returns the default table name for PersonalAccessToken.
func (PersonalAccessToken) TableName() string {
	return DefaultTable
}

// NewTransientToken returns an in-memory wildcard token attached to session-authenticated requests.
func NewTransientToken() *PersonalAccessToken {
	abilities := db.NewJSON([]string{"*"})

	return &PersonalAccessToken{
		Abilities: &abilities,
		transient: true,
	}
}

// IsTransient reports whether t is an in-memory session fallback token.
func (t *PersonalAccessToken) IsTransient() bool {
	return t != nil && t.transient
}

// AbilityList returns a copy of the abilities granted to t.
func (t *PersonalAccessToken) AbilityList() []string {
	if t == nil || t.Abilities == nil {
		return nil
	}

	return slices.Clone(t.Abilities.V)
}

// Can reports whether t grants ability (either explicitly or via the "*" wildcard).
func (t *PersonalAccessToken) Can(ability string) bool {
	if t == nil {
		return false
	}
	if t.transient {
		return true
	}
	if t.Abilities == nil {
		return false
	}

	return slices.Contains(t.Abilities.V, "*") || slices.Contains(t.Abilities.V, ability)
}

// Cant reports whether t lacks ability.
func (t *PersonalAccessToken) Cant(ability string) bool {
	return !t.Can(ability)
}

// CanAll reports whether t grants every ability in abilities.
func (t *PersonalAccessToken) CanAll(abilities ...string) bool {
	if t == nil {
		return false
	}
	for _, ability := range abilities {
		if !t.Can(ability) {
			return false
		}
	}

	return true
}

// CanAny reports whether t grants at least one ability in abilities.
func (t *PersonalAccessToken) CanAny(abilities ...string) bool {
	if t == nil || len(abilities) == 0 {
		return false
	}
	for _, ability := range abilities {
		if t.Can(ability) {
			return true
		}
	}

	return false
}

// IsExpiredAt reports whether t is expired at now considering both its explicit ExpiresAt and globalExpiration.
func (t *PersonalAccessToken) IsExpiredAt(now time.Time, globalExpiration time.Duration) bool {
	if t == nil || t.transient {
		return false
	}
	if t.ExpiresAt != nil {
		return !t.ExpiresAt.After(now)
	}
	if globalExpiration > 0 {
		return !t.CreatedAt.Add(globalExpiration).After(now)
	}

	return false
}

// NewAccessToken pairs a newly persisted PersonalAccessToken with its one-time plain-text bearer token.
type NewAccessToken struct {
	AccessToken    *PersonalAccessToken `json:"access_token"`
	PlainTextToken string               `json:"plain_text_token"`
}

// TokenOption customizes a token issued by CreateToken.
type TokenOption func(*tokenCreateOptions) error

type tokenCreateOptions struct {
	abilities []string
	expiresAt *time.Time
	ttl       time.Duration
}

// WithAbilities sets the granted abilities on the new token. Passing no abilities creates a token with an empty ability list.
func WithAbilities(abilities ...string) TokenOption {
	return func(o *tokenCreateOptions) error {
		o.abilities = slices.Clone(abilities)
		if o.abilities == nil {
			o.abilities = []string{}
		}

		return nil
	}
}

// WithExpiresAt sets an explicit expiration timestamp on the new token.
func WithExpiresAt(t time.Time) TokenOption {
	return func(o *tokenCreateOptions) error {
		if t.IsZero() {
			return errors.New("sanctum: expires_at must be a non-zero timestamp")
		}
		utc := t.UTC()
		o.expiresAt = &utc
		o.ttl = 0

		return nil
	}
}

// WithTTL sets the token's expiration relative to the current application time.
func WithTTL(d time.Duration) TokenOption {
	return func(o *tokenCreateOptions) error {
		if d <= 0 {
			return errors.New("sanctum: ttl must be positive")
		}
		o.expiresAt = nil
		o.ttl = d

		return nil
	}
}

// CreateToken issues and persists a new personal access token for owner.
// The returned PlainTextToken is formatted as "<id>|<prefix><secret>" and is returned only once.
func CreateToken[U any](ctx context.Context, owner *U, name string, opts ...TokenOption) (*NewAccessToken, error) {
	if owner == nil {
		return nil, errors.New("sanctum: owner must not be nil")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("sanctum: token name is required")
	}

	ownerID, err := extractTokenableID(owner)
	if err != nil {
		return nil, err
	}

	createOpts := tokenCreateOptions{
		abilities: []string{"*"},
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&createOpts); err != nil {
			return nil, err
		}
	}

	cfg := From(ctx).Config()
	now := date.Now(ctx).UTC()

	var expiresAt *time.Time
	switch {
	case createOpts.expiresAt != nil:
		expiresAt = createOpts.expiresAt
	case createOpts.ttl > 0:
		t := now.Add(createOpts.ttl)
		expiresAt = &t
	case cfg.Expiration > 0:
		t := now.Add(cfg.Expiration)
		expiresAt = &t
	}

	secret, err := generateTokenSecret(cfg.TokenPrefix)
	if err != nil {
		return nil, fmt.Errorf("sanctum: generate token secret: %w", err)
	}
	hashed := hashToken(secret)
	abilitiesJSON := db.NewJSON(createOpts.abilities)
	tokenableType := model.MorphName[U]()

	qctx := dbContext(ctx, cfg)
	id, err := db.Table(cfg.Table).InsertGetID(qctx, db.Values{
		"tokenable_type": tokenableType,
		"tokenable_id":   ownerID,
		"name":           name,
		"token":          hashed,
		"abilities":      abilitiesJSON,
		"expires_at":     expiresAt,
		"created_at":     now,
		"updated_at":     now,
	})
	if err != nil {
		return nil, fmt.Errorf("sanctum: insert personal access token: %w", err)
	}

	pat := &PersonalAccessToken{
		ID:            id,
		TokenableType: tokenableType,
		TokenableID:   ownerID,
		Name:          name,
		Token:         hashed,
		Abilities:     &abilitiesJSON,
		ExpiresAt:     expiresAt,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	slog.InfoContext(ctx, "sanctum token created",
		"token_id", id,
		"tokenable_type", tokenableType,
		"tokenable_id", ownerID,
		"name", name,
	)

	return &NewAccessToken{
		AccessToken:    pat,
		PlainTextToken: fmt.Sprintf("%d|%s", id, secret),
	}, nil
}

// FindToken locates a personal access token matching plainTextToken using constant-time hash comparison.
// It returns nil, nil when the token format is invalid or no matching row exists.
func FindToken(ctx context.Context, plainTextToken string) (*PersonalAccessToken, error) {
	plainTextToken = strings.TrimSpace(plainTextToken)
	if plainTextToken == "" {
		return nil, nil
	}

	cfg := From(ctx).Config()
	qctx := dbContext(ctx, cfg)

	idPart, secret, hasPipe := strings.Cut(plainTextToken, "|")
	if !hasPipe {
		hashed := hashToken(plainTextToken)
		var token PersonalAccessToken
		err := db.Table(cfg.Table).Where("token", "=", hashed).FirstInto(qctx, &token)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("sanctum: query token by hash: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(token.Token), []byte(hashed)) != 1 {
			return nil, nil
		}

		return &token, nil
	}

	if secret == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(idPart, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}

	var token PersonalAccessToken
	err = db.Table(cfg.Table).Where("id", "=", id).FirstInto(qctx, &token)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sanctum: query token %d: %w", id, err)
	}

	hashed := hashToken(secret)
	if subtle.ConstantTimeCompare([]byte(token.Token), []byte(hashed)) != 1 {
		return nil, nil
	}

	return &token, nil
}

// FindTokenByID retrieves a personal access token by primary key, returning nil, nil if none exists.
func FindTokenByID(ctx context.Context, id int64) (*PersonalAccessToken, error) {
	if id <= 0 {
		return nil, nil
	}

	cfg := From(ctx).Config()
	qctx := dbContext(ctx, cfg)

	var token PersonalAccessToken
	err := db.Table(cfg.Table).Where("id", "=", id).FirstInto(qctx, &token)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sanctum: find token %d: %w", id, err)
	}

	return &token, nil
}

// TokensOf returns all personal access tokens belonging to owner, ordered newest first.
func TokensOf[U any](ctx context.Context, owner *U) ([]PersonalAccessToken, error) {
	if owner == nil {
		return nil, errors.New("sanctum: owner must not be nil")
	}
	ownerID, err := extractTokenableID(owner)
	if err != nil {
		return nil, err
	}

	cfg := From(ctx).Config()
	qctx := dbContext(ctx, cfg)

	var tokens []PersonalAccessToken
	err = db.Table(cfg.Table).
		Where("tokenable_type", "=", model.MorphName[U]()).
		Where("tokenable_id", "=", ownerID).
		OrderByDesc("id").
		GetInto(qctx, &tokens)
	if err != nil {
		return nil, fmt.Errorf("sanctum: list tokens for %s/%s: %w", model.MorphName[U](), ownerID, err)
	}

	return tokens, nil
}

// RevokeToken deletes a personal access token by ID and reports whether a row was deleted.
func RevokeToken(ctx context.Context, id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}

	cfg := From(ctx).Config()
	qctx := dbContext(ctx, cfg)

	deleted, err := db.Table(cfg.Table).Where("id", "=", id).Delete(qctx)
	if err != nil {
		return false, fmt.Errorf("sanctum: revoke token %d: %w", id, err)
	}
	if deleted > 0 {
		slog.InfoContext(ctx, "sanctum token revoked", "token_id", id)
	}

	return deleted > 0, nil
}

// RevokeTokenFor deletes the token with id only when it belongs to owner, reporting whether a row was deleted.
func RevokeTokenFor[U any](ctx context.Context, owner *U, id int64) (bool, error) {
	if owner == nil {
		return false, errors.New("sanctum: owner must not be nil")
	}
	if id <= 0 {
		return false, nil
	}
	ownerID, err := extractTokenableID(owner)
	if err != nil {
		return false, err
	}

	cfg := From(ctx).Config()
	qctx := dbContext(ctx, cfg)
	tokenableType := model.MorphName[U]()

	deleted, err := db.Table(cfg.Table).
		Where("id", "=", id).
		Where("tokenable_type", "=", tokenableType).
		Where("tokenable_id", "=", ownerID).
		Delete(qctx)
	if err != nil {
		return false, fmt.Errorf("sanctum: revoke token %d for %s/%s: %w", id, tokenableType, ownerID, err)
	}
	if deleted > 0 {
		slog.InfoContext(ctx, "sanctum token revoked",
			"token_id", id,
			"tokenable_type", tokenableType,
			"tokenable_id", ownerID,
		)
	}

	return deleted > 0, nil
}

// RevokeCurrentToken revokes the stored personal access token bound to ctx.
// It returns false, nil when ctx carries no token or carries a transient session token.
func RevokeCurrentToken(ctx context.Context) (bool, error) {
	token := CurrentToken(ctx)
	if token == nil || token.IsTransient() || token.ID <= 0 {
		return false, nil
	}

	return RevokeToken(ctx, token.ID)
}

// RevokeAllTokens deletes every personal access token belonging to owner and returns the deleted count.
func RevokeAllTokens[U any](ctx context.Context, owner *U) (int64, error) {
	if owner == nil {
		return 0, errors.New("sanctum: owner must not be nil")
	}
	ownerID, err := extractTokenableID(owner)
	if err != nil {
		return 0, err
	}

	cfg := From(ctx).Config()
	qctx := dbContext(ctx, cfg)
	tokenableType := model.MorphName[U]()

	deleted, err := db.Table(cfg.Table).
		Where("tokenable_type", "=", tokenableType).
		Where("tokenable_id", "=", ownerID).
		Delete(qctx)
	if err != nil {
		return 0, fmt.Errorf("sanctum: revoke all tokens for %s/%s: %w", tokenableType, ownerID, err)
	}
	if deleted > 0 {
		slog.InfoContext(ctx, "sanctum all tokens revoked",
			"tokenable_type", tokenableType,
			"tokenable_id", ownerID,
			"deleted", deleted,
		)
	}

	return deleted, nil
}

// PruneExpired deletes tokens that have been expired for at least olderThan, returning the deleted row count.
// Both explicit expires_at values and global Config.Expiration lifetimes are pruned.
func PruneExpired(ctx context.Context, olderThan time.Duration) (int64, error) {
	if olderThan < 0 {
		return 0, errors.New("sanctum: older_than must be zero or positive")
	}

	cfg := From(ctx).Config()
	qctx := dbContext(ctx, cfg)
	cutoff := date.Now(ctx).UTC().Add(-olderThan)

	query := db.Table(cfg.Table).WhereGroup(func(g *db.Query) *db.Query {
		g = g.WhereGroup(func(sub *db.Query) *db.Query {
			return sub.WhereNotNull("expires_at").Where("expires_at", "<", cutoff)
		})
		if cfg.Expiration > 0 {
			createdCutoff := cutoff.Add(-cfg.Expiration)
			g = g.OrWhereGroup(func(sub *db.Query) *db.Query {
				return sub.WhereNull("expires_at").Where("created_at", "<", createdCutoff)
			})
		}

		return g
	})

	deleted, err := query.Delete(qctx)
	if err != nil {
		return 0, fmt.Errorf("sanctum: prune expired tokens: %w", err)
	}
	if deleted > 0 {
		slog.InfoContext(ctx, "sanctum expired tokens pruned",
			"deleted", deleted,
			"older_than", olderThan.String(),
		)
	}

	return deleted, nil
}

// generateTokenSecret produces a high-entropy secret string formatted as "<prefix><40-char-base62><8-char-crc32b>".
func generateTokenSecret(prefix string) (string, error) {
	entropy, err := randomBase62(tokenEntropy)
	if err != nil {
		return "", err
	}
	checksum := fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(entropy)))

	return prefix + entropy + checksum, nil
}

// randomBase62 generates n uniformly distributed characters from tokenAlphabet using crypto/rand.
func randomBase62(n int) (string, error) {
	// 248 is the largest multiple of 62 below 256; discarding bytes >= 248 removes modulo bias.
	const maxUnbiased = 248

	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= maxUnbiased {
				continue
			}
			out = append(out, tokenAlphabet[int(b)%len(tokenAlphabet)])
			if len(out) == n {
				break
			}
		}
	}

	return string(out), nil
}

// hashToken computes the 64-character lowercase hex SHA-256 digest of secret.
func hashToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))

	return hex.EncodeToString(sum[:])
}

// extractTokenableID extracts a non-empty string primary key from owner.
func extractTokenableID[U any](owner *U) (string, error) {
	if custom, ok := any(owner).(Tokenable); ok {
		id := strings.TrimSpace(custom.TokenableID())
		if id == "" {
			return "", fmt.Errorf("sanctum: %T.TokenableID returned an empty ID", owner)
		}

		return id, nil
	}

	v := reflect.ValueOf(owner).Elem()
	if v.Kind() != reflect.Struct {
		return "", fmt.Errorf("sanctum: owner %T must be a struct pointer", owner)
	}

	field := v.FieldByName("ID")
	if !field.IsValid() {
		return "", fmt.Errorf("sanctum: model %s has no ID field and does not implement sanctum.Tokenable", v.Type())
	}
	if field.IsZero() {
		return "", fmt.Errorf("sanctum: model %s has a zero ID; persist the record before issuing tokens", v.Type())
	}

	id := strings.TrimSpace(fmt.Sprint(field.Interface()))
	if id == "" {
		return "", fmt.Errorf("sanctum: model %s produced an empty ID", v.Type())
	}

	return id, nil
}
