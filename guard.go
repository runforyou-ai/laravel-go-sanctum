package sanctum

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// TokenAuthenticated is dispatched after a personal access token successfully authenticates a request.
type TokenAuthenticated struct {
	Token PersonalAccessToken
}

// ErrMissingAbility is the sentinel error matched by MissingAbilityError.
var ErrMissingAbility = errors.New("sanctum: token lacks the required ability")

// MissingAbilityError is returned by the Abilities and Ability middleware when the authenticated token
// lacks required abilities. It renders as HTTP 403 Forbidden.
type MissingAbilityError struct {
	Abilities []string
	Any       bool
}

// Error returns the visitor-facing authorization failure message.
func (e *MissingAbilityError) Error() string {
	if len(e.Abilities) == 0 {
		return "Invalid ability provided."
	}
	if e.Any {
		return fmt.Sprintf("Missing required ability (any of: %s).", strings.Join(e.Abilities, ", "))
	}

	return fmt.Sprintf("Missing required abilities: %s.", strings.Join(e.Abilities, ", "))
}

// StatusCode returns HTTP 403 Forbidden.
func (*MissingAbilityError) StatusCode() int {
	return http.StatusForbidden
}

// Is reports whether target matches ErrMissingAbility.
func (*MissingAbilityError) Is(target error) bool {
	return target == ErrMissingAbility
}

// tokenStateKey stores a per-request *tokenState holding the active PersonalAccessToken.
type tokenStateKey struct{}

type tokenState struct {
	mu    sync.RWMutex
	token *PersonalAccessToken
}

func (s *tokenState) get() *PersonalAccessToken {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.token == nil {
		return nil
	}
	copied := *s.token

	return &copied
}

func (s *tokenState) set(token *PersonalAccessToken) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if token == nil {
		s.token = nil
		return
	}
	copied := *token
	s.token = &copied
}

// WithToken returns a copy of ctx carrying token as the active PersonalAccessToken.
func WithToken(ctx context.Context, token *PersonalAccessToken) context.Context {
	state := &tokenState{}
	state.set(token)

	return context.WithValue(ctx, tokenStateKey{}, state)
}

// CurrentToken returns a copy of the PersonalAccessToken that authenticated ctx, or nil if none is present.
func CurrentToken(ctx context.Context) *PersonalAccessToken {
	state, ok := ctx.Value(tokenStateKey{}).(*tokenState)
	if !ok {
		return nil
	}

	return state.get()
}

// TokenCan reports whether the active token in ctx grants ability.
func TokenCan(ctx context.Context, ability string) bool {
	return CurrentToken(ctx).Can(ability)
}

// TokenCant reports whether the active token in ctx lacks ability.
func TokenCant(ctx context.Context, ability string) bool {
	return !TokenCan(ctx, ability)
}

// GuardOption configures Sanctum authentication for model type U.
type GuardOption[U any] func(*guardConfig[U])

type guardConfig[U any] struct {
	resolver        func(ctx context.Context, id string) (*U, error)
	extractor       func(r *web.Request) string
	validator       func(ctx context.Context, token *PersonalAccessToken, owner *U) (bool, error)
	sessionFallback bool
	skipTouch       bool
}

// WithResolver sets a custom function to load owner U by its string tokenable_id.
// Pass a custom auth.Users[U].Find method to enforce account filters such as excluding disabled users.
func WithResolver[U any](resolver func(ctx context.Context, id string) (*U, error)) GuardOption[U] {
	return func(c *guardConfig[U]) {
		c.resolver = resolver
	}
}

// WithTokenExtractor customizes how the raw token string is extracted from incoming requests.
// By default Sanctum reads r.BearerToken().
func WithTokenExtractor[U any](extractor func(r *web.Request) string) GuardOption[U] {
	return func(c *guardConfig[U]) {
		c.extractor = extractor
	}
}

// WithValidator registers an additional check executed after the token and owner are loaded.
// Returning false, nil rejects the request with auth.ErrUnauthenticated.
func WithValidator[U any](validator func(ctx context.Context, token *PersonalAccessToken, owner *U) (bool, error)) GuardOption[U] {
	return func(c *guardConfig[U]) {
		c.validator = validator
	}
}

// WithSessionFallback allows requests without a bearer token to authenticate via an active auth.Session[U]
// on the same route, attaching a wildcard transient token. Requests carrying a bearer token always validate the token.
func WithSessionFallback[U any]() GuardOption[U] {
	return func(c *guardConfig[U]) {
		c.sessionFallback = true
	}
}

// WithoutTouchLastUsed disables updating last_used_at for requests authenticated by this guard.
func WithoutTouchLastUsed[U any]() GuardOption[U] {
	return func(c *guardConfig[U]) {
		c.skipTouch = true
	}
}

func buildGuardConfig[U any](opts []GuardOption[U]) guardConfig[U] {
	cfg := guardConfig[U]{
		extractor: func(r *web.Request) string {
			return r.BearerToken()
		},
		resolver: func(ctx context.Context, id string) (*U, error) {
			owner, err := model.Find[U](ctx, id)

			return auth.Found(&owner, err)
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return cfg
}

// Authenticate returns a web.Middleware that authenticates requests for model type U using Sanctum tokens.
// It delegates user binding to auth.Via so auth.User[U], r.User[U], auth.Can, auth.Authorize, and
// laraveltest.ActingAs work natively while also recording the active token for CurrentToken and ability checks.
func Authenticate[U any](opts ...GuardOption[U]) web.Middleware {
	gcfg := buildGuardConfig(opts)

	return authenticateMiddleware[U]{
		sessionFallback: gcfg.sessionFallback,
		via: auth.Via(func(r *web.Request) (*U, error) {
			owner, token, err := authenticateRequest(r, gcfg)
			if err != nil || owner == nil {
				return nil, err
			}
			if state, ok := r.Context().Value(tokenStateKey{}).(*tokenState); ok {
				state.set(token)
			}

			return owner, nil
		}),
	}
}

type authenticateMiddleware[U any] struct {
	sessionFallback bool
	via             web.Middleware
}

// Handle attaches a per-request token holder to r and executes the underlying auth.Via middleware.
func (m authenticateMiddleware[U]) Handle(r *web.Request, next web.Next) *web.Response {
	state, ok := r.Context().Value(tokenStateKey{}).(*tokenState)
	if !ok {
		state = &tokenState{}
		r = r.WithContext(context.WithValue(r.Context(), tokenStateKey{}, state))
	}

	return m.via.Handle(r, func(req *web.Request) *web.Response {
		if m.sessionFallback && state.get() == nil && auth.ID(req) != "" {
			state.set(NewTransientToken())
		}

		return next(req)
	})
}

// Guard returns a request-guard function compatible with auth.Via for routes that only need user authentication.
// Use Authenticate when handlers or middleware also inspect CurrentToken or enforce token abilities.
func Guard[U any](opts ...GuardOption[U]) func(r *web.Request) (*U, error) {
	gcfg := buildGuardConfig(opts)

	return func(r *web.Request) (*U, error) {
		owner, token, err := authenticateRequest(r, gcfg)
		if err != nil || owner == nil {
			return nil, err
		}
		if state, ok := r.Context().Value(tokenStateKey{}).(*tokenState); ok {
			state.set(token)
		}

		return owner, nil
	}
}

// AuthenticateRequest validates a Sanctum token on r and returns the resolved owner and token.
// It returns nil, nil, nil when no valid token is present. Use it in custom entry points such as
// broadcast channel authorizers (channel.PrivateRequest).
func AuthenticateRequest[U any](r *web.Request, opts ...GuardOption[U]) (*U, *PersonalAccessToken, error) {
	return authenticateRequest(r, buildGuardConfig(opts))
}

// authenticateRequest executes token extraction, hash verification, expiration check, owner lookup,
// optional validation, throttled last_used_at update, and TokenAuthenticated event dispatch.
func authenticateRequest[U any](r *web.Request, gcfg guardConfig[U]) (*U, *PersonalAccessToken, error) {
	raw := strings.TrimSpace(gcfg.extractor(r))
	if raw == "" {
		if gcfg.sessionFallback && r.HasSession() && auth.ID(r) != "" {
			if user := auth.User[U](r); user != nil {
				return user, NewTransientToken(), nil
			}
		}

		return nil, nil, nil
	}

	token, err := FindToken(r, raw)
	if err != nil || token == nil {
		return nil, nil, err
	}

	expectedType := model.MorphName[U]()
	if token.TokenableType != expectedType {
		slog.WarnContext(r, "sanctum token type mismatch",
			"token_id", token.ID,
			"expected_type", expectedType,
			"actual_type", token.TokenableType,
		)

		return nil, nil, nil
	}

	cfg := From(r).Config()
	now := date.Now(r).UTC()
	if token.IsExpiredAt(now, cfg.Expiration) {
		return nil, nil, nil
	}

	owner, err := gcfg.resolver(r, token.TokenableID)
	if err != nil || owner == nil {
		return nil, nil, err
	}

	if gcfg.validator != nil {
		ok, err := gcfg.validator(r, token, owner)
		if err != nil || !ok {
			return nil, nil, err
		}
	}

	if !gcfg.skipTouch && shouldTouchLastUsed(token, now, cfg.LastUsedUpdateInterval) {
		qctx := dbContext(r, cfg)
		if _, err := db.Table(cfg.Table).Where("id", "=", token.ID).Update(qctx, db.Values{
			"last_used_at": now,
		}); err != nil {
			return nil, nil, fmt.Errorf("sanctum: update last_used_at for token %d: %w", token.ID, err)
		}
		token.LastUsedAt = &now
	}

	if err := event.Dispatch(r, TokenAuthenticated{Token: *token}); err != nil {
		return nil, nil, fmt.Errorf("sanctum: dispatch TokenAuthenticated: %w", err)
	}

	return owner, token, nil
}

// shouldTouchLastUsed reports whether last_used_at should be written at now given the throttle interval.
func shouldTouchLastUsed(token *PersonalAccessToken, now time.Time, interval time.Duration) bool {
	if token.LastUsedAt == nil || interval == 0 {
		return true
	}

	return now.Sub(*token.LastUsedAt) >= interval
}

// Abilities returns a middleware requiring the authenticated token to hold every listed ability.
// Guests fail with auth.ErrUnauthenticated (401); tokens missing any ability fail with MissingAbilityError (403).
func Abilities(abilities ...string) web.Middleware {
	return abilityMiddleware{
		abilities: slices.Clone(abilities),
		any:       false,
	}
}

// Ability returns a middleware requiring the authenticated token to hold at least one listed ability.
// Guests fail with auth.ErrUnauthenticated (401); tokens lacking all listed abilities fail with MissingAbilityError (403).
func Ability(abilities ...string) web.Middleware {
	return abilityMiddleware{
		abilities: slices.Clone(abilities),
		any:       true,
	}
}

type abilityMiddleware struct {
	abilities []string
	any       bool
}

// Handle checks the active token's abilities before forwarding r to next.
func (m abilityMiddleware) Handle(r *web.Request, next web.Next) *web.Response {
	token := CurrentToken(r)
	if token == nil {
		return web.Fail(auth.ErrUnauthenticated)
	}

	allowed := false
	if m.any {
		allowed = token.CanAny(m.abilities...)
	} else {
		allowed = token.CanAll(m.abilities...)
	}
	if !allowed {
		return web.Fail(&MissingAbilityError{
			Abilities: slices.Clone(m.abilities),
			Any:       m.any,
		})
	}

	return next(r)
}
