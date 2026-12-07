package sanctum_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	sanctum "github.com/runforyou-ai/laravel-go-sanctum"
	"github.com/runforyou-ai/laravel-go-sanctum/sanctumtest"
)

type User struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Email         string     `json:"email"`
	Password      string     `json:"-"`
	RememberToken *string    `json:"-"`
	DisabledAt    *time.Time `json:"disabled_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type Contact struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ServiceAccount struct {
	Code string
}

func (ServiceAccount) MorphName() string      { return "service_account" }
func (s *ServiceAccount) TokenableID() string { return s.Code }

func testAppMigrations() []db.Migration {
	return []db.Migration{
		{
			Name: "2026_01_01_000001_create_test_tables",
			Run: func(ctx context.Context) error {
				if err := schema.Create(ctx, "users", func(table *schema.Blueprint) {
					table.ID()
					table.String("name")
					table.String("email").Unique()
					table.String("password")
					table.RememberToken()
					table.Timestamp("disabled_at").Nullable()
					table.Timestamps()
				}); err != nil {
					return err
				}

				return schema.Create(ctx, "contacts", func(table *schema.Blueprint) {
					table.UUID("id").Primary()
					table.String("name")
					table.Timestamps()
				})
			},
		},
	}
}

func newTestApp(t testing.TB, pkg *sanctum.Package, configure func(*laravel.Options), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	if pkg == nil {
		pkg = sanctum.New()
	}

	opts := laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{pkg},
		Migrations: testAppMigrations(),
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
		},
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				route.Middleware(sanctum.Authenticate[User]()).Group(func(route *routing.Router) {
					route.Get("/me", func(r *web.Request) *web.Response {
						u := auth.User[User](r)
						tok := sanctum.CurrentToken(r)

						return web.JSON(map[string]any{
							"user_id":    u.ID,
							"email":      u.Email,
							"token_id":   tok.ID,
							"token_name": tok.Name,
							"abilities":  tok.AbilityList(),
							"transient":  tok.IsTransient(),
						})
					})

					route.Middleware(sanctum.Abilities("ops:read", "ops:metrics")).Get("/ops/all", func(r *web.Request) *web.Response {
						return web.JSON(map[string]bool{"ok": true})
					})

					route.Middleware(sanctum.Ability("ops:read", "admin:all")).Get("/ops/any", func(r *web.Request) *web.Response {
						return web.JSON(map[string]bool{"ok": true})
					})

					route.Post("/logout", func(r *web.Request) *web.Response {
						revoked, err := sanctum.RevokeCurrentToken(r)
						if err != nil {
							return web.Fail(err)
						}

						return web.JSON(map[string]bool{"revoked": revoked})
					})
				})

				route.Middleware(auth.Via(sanctum.Guard[User]())).Get("/via-me", func(r *web.Request) *web.Response {
					return web.JSON(map[string]int64{"user_id": auth.User[User](r).ID})
				})

				route.Middleware(sanctum.Authenticate[Contact]()).Get("/contact/me", func(r *web.Request) *web.Response {
					c := auth.User[Contact](r)

					return web.JSON(map[string]string{
						"contact_id": c.ID.String(),
						"name":       c.Name,
					})
				})
			},
			Web: func(route *routing.Router, _ *config.Config) {
				route.Post("/test-login", func(r *web.Request) *web.Response {
					u, err := model.Query[User]().First(r)
					if err != nil {
						return web.Fail(err)
					}
					if err := auth.Login(r, &u, false); err != nil {
						return web.Fail(err)
					}

					return web.NoContent()
				})

				route.Middleware(sanctum.Authenticate[User](sanctum.WithSessionFallback[User]())).Get("/hybrid/me", func(r *web.Request) *web.Response {
					u := auth.User[User](r)
					tok := sanctum.CurrentToken(r)

					return web.JSON(map[string]any{
						"user_id":   u.ID,
						"transient": tok.IsTransient(),
						"can_ops":   sanctum.TokenCan(r, "ops:read"),
					})
				})
			},
		},
	}

	if configure != nil {
		configure(&opts)
	}

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, opts, with...)
}

func createUser(t testing.TB, ctx context.Context, name, email string) User {
	t.Helper()

	u := User{
		Name:     name,
		Email:    email,
		Password: "$2a$10$abcdefghijklmnopqrstuv",
	}
	if err := model.Create(ctx, &u); err != nil {
		t.Fatalf("create user: %v", err)
	}

	return u
}

func createContact(t testing.TB, ctx context.Context, name string) Contact {
	t.Helper()

	c := Contact{
		ID:   uuid.Must(uuid.NewV7()),
		Name: name,
	}
	if err := model.Create(ctx, &c); err != nil {
		t.Fatalf("create contact: %v", err)
	}

	return c
}

func TestCreateFindAndAuthenticateToken(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, sanctum.New(func(cfg *sanctum.Config) {
		cfg.TokenPrefix = "omi_"
	}), nil)
	ctx := client.Context()

	user := createUser(t, ctx, "Alice", "alice@example.com")
	issued, err := sanctum.CreateToken(ctx, &user, "cli-token", sanctum.WithAbilities("ops:read"))
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	idPart, secret, hasPipe := strings.Cut(issued.PlainTextToken, "|")
	if !hasPipe || idPart == "" {
		t.Fatalf("expected <id>|<secret> format, got %q", issued.PlainTextToken)
	}
	if !strings.HasPrefix(secret, "omi_") {
		t.Fatalf("expected prefix omi_, got secret %q", secret)
	}
	if len(secret) != len("omi_")+48 {
		t.Fatalf("expected secret length %d, got %d", len("omi_")+48, len(secret))
	}
	if len(issued.AccessToken.Token) != 64 {
		t.Fatalf("expected 64-char sha256 hex digest, got %d", len(issued.AccessToken.Token))
	}

	// Ensure JSON serialization omits the token hash.
	rawJSON, err := json.Marshal(issued.AccessToken)
	if err != nil {
		t.Fatalf("marshal PersonalAccessToken: %v", err)
	}
	if strings.Contains(string(rawJSON), issued.AccessToken.Token) {
		t.Fatalf("JSON payload must not expose hashed token: %s", string(rawJSON))
	}

	// FindToken works with both "<id>|<secret>" and raw "<secret>".
	foundByPair, err := sanctum.FindToken(ctx, issued.PlainTextToken)
	if err != nil || foundByPair == nil || foundByPair.ID != issued.AccessToken.ID {
		t.Fatalf("FindToken(pair) = (%v, %v), want token %d", foundByPair, err, issued.AccessToken.ID)
	}
	foundBySecret, err := sanctum.FindToken(ctx, secret)
	if err != nil || foundBySecret == nil || foundBySecret.ID != issued.AccessToken.ID {
		t.Fatalf("FindToken(secret) = (%v, %v), want token %d", foundBySecret, err, issued.AccessToken.ID)
	}

	// Invalid formats and tampered secrets return nil, nil.
	for _, bad := range []string{"", "not-a-token", "abc|secret", "0|secret", idPart + "|", idPart + "|wrong", "9999|" + secret} {
		tok, err := sanctum.FindToken(ctx, bad)
		if err != nil || tok != nil {
			t.Fatalf("FindToken(%q) = (%v, %v), want (nil, nil)", bad, tok, err)
		}
	}

	// Unauthenticated request gets 401.
	client.Get("/api/me").AssertStatus(http.StatusUnauthorized)

	// Authenticated request via Authenticate middleware succeeds.
	client.WithToken(issued.PlainTextToken).Get("/api/me").AssertOK().AssertJSON(map[string]any{
		"user_id":    user.ID,
		"email":      "alice@example.com",
		"token_id":   issued.AccessToken.ID,
		"token_name": "cli-token",
		"abilities":  []string{"ops:read"},
		"transient":  false,
	})

	// auth.Via(sanctum.Guard[User]()) also authenticates the request.
	client.WithToken(issued.PlainTextToken).Get("/api/via-me").AssertOK().AssertJSON(map[string]any{
		"user_id": user.ID,
	})
}

func TestAbilitiesAndAbilityMiddleware(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, nil)
	ctx := client.Context()
	user := createUser(t, ctx, "Bob", "bob@example.com")

	readOnly, err := sanctum.CreateToken(ctx, &user, "readonly", sanctum.WithAbilities("ops:read"))
	if err != nil {
		t.Fatalf("CreateToken readonly: %v", err)
	}
	fullOps, err := sanctum.CreateToken(ctx, &user, "fullops", sanctum.WithAbilities("ops:read", "ops:metrics"))
	if err != nil {
		t.Fatalf("CreateToken fullops: %v", err)
	}
	wildcard, err := sanctum.CreateToken(ctx, &user, "wildcard")
	if err != nil {
		t.Fatalf("CreateToken wildcard: %v", err)
	}
	empty, err := sanctum.CreateToken(ctx, &user, "empty", sanctum.WithAbilities())
	if err != nil {
		t.Fatalf("CreateToken empty: %v", err)
	}

	// Read-only token passes Ability(any) but fails Abilities(all).
	client.WithToken(readOnly.PlainTextToken).Get("/api/ops/any").AssertOK()
	client.WithToken(readOnly.PlainTextToken).Get("/api/ops/all").AssertStatus(http.StatusForbidden)

	// Full ops and wildcard pass both.
	client.WithToken(fullOps.PlainTextToken).Get("/api/ops/all").AssertOK()
	client.WithToken(wildcard.PlainTextToken).Get("/api/ops/all").AssertOK()
	client.WithToken(wildcard.PlainTextToken).Get("/api/ops/any").AssertOK()

	// Empty abilities token fails both.
	client.WithToken(empty.PlainTextToken).Get("/api/ops/any").AssertStatus(http.StatusForbidden)
	client.WithToken(empty.PlainTextToken).Get("/api/ops/all").AssertStatus(http.StatusForbidden)

	// Verify MissingAbilityError matches ErrMissingAbility sentinel.
	errMissing := &sanctum.MissingAbilityError{Abilities: []string{"ops:write"}}
	if !errors.Is(errMissing, sanctum.ErrMissingAbility) {
		t.Fatal("MissingAbilityError must match sanctum.ErrMissingAbility")
	}
	if errMissing.StatusCode() != http.StatusForbidden {
		t.Fatalf("got status %d, want 403", errMissing.StatusCode())
	}
}

func TestPolymorphicModelsUUIDAndTypeIsolation(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, nil)
	ctx := client.Context()

	user := createUser(t, ctx, "Admin", "admin@example.com")
	contact := createContact(t, ctx, "Widget Visitor")

	userToken, err := sanctum.CreateToken(ctx, &user, "admin-key")
	if err != nil {
		t.Fatalf("CreateToken user: %v", err)
	}
	contactToken, err := sanctum.CreateToken(ctx, &contact, "widget-key")
	if err != nil {
		t.Fatalf("CreateToken contact: %v", err)
	}

	// Contact UUID token works on Contact route and is rejected on User route.
	client.WithToken(contactToken.PlainTextToken).Get("/api/contact/me").AssertOK().AssertJSON(map[string]any{
		"contact_id": contact.ID.String(),
		"name":       "Widget Visitor",
	})
	client.WithToken(contactToken.PlainTextToken).Get("/api/me").AssertStatus(http.StatusUnauthorized)

	// User token is rejected on Contact route.
	client.WithToken(userToken.PlainTextToken).Get("/api/contact/me").AssertStatus(http.StatusUnauthorized)

	// Custom Tokenable + MorphName model works seamlessly.
	svc := ServiceAccount{Code: "svc-billing"}
	svcToken, err := sanctum.CreateToken(ctx, &svc, "webhook")
	if err != nil {
		t.Fatalf("CreateToken service account: %v", err)
	}
	if svcToken.AccessToken.TokenableType != "service_account" || svcToken.AccessToken.TokenableID != "svc-billing" {
		t.Fatalf("unexpected morph fields: %s / %s", svcToken.AccessToken.TokenableType, svcToken.AccessToken.TokenableID)
	}

	// AuthenticateRequest helper works directly on requests (e.g. for broadcast channel authorization).
	httpReq := httptest.NewRequest(http.MethodPost, "/broadcasting/auth", nil)
	httpReq.Header.Set("Authorization", "Bearer "+contactToken.PlainTextToken)
	req := web.NewRequest(httpReq).WithContext(ctx)
	gotContact, gotTok, err := sanctum.AuthenticateRequest[Contact](req)
	if err != nil || gotContact == nil || gotContact.ID != contact.ID || gotTok.ID != contactToken.AccessToken.ID {
		t.Fatalf("AuthenticateRequest = (%v, %v, %v)", gotContact, gotTok, err)
	}
}

func TestExpirationGlobalTTLAndPruneCommand(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, sanctum.New(func(cfg *sanctum.Config) {
		cfg.Expiration = 2 * time.Hour
	}), nil)
	client.FreezeSecond()
	ctx := client.Context()

	user := createUser(t, ctx, "Carol", "carol@example.com")

	// Uses global 2h expiration (expires_at stays nil and falls back to Config.Expiration, or explicit expires_at is set).
	defaultTok, err := sanctum.CreateToken(ctx, &user, "default-exp")
	if err != nil {
		t.Fatalf("CreateToken default: %v", err)
	}
	// Explicit 30m TTL.
	shortTok, err := sanctum.CreateToken(ctx, &user, "short-ttl", sanctum.WithTTL(30*time.Minute))
	if err != nil {
		t.Fatalf("CreateToken short: %v", err)
	}
	// Explicit 48h expires_at overrides global 2h default.
	longTok, err := sanctum.CreateToken(ctx, &user, "long-exp", sanctum.WithExpiresAt(client.Now().Add(48*time.Hour)))
	if err != nil {
		t.Fatalf("CreateToken long: %v", err)
	}

	// Initially all three work.
	client.WithToken(defaultTok.PlainTextToken).Get("/api/me").AssertOK()
	client.WithToken(shortTok.PlainTextToken).Get("/api/me").AssertOK()
	client.WithToken(longTok.PlainTextToken).Get("/api/me").AssertOK()

	// After 31 minutes: shortTok expires, others stay valid.
	client.Travel(31 * time.Minute)
	client.WithToken(shortTok.PlainTextToken).Get("/api/me").AssertStatus(http.StatusUnauthorized)
	client.WithToken(defaultTok.PlainTextToken).Get("/api/me").AssertOK()
	client.WithToken(longTok.PlainTextToken).Get("/api/me").AssertOK()

	// After 25h total: shortTok expired > 24h ago, defaultTok expired 23h ago, longTok is still valid.
	client.Travel(24*time.Hour + 29*time.Minute)
	client.WithToken(defaultTok.PlainTextToken).Get("/api/me").AssertStatus(http.StatusUnauthorized)
	client.WithToken(longTok.PlainTextToken).Get("/api/me").AssertOK()

	// Run sanctum:prune-expired --hours=24: prunes only shortTok (expired 24h30m ago).
	client.Command("sanctum:prune-expired --hours=24").
		AssertSuccessful().
		AssertErrorOutputContains("Pruned 1 expired personal access tokens.")

	// Run sanctum:prune-expired --hours=0: prunes defaultTok too, leaving longTok intact.
	client.Command("sanctum:prune-expired --hours=0").
		AssertSuccessful().
		AssertErrorOutputContains("Pruned 1 expired personal access tokens.")

	remaining, err := sanctum.TokensOf(client.Context(), &user)
	if err != nil {
		t.Fatalf("TokensOf: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != longTok.AccessToken.ID {
		t.Fatalf("expected only longTok remaining, got %+v", remaining)
	}
}

func TestLastUsedAtThrottlingAndEvents(t *testing.T) {
	t.Parallel()

	var (
		mu     sync.Mutex
		events []sanctum.TokenAuthenticated
	)

	client := newTestApp(t, sanctum.New(func(cfg *sanctum.Config) {
		cfg.LastUsedUpdateInterval = 5 * time.Minute
	}), func(opts *laravel.Options) {
		opts.Listeners = append(opts.Listeners, laravel.Listen(func(_ context.Context, e sanctum.TokenAuthenticated) error {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()

			return nil
		}))
	})
	client.FreezeSecond()
	ctx := client.Context()

	user := createUser(t, ctx, "Dave", "dave@example.com")
	issued, err := sanctum.CreateToken(ctx, &user, "throttle-test")
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	// First request sets last_used_at.
	t0 := client.Now().UTC()
	client.WithToken(issued.PlainTextToken).Get("/api/me").AssertOK()

	tok, err := sanctum.FindTokenByID(ctx, issued.AccessToken.ID)
	if err != nil || tok == nil || tok.LastUsedAt == nil {
		t.Fatalf("expected last_used_at to be set after first request: %v, %v", tok, err)
	}
	if !tok.LastUsedAt.Equal(t0) {
		t.Fatalf("got last_used_at %v, want %v", tok.LastUsedAt, t0)
	}

	// Two minutes later (< 5m interval): last_used_at stays at t0.
	client.Travel(2 * time.Minute)
	client.WithToken(issued.PlainTextToken).Get("/api/me").AssertOK()
	tok, _ = sanctum.FindTokenByID(client.Context(), issued.AccessToken.ID)
	if !tok.LastUsedAt.Equal(t0) {
		t.Fatalf("expected throttled last_used_at to remain %v, got %v", t0, tok.LastUsedAt)
	}

	// Six minutes after t0 (>= 5m interval): last_used_at updates.
	client.Travel(4 * time.Minute)
	t2 := client.Now().UTC()
	client.WithToken(issued.PlainTextToken).Get("/api/me").AssertOK()
	tok, _ = sanctum.FindTokenByID(client.Context(), issued.AccessToken.ID)
	if !tok.LastUsedAt.Equal(t2) {
		t.Fatalf("expected updated last_used_at %v, got %v", t2, tok.LastUsedAt)
	}

	mu.Lock()
	count := len(events)
	mu.Unlock()
	if count != 3 {
		t.Fatalf("expected 3 TokenAuthenticated events, got %d", count)
	}
}

func TestSessionFallbackAndBearerPrecedence(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, nil)
	ctx := client.Context()
	user := createUser(t, ctx, "Eve", "eve@example.com")

	// Guest without session or token fails.
	client.Get("/hybrid/me").AssertStatus(http.StatusUnauthorized)

	// Real browser session login without bearer token passes with a transient wildcard token.
	client.Post("/test-login", nil).AssertNoContent()
	client.Get("/hybrid/me").AssertOK().AssertJSON(map[string]any{
		"user_id":   user.ID,
		"transient": true,
		"can_ops":   true,
	})

	// Explicit invalid bearer token fails with 401 instead of falling back to the active session.
	client.WithToken("1|invalid-secret").Get("/hybrid/me").AssertStatus(http.StatusUnauthorized)

	// Explicit valid bearer token takes precedence over the session and carries its own non-transient token.
	scoped, err := sanctum.CreateToken(ctx, &user, "scoped", sanctum.WithAbilities("other:read"))
	if err != nil {
		t.Fatalf("CreateToken scoped: %v", err)
	}
	client.WithToken(scoped.PlainTextToken).Get("/hybrid/me").AssertOK().AssertJSON(map[string]any{
		"user_id":   user.ID,
		"transient": false,
		"can_ops":   false,
	})

	// laraveltest.Client.ActingAs on a fresh browser also receives a transient token on session-fallback routes.
	client.NewBrowser().ActingAs(&user).Get("/hybrid/me").AssertOK().AssertJSON(map[string]any{
		"user_id":   user.ID,
		"transient": true,
		"can_ops":   true,
	})
}

func TestCustomResolverValidatorAndExtractor(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, func(opts *laravel.Options) {
		opts.Routes.API = func(route *routing.Router, _ *config.Config) {
			activeUsers := func(ctx context.Context, id string) (*User, error) {
				u, err := model.Query[User]().WhereNull("disabled_at").Find(ctx, id)

				return auth.Found(&u, err)
			}
			customExtractor := func(r *web.Request) string {
				return r.Header.Get("X-API-Key")
			}
			requireNamed := func(_ context.Context, tok *sanctum.PersonalAccessToken, _ *User) (bool, error) {
				return strings.HasPrefix(tok.Name, "allowed-"), nil
			}

			route.Middleware(sanctum.Authenticate[User](
				sanctum.WithResolver(activeUsers),
				sanctum.WithTokenExtractor[User](customExtractor),
				sanctum.WithValidator(requireNamed),
				sanctum.WithoutTouchLastUsed[User](),
			)).Get("/custom", func(r *web.Request) *web.Response {
				return web.JSON(map[string]int64{"id": auth.User[User](r).ID})
			})
		}
	})
	ctx := client.Context()

	user := createUser(t, ctx, "Frank", "frank@example.com")
	allowedTok, err := sanctum.CreateToken(ctx, &user, "allowed-ci")
	if err != nil {
		t.Fatalf("CreateToken allowed: %v", err)
	}
	blockedTok, err := sanctum.CreateToken(ctx, &user, "other-ci")
	if err != nil {
		t.Fatalf("CreateToken blocked: %v", err)
	}

	// Custom validator rejects non-matching token name.
	client.WithHeader("X-API-Key", blockedTok.PlainTextToken).Get("/api/custom").AssertStatus(http.StatusUnauthorized)

	// Allowed token succeeds via X-API-Key and leaves last_used_at nil due to WithoutTouchLastUsed.
	client.WithHeader("X-API-Key", allowedTok.PlainTextToken).Get("/api/custom").AssertOK()
	tok, _ := sanctum.FindTokenByID(ctx, allowedTok.AccessToken.ID)
	if tok.LastUsedAt != nil {
		t.Fatalf("expected last_used_at to remain nil, got %v", tok.LastUsedAt)
	}

	// Disabling the user immediately invalidates the token via WithResolver.
	now := client.Now().UTC()
	if err := model.Update(ctx, &user, db.Values{"disabled_at": now}); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	client.WithHeader("X-API-Key", allowedTok.PlainTextToken).Get("/api/custom").AssertStatus(http.StatusUnauthorized)
}

func TestRevokeOperations(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, nil)
	ctx := client.Context()

	alice := createUser(t, ctx, "Alice", "alice2@example.com")
	bob := createUser(t, ctx, "Bob", "bob2@example.com")

	tok1, _ := sanctum.CreateToken(ctx, &alice, "t1")
	tok2, _ := sanctum.CreateToken(ctx, &alice, "t2")
	bobTok, _ := sanctum.CreateToken(ctx, &bob, "bob-t1")

	// Bob cannot revoke Alice's token via RevokeTokenFor.
	deleted, err := sanctum.RevokeTokenFor(ctx, &bob, tok1.AccessToken.ID)
	if err != nil || deleted {
		t.Fatalf("RevokeTokenFor cross-owner = (%v, %v), want (false, nil)", deleted, err)
	}

	// Alice revokes tok1 via RevokeCurrentToken handler.
	client.WithToken(tok1.PlainTextToken).Post("/api/logout", nil).AssertOK().AssertJSON(map[string]any{
		"revoked": true,
	})
	client.WithToken(tok1.PlainTextToken).Get("/api/me").AssertStatus(http.StatusUnauthorized)

	// tok2 still works until RevokeAllTokens.
	client.WithToken(tok2.PlainTextToken).Get("/api/me").AssertOK()
	n, err := sanctum.RevokeAllTokens(ctx, &alice)
	if err != nil || n != 1 {
		t.Fatalf("RevokeAllTokens = (%d, %v), want (1, nil)", n, err)
	}
	client.WithToken(tok2.PlainTextToken).Get("/api/me").AssertStatus(http.StatusUnauthorized)

	// Bob's token remains unaffected.
	client.WithToken(bobTok.PlainTextToken).Get("/api/me").AssertOK()
}

func TestSanctumTestActingAs(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, nil)
	user := createUser(t, client.Context(), "Grace", "grace@example.com")

	// Default ActingAs grants wildcard abilities.
	sanctumtest.ActingAs(client, &user).Get("/api/ops/all").AssertOK()

	// Scoped ActingAs enforces abilities without database token rows.
	sanctumtest.ActingAs(client, &user, "ops:read").Get("/api/ops/any").AssertOK()
	sanctumtest.ActingAs(client, &user, "ops:read").Get("/api/ops/all").AssertStatus(http.StatusForbidden)
	sanctumtest.ActingAsWithAbilities(client, &user).Get("/api/ops/any").AssertStatus(http.StatusForbidden)
}

func TestCustomTableAndStartupValidation(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, nil, laraveltest.Env(map[string]string{
		"SANCTUM_TABLE": "api_access_tokens",
	}))
	ctx := client.Context()

	hasTable, err := schema.HasTable(ctx, "api_access_tokens")
	if err != nil || !hasTable {
		t.Fatalf("expected custom table api_access_tokens to exist: (%v, %v)", hasTable, err)
	}

	user := createUser(t, ctx, "Heidi", "heidi@example.com")
	issued, err := sanctum.CreateToken(ctx, &user, "custom-table-token")
	if err != nil {
		t.Fatalf("CreateToken on custom table: %v", err)
	}
	client.WithToken(issued.PlainTextToken).Get("/api/me").AssertOK()

	// Invalid configuration stops the application at startup.
	_, err = laravel.New(laravel.Options{
		Config: laraveltest.Config(),
		Env:    config.NewEnv(nil),
		Packages: []laravel.Package{
			sanctum.New(func(cfg *sanctum.Config) {
				cfg.Table = "bad-table-name!"
				cfg.TokenPrefix = "bad|prefix"
				cfg.Expiration = -time.Second
			}),
		},
	})
	if err == nil {
		t.Fatal("expected invalid sanctum config to fail laravel.New")
	}
	for _, want := range []string{"table", "token_prefix", "expiration"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected startup error to mention %q, got: %v", want, err)
		}
	}
}

func TestValidationErrorsAndUnauthenticatedAbilityCheck(t *testing.T) {
	t.Parallel()

	client := newTestApp(t, nil, func(opts *laravel.Options) {
		opts.Routes.API = func(route *routing.Router, _ *config.Config) {
			route.Middleware(sanctum.Abilities("ops:read")).Get("/unprotected-ability", func(r *web.Request) *web.Response {
				return web.NoContent()
			})
		}
	})
	ctx := client.Context()

	// Ability middleware without prior authentication responds with 401.
	client.Get("/api/unprotected-ability").AssertStatus(http.StatusUnauthorized)

	// Negative --hours fails the prune command.
	client.Command("sanctum:prune-expired --hours=-1").AssertFailed()

	// Invalid CreateToken inputs fail fast.
	if _, err := sanctum.CreateToken[User](ctx, nil, "bad"); err == nil {
		t.Fatal("expected error for nil owner")
	}
	unsaved := User{Name: "Unsaved"}
	if _, err := sanctum.CreateToken(ctx, &unsaved, "bad"); err == nil {
		t.Fatal("expected error for zero ID")
	}
	user := createUser(t, ctx, "Ivan", "ivan@example.com")
	if _, err := sanctum.CreateToken(ctx, &user, "   "); err == nil {
		t.Fatal("expected error for blank name")
	}
	if _, err := sanctum.CreateToken(ctx, &user, "bad-ttl", sanctum.WithTTL(0)); err == nil {
		t.Fatal("expected error for zero TTL")
	}
	if _, err := sanctum.CreateToken(ctx, &user, "bad-time", sanctum.WithExpiresAt(time.Time{})); err == nil {
		t.Fatal("expected error for zero ExpiresAt")
	}
}
