# laravel-go-sanctum

English | [简体中文](README.zh-CN.md)

Personal access token authentication for [Laravel Go](https://laravel.com/go) (`go.laravel.com`).

## Features

- **Polymorphic `tokenable` models** supporting `int64`, `uuid.UUID`, `string`/ULID, and custom `sanctum.Tokenable` primary keys
- **SHA-256 hashed tokens** formatted as `<id>|<prefix><40-char-base62><8-char-crc32b>` with constant-time hash verification
- **Native `auth.Via` integration** so `auth.User[U]`, `r.User[U]`, `auth.ID`, `auth.Can`, `auth.Authorize`, and `laraveltest.ActingAs` work seamlessly
- **Fine-grained abilities** with wildcard `"*"` support, `sanctum.Abilities(...)` (all required), `sanctum.Ability(...)` (any required), and `sanctum.TokenCan`
- **Expiration & pruning** via per-token `WithTTL` / `WithExpiresAt`, global `SANCTUM_EXPIRATION`, and the `sanctum:prune-expired` console command
- **Throttled `last_used_at` updates** to prevent write amplification on high-throughput APIs
- **Optional session fallback** (`WithSessionFallback`) attaching a wildcard transient token for browser-authenticated requests
- **Extensible hooks**: `WithResolver` (for disabled-user filtering), `WithTokenExtractor`, `WithValidator`, `WithoutTouchLastUsed`, and `TokenAuthenticated` events
- **Zero-dependency test helper**: `sanctumtest.ActingAs` for feature tests without inserting token rows

## Requirements

- **Go**: 1.27+
- **Laravel Go**: `go.laravel.com` `v0.2.0+`

## Installation

```shell
go get github.com/runforyou-ai/laravel-go-sanctum
```

## Quick Start

Register `sanctum.New()` in `bootstrap/app.go`:

```go
package bootstrap

import (
	laravel "go.laravel.com"
	sanctum "github.com/runforyou-ai/laravel-go-sanctum"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			sanctum.New(),
		},
		// ...
	}
}
```

Run migrations to create the `personal_access_tokens` table:

```shell
go run . migrate
```

### Issuing Tokens

```go
issued, err := sanctum.CreateToken(
	r,
	&user,
	"ops-mcp",
	sanctum.WithAbilities("ops:read"),
	sanctum.WithTTL(30*24*time.Hour),
)
if err != nil {
	return web.Fail(err)
}

return web.JSON(map[string]any{
	"token": issued.PlainTextToken,
	"id":    issued.AccessToken.ID,
})
```

`PlainTextToken` is returned once at creation time. Only its SHA-256 hex digest is persisted in the database.

### Protecting Routes & Checking Abilities

```go
func API(route *routing.Router, _ *config.Config) {
	route.Middleware(sanctum.Authenticate[models.User]()).Group(func(route *routing.Router) {
		route.Get("/me", func(r *web.Request) *web.Response {
			return web.JSON(auth.User[models.User](r))
		})

		route.Middleware(sanctum.Abilities("ops:read")).Get("/ops/status", ops.Status)
		route.Middleware(sanctum.Ability("ops:read", "admin:all")).Get("/ops/logs", ops.Logs)
	})
}
```

Customize user lookup (such as filtering disabled accounts) via `WithResolver`:

```go
route.Middleware(sanctum.Authenticate[models.User](
	sanctum.WithResolver((models.Users{}).Find),
))
```

For custom entry points such as broadcast channel authorizers (`channel.PrivateRequest`), call `AuthenticateRequest` directly:

```go
contact, token, err := sanctum.AuthenticateRequest[models.Contact](r)
```

### Revoking Tokens

```go
// Revoke the current request's token
_, err := sanctum.RevokeCurrentToken(r)

// Revoke a specific token belonging to user
_, err := sanctum.RevokeTokenFor(r, &user, tokenID)

// Revoke all tokens belonging to user
_, err := sanctum.RevokeAllTokens(r, &user)
```

### Pruning Expired Tokens

Schedule the built-in console command in `bootstrap/app.go`:

```go
func Schedule(_ context.Context, s *schedule.Schedule) {
	s.Command("sanctum:prune-expired --hours=24").Daily().OnOneRunner()
}
```

### Testing (`sanctumtest`)

Use `sanctumtest.ActingAs` in feature tests to simulate token authentication and abilities without touching the database:

```go
sanctumtest.ActingAs(client, &user, "ops:read").
	Get("/api/ops/status").
	AssertOK()
```

## Configuration

| Environment Variable | Config Field | Default | Description |
|---|---|---|---|
| `SANCTUM_TABLE` | `Table` | `personal_access_tokens` | Table storing personal access tokens |
| `SANCTUM_CONNECTION` | `Connection` | `""` (default DB) | Named Laravel database connection |
| `SANCTUM_TOKEN_PREFIX` | `TokenPrefix` | `""` | Prefix prepended to the token secret (e.g. `omi_`) |
| `SANCTUM_EXPIRATION` | `Expiration` | `0` (never) | Global default token lifetime (Go duration, e.g. `720h`) |
| `SANCTUM_LAST_USED_UPDATE_INTERVAL` | `LastUsedUpdateInterval` | `1m` | Minimum interval between `last_used_at` updates (`0` updates every request) |
| `SANCTUM_DISABLE_MIGRATIONS` | `DisableMigrations` | `false` | Skip automatic registration of the built-in table migration |

Override settings programmatically when creating the package:

```go
sanctum.New(func(cfg *sanctum.Config) {
	cfg.TokenPrefix = "omi_"
	cfg.Expiration = 30 * 24 * time.Hour
})
```
