# laravel-go-sanctum

[English](README.md) | 简体中文

面向 [Laravel Go](https://laravel.com/go)（`go.laravel.com`）的个人访问令牌（Personal Access Token）认证扩展包。

## 核心特性

- **多态 `tokenable` 支持**：同一张表支持任意模型类型（如 `User`、`Contact`），兼容 `int64`、`uuid.UUID`、`string`/ULID 及自定义 `sanctum.Tokenable` 主键
- **SHA-256 摘要存储与校验**：令牌格式为 `<id>|<prefix><40位Base62><8位CRC32B>`，支持前缀标识（如 `omi_`），数据库仅保存 64 位 SHA-256 十六进制摘要并采用常量时间比对
- **原生对接 `auth.Via`**：`auth.User[U]`、`r.User[U]`、`auth.ID`、`auth.Can`、`auth.Authorize` 与 `laraveltest.ActingAs` 开箱即用
- **细粒度 Abilities 权限**：支持通配符 `"*"`、`sanctum.Abilities(...)`（全部满足）、`sanctum.Ability(...)`（任意满足）及 `sanctum.TokenCan`
- **过期控制与定时清理**：支持单令牌 `WithTTL` / `WithExpiresAt`、全局 `SANCTUM_EXPIRATION` 以及 `sanctum:prune-expired` 命令
- **`last_used_at` 写回节流**：默认 1 分钟内合并写回，减少高并发 API 写放大
- **可选 Session 回退**：`WithSessionFallback` 允许已登录的浏览器请求携带通配临时令牌（`TransientToken`）通过混合路由；携带 Bearer 令牌时严格校验令牌
- **完整扩展钩子**：提供 `WithResolver`（如过滤停用账号）、`WithTokenExtractor`、`WithValidator`、`WithoutTouchLastUsed` 与 `TokenAuthenticated` 事件
- **独立测试辅助包**：`sanctumtest.ActingAs` 直接模拟带指定 Abilities 的令牌，主包零 `testing` 依赖

## 前置要求

- **Go**：1.27+
- **Laravel Go**：`go.laravel.com` `v0.2.0+`

## 安装

```shell
go get github.com/runforyou-ai/laravel-go-sanctum
```

## 快速接入

在 `bootstrap/app.go` 中将 `sanctum.New()` 加入 `Options.Packages`：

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

执行迁移创建 `personal_access_tokens` 表：

```shell
go run . migrate
```

### 签发令牌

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

`PlainTextToken` 仅在签发时返回一次，数据库中只保存令牌密钥部分的 SHA-256 哈希。

### 路由保护与能力校验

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

通过 `WithResolver` 接入自定义账号查询（如过滤已停用账号）：

```go
route.Middleware(sanctum.Authenticate[models.User](
	sanctum.WithResolver((models.Users{}).Find),
))
```

在非中间件场景（例如广播频道鉴权 `channel.PrivateRequest`）中可直接调用 `AuthenticateRequest`：

```go
contact, token, err := sanctum.AuthenticateRequest[models.Contact](r)
```

### 吊销令牌

```go
// 吊销当前请求使用的令牌
_, err := sanctum.RevokeCurrentToken(r)

// 按归属安全吊销指定令牌
_, err := sanctum.RevokeTokenFor(r, &user, tokenID)

// 吊销某个实体的全部令牌
_, err := sanctum.RevokeAllTokens(r, &user)
```

### 定时清理过期令牌

在 `bootstrap/app.go` 的定时任务中登记内置命令：

```go
func Schedule(_ context.Context, s *schedule.Schedule) {
	s.Command("sanctum:prune-expired --hours=24").Daily().OnOneRunner()
}
```

### 功能测试（`sanctumtest`）

使用 `sanctumtest.ActingAs` 在测试中模拟指定用户与 Abilities，无需预先插入令牌记录：

```go
sanctumtest.ActingAs(client, &user, "ops:read").
	Get("/api/ops/status").
	AssertOK()
```

## 配置项

| 环境变量 | 配置字段 | 默认值 | 说明 |
|---|---|---|---|
| `SANCTUM_TABLE` | `Table` | `personal_access_tokens` | 存储个人访问令牌的表名 |
| `SANCTUM_CONNECTION` | `Connection` | `""`（默认连接） | 指定 Laravel 数据库连接名 |
| `SANCTUM_TOKEN_PREFIX` | `TokenPrefix` | `""` | 追加到令牌密钥段的前缀（如 `omi_`） |
| `SANCTUM_EXPIRATION` | `Expiration` | `0`（永不过期） | 全局默认过期时长（Go duration，如 `720h`） |
| `SANCTUM_LAST_USED_UPDATE_INTERVAL` | `LastUsedUpdateInterval` | `1m` | `last_used_at` 写回最小间隔（`0` 表示每次请求更新） |
| `SANCTUM_DISABLE_MIGRATIONS` | `DisableMigrations` | `false` | 跳过自动注册内置建表迁移 |

在初始化扩展包时可通过回调覆盖配置：

```go
sanctum.New(func(cfg *sanctum.Config) {
	cfg.TokenPrefix = "omi_"
	cfg.Expiration = 30 * 24 * time.Hour
})
```
