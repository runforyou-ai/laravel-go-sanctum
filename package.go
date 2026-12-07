// Package sanctum provides personal access token authentication, ability checks,
// and token lifecycle management for Laravel Go applications.
//
// Install the package in bootstrap/app.go:
//
//	laravel.Options{
//		Packages: []laravel.Package{
//			sanctum.New(),
//		},
//	}
//
// Issue tokens for any model type with an ID field (int64, uuid.UUID, or string),
// protect routes with [Authenticate] or [Guard], and enforce token abilities with
// [Abilities], [Ability], or [TokenCan].
package sanctum

import (
	"context"
	"sync"

	laravel "go.laravel.com"
	"go.laravel.com/db"
)

// Package installs Sanctum services, database migrations, and console commands into a Laravel Go application.
type Package struct {
	configure []func(cfg *Config)

	mu  sync.RWMutex
	cfg Config
}

// New creates a Package. Optional configure callbacks run in order after reading environment variables.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure}
}

// Register configures the package from app.Env(), validates settings, and registers
// its service, migration, and console commands.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := readConfig(app.Env())
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.mu.Unlock()

	app.Services(p)
	if !cfg.DisableMigrations {
		app.Migrations(p.Migrations()...)
	}
	app.Commands(&pruneExpiredCommand{pkg: p})

	return nil
}

// From returns the registered *Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// Config returns a copy of the active package configuration.
func (p *Package) Config() Config {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.cfg
}

// Migrations returns the database migrations owned by the package using its active configuration.
func (p *Package) Migrations() []db.Migration {
	return []db.Migration{
		createPersonalAccessTokensMigration(p.Config()),
	}
}

// dbContext returns ctx bound to the package's configured database connection when one is set.
func dbContext(ctx context.Context, cfg Config) context.Context {
	if cfg.Connection == "" {
		return ctx
	}

	return db.Connection(ctx, cfg.Connection)
}
