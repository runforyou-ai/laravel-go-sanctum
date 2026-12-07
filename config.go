package sanctum

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/config"
)

const (
	// DefaultTable is the default database table storing personal access tokens.
	DefaultTable = "personal_access_tokens"

	// DefaultLastUsedUpdateInterval is the minimum interval between persisting last_used_at updates.
	DefaultLastUsedUpdateInterval = time.Minute
)

// Config defines runtime settings for the Sanctum package.
type Config struct {
	// Table is the database table storing personal access tokens (default "personal_access_tokens").
	Table string
	// Connection is an optional named Laravel database connection; empty uses the default connection.
	Connection string
	// TokenPrefix is an optional prefix prepended to the secret segment of newly issued tokens (for example "omi_").
	TokenPrefix string
	// Expiration is the optional global default token lifetime; zero means tokens do not expire by default.
	Expiration time.Duration
	// LastUsedUpdateInterval throttles last_used_at writes during authentication; zero updates on every request.
	LastUsedUpdateInterval time.Duration
	// DisableMigrations skips registering the package's built-in migration when true.
	DisableMigrations bool
}

// DefaultConfig returns a Config populated with default values.
func DefaultConfig() Config {
	return Config{
		Table:                  DefaultTable,
		LastUsedUpdateInterval: DefaultLastUsedUpdateInterval,
	}
}

// Validate checks all Config fields and returns any validation errors.
func (c Config) Validate() error {
	var errs []error
	if !validIdentifier(c.Table) {
		errs = append(errs, fmt.Errorf("sanctum: table %q must start with a letter or '_' and contain only ASCII letters, digits, or '_'", c.Table))
	}
	if strings.ContainsRune(c.TokenPrefix, '|') || strings.ContainsFunc(c.TokenPrefix, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		errs = append(errs, fmt.Errorf("sanctum: token_prefix %q must contain printable non-whitespace characters without '|'", c.TokenPrefix))
	}
	if c.Expiration < 0 {
		errs = append(errs, errors.New("sanctum: expiration must be zero or positive"))
	}
	if c.LastUsedUpdateInterval < 0 {
		errs = append(errs, errors.New("sanctum: last_used_update_interval must be zero or positive"))
	}

	return errors.Join(errs...)
}

// readConfig builds a Config from environment variables with DefaultConfig fallbacks.
func readConfig(env *config.Env) Config {
	defaults := DefaultConfig()
	parseDuration := func(raw string) (time.Duration, error) {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			return 0, errors.New("must be a non-negative duration")
		}

		return d, nil
	}

	return Config{
		Table:                  env.String("SANCTUM_TABLE", defaults.Table),
		Connection:             env.String("SANCTUM_CONNECTION", ""),
		TokenPrefix:            env.String("SANCTUM_TOKEN_PREFIX", ""),
		Expiration:             env.Value("SANCTUM_EXPIRATION", defaults.Expiration, parseDuration),
		LastUsedUpdateInterval: env.Value("SANCTUM_LAST_USED_UPDATE_INTERVAL", defaults.LastUsedUpdateInterval, parseDuration),
		DisableMigrations:      env.Bool("SANCTUM_DISABLE_MIGRATIONS", false),
	}
}

// validIdentifier reports whether name is a valid SQL table identifier.
func validIdentifier(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}

	return true
}
