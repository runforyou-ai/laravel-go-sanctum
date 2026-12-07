package sanctum

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

const createTokensMigrationName = "2026_01_01_000000_create_personal_access_tokens_table"

// createPersonalAccessTokensMigration builds the migration creating the personal access tokens table.
func createPersonalAccessTokensMigration(cfg Config) db.Migration {
	tableName := cfg.Table
	connection := cfg.Connection

	return db.Migration{
		Name: createTokensMigrationName,
		Run: func(ctx context.Context) error {
			if connection != "" {
				ctx = db.Connection(ctx, connection)
			}

			return schema.Create(ctx, tableName, func(table *schema.Blueprint) {
				table.Comment("Personal access tokens issued by Sanctum")
				table.ID().Comment("Auto-incrementing token identifier")
				table.String("tokenable_type").Comment("Polymorphic owner model morph name")
				table.String("tokenable_id").Comment("Polymorphic owner primary key formatted as text")
				table.Text("name").Comment("Human-readable label identifying the token")
				table.String("token").Length(64).Unique().Comment("Hex-encoded SHA-256 hash of the token secret")
				table.JSON("abilities").Nullable().Comment("JSON array of granted ability strings")
				table.Timestamp("last_used_at").Nullable().Comment("UTC timestamp when the token last authenticated a request")
				table.Timestamp("expires_at").Nullable().Index().Comment("Optional UTC timestamp after which the token is rejected")
				table.Timestamps()

				table.Index("tokenable_type", "tokenable_id")
			})
		},
	}
}
