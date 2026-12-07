package sanctum

import (
	"context"
	"flag"
	"fmt"
	"time"

	"go.laravel.com/console"
)

// pruneExpiredCommand implements the sanctum:prune-expired console command.
type pruneExpiredCommand struct {
	pkg   *Package
	hours int
}

// Name returns the CLI command name.
func (*pruneExpiredCommand) Name() string {
	return "sanctum:prune-expired"
}

// Description returns the one-line summary shown in CLI help.
func (*pruneExpiredCommand) Description() string {
	return "Prune personal access tokens expired for more than the specified number of hours"
}

// Flags declares the command-line options for sanctum:prune-expired.
func (cmd *pruneExpiredCommand) Flags(flags *flag.FlagSet) {
	flags.IntVar(&cmd.hours, "hours", 24, "Delete tokens expired for at least this many `hours`")
}

// Run deletes expired personal access tokens and reports the deleted count.
func (cmd *pruneExpiredCommand) Run(ctx context.Context, c *console.Console) error {
	if cmd.hours < 0 {
		return fmt.Errorf("sanctum: --hours must be zero or positive, got %d", cmd.hours)
	}

	deleted, err := PruneExpired(ctx, time.Duration(cmd.hours)*time.Hour)
	if err != nil {
		return err
	}

	c.Successf("Pruned %d expired personal access tokens.", deleted)

	return nil
}
