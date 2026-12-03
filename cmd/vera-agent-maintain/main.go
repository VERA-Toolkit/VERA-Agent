// SPDX-License-Identifier: Apache-2.0

// Command vera-agent-maintain is the explicit maintenance entry point for the
// VERA-Agent persistence schema. Normal Agent startup must never migrate; run
// this command with -migrate before admitting sessions.
//
// With VERA_AGENT_PG_DSN set it targets PostgreSQL, where the expire subcommand
// mutates agent.inputs and therefore requires the migration/owner role (the
// runtime app role holds only SELECT/INSERT). Without a DSN it targets the
// single-user SQLite bootstrap store: the bootstrap schema is created on open,
// so -migrate is a no-op and expire changes only the local file.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
)

const (
	dsnEnv        = "VERA_AGENT_PG_DSN"
	sqlitePathEnv = "VERA_AGENT_SQLITE_PATH"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 && args[0] == "expire" {
		return runExpire(args[1:])
	}

	fs := flag.NewFlagSet("vera-agent-maintain", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	migrate := fs.Bool("migrate", false, "apply pending Agent schema migrations")
	check := fs.Bool("check", false, "verify database connection and Agent schema version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*migrate && !*check {
		fmt.Fprintln(os.Stderr, "usage: vera-agent-maintain (-migrate|-check|expire --older-than <duration>)")
		fmt.Fprintf(os.Stderr, "the PostgreSQL DSN is read from %s; without it the SQLite bootstrap store is used\n", dsnEnv)
		return 2
	}

	ctx := context.Background()
	handle, code := connect(ctx)
	if handle == nil {
		return code
	}
	defer handle.close()

	switch {
	case *migrate:
		if handle.sqlite {
			fmt.Fprintln(os.Stdout, "sqlite bootstrap store: schema is created on open; nothing to migrate")
			return 0
		}
		if err := handle.migrate(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "migrate: %s\n", failureClass(err))
			return 1
		}
		fmt.Fprintln(os.Stdout, "schema is up to date")
	case *check:
		if err := handle.backend.Check(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "check: %s\n", failureClass(err))
			return 1
		}
		fmt.Fprintln(os.Stdout, "ready: connection and schema version verified")
	}
	return 0
}

// runExpire implements: vera-agent-maintain expire --older-than 3s
//
// It marks inputs accepted before now-older-than as expired and prints the
// number of rows newly marked. It never deletes an admission fact.
func runExpire(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain expire", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	olderThan := fs.Duration("older-than", 0, "expire inputs accepted before now minus this duration (for example 3s or 0s)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "older-than" {
			set = true
		}
	})
	if !set {
		fmt.Fprintln(os.Stderr, "usage: vera-agent-maintain expire --older-than <duration>")
		return 2
	}
	if *olderThan < 0 {
		fmt.Fprintln(os.Stderr, "expire: --older-than must not be negative")
		return 2
	}

	ctx := context.Background()
	handle, code := connect(ctx)
	if handle == nil {
		return code
	}
	defer handle.close()

	expired, err := handle.backend.ExpireInputs(ctx, *olderThan, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "expire: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "expired inputs: %d\n", expired)
	return 0
}

// handle is one connected backend plus the PostgreSQL-only migration action.
type handle struct {
	backend store.Backend
	migrate func(context.Context) error
	sqlite  bool
}

func (h *handle) close() {
	if h != nil && h.backend != nil {
		_ = h.backend.Close()
	}
}

// connect opens the configured backend, returning a nil handle and a process
// exit code when it cannot.
func connect(ctx context.Context) (*handle, int) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		path := os.Getenv(sqlitePathEnv)
		if path == "" {
			path = sqlitestore.DefaultFileName
		}
		b, err := sqlitestore.Open(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open bootstrap store: %v\n", err)
			return nil, 1
		}
		fmt.Fprintf(os.Stdout, "%s (file: %s)\n", sqlitestore.StatusLine, b.Path())
		return &handle{backend: b, sqlite: true}, 0
	}

	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid config (class=%s)\n", pgstore.FailureClass(err))
		return nil, 2
	}
	if err := pool.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "connect failed (class=%s)\n", pgstore.FailureClass(err))
		pool.Close()
		return nil, 1
	}
	return &handle{backend: pool.NewStore(), migrate: pool.Migrate}, 0
}

// failureClass renders a store error with its PostgreSQL failure class when one
// applies, and as a plain error otherwise.
func failureClass(err error) string {
	if class := pgstore.FailureClass(err); class != "error" {
		return class
	}
	if errors.Is(err, sqlitestore.ErrNotConnected) {
		return "not-connected"
	}
	return err.Error()
}
