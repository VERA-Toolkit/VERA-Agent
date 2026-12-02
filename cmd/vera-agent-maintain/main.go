// SPDX-License-Identifier: Apache-2.0

// Command vera-agent-maintain is the explicit maintenance entry point for the
// VERA-Agent PostgreSQL schema. Normal Agent startup must never migrate; run
// this command with -migrate before admitting sessions.
//
// The expire subcommand marks old session inputs expired. It mutates
// agent.inputs and therefore requires the migration/owner role; the runtime app
// role holds only SELECT/INSERT.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
)

const dsnEnv = "VERA_AGENT_PG_DSN"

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
		fmt.Fprintf(os.Stderr, "the PostgreSQL DSN is read from %s\n", dsnEnv)
		return 2
	}

	ctx := context.Background()
	pool, code := connect(ctx)
	if pool == nil {
		return code
	}
	defer pool.Close()

	switch {
	case *migrate:
		if err := pool.Migrate(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "migrate: %s\n", pgstore.FailureClass(err))
			return 1
		}
		fmt.Fprintln(os.Stdout, "schema is up to date")
	case *check:
		if err := pool.Check(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "check: %s\n", pgstore.FailureClass(err))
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
	pool, code := connect(ctx)
	if pool == nil {
		return code
	}
	defer pool.Close()

	expired, err := pool.ExpireInputs(ctx, *olderThan)
	if err != nil {
		fmt.Fprintf(os.Stderr, "expire: %s\n", pgstore.FailureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "expired inputs: %d\n", expired)
	return 0
}

// connect builds and connects the pool, returning a nil pool and a process exit
// code when it cannot.
func connect(ctx context.Context) (*pgstore.Pool, int) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		fmt.Fprintf(os.Stderr, "%s is not set\n", dsnEnv)
		return nil, 2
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
	return pool, 0
}
