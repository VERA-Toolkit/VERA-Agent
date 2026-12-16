// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunRequiresSubcommand(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d; want 2", code)
	}
}

func TestExpireRequiresOlderThan(t *testing.T) {
	t.Setenv(dsnEnv, "")
	if code := run([]string{"expire"}); code != 2 {
		t.Fatalf("run(expire without --older-than) = %d; want 2", code)
	}
}

func TestExpireRejectsNegativeDuration(t *testing.T) {
	t.Setenv(dsnEnv, "")
	if code := run([]string{"expire", "--older-than", "-1s"}); code != 2 {
		t.Fatalf("run(expire negative) = %d; want 2", code)
	}
}

// Without a PostgreSQL DSN the maintenance command targets the single-user
// SQLite bootstrap store instead of requiring an external service.
func TestExpireWithoutDSNUsesBootstrapStore(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	if code := run([]string{"expire", "--older-than", "3s"}); code != 0 {
		t.Fatalf("run(expire without DSN) = %d; want 0 (SQLite bootstrap store)", code)
	}
}

func TestMigrateWithoutDSNIsBootstrapNoop(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	if code := run([]string{"-migrate"}); code != 0 {
		t.Fatalf("run(-migrate without DSN) = %d; want 0 (bootstrap schema is created on open)", code)
	}
}

func TestCheckWithoutDSNUsesBootstrapStore(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	if code := run([]string{"-check"}); code != 0 {
		t.Fatalf("run(-check without DSN) = %d; want 0 (SQLite bootstrap store)", code)
	}
}

// signal.signal_log does not exist on the SQLite bootstrap path; the partition
// maintenance entry point refuses instead of silently succeeding.
func TestSignalPartitionsWithoutDSNIsRefused(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	if code := run([]string{"-signal-partitions"}); code != 2 {
		t.Fatalf("run(-signal-partitions without DSN) = %d; want 2 (PostgreSQL only)", code)
	}
}

// The legacy turn backfill is a PostgreSQL-only maintenance action.
func TestBackfillJournalWithoutDSNIsRefused(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	if code := run([]string{"-backfill-journal"}); code != 2 {
		t.Fatalf("run(-backfill-journal without DSN) = %d; want 2 (PostgreSQL only)", code)
	}
}

const testPGDSNEnv = "VERA_TEST_PG_DSN"

// TestMaintainAgainstPostgres exercises the real maintenance flow required by
// AC1: -migrate is idempotent, -check reports the latest version, and the
// signal partition entry point is idempotent.
func TestMaintainAgainstPostgres(t *testing.T) {
	dsn := os.Getenv(testPGDSNEnv)
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL maintenance integration): %s is not set; real migrate/check/partition behavior is NOT verified by this run", testPGDSNEnv)
	}
	t.Setenv(dsnEnv, dsn)

	for i := 0; i < 2; i++ {
		if code := run([]string{"-migrate"}); code != 0 {
			t.Fatalf("-migrate (pass %d) = %d; want 0", i+1, code)
		}
	}
	if code := run([]string{"-check"}); code != 0 {
		t.Fatalf("-check = %d; want 0 (latest schema version)", code)
	}
	for i := 0; i < 2; i++ {
		if code := run([]string{"-signal-partitions"}); code != 0 {
			t.Fatalf("-signal-partitions (pass %d) = %d; want 0", i+1, code)
		}
	}
}
