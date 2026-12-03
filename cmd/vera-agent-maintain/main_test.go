// SPDX-License-Identifier: Apache-2.0

package main

import (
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
