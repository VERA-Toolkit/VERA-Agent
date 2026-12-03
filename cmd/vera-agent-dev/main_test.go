// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

const parseableDSN = "postgres://nobody@127.0.0.1:1/nope?sslmode=disable"

func TestRunRefusesWithoutExplicitDevMode(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d; want 2", code)
	}
}

func TestRunRefusesNonLoopback(t *testing.T) {
	if code := run([]string{"--dev-unauthenticated", "--addr", "0.0.0.0:8080"}); code != 2 {
		t.Fatalf("run(non-loopback) = %d; want 2", code)
	}
}

func TestRunRequiresAccessFile(t *testing.T) {
	t.Setenv(dsnEnv, parseableDSN)
	if code := run([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0"}); code != 2 {
		t.Fatalf("run(no access file) = %d; want 2", code)
	}
}

func TestRunRejectsUnusableAccessFile(t *testing.T) {
	t.Setenv(dsnEnv, parseableDSN)
	absent := filepath.Join(t.TempDir(), "absent.json")
	if code := run([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0", "--access-file", absent}); code != 2 {
		t.Fatalf("run(missing access file) = %d; want 2", code)
	}
}

// Without a PostgreSQL DSN the host selects the single-user SQLite bootstrap
// store instead of refusing to start.
func TestOpenBackendWithoutDSNUsesBootstrapStore(t *testing.T) {
	t.Setenv(dsnEnv, "")
	path := filepath.Join(t.TempDir(), "agent.db")
	t.Setenv(sqlitePathEnv, path)

	backend, source, statusLine, err := openBackend(context.Background())
	if err != nil {
		t.Fatalf("openBackend: %v", err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if source != sqlitestore.SourceLabel {
		t.Fatalf("source = %q; want %q", source, sqlitestore.SourceLabel)
	}
	if statusLine != sqlitestore.StatusLine {
		t.Fatalf("status line = %q; want the bootstrap status %q", statusLine, sqlitestore.StatusLine)
	}
	if got := backend.SchemaVersion(); got != sqlitestore.SchemaVersion {
		t.Fatalf("schema version = %d; want %d (SQLite bootstrap)", got, sqlitestore.SchemaVersion)
	}
	if err := backend.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if b, ok := backend.(*sqlitestore.Store); !ok || b.Path() != path {
		t.Fatalf("backend = %T; want the SQLite store at %q", backend, path)
	}
}
