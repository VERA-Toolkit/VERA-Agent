// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// TestBootstrapAddsTitleColumnsToExistingFile proves the version-3 title
// metadata is added in place to a bootstrap file created by an older version:
// an existing session row is backfilled as source=server, version=0 and its
// update time is its creation time. The bootstrap DDL alone would not change an
// existing sessions table, so this is the evidence for the SQLite upgrade path.
func TestBootstrapAddsTitleColumnsToExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v2.db")
	old, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open old file: %v", err)
	}
	if _, err := old.Exec(`CREATE TABLE sessions (
		session_id TEXT PRIMARY KEY,
		original_operation_id TEXT NOT NULL UNIQUE,
		scope TEXT,
		title TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatalf("create old sessions table: %v", err)
	}
	const createdAt int64 = 1763000000000000
	if _, err := old.Exec(`INSERT INTO sessions (session_id, original_operation_id, scope, title, created_at)
		VALUES (?, ?, ?, ?, ?)`,
		"11111111-1111-4111-8111-111111111111", `["v","dev:local","session-input","old"]`, "dev:local", "Session 11111111", createdAt); err != nil {
		t.Fatalf("insert old session: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatalf("close old file: %v", err)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open upgraded file: %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	var (
		source    string
		version   int
		updatedAt int64
	)
	if err := store.db.QueryRow(`SELECT title_source, title_version, title_updated_at
		FROM sessions WHERE session_id = ?`, "11111111-1111-4111-8111-111111111111").
		Scan(&source, &version, &updatedAt); err != nil {
		t.Fatalf("read upgraded row: %v", err)
	}
	if source != "server" || version != 0 {
		t.Fatalf("backfilled metadata = (%q,%d); want (server,0)", source, version)
	}
	if updatedAt != createdAt {
		t.Fatalf("backfilled title_updated_at = %d; want created_at %d", updatedAt, createdAt)
	}
	if err := store.Check(t.Context()); err != nil {
		t.Fatalf("Check after upgrade: %v", err)
	}
}
