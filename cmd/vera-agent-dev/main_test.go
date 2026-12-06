// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

const parseableDSN = "postgres://nobody@127.0.0.1:1/nope?sslmode=disable"

// TestSelectModelFailsClosedWithoutRouterConfiguration pins the fail-closed
// model selection: without the Router environment the host still starts, but
// every turn fails without contacting a Router, and the log line names only the
// configuration state.
func TestSelectModelFailsClosedWithoutRouterConfiguration(t *testing.T) {
	for _, key := range []string{managedcall.EnvBaseURL, managedcall.EnvCredential, managedcall.EnvModel} {
		t.Setenv(key, "")
	}
	model, line := selectModel()
	if _, ok := model.(*managedcall.Unavailable); !ok {
		t.Fatalf("selected model = %T; want the fail-closed model", model)
	}
	if !strings.Contains(line, "fail-closed") || !strings.Contains(line, managedcall.EnvBaseURL) {
		t.Fatalf("model log line = %q; want the fail-closed state and the missing variable name", line)
	}
}

// TestSelectModelUsesManagedAdapterWithoutLeakingValues pins that a complete
// configuration selects the managed-call adapter and that neither the URL nor
// the credential value appears in the log line.
func TestSelectModelUsesManagedAdapterWithoutLeakingValues(t *testing.T) {
	t.Setenv(managedcall.EnvBaseURL, "http://127.0.0.1:1")
	t.Setenv(managedcall.EnvCredential, "do-not-log-this-credential")
	t.Setenv(managedcall.EnvModel, "deepseek-flash")
	model, line := selectModel()
	if _, ok := model.(*managedcall.Adapter); !ok {
		t.Fatalf("selected model = %T; want the managed-call adapter", model)
	}
	if strings.Contains(line, "do-not-log-this-credential") || strings.Contains(line, "http://127.0.0.1:1") {
		t.Fatalf("model log line leaked a configured value: %q", line)
	}
}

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

// The reported wire schema_version is the P00-01 contract value for either
// backend, never the internal migration version; an internal migration must not
// force a contract/fixture change. The contract pins agent-postgres -> 4 and
// agent-sqlite-bootstrap -> 1, so this assertion uses the literal contract
// values instead of dynamically following the internal constants.
func TestReportedSchemaVersionKeepsInternalVersionOffWire(t *testing.T) {
	const (
		postgresContractValue = 4
		sqliteContractValue   = 1
	)
	if got := reportedSchemaVersion(pgstore.SourceLabel, pgstore.SchemaVersion); got != postgresContractValue {
		t.Fatalf("PostgreSQL wire schema_version = %d; want contract value %d", got, postgresContractValue)
	}
	if reportedSchemaVersion(pgstore.SourceLabel, pgstore.SchemaVersion) == pgstore.SchemaVersion {
		t.Fatalf("internal pgstore.SchemaVersion %d leaked to the wire", pgstore.SchemaVersion)
	}
	for _, internal := range []int{pgstore.SchemaVersion, pgstore.SchemaVersion + 1, pgstore.SchemaVersion + 42} {
		if got := reportedSchemaVersion(pgstore.SourceLabel, internal); got != postgresContractValue {
			t.Fatalf("wire schema_version for internal %d = %d; want the frozen contract value %d", internal, got, postgresContractValue)
		}
	}
	if got := reportedSchemaVersion(sqlitestore.SourceLabel, sqlitestore.SchemaVersion); got != sqliteContractValue {
		t.Fatalf("SQLite bootstrap wire schema_version = %d; want contract value %d", got, sqliteContractValue)
	}
	if sqlitestore.SchemaVersion == sqliteContractValue {
		t.Fatal("this test no longer proves a mapping: the internal SQLite version already equals the wire value")
	}
	for _, internal := range []int{sqlitestore.SchemaVersion, sqlitestore.SchemaVersion + 1, sqlitestore.SchemaVersion + 42} {
		if got := reportedSchemaVersion(sqlitestore.SourceLabel, internal); got != sqliteContractValue {
			t.Fatalf("wire schema_version for internal SQLite %d = %d; want the frozen contract value %d", internal, got, sqliteContractValue)
		}
	}
	if got := reportedSchemaVersion("agent-unmapped", 9); got != 0 {
		t.Fatalf("unmapped source wire schema_version = %d; want 0 (fail closed, no guessed wire value)", got)
	}
}

// TestRunRefusesUnusableWorkspaceRoot pins the tool-seam startup fail-closed
// behaviour: a configured but unusable workspace root refuses the host instead
// of starting with a half-enabled (or silently disabled) tool seam.
func TestRunRefusesUnusableWorkspaceRoot(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	accessPath := filepath.Join(t.TempDir(), "access.json")
	access := `{"subject":"dev:local","scope":"dev:local","expires_at":"2099-01-01T00:00:00Z"}`
	if err := os.WriteFile(accessPath, []byte(access), 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{name: "relative root", args: []string{"--workspace-root", "relative/dir"}},
		{name: "missing root", args: []string{"--workspace-root", filepath.Join(t.TempDir(), "absent")}},
		{name: "permit without root", args: []string{"--tool-permit-version", "2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0", "--access-file", accessPath}, tc.args...)
			if code := run(args); code != 2 {
				t.Fatalf("run(%v) = %d; want 2 (unusable tool seam refuses startup)", tc.args, code)
			}
		})
	}
}
