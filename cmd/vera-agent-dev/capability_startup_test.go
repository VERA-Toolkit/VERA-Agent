// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/internal/capabilitybuiltin"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func capabilitybuiltinRef(t *testing.T, tool string) contracts.CapabilityToolRef {
	t.Helper()
	manifest, ok := capabilitybuiltin.Compiled().Manifest(tool)
	if !ok {
		t.Fatalf("compiled builtin manifest %q missing", tool)
	}
	return manifest.Ref
}

func writeCapabilityAccessFile(t *testing.T) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"subject": "dev:local", "scope": "dev:local",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal access file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "access.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}
	return path
}

// TestCapabilityModeStartupRefusesUngovernedToolSurfaces drives the real run()
// path: an M2 tool surface requested without VERA_AGENT_CAPABILITY_MODE=required
// fails before listening; required without a PostgreSQL DSN also fails. A pure
// text host with no tool surface starts NOT GOVERNED with tools disabled.
func TestCapabilityModeStartupRefusesUngovernedToolSurfaces(t *testing.T) {
	workspace := t.TempDir()
	accessPath := writeCapabilityAccessFile(t)
	baseArgs := []string{"--dev-unauthenticated", "--addr", "127.0.0.1:0", "--access-file", accessPath, "--workspace-root", workspace}

	for _, tc := range []struct {
		name string
		mode string
	}{
		{name: "mode unset", mode: ""},
		{name: "mode empty", mode: " "},
		{name: "mode unsupported", mode: "off"},
		{name: "mode legacy", mode: "legacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(dsnEnv, "")
			t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
			t.Setenv(capabilityModeEnv, tc.mode)
			stderr := captureStderr(t)
			code := run(baseArgs)
			output := stderr()
			if code == 0 {
				t.Fatalf("run with %s=%q and an enabled M2 tool surface = 0; want startup failure", capabilityModeEnv, tc.mode)
			}
			if !strings.Contains(output, "capability:") || !strings.Contains(output, capabilityModeEnv) {
				t.Fatalf("stderr = %q; want the capability mode startup refusal", output)
			}
			if strings.Contains(output, "listening on http") {
				t.Fatalf("host listened despite the capability mode refusal: %q", output)
			}
		})
	}

	t.Run("required without PG DSN fails before listening", func(t *testing.T) {
		t.Setenv(dsnEnv, "")
		t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
		t.Setenv(capabilityModeEnv, capabilityModeRequired)
		stderr := captureStderr(t)
		code := run(baseArgs)
		output := stderr()
		if code == 0 {
			t.Fatal("run(mode=required, no DSN) = 0; want startup failure")
		}
		if !strings.Contains(output, dsnEnv) {
			t.Fatalf("stderr = %q; want the missing PostgreSQL DSN named", output)
		}
		if strings.Contains(output, "listening on http") {
			t.Fatalf("host listened without a capability authority: %q", output)
		}
	})
}

// TestCapabilityModeNotGovernedTextOnly pins the pure-text SQLite path: no tool
// surface is requested, so the host may start but the capability line is
// explicitly NOT GOVERNED with tool surfaces disabled.
func TestCapabilityModeNotGovernedTextOnly(t *testing.T) {
	for _, mode := range []string{"", "off", " "} {
		t.Run("mode="+mode, func(t *testing.T) {
			t.Setenv(capabilityModeEnv, mode)
			h := &devHost{}
			opts := &devFlags{}
			if err := h.initCapability(context.Background(), opts); err != nil {
				t.Fatalf("initCapability(text-only, mode=%q): %v", mode, err)
			}
			if h.capabilityRefusal != nil {
				t.Fatalf("text-only host got a pending refusal: %v", h.capabilityRefusal)
			}
			if h.capabilityStore != nil || h.capabilityGoverned() {
				t.Fatal("text-only host constructed a capability authority")
			}
			line := h.capabilityStatusLine()
			if !strings.HasPrefix(line, "capability: NOT GOVERNED (tool surfaces disabled; reason=") {
				t.Fatalf("text-only capability line = %q", line)
			}
			if toolSurfaceRequested(opts) {
				t.Fatal("empty flags reported a requested tool surface")
			}
		})
	}
}

// TestCapabilityModeRequiredRefusesNonPostgresBackend pins that a non-PGE
// backend cannot satisfy required mode even if a DSN string is present in the
// process environment.
func TestCapabilityModeRequiredRefusesNonPostgresBackend(t *testing.T) {
	t.Setenv(capabilityModeEnv, capabilityModeRequired)
	t.Setenv(dsnEnv, "postgres://nobody@127.0.0.1:1/nope?sslmode=disable")
	h := &devHost{} // no PostgreSQL signal pool: the SQLite/bootstrap shape
	if err := h.initCapability(context.Background(), &devFlags{}); err == nil ||
		!strings.Contains(err.Error(), "PostgreSQL backend") {
		t.Fatalf("initCapability(required, non-PG backend) = %v; want explicit PostgreSQL refusal", err)
	}
}

func capabilityThrowawayDSN(t *testing.T) string {
	t.Helper()
	admin := strings.TrimSpace(os.Getenv("VERA_TEST_PG_DSN"))
	if admin == "" {
		t.Skip("VERA_TEST_PG_DSN is not set; real PostgreSQL capability startup is skipped explicitly")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	parsed, err := url.Parse(admin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		t.Fatalf("VERA_TEST_PG_DSN must be a PostgreSQL URL: %v", err)
	}
	cfg, err := pgx.ParseConfig(admin)
	if err != nil {
		t.Fatalf("parse VERA_TEST_PG_DSN: %v", err)
	}
	adminConn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect admin PostgreSQL: %v", err)
	}
	defer func() { _ = adminConn.Close(context.Background()) }()
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("random suffix: %v", err)
	}
	name := "vera_cap_start_" + hex.EncodeToString(raw[:])
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatalf("create throwaway database: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		conn, err := pgx.ConnectConfig(dropCtx, cfg)
		if err == nil {
			_, _ = conn.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
			_ = conn.Close(dropCtx)
		}
	})
	testURL := *parsed
	testURL.Path = "/" + name
	dsn := testURL.String()
	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("pgstore.NewPool: %v", err)
	}
	if err := pool.Connect(ctx); err != nil {
		t.Fatalf("pgstore pool.Connect: %v", err)
	}
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("pgstore migrate: %v", err)
	}
	pool.Close()
	return dsn
}

// TestCapabilityModeStartupRealPGGoverned covers the governed composition root
// with real PostgreSQL: openStore opens the agent backend, initCapability
// migrates/checks the capability schema, seeds exactly the seven compiled
// builtin Releases and writes NO review/grant (Authorize reports
// capability_review_missing). Re-running the seed on a second host is
// idempotent and the startup line is the frozen governed line.
func TestCapabilityModeStartupRealPGGoverned(t *testing.T) {
	dsn := capabilityThrowawayDSN(t)
	t.Setenv(dsnEnv, dsn)
	t.Setenv(capabilityModeEnv, capabilityModeRequired)
	workspace := t.TempDir()
	h := &devHost{}
	defer h.close()
	if code := h.openStore(context.Background()); code != 0 {
		t.Fatalf("openStore = %d; want 0", code)
	}
	root := workspace
	version := 0
	opts := &devFlags{workspaceRoot: &root, toolPermitVersion: &version}
	if !toolSurfaceRequested(opts) {
		t.Fatal("workspace-root flag did not report a requested tool surface")
	}
	if err := h.initCapability(context.Background(), opts); err != nil {
		t.Fatalf("initCapability(governed): %v", err)
	}
	if !h.capabilityGoverned() || h.capabilityStore == nil {
		t.Fatal("governed startup did not construct the authority store")
	}
	if h.capabilityRefusal != nil {
		t.Fatalf("governed startup left a pending refusal: %v", h.capabilityRefusal)
	}
	wantLine := "capability: governed (mode=required, schema=2, releases=7)"
	if line := h.capabilityStatusLine(); line != wantLine {
		t.Fatalf("governed startup line = %q; want %q", line, wantLine)
	}
	if h.capabilityCaller.Subject != capabilityCallerSubject || len(h.capabilityCaller.Roles) != 1 || h.capabilityCaller.Roles[0] != capabilityCallerRole {
		t.Fatalf("trusted capability caller = %+v; want host service identity", h.capabilityCaller)
	}
	// Seeded releases are real authority rows; no review/grant was auto-written.
	caller := h.capabilityCaller
	caller.Scope = "dev:local"
	ref := capabilitybuiltinRef(t, "read_file")
	decision, err := h.capabilityStore.Authorize(context.Background(), caller, ref, "tool:read_file")
	if err != nil {
		t.Fatalf("Authorize read_file after startup seed: %v", err)
	}
	if decision.Allowed || decision.Reason != contracts.AuthorizationReasonReviewMissing {
		t.Fatalf("startup seed decision = %+v; want review_missing (no automatic review/grant)", decision)
	}
	// Second governed host over the same database: idempotent seed, same line.
	h2 := &devHost{}
	defer h2.close()
	t.Setenv(dsnEnv, dsn)
	if code := h2.openStore(context.Background()); code != 0 {
		t.Fatalf("second openStore = %d", code)
	}
	opts2 := &devFlags{workspaceRoot: &root, toolPermitVersion: &version}
	if err := h2.initCapability(context.Background(), opts2); err != nil {
		t.Fatalf("second initCapability(governed): %v", err)
	}
	if line := h2.capabilityStatusLine(); line != wantLine {
		t.Fatalf("second governed startup line = %q; want %q", line, wantLine)
	}
}
