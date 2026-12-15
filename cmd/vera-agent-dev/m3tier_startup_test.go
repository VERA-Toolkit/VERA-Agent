// SPDX-License-Identifier: Apache-2.0

package main

// Startup wiring of execution-policy tier declarations in the development host:
// the non-durable startup
// line when no PostgreSQL sink is configured, the fail-closed host build when
// the configured durable sink refuses the host tier declaration, and the real
// PostgreSQL read-back of two startups with different tier flags.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// failingSignalDB is a signallog.DB whose transaction start always fails, so a
// configured durable-tier declaration cannot be written.
type failingSignalDB struct{}

func (failingSignalDB) Begin(context.Context) (pgx.Tx, error) {
	return nil, errors.New("store unavailable")
}

// writeCmdTierAccessFile writes one valid startup access file and returns its
// loaded handle.
func writeCmdTierAccessFile(t *testing.T) *devhttp.AccessFile {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"subject":    "dev:local",
		"scope":      "scope:cmd-tier-startup",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal access file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "access.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}
	accessFile, err := devhttp.LoadAccessFile(path)
	if err != nil {
		t.Fatalf("LoadAccessFile: %v", err)
	}
	return accessFile
}

// TestM3SurfaceStartupLineDeclaresNonDurableTierAudit proves the no-PostgreSQL
// startup wiring: Audit stays nil (bounded in-memory fallback inside the host)
// and the startup line explicitly says the decision and tier-declaration rows
// are NOT durable, while declaring the selected tiers.
func TestM3SurfaceStartupLineDeclaresNonDurableTierAudit(t *testing.T) {
	repo := m3ShellTestRepo(t)
	opts := m3ShellOpts(t, repo, "", "", nil)
	opts.fileTier = "read-only"
	config, line, err := selectM3Surface(opts)
	if err != nil {
		t.Fatalf("selectM3Surface: %v", err)
	}
	if config == nil || config.Audit != nil {
		t.Fatalf("config = %+v; want the no-PostgreSQL surface with a nil configured sink", config)
	}
	for _, want := range []string{
		"execution policy: tiers file=read-only network=none process=shared-host",
		"execution policy audit: in-memory only",
		"NOT durable",
		"tier declaration",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("no-PG startup line = %q; want it to contain %q", line, want)
		}
	}
}

// TestM3TierDeclarationFailureFailsHostBuild proves the command's buildHandler
// step returns exit 1 when the configured durable sink refuses the host tier
// declaration: startup fails closed instead of serving without the declaration.
func TestM3TierDeclarationFailureFailsHostBuild(t *testing.T) {
	repo := m3ShellTestRepo(t)
	opts := m3ShellOpts(t, repo, "", "", nil)
	opts.signalDB = failingSignalDB{}
	config, line, err := selectM3Surface(opts)
	if err != nil {
		t.Fatalf("selectM3Surface: %v", err)
	}
	if config == nil || config.Audit == nil {
		t.Fatalf("config = %+v; want a configured durable sink for the failing declaration test", config)
	}
	if !strings.Contains(line, "execution policy audit: durable") {
		t.Fatalf("durable startup line = %q; want the durable declaration", line)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	host := &devHost{
		gate:          sessioninput.NewGate(nil, nil, nil),
		backend:       startupLogBackend{version: 4},
		source:        pgstore.SourceLabel,
		instanceID:    "agent-cmd-tier-test",
		hostAllowlist: []string{"127.0.0.1:0"},
		listener:      listener,
		m3Config:      config,
	}
	if code := host.buildHandler(writeCmdTierAccessFile(t)); code != 1 {
		t.Fatalf("buildHandler with a failing durable tier declaration = %d; want 1 (startup fail-closed)", code)
	}
}

// newCmdTierPG connects to the PostgreSQL-gated test database and returns the
// migrated writer pool plus a separate read pool.
func newCmdTierPG(t *testing.T) (*pgstore.Pool, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("VERA_TEST_PG_DSN")
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL tier startup declarations): VERA_TEST_PG_DSN is not set; the real signal.signal_log chain is NOT verified by this run")
	}
	ctx := context.Background()
	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("pgstore.NewPool: %v", err)
	}
	if err := pool.Connect(ctx); err != nil {
		pool.Close()
		t.Fatalf("pool.Connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("pool.Migrate: %v", err)
	}
	if err := pool.Check(ctx); err != nil {
		t.Fatalf("pool.Check: %v", err)
	}
	if _, err := signallog.EnsurePartitions(ctx, pool, time.Now()); err != nil {
		t.Fatalf("EnsurePartitions: %v", err)
	}
	reader, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New(reader): %v", err)
	}
	t.Cleanup(reader.Close)
	return pool, reader
}

// startupTierCase is one host assembly with a different file tier value.
type startupTierCase struct {
	name      string
	fileTier  string
	wantToken string
}

func startupTierCases() []startupTierCase {
	return []startupTierCase{
		{"read-only flag", "read-only", "file=read-only network=none process=shared-host"},
		{"derived workspace-write", "", "file=workspace-write network=none process=shared-host"},
	}
}

// assembleTierHost assembles and starts one host with the case's file tier.
func assembleTierHost(t *testing.T, ctx context.Context, repo, manifest string, accessFile *devhttp.AccessFile, gate *sessioninput.Gate, pool *pgstore.Pool, base string, tc startupTierCase) {
	t.Helper()
	cfg, line, err := selectM3SurfaceForHost(ctx, m3SurfaceFlags{
		worktreeBase:    base,
		targetRepo:      repo,
		manifestPath:    manifest,
		reviewerVerdict: "none",
		fileTier:        tc.fileTier,
		shellBackend:    m3ShellBackendNone,
	}, nil, runflow.Counters{}, pool)
	if err != nil {
		t.Fatalf("%s: selectM3SurfaceForHost: %v", tc.name, err)
	}
	if cfg == nil || cfg.Tiers == nil {
		t.Fatalf("%s: config tiers are missing; want %q", tc.name, tc.wantToken)
	}
	if cfg.Tiers.String() != tc.wantToken {
		t.Fatalf("%s: config tiers = %q; want %q", tc.name, cfg.Tiers.String(), tc.wantToken)
	}
	if cfg.Audit == nil {
		t.Fatalf("%s: config audit is nil; want the PostgreSQL durable sink", tc.name)
	}
	if !strings.Contains(line, "tiers "+tc.wantToken) || !strings.Contains(line, "execution policy audit: durable") {
		t.Fatalf("%s: startup line does not name the selected tiers and durable audit", tc.name)
	}
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          gate,
		InstanceID:    "agent-cmd-tier-pg",
		HostAllowlist: []string{"127.0.0.1:0"},
		Access:        accessFile,
		SchemaVersion: 4,
		Source:        pgstore.SourceLabel,
		M3:            cfg,
	})
	if err != nil {
		t.Fatalf("%s: NewHandler: %v", tc.name, err)
	}
	if handler == nil {
		t.Fatalf("%s: NewHandler returned a nil handler", tc.name)
	}
}

// hostDeclarationRow is one decoded host startup declaration read back from
// signal.signal_log.
type hostDeclarationRow struct {
	signalID, traceID, channel, source, topic, priority string
	traceSeq                                            int32
	payload                                             map[string]any
	createdAt                                           time.Time
}

// queryHostStartupDeclarations reads every host startup declaration appended
// after marker in append order.
func queryHostStartupDeclarations(t *testing.T, reader *pgxpool.Pool, marker time.Time) []hostDeclarationRow {
	t.Helper()
	ctx := context.Background()
	rows, err := reader.Query(ctx, `SELECT signal_id::text, trace_id::text, trace_seq,
			channel_type, source, COALESCE(topic,''), priority, convert_from(payload, 'UTF8'), created_at
		FROM signal.signal_log
		WHERE convert_from(payload, 'UTF8')::jsonb->>'event' = $1
		  AND convert_from(payload, 'UTF8')::jsonb->>'scope' = $2
		  AND created_at > $3
		ORDER BY created_at ASC`, "execution_policy_tier_declared", "vera-agent-host", marker)
	if err != nil {
		t.Fatalf("query host startup declarations: %v", err)
	}
	defer rows.Close()
	stored := make([]hostDeclarationRow, 0)
	for rows.Next() {
		var row hostDeclarationRow
		var raw string
		if err := rows.Scan(&row.signalID, &row.traceID, &row.traceSeq, &row.channel, &row.source,
			&row.topic, &row.priority, &raw, &row.createdAt); err != nil {
			t.Fatalf("scan host declaration row: %v", err)
		}
		if err := json.Unmarshal([]byte(raw), &row.payload); err != nil {
			t.Fatalf("decode host declaration payload: %v", err)
		}
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate host declaration rows: %v", err)
	}
	return stored
}

// assertHostDeclarationRow checks one stored host startup declaration row:
// bounded envelope, trace_seq 1 and the declaration fields for wantToken.
func assertHostDeclarationRow(t *testing.T, row hostDeclarationRow, wantToken string) {
	t.Helper()
	if row.payload["tiers"] != wantToken {
		t.Fatalf("host declaration tiers = %v; want %q", row.payload["tiers"], wantToken)
	}
	if row.traceSeq != 1 {
		t.Fatalf("host declaration trace_seq = %d; want 1", row.traceSeq)
	}
	if row.channel != "agent" || row.source != "vera-agent" || row.topic != "execution-policy" || row.priority != "P1" {
		t.Fatalf("host declaration envelope mismatch: channel=%q source=%q topic=%q priority=%q",
			row.channel, row.source, row.topic, row.priority)
	}
	if row.payload["event"] != "execution_policy_tier_declared" || row.payload["status"] != "declared" ||
		row.payload["scope"] != "vera-agent-host" || row.payload["audit_event_id"] != row.signalID {
		t.Fatalf("host declaration fields mismatch: keys=%d event=%v status=%v tiersMatch=%t idMatch=%t",
			len(row.payload), row.payload["event"], row.payload["status"],
			row.payload["tiers"] == wantToken, row.payload["audit_event_id"] == row.signalID)
	}
	if _, isDecision := row.payload["decision"]; isDecision {
		t.Fatal("host declaration must not carry a decision field")
	}
}

// TestM3TierStartupDeclarationsFromDifferentFlagsPostgres proves with real
// PostgreSQL that two host assemblies with different fileTier values write two
// distinguishable execution_policy_tier_declared rows under the bounded host
// scope, ordered by the append-only created_at.
func TestM3TierStartupDeclarationsFromDifferentFlagsPostgres(t *testing.T) {
	pool, reader := newCmdTierPG(t)
	repo := m3ShellTestRepo(t)
	manifest := writeM3ManifestFile(t)
	accessFile := writeCmdTierAccessFile(t)
	gate := sessioninput.NewGate(nil, nil, nil)
	ctx := context.Background()
	var marker time.Time
	if err := reader.QueryRow(ctx, `SELECT COALESCE(max(created_at), 'epoch') FROM signal.signal_log`).Scan(&marker); err != nil {
		t.Fatalf("read signal_log append marker: %v", err)
	}
	cases := startupTierCases()
	for _, tc := range cases {
		assembleTierHost(t, ctx, repo, manifest, accessFile, gate, pool, t.TempDir(), tc)
	}
	stored := queryHostStartupDeclarations(t, reader, marker)
	if len(stored) != len(cases) {
		t.Fatalf("host startup declarations in window = %d; want exactly the two rows of this test", len(stored))
	}
	first, second := stored[0], stored[1]
	assertHostDeclarationRow(t, first, cases[0].wantToken)
	assertHostDeclarationRow(t, second, cases[1].wantToken)
	if first.signalID == second.signalID || first.traceID == second.traceID {
		t.Fatalf("two startups share signal/trace ids: first=%s/%s second=%s/%s", first.signalID, first.traceID, second.signalID, second.traceID)
	}
	if !second.createdAt.After(first.createdAt) {
		t.Fatalf("second declaration created_at %s is not after the first %s; want append order distinguishable", second.createdAt, first.createdAt)
	}
}
