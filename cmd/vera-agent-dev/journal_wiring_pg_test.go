// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// TestJournalWiringBuildsJournalRunConfigPostgres exercises the dev host's
// ExecutionJournal composition root against real PostgreSQL: buildJournalRunConfig
// acquires the fenced scope owner, wires Journal+Reader+Fence without a legacy
// SignalSink, builds a valid runflow service and starts the outbox dispatcher;
// closing the host releases the dedicated owner lock so the next owner advances
// the epoch (no leaked ownership on shutdown).
func TestJournalWiringBuildsJournalRunConfigPostgres(t *testing.T) {
	dsn := os.Getenv("VERA_TEST_PG_DSN")
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL dev-host journal wiring): VERA_TEST_PG_DSN is not set")
	}
	ctx := context.Background()
	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	ensureHostJournalPartition(t, pool, time.Now().UTC())

	scope := sessioninput.Scope("ej2-devhost-" + fmt.Sprintf("%d", time.Now().UnixNano()))
	store := pool.NewStore()
	h := &devHost{
		backend:      store,
		signalDB:     pool,
		startupGrant: devhttp.AccessGrant{Subject: "dev:local", Scope: scope},
	}
	hostEpochBefore := journalOwnerEpoch(t, pool, devhttp.M3PolicyHostScope)
	cfg := runflow.Config{Model: runflow.NewFakeModel()}
	if err := h.buildJournalRunConfig(pool, &cfg); err != nil {
		t.Fatalf("buildJournalRunConfig: %v", err)
	}
	// P2b: an M2-only devhost must NOT acquire the process-global
	// vera-agent-host scope (it is acquired lazily only for an enabled M3
	// journal surface), so it cannot be blocked by another host's M3 surface.
	if got := journalOwnerEpoch(t, pool, devhttp.M3PolicyHostScope); got != hostEpochBefore {
		t.Fatalf("M2-only buildJournalRunConfig advanced the vera-agent-host owner epoch %d -> %d; want unchanged", hostEpochBefore, got)
	}
	if err := h.attachM3HostOwner(ctx, nil); err != nil {
		t.Fatalf("attachM3HostOwner(nil) = %v; want no-op for a disabled M3 surface", err)
	}
	if err := h.attachM3HostOwner(ctx, &devhttp.M3HostConfig{}); err != nil {
		t.Fatalf("attachM3HostOwner(legacy M3 without journal) = %v; want no-op", err)
	}
	if got := journalOwnerEpoch(t, pool, devhttp.M3PolicyHostScope); got != hostEpochBefore {
		t.Fatalf("legacy/disabled M3 surfaces advanced the host owner epoch %d -> %d; want unchanged", hostEpochBefore, got)
	}
	if h.journalStore == nil || h.journalFence.Epoch != 1 || h.journalFence.Scope != string(scope) {
		t.Fatalf("journal store/fence = %v / %+v; want owned epoch 1 for scope", h.journalStore, h.journalFence)
	}
	if cfg.Journal == nil || cfg.Store != nil || cfg.Signals != nil || cfg.Reader == nil {
		t.Fatalf("run config wiring = Journal:%v Store:%v Signals:%v Reader:%v; want journal XOR legacy store and no legacy Signals",
			cfg.Journal != nil, cfg.Store != nil, cfg.Signals != nil, cfg.Reader != nil)
	}
	if cfg.Fence != h.journalFence {
		t.Fatalf("config fence = %+v; want %+v", cfg.Fence, h.journalFence)
	}
	// The enabled M3 journal surface lazily acquires the host-scope fence.
	m3Cfg := &devhttp.M3HostConfig{Journal: &devhttp.M3JournalConfig{Journal: h.journalStore, Fence: h.journalFence}}
	if err := h.attachM3HostOwner(ctx, m3Cfg); err != nil {
		t.Fatalf("attachM3HostOwner(enabled M3 journal): %v", err)
	}
	if m3Cfg.Journal.HostFence.Scope != devhttp.M3PolicyHostScope || m3Cfg.Journal.HostFence.Epoch != hostEpochBefore+1 {
		t.Fatalf("attached host fence = %+v; want scope %s epoch %d", m3Cfg.Journal.HostFence, devhttp.M3PolicyHostScope, hostEpochBefore+1)
	}
	second := pgstore.NewJournal(pool)
	if _, err := second.AcquireOwner(ctx, devhttp.M3PolicyHostScope); !errors.Is(err, journal.ErrOwnerBusy) {
		t.Fatalf("second host owner acquire while the enabled M3 host holds the scope = %v; want ErrOwnerBusy", err)
	}
	if !strings.Contains(h.signalLine, "ExecutionJournal") {
		t.Fatalf("signal audit startup line = %q; want the journal outbox description", h.signalLine)
	}
	svc, err := runflow.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService(journal composition): %v", err)
	}
	if recovered, err := svc.Recover(ctx, scope); err != nil || recovered != 0 {
		t.Fatalf("Recover on fresh scope = %d, %v; want 0, nil", recovered, err)
	}
	h.startJournalDispatcher()
	if h.journalCancel == nil || h.journalDone == nil {
		t.Fatal("dispatcher did not expose its cancel/done handles")
	}
	// Let the dispatcher complete at least one drain round, then close the host
	// through the same close path the process uses (backend nil so the shared
	// test pool stays open) and prove the owner lock is released.
	time.Sleep(150 * time.Millisecond)
	h.backend = nil
	h.close()
	svc.Close()
	secondScope := pgstore.NewJournal(pool)
	defer func() { _ = secondScope.Close() }()
	fence2, err := secondScope.AcquireOwner(ctx, string(scope))
	if err != nil {
		t.Fatalf("second AcquireOwner after host close: %v (owner lock leaked?)", err)
	}
	if fence2.Epoch != 2 {
		t.Fatalf("second owner epoch = %d; want 2 after the first owner closed", fence2.Epoch)
	}
}

// journalOwnerEpoch reads the current owner epoch of one journal scope (0 when
// the scope has no owner row yet).
func journalOwnerEpoch(t *testing.T, p *pgstore.Pool, scope string) int64 {
	t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatalf("begin owner epoch read: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var epoch int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT epoch FROM agent.journal_owners WHERE scope=$1), 0)`, scope).Scan(&epoch); err != nil {
		t.Fatalf("read owner epoch for scope %q: %v", scope, err)
	}
	return epoch
}

func ensureHostJournalPartition(t *testing.T, p *pgstore.Pool, at time.Time) {
	t.Helper()
	u := at.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	name := fmt.Sprintf("signal_log_%04d_%02d", start.Year(), int(start.Month()))
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatalf("begin partition DDL: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE TABLE IF NOT EXISTS signal.%s PARTITION OF signal.signal_log
		FOR VALUES FROM ('%s') TO ('%s')`, name, start.Format(time.RFC3339), end.Format(time.RFC3339))); err != nil {
		t.Fatalf("ensure partition %s: %v", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit partition DDL: %v", err)
	}
}
