// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// startTraceParentRun opens one run stream on the given trace with the two
// standard audited Start facts (input.accepted, run.started).
func startTraceParentRun(t *testing.T, js *JournalStore, fence journal.OwnerFence, scope string,
	session sessioninput.SessionRef, trace journal.TraceSpec, tag string,
) string {
	t.Helper()
	at := time.Now().UTC()
	res, err := js.Start(context.Background(), journal.StartSpec{
		Fence: fence, Scope: scope, SessionID: string(session),
		TurnID: ej1UUID(t), RunID: ej1UUID(t), MessageID: ej1UUID(t),
		RequestOperationID: "trace-parent-req-" + tag, InputOperationID: "trace-parent-in-" + tag,
		Trace: trace,
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 4}},
			{Kind: journal.FactRunStarted, At: at},
		},
	})
	if err != nil {
		t.Fatalf("Start(%s): %v", tag, err)
	}
	return res.Stream.TraceID
}

func traceOutboxParents(t *testing.T, p *Pool, traceID string) []string {
	t.Helper()
	rows, err := p.pool.Query(context.Background(), `SELECT COALESCE(parent_signal_id::text, '')
		FROM agent.journal_outbox WHERE trace_id = $1::uuid ORDER BY ordinal ASC`, traceID)
	if err != nil {
		t.Fatalf("query trace outbox: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var parent string
		if err := rows.Scan(&parent); err != nil {
			t.Fatalf("scan trace outbox parent: %v", err)
		}
		out = append(out, parent)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate trace outbox: %v", err)
	}
	return out
}

func traceOutboxSignals(t *testing.T, p *Pool, traceID string) []string {
	t.Helper()
	rows, err := p.pool.Query(context.Background(), `SELECT signal_id::text
		FROM agent.journal_outbox WHERE trace_id = $1::uuid ORDER BY ordinal ASC`, traceID)
	if err != nil {
		t.Fatalf("query trace outbox signals: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan trace outbox signal: %v", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate trace outbox signals: %v", err)
	}
	return out
}

// TestJournalPGTraceParentV13 proves D-5 on real PostgreSQL: the parent given
// at trace creation is persisted, the first outbox row of a trace without any
// outbox row inherits it, later rows keep the per-trace tail chain, an existing
// trace is never rewritten by a conflicting creation parent, and a legacy trace
// without a parent keeps the previous no-parent first signal.
func TestJournalPGTraceParentV13(t *testing.T) {
	p, js, _, fence, scope := ej2Setup(t)
	session := ej2SeedSession(t, p, scope)
	ctx := context.Background()

	trace0 := startTraceParentRun(t, js, fence, scope, session, journal.TraceSpec{ID: ej1UUID(t)}, "t0")
	signals0 := traceOutboxSignals(t, p, trace0)
	if len(signals0) != 2 {
		t.Fatalf("trace0 outbox signals = %d; want 2", len(signals0))
	}
	if parents := traceOutboxParents(t, p, trace0); len(parents) != 2 || parents[0] != "" || parents[1] != signals0[0] {
		t.Fatalf("trace0 parents = %v; want ['' %s]", parents, signals0[0])
	}
	last0 := signals0[len(signals0)-1]

	// New trace created with an explicit TraceSpec.ParentSignalID: its first
	// outbox row inherits the persisted creation parent.
	trace1 := ej1UUID(t)
	startTraceParentRun(t, js, fence, scope, session, journal.TraceSpec{ID: trace1, ParentSignalID: last0}, "t1")
	signals1 := traceOutboxSignals(t, p, trace1)
	parents1 := traceOutboxParents(t, p, trace1)
	if len(signals1) != 2 || parents1[0] != last0 || parents1[1] != signals1[0] {
		t.Fatalf("trace1 signals=%v parents=%v; want first parent %s then own tail", signals1, parents1, last0)
	}

	// A trace row created empty earlier (continuation case stream) keeps its
	// creation parent until its first projected fact arrives later.
	trace2 := ej1UUID(t)
	if _, err := js.OpenCase(ctx, journal.CaseSpec{
		Fence: fence, Scope: scope, ExternalKey: "trace-parent-case-" + ej1UUID(t),
		Trace: journal.TraceSpec{ID: trace2, ParentSignalID: signals1[1]},
	}); err != nil {
		t.Fatalf("OpenCase(empty continuation trace): %v", err)
	}
	if parents := traceOutboxParents(t, p, trace2); len(parents) != 0 {
		t.Fatalf("empty continuation trace outbox = %v; want none", parents)
	}
	startTraceParentRun(t, js, fence, scope, session, journal.TraceSpec{ID: trace2}, "t2-first-write")
	signals2 := traceOutboxSignals(t, p, trace2)
	parents2 := traceOutboxParents(t, p, trace2)
	if len(signals2) != 2 || parents2[0] != signals1[1] || parents2[1] != signals2[0] {
		t.Fatalf("trace2 parents=%v; want creation parent %s then own tail", parents2, signals1[1])
	}

	// Existing trace parent is not overwritten by a later conflicting creation
	// parent; an explicit Start parent still overrides that single call, and a
	// later call without an explicit parent resumes the per-trace tail.
	trace3 := ej1UUID(t)
	if _, err := js.OpenCase(ctx, journal.CaseSpec{
		Fence: fence, Scope: scope, ExternalKey: "trace-parent-case3-" + ej1UUID(t),
		Trace: journal.TraceSpec{ID: trace3, ParentSignalID: signals2[0]},
	}); err != nil {
		t.Fatalf("OpenCase(trace3): %v", err)
	}
	startTraceParentRun(t, js, fence, scope, session,
		journal.TraceSpec{ID: trace3, ParentSignalID: signals0[0]}, "t3-explicit")
	var storedParent string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(parent_signal_id::text, '') FROM agent.journal_traces
		WHERE trace_id = $1::uuid`, trace3).Scan(&storedParent); err != nil {
		t.Fatalf("read trace3 stored parent: %v", err)
	}
	if storedParent != signals2[0] {
		t.Fatalf("trace3 stored parent = %q; want creation parent %q (ON CONFLICT must not rewrite it)", storedParent, signals2[0])
	}
	parents3 := traceOutboxParents(t, p, trace3)
	if len(parents3) != 2 || parents3[0] != signals0[0] || parents3[1] != traceOutboxSignals(t, p, trace3)[0] {
		t.Fatalf("trace3 first call parents = %v; want explicit parent %s then tail", parents3, signals0[0])
	}
	startTraceParentRun(t, js, fence, scope, session, journal.TraceSpec{ID: trace3}, "t3-second-call")
	parents3 = traceOutboxParents(t, p, trace3)
	if len(parents3) != 4 || parents3[2] != traceOutboxSignals(t, p, trace3)[1] {
		t.Fatalf("trace3 second call parents = %v; want it to continue the per-trace outbox tail", parents3)
	}

	// Legacy NULL trace: raw insert mirrors an old v12 trace with no persisted
	// parent; its first outbox row keeps the old empty parent.
	trace4 := ej1UUID(t)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.journal_traces (trace_id, next_ordinal, created_at)
		VALUES ($1::uuid, 1, now())`, trace4); err != nil {
		t.Fatalf("seed legacy NULL-parent trace: %v", err)
	}
	startTraceParentRun(t, js, fence, scope, session, journal.TraceSpec{ID: trace4}, "t4-legacy-null")
	parents4 := traceOutboxParents(t, p, trace4)
	if len(parents4) != 2 || parents4[0] != "" {
		t.Fatalf("legacy NULL-parent trace first outbox parent = %v; want empty", parents4)
	}
}

// TestJournalPGTraceParentV12ToV13Migration upgrades a real v12 database with
// existing trace rows: v13 only adds a nullable column, old rows stay NULL,
// existing next_ordinal values are preserved and the migration is idempotent.
func TestJournalPGTraceParentV12ToV13Migration(t *testing.T) {
	ctx := context.Background()
	p := freshBackfillTestDB(t, testDSN(t))
	migrateUpTo(t, p, 12)
	var version int
	if err := p.pool.QueryRow(ctx, `SELECT max(version) FROM agent.schema_migrations`).Scan(&version); err != nil || version != 12 {
		t.Fatalf("fixture version = %d, %v; want old v12", version, err)
	}
	var cols int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema='agent' AND table_name='journal_traces' AND column_name='parent_signal_id'`).Scan(&cols); err != nil || cols != 0 {
		t.Fatalf("v12 journal_traces parent_signal_id columns = %d, %v; want 0", cols, err)
	}
	oldTrace := ej1UUID(t)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.journal_traces (trace_id, next_ordinal, created_at)
		VALUES ($1::uuid, 7, now())`, oldTrace); err != nil {
		t.Fatalf("seed v12 trace row: %v", err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("Migrate v12 -> v13: %v", err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate v12 -> v13 (idempotent): %v", err)
	}
	if err := p.pool.QueryRow(ctx, `SELECT max(version) FROM agent.schema_migrations`).Scan(&version); err != nil || version != 13 {
		t.Fatalf("schema after upgrade = %d, %v; want 13", version, err)
	}
	var applied int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM agent.schema_migrations WHERE version=13`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("v13 migration records = %d, %v; want 1", applied, err)
	}
	var isNullable string
	var nextOrdinal int64
	var oldParent string
	if err := p.pool.QueryRow(ctx, `SELECT is_nullable FROM information_schema.columns
		WHERE table_schema='agent' AND table_name='journal_traces' AND column_name='parent_signal_id'`).Scan(&isNullable); err != nil {
		t.Fatalf("read v13 column nullability: %v", err)
	}
	if isNullable != "YES" {
		t.Fatalf("journal_traces.parent_signal_id is_nullable = %q; want YES", isNullable)
	}
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(parent_signal_id::text, ''), next_ordinal
		FROM agent.journal_traces WHERE trace_id=$1::uuid`, oldTrace).Scan(&oldParent, &nextOrdinal); err != nil {
		t.Fatalf("read old v12 trace after v13: %v", err)
	}
	if oldParent != "" || nextOrdinal != 7 {
		t.Fatalf("old v12 trace after v13 parent=%q nextOrdinal=%d; want NULL/7 preserved", oldParent, nextOrdinal)
	}
}
