// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/journalaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

type ej1Clock struct {
	mu  sync.RWMutex
	now time.Time
}

func (c *ej1Clock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *ej1Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func ej1UUID(t *testing.T) string {
	t.Helper()
	raw, err := newUUIDv4()
	if err != nil {
		t.Fatalf("newUUIDv4: %v", err)
	}
	return formatUUID(raw)
}

func ej1Scope(t *testing.T) string { return "ej1-test-" + ej1UUID(t) }

func ensureJournalPartition(t *testing.T, p *Pool, at time.Time) {
	t.Helper()
	u := at.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	name := fmt.Sprintf("signal_log_%04d_%02d", start.Year(), int(start.Month()))
	ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS signal.%s PARTITION OF signal.signal_log
		FOR VALUES FROM ('%s') TO ('%s')`, name, start.Format(time.RFC3339), end.Format(time.RFC3339))
	if _, err := p.pool.Exec(context.Background(), ddl); err != nil {
		t.Fatalf("ensure partition %s: %v", name, err)
	}
}

func ej1Setup(t *testing.T) (*Pool, *JournalStore, *ej1Clock) {
	t.Helper()
	dsn := testDSN(t)
	p := connectPool(t, dsn)
	if err := p.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	// Journal tests are not parallel and share the PG database with the rest
	// of the pgstore legs; start each journal leg from an empty journal so the
	// global outbox dispatcher/gap reads are deterministic. Truncate the
	// ControlledChange domain rows EXPLICITLY as well: cc_evidence and
	// cc_review_bindings have no FK to cc_tasks/journal tables, so relying on
	// journal_traces CASCADE alone left orphan domain rows behind (which is
	// exactly what v12's legacy-orphan backfill/quarantine has to tolerate).
	if _, err := p.pool.Exec(context.Background(), `TRUNCATE agent.cc_review_bindings,
		agent.cc_evidence, agent.cc_tasks,
		agent.journal_outbox, agent.journal_ops, agent.journal_facts,
		agent.journal_streams, agent.journal_traces, agent.journal_owners CASCADE`); err != nil {
		t.Fatalf("truncate journal tables: %v", err)
	}
	clock := &ej1Clock{now: time.Now().UTC().Truncate(time.Second)}
	ensureJournalPartition(t, p, clock.Now())
	js := NewJournal(p,
		WithJournalClock(clock.Now),
		WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }),
	)
	t.Cleanup(func() { _ = js.Close() })
	return p, js, clock
}

func mustAcquire(t *testing.T, js *JournalStore, scope string) journal.OwnerFence {
	t.Helper()
	fence, err := js.AcquireOwner(context.Background(), scope)
	if err != nil {
		t.Fatalf("AcquireOwner(%s): %v", scope, err)
	}
	return fence
}

func newStartSpec(scope string, fence journal.OwnerFence, at time.Time) journal.StartSpec {
	return journal.StartSpec{
		Fence: fence, Scope: scope,
		SessionID: ej1UUIDForSpec(), TurnID: ej1UUIDForSpec(), RunID: ej1UUIDForSpec(),
		MessageID:          ej1UUIDForSpec(),
		RequestOperationID: "req-" + ej1UUIDForSpec(),
		InputOperationID:   "in-" + ej1UUIDForSpec(),
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 3}},
			{Kind: journal.FactRunStarted, At: at},
		},
	}
}

// ej1UUIDForSpec is the non-failing UUID helper for spec construction; the
// crypto/rand source only fails if the operating system fails.
func ej1UUIDForSpec() string {
	raw, _ := newUUIDv4()
	return formatUUID(raw)
}

func mustStart(t *testing.T, js *JournalStore, spec journal.StartSpec) journal.StreamView {
	t.Helper()
	res, err := js.Start(context.Background(), spec)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if res.Replayed {
		t.Fatalf("unexpected Start replay for %s", spec.RunID)
	}
	return res.Stream
}

func mustRecord(t *testing.T, js *JournalStore, fence journal.OwnerFence, stream journal.StreamRef,
	op journal.OpKey, facts ...journal.FactDraft,
) journal.CommitResult {
	t.Helper()
	res, err := js.Record(context.Background(), fence, stream, op, facts...)
	if err != nil {
		t.Fatalf("Record(%s): %v", op, err)
	}
	return res
}

func mustStreaming(t *testing.T, js *JournalStore, fence journal.OwnerFence, stream journal.StreamRef, at time.Time) {
	t.Helper()
	mustRecord(t, js, fence, stream, "", journal.FactDraft{
		Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": ej1UUIDForSpec()},
	})
}

func countJournalRows(t *testing.T, p *Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := p.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count query failed: %v\n%s", err, query)
	}
	return n
}

func traceNextOrdinal(t *testing.T, p *Pool, traceID string) int64 {
	t.Helper()
	var n int64
	if err := p.pool.QueryRow(context.Background(),
		`SELECT next_ordinal FROM agent.journal_traces WHERE trace_id = $1::uuid`, traceID).Scan(&n); err != nil {
		t.Fatalf("read trace ordinal: %v", err)
	}
	return n
}

func allOutboxRows(t *testing.T, p *Pool, traceID string) []journal.OutboxRow {
	t.Helper()
	rows, err := p.pool.Query(context.Background(), `SELECT outbox_id::text, trace_id::text, ordinal,
			projection, signal_id::text, signal_ts, COALESCE(parent_signal_id::text, ''),
			stream_id::text, fact_seq, channel_type, source, destination, topic, priority,
			signal_payload::text, attempts, next_attempt_at, last_error_class
		FROM agent.journal_outbox WHERE trace_id = $1::uuid ORDER BY ordinal ASC`, traceID)
	if err != nil {
		t.Fatalf("query outbox: %v", err)
	}
	defer rows.Close()
	var out []journal.OutboxRow
	for rows.Next() {
		var row journal.OutboxRow
		var payload string
		if err := rows.Scan(&row.OutboxID, &row.TraceID, &row.Ordinal, &row.Projection,
			&row.SignalID, &row.SignalTS, &row.ParentSignalID, &row.StreamID, &row.FactSeq,
			&row.ChannelType, &row.Source, &row.Destination, &row.Topic, &row.Priority,
			&payload, &row.Attempts, &row.NextAttemptAt, &row.LastErrorClass); err != nil {
			t.Fatalf("scan outbox: %v", err)
		}
		row.Payload = []byte(payload)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate outbox: %v", err)
	}
	return out
}

type signalRow struct {
	SignalID  string
	ParentID  string
	TraceSeq  int32
	Timestamp time.Time
	Payload   []byte
}

func signalRows(t *testing.T, p *Pool, traceID string) []signalRow {
	t.Helper()
	rows, err := p.pool.Query(context.Background(), `SELECT signal_id::text,
			COALESCE(parent_signal_id::text, ''), trace_seq, timestamp, payload
		FROM signal.signal_log WHERE trace_id = $1::uuid ORDER BY trace_seq ASC`, traceID)
	if err != nil {
		t.Fatalf("query signal_log: %v", err)
	}
	defer rows.Close()
	var out []signalRow
	for rows.Next() {
		var r signalRow
		if err := rows.Scan(&r.SignalID, &r.ParentID, &r.TraceSeq, &r.Timestamp, &r.Payload); err != nil {
			t.Fatalf("scan signal_log: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate signal_log: %v", err)
	}
	return out
}

func drainAll(t *testing.T, js *JournalStore) journal.DrainReport {
	t.Helper()
	total := journal.DrainReport{}
	for i := 0; i < 100; i++ {
		report, err := js.Drain(context.Background(), 50)
		if err != nil {
			t.Fatalf("Drain: %v", err)
		}
		total.Attempted += report.Attempted
		total.Delivered += report.Delivered
		total.Duplicates += report.Duplicates
		total.Failed += report.Failed
		if report.Attempted == 0 {
			return total
		}
	}
	t.Fatal("drainAll did not settle within 100 rounds")
	return total
}

func realAuditProjector(p *Pool) *journalaudit.Projector {
	return journalaudit.New(signallog.NewWriter(p))
}

func TestJournalPGAtomicCommit(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	// Any UPDATE on journal_facts must fail; the journal never backfills rows.
	if _, err := p.pool.Exec(ctx, `CREATE OR REPLACE FUNCTION agent.ej1_reject_fact_update()
		RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'journal_facts is append-only'; END $$`); err != nil {
		t.Fatalf("create trigger function: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `DROP TRIGGER IF EXISTS ej1_no_fact_update ON agent.journal_facts`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, `CREATE TRIGGER ej1_no_fact_update BEFORE UPDATE ON agent.journal_facts
		FOR EACH ROW EXECUTE FUNCTION agent.ej1_reject_fact_update()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = p.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej1_no_fact_update ON agent.journal_facts`)
		_, _ = p.pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS agent.ej1_reject_fact_update()`)
	})

	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	stream := mustStart(t, js, newStartSpec(scope, fence, at))
	run := journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	view, err := js.Get(ctx, run)
	if err != nil || view.State != journal.StateTurnStarted || view.LastSeq != 2 || view.OwnerEpoch != fence.Epoch {
		t.Fatalf("view after Start = %+v, %v", view, err)
	}
	facts, err := js.Facts(ctx, run, 0)
	if err != nil || len(facts) != 2 || facts[0].Kind != journal.FactInputAccepted || facts[1].Kind != journal.FactRunStarted {
		t.Fatalf("facts after Start = %+v, %v", facts, err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID); got != 2 {
		t.Fatalf("outbox after Start = %d; want 2", got)
	}
	if got := traceNextOrdinal(t, p, stream.TraceID); got != 3 {
		t.Fatalf("next_ordinal after Start = %d; want 3", got)
	}

	rec := mustRecord(t, js, fence, run, "ev-1", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1},
		Evidence: []journal.EvidenceRef{{Kind: "precheck", Ref: "ref-1", SHA256: "abc"}},
	})
	if rec.Seq != 3 || rec.Replayed {
		t.Fatalf("Record result = %+v", rec)
	}
	ev, err := js.Evidence(ctx, run)
	if err != nil || len(ev) != 1 || ev[0].Ref != "ref-1" {
		t.Fatalf("Evidence = %+v, %v", ev, err)
	}
	if got := traceNextOrdinal(t, p, stream.TraceID); got != 4 {
		t.Fatalf("next_ordinal after audited Record = %d; want 4", got)
	}

	beforeFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID)
	beforeOutbox := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID)
	if _, err := js.Record(ctx, fence, run, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: time.Time{}, Payload: map[string]any{"attempt": 2}}); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("zero at err = %v; want ErrInvalid", err)
	}
	noPartitionAt := time.Date(2199, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := js.Record(ctx, fence, run, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: noPartitionAt, Payload: map[string]any{"attempt": 2}}); !errors.Is(err, journal.ErrNoPartition) {
		t.Fatalf("no partition err = %v; want ErrNoPartition", err)
	}
	if _, err := js.Record(ctx, fence, run, "", journal.FactDraft{Kind: journal.FactModelReplied, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("audit projection failure err = %v; want ErrInvalid", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID); got != beforeFacts {
		t.Fatalf("failure changed facts: %d -> %d", beforeFacts, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID); got != beforeOutbox {
		t.Fatalf("failure changed outbox: %d -> %d", beforeOutbox, got)
	}
	if got := traceNextOrdinal(t, p, stream.TraceID); got != 4 {
		t.Fatalf("failed transactions consumed ordinals: next_ordinal=%d; want 4", got)
	}
	if got, _ := js.Get(ctx, run); got.LastSeq != 3 {
		t.Fatalf("failed transactions consumed seq: last_seq=%d; want 3", got.LastSeq)
	}

	mustStreaming(t, js, fence, run, at)
	// M1: opening facts are Start-only. Recording either opener after the
	// stream is open (even in streaming state) is refused with zero writes.
	beforeOpenerFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID)
	beforeOpenerOutbox := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID)
	beforeOpenerOrdinal := traceNextOrdinal(t, p, stream.TraceID)
	for _, kind := range []journal.FactKind{journal.FactInputAccepted, journal.FactRunStarted} {
		if _, err := js.Record(ctx, fence, run, "", journal.FactDraft{Kind: kind, At: at, Payload: map[string]any{}}); !errors.Is(err, journal.ErrInvalid) {
			t.Fatalf("Record(%s) after open = %v; want ErrInvalid", kind, err)
		}
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID); got != beforeOpenerFacts {
		t.Fatalf("rejected opener appended facts: %d -> %d", beforeOpenerFacts, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID); got != beforeOpenerOutbox {
		t.Fatalf("rejected opener appended outbox: %d -> %d", beforeOpenerOutbox, got)
	}
	if got := traceNextOrdinal(t, p, stream.TraceID); got != beforeOpenerOrdinal {
		t.Fatalf("rejected opener consumed ordinal: %d -> %d", beforeOpenerOrdinal, got)
	}
	if got, _ := js.Get(ctx, run); got.State != journal.StateStreaming {
		t.Fatalf("rejected opener changed state: %s", got.State)
	}
	// Mid-transaction failure after the fact row is inserted but before its
	// outbox row commits: the trigger rejects the outbox INSERT, so stream,
	// fact, evidence and outbox must all roll back together (no partial seq).
	if _, err := p.pool.Exec(ctx, `CREATE OR REPLACE FUNCTION agent.ej1_fail_model_outbox()
		RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.topic = 'model' THEN RAISE EXCEPTION 'injected outbox insert failure'; END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatalf("create outbox failure function: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `CREATE TRIGGER ej1_fail_model_outbox BEFORE INSERT ON agent.journal_outbox
		FOR EACH ROW EXECUTE FUNCTION agent.ej1_fail_model_outbox()`); err != nil {
		t.Fatalf("create outbox failure trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = p.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej1_fail_model_outbox ON agent.journal_outbox`)
		_, _ = p.pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS agent.ej1_fail_model_outbox()`)
	})
	beforeMidFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID)
	beforeMidOutbox := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID)
	beforeMidOrdinal := traceNextOrdinal(t, p, stream.TraceID)
	_, midErr := js.Record(ctx, fence, run, "mid-fail", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 9},
		Evidence: []journal.EvidenceRef{{Kind: "precheck", Ref: "rollback-ref"}},
	})
	if !errors.Is(midErr, journal.ErrStore) {
		t.Fatalf("mid-transaction outbox failure = %v; want ErrStore", midErr)
	}
	if _, err := p.pool.Exec(ctx, `DROP TRIGGER ej1_fail_model_outbox ON agent.journal_outbox`); err != nil {
		t.Fatalf("drop outbox failure trigger: %v", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID); got != beforeMidFacts {
		t.Fatalf("mid-transaction rollback left facts: %d -> %d", beforeMidFacts, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID); got != beforeMidOutbox {
		t.Fatalf("mid-transaction rollback left outbox rows: %d -> %d", beforeMidOutbox, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid AND evidence::text LIKE '%rollback-ref%'`, stream.ID); got != 0 {
		t.Fatalf("mid-transaction rollback left evidence refs: %d", got)
	}
	if got := traceNextOrdinal(t, p, stream.TraceID); got != beforeMidOrdinal {
		t.Fatalf("mid-transaction rollback consumed ordinal: %d -> %d", beforeMidOrdinal, got)
	}
	if got, _ := js.Get(ctx, run); got.LastSeq != 4 || got.State != journal.StateStreaming {
		t.Fatalf("mid-transaction rollback changed stream: %+v", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid AND op_key='mid-fail'`, stream.ID); got != 0 {
		t.Fatalf("mid-transaction rollback left op receipt: %d", got)
	}
	fin, err := js.Finish(ctx, fence, run, journal.Outcome{
		Terminal: journal.TerminalCompleted, Reason: "done", Summary: "summary", OpKey: "fin-1",
		Evidence: []journal.EvidenceRef{{Kind: "verification", Ref: "v-1"}},
	})
	if err != nil || fin.State != journal.StateCompleted || fin.Seq != 5 {
		t.Fatalf("Finish = %+v, %v", fin, err)
	}
	view, _ = js.Get(ctx, run)
	if view.State != journal.StateCompleted || view.TerminalSeq != 5 || view.Summary != "summary" || view.EndedAt.IsZero() {
		t.Fatalf("terminal view = %+v", view)
	}
	// DDL: a second terminal fact is refused by the partial unique index even
	// when the service predicate is bypassed.
	_, err = p.pool.Exec(ctx, `INSERT INTO agent.journal_facts (stream_id, seq, fact_id, kind, at, payload, evidence)
		VALUES ($1::uuid, 6, $2, 'run.failed', now(), '{}'::jsonb, '[]'::jsonb)`, stream.ID, stream.ID+":6")
	if err == nil {
		t.Fatal("direct insert of a second terminal fact succeeded")
	}
	if !containsText(err.Error(), "journal_one_terminal_fact_uq") {
		t.Fatalf("second terminal fact error = %v; want journal_one_terminal_fact_uq", err)
	}
	// DDL: terminal state and terminal_seq must agree (CHECK + FK).
	second := mustStart(t, js, newStartSpec(scope, fence, at))
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_streams SET terminal_seq = 1 WHERE stream_id = $1::uuid`, second.ID); err == nil {
		t.Fatal("terminal_seq on a non-terminal stream was accepted")
	} else if !containsText(err.Error(), "journal_stream_terminal_chk") {
		t.Fatalf("terminal_seq CHECK error = %v", err)
	}
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_streams SET state = 'failed' WHERE stream_id = $1::uuid`, second.ID); err == nil {
		t.Fatal("terminal state without terminal_seq was accepted")
	} else if !containsText(err.Error(), "journal_stream_terminal_chk") {
		t.Fatalf("terminal state CHECK error = %v", err)
	}
	// FK branch: terminal state with a terminal_seq that does not exist in this
	// stream (first stream's seq 5 belongs to another stream) is refused by the
	// composite foreign key, not just the terminal CHECK.
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_streams SET state = 'failed', terminal_seq = 5 WHERE stream_id = $1::uuid`, second.ID); err == nil {
		t.Fatal("terminal_seq referencing another stream's fact was accepted")
	} else if !containsText(err.Error(), "journal_stream_terminal_fk") {
		t.Fatalf("terminal_seq FK error = %v; want journal_stream_terminal_fk", err)
	}
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_streams SET state = 'failed', terminal_seq = 999 WHERE stream_id = $1::uuid`, second.ID); err == nil {
		t.Fatal("terminal_seq referencing a nonexistent fact was accepted")
	} else if !containsText(err.Error(), "journal_stream_terminal_fk") {
		t.Fatalf("terminal_seq FK error = %v; want journal_stream_terminal_fk", err)
	}
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_facts SET payload = '{}'::jsonb WHERE stream_id = $1::uuid AND seq = 1`, stream.ID); err == nil || !containsText(err.Error(), "append-only") {
		t.Fatalf("facts UPDATE trigger did not fire: %v", err)
	}
}

func containsText(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
