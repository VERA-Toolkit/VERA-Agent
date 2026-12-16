// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// TestJournalPGMigrationBackfill proves the v9→v10 upgrade path and the
// idempotent, resumable legacy backfill:
//
//   - a v9 database carrying legacy turns/events/messages/stops migrates to
//     v10 without touching the legacy rows;
//   - the backfill maps them into deterministic journal streams/facts/ops with
//     ON CONFLICT DO NOTHING, resumable by a persisted keyset cursor;
//   - re-running (even from the start, without a completion marker) inserts
//     zero rows and produces the same deterministic row set;
//   - legacy terminal turns keep their terminal fact at the original seq and
//     point terminal_seq at it; legacy non-terminal turns keep their state with
//     terminal_seq NULL; every backfilled stream has owner_epoch=0;
//   - no historical outbox row and no signal_log row is fabricated;
//   - the first new owner (epoch 1) recovers only the old-epoch non-terminal
//     streams through the fenced RecoverOpen path (and mirrors the unknown
//     terminal state into the legacy read model); terminal streams are never
//     rewritten; a contradictory legacy terminal turn is refused, not guessed;
//   - a binary whose schema version is older than the database refuses startup
//     (the v10 database is a hard barrier for the old v9 binary).
func TestJournalPGMigrationBackfill(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	// A dedicated throwaway database isolates the destructive v9 fixture and
	// schema reset from every other PG-gated test sharing the configured DSN.
	p := freshBackfillTestDB(t, dsn)
	clock := &ej1Clock{now: time.Now().UTC().Truncate(time.Second)}

	// The fresh database starts empty: build the pre-upgrade v9 schema first
	// (signal schema/partition only exist after v7), never before Migrate.
	migrateUpTo(t, p, 9)
	ensureJournalPartition(t, p, clock.Now())
	var version int
	if err := p.pool.QueryRow(ctx, `SELECT max(version) FROM agent.schema_migrations`).Scan(&version); err != nil || version != 9 {
		t.Fatalf("pre-upgrade schema version = %d, %v; want 9", version, err)
	}

	base := clock.Now().Add(-2 * time.Hour)
	fx := seedLegacyBackfillFixture(t, p, base)

	// v9 → v10: pure addition, legacy rows untouched.
	checksumV9 := legacyFixtureChecksum(t, p)
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("Migrate to v10: %v", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams`); got != 0 {
		t.Fatalf("fresh v10 journal_streams = %d; want 0", got)
	}
	if got := legacyFixtureChecksum(t, p); got != checksumV9 {
		t.Fatalf("migration v10 changed legacy rows: %s -> %s", checksumV9, got)
	}

	// Mixed v10 library: a real journal-backed turn is created after the
	// upgrade (random stream_id, mirrored legacy rows). The legacy fixture and
	// this journal-owned turn coexist in the same database before backfill.
	mixedRunID, mixedStreamID := seedMixedJournalTurn(t, p, clock)
	legacyBefore := legacyFixtureChecksum(t, p)
	signalBefore := countJournalRows(t, p, `SELECT count(*) FROM signal.signal_log`)
	outboxBefore := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox`)
	mixedFactsBefore := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id = $1::uuid`, mixedStreamID)
	totalTurns := len(fx.turns) + 1

	// Batch 1 of 1 turn: durable progress is the committed rows + returned
	// cursor; the remaining turns stay untouched.
	report1, err := p.BackfillJournal(ctx, BackfillOptions{BatchSize: 1, Limit: 1})
	if err != nil {
		t.Fatalf("BackfillJournal batch 1: %v", err)
	}
	if report1.TurnsProcessed != 1 || report1.Batches != 1 || report1.Done || report1.Next == nil {
		t.Fatalf("batch 1 report = %+v; want one turn and a resumable cursor", report1)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams`); got != 2 {
		t.Fatalf("journal streams after batch 1 = %d; want 1 backfilled + 1 journal-owned", got)
	}
	mixedStreamIDCheck := formatUUID(uuidV5(backfillNamespace, "run:"+mixedRunID))
	if mixedStreamID == mixedStreamIDCheck {
		t.Fatal("mixed journal turn unexpectedly used the deterministic backfill stream id")
	}

	// Resume from the cursor for two more turns, then let the whole range run
	// from the start: every already committed row is ON CONFLICT DO NOTHING.
	report2, err := p.BackfillJournal(ctx, BackfillOptions{BatchSize: 2, After: report1.Next, Limit: 2})
	if err != nil {
		t.Fatalf("BackfillJournal batch 2: %v", err)
	}
	if report2.TurnsProcessed != 2 || report2.Done || report2.Next == nil {
		t.Fatalf("batch 2 report = %+v; want two more turns and a cursor", report2)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams`); got != 4 {
		t.Fatalf("journal streams after batch 2 = %d; want 3 backfilled + 1 journal-owned", got)
	}
	full1, err := p.BackfillJournal(ctx, BackfillOptions{BatchSize: 3})
	if err != nil {
		t.Fatalf("BackfillJournal full: %v", err)
	}
	if !full1.Done || full1.Next != nil || full1.TurnsProcessed != totalTurns {
		t.Fatalf("full backfill report = %+v; want done with %d turns", full1, totalTurns)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams`); got != totalTurns {
		t.Fatalf("journal streams after full backfill = %d; want %d", got, totalTurns)
	}
	// Already backfilled legacy turns and the journal-owned turn are skipped,
	// not inserted again or under an orphan deterministic stream id.
	if full1.TurnsSkipped != 4 {
		t.Fatalf("full backfill skipped = %d; want 3 already-backfilled + 1 journal-owned = 4", full1.TurnsSkipped)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE stream_id = $1::uuid`, mixedStreamIDCheck); got != 0 {
		t.Fatalf("backfill created %d deterministic streams for the journal-owned run; want 0", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id = $1::uuid`, mixedStreamID); got != mixedFactsBefore {
		t.Fatalf("backfill changed the journal-owned stream facts: %d -> %d", mixedFactsBefore, got)
	}
	checksum1 := journalBackfillChecksum(t, p, fx.runIDs)
	streamsAfterFull := full1.StreamsInserted
	factsAfterFull := full1.FactsInserted
	opsAfterFull := full1.OpsInserted

	// A whole re-run without any completion marker is a deterministic no-op.
	full2, err := p.BackfillJournal(ctx, BackfillOptions{BatchSize: 2})
	if err != nil {
		t.Fatalf("BackfillJournal rerun: %v", err)
	}
	if !full2.Done || full2.TurnsProcessed != totalTurns {
		t.Fatalf("rerun report = %+v; want done with the same %d turns", full2, totalTurns)
	}
	if full2.TurnsSkipped != totalTurns {
		t.Fatalf("rerun skipped = %d; want every row (%d) skipped", full2.TurnsSkipped, totalTurns)
	}
	if full2.StreamsInserted != 0 || full2.FactsInserted != 0 || full2.OpsInserted != 0 {
		t.Fatalf("rerun inserted rows: %+v; want zero (ON CONFLICT DO NOTHING)", full2)
	}
	if got := journalBackfillChecksum(t, p, fx.runIDs); got != checksum1 {
		t.Fatalf("rerun changed the deterministic row set: %s -> %s", checksum1, got)
	}
	if got := legacyFixtureChecksum(t, p); got != legacyBefore {
		t.Fatalf("backfill changed legacy rows: %s -> %s", legacyBefore, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM signal.signal_log`); got != signalBefore {
		t.Fatalf("backfill fabricated signal_log rows: %d -> %d", signalBefore, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox`); got != outboxBefore {
		t.Fatalf("backfill fabricated outbox rows: %d -> %d", outboxBefore, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id = $1::uuid`, mixedStreamID); got != mixedFactsBefore {
		t.Fatalf("rerun changed the journal-owned stream facts: %d -> %d", mixedFactsBefore, got)
	}
	if streamsAfterFull == 0 || factsAfterFull == 0 || opsAfterFull == 0 {
		t.Fatalf("fresh full backfill inserted nothing: streams=%d facts=%d ops=%d", streamsAfterFull, factsAfterFull, opsAfterFull)
	}

	// Per-run deterministic shape and reconciliation against the legacy rows.
	verifyBackfillStreams(t, p, fx)

	// A contradictory legacy turn (terminal state without its terminal event)
	// is refused instead of guessing an outcome, zero journal rows written.
	badRunID := ej1UUID(t)
	badTurnID := ej1UUID(t)
	badSession := ej1UUID(t)
	badAt := clock.Now().Add(time.Hour)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.sessions (session_id, original_operation_id, scope, title)
		VALUES ($1::uuid, $2, $3, $4)`, badSession, "bad-session-"+badSession, fx.scope, "Session "+badSession[:8]); err != nil {
		t.Fatalf("seed bad session: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.turns
		(turn_id, run_id, session_id, scope, input_operation_id, request_operation_id, state, message_id, last_seq, summary, created_at, started_at, ended_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'completed', $7::uuid, 1, '', $8, $8, $8)`,
		badTurnID, badRunID, badSession, fx.scope, "bad-input-"+badTurnID, "bad-request-"+badTurnID,
		ej1UUID(t), badAt); err != nil {
		t.Fatalf("seed bad turn: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.run_events (run_id, scope, seq, event_id, type, at, payload)
		VALUES ($1::uuid, $2, 1, $3, 'turn.started', $4, '{}'::jsonb)`,
		badRunID, fx.scope, badRunID+":1", badAt); err != nil {
		t.Fatalf("seed bad event: %v", err)
	}
	var lastCreated time.Time
	var lastTurnID string
	if err := p.pool.QueryRow(ctx, `SELECT created_at, turn_id::text FROM agent.turns
		WHERE run_id <> $1::uuid ORDER BY created_at DESC, turn_id DESC LIMIT 1`,
		badRunID).Scan(&lastCreated, &lastTurnID); err != nil {
		t.Fatalf("read backfill cursor: %v", err)
	}
	lastCursor := &BackfillCursor{CreatedAt: lastCreated, TurnID: lastTurnID}
	if _, err := p.BackfillJournal(ctx, BackfillOptions{After: lastCursor, BatchSize: 10}); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("backfill of contradictory terminal turn err = %v; want ErrInvalid", err)
	}
	badStream := formatUUID(uuidV5(backfillNamespace, "run:"+badRunID))
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE stream_id = $1::uuid`, badStream); got != 0 {
		t.Fatalf("contradictory turn wrote %d journal stream rows; want 0", got)
	}
	for _, stmt := range []string{
		`DELETE FROM agent.run_events WHERE run_id = '` + badRunID + `'::uuid`,
		`DELETE FROM agent.turns WHERE run_id = '` + badRunID + `'::uuid`,
		`DELETE FROM agent.sessions WHERE session_id = '` + badSession + `'::uuid`,
	} {
		if _, err := p.pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("cleanup bad fixture: %v", err)
		}
	}

	// First new owner: acquire epoch 1 and recover only the old-epoch
	// non-terminal streams; terminal streams are never rewritten.
	js := NewJournal(p,
		WithJournalClock(clock.Now),
		WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }),
		WithLegacyMirror(),
		WithProjector(realAuditProjector(p)),
	)
	t.Cleanup(func() { _ = js.Close() })
	fence, err := js.AcquireOwner(ctx, fx.scope)
	if err != nil {
		t.Fatalf("AcquireOwner: %v", err)
	}
	if fence.Epoch != 1 {
		t.Fatalf("first owner epoch = %d; want 1", fence.Epoch)
	}
	recoveredBefore := legacyTurnsByState(t, p, fx.scope)
	recovered, err := js.RecoverOpen(ctx, fence, clock.Now())
	if err != nil {
		t.Fatalf("RecoverOpen: %v", err)
	}
	if recovered != 2 {
		t.Fatalf("RecoverOpen recovered %d streams; want the 2 legacy non-terminal streams", recovered)
	}
	again, err := js.RecoverOpen(ctx, fence, clock.Now())
	if err != nil || again != 0 {
		t.Fatalf("second RecoverOpen = %d, %v; want 0, nil (idempotent)", again, err)
	}
	verifyBackfillRecovery(t, p, js, fx, recoveredBefore)

	// A binary that only knows schema v9 refuses a v10 database. Check() is the
	// generic version barrier; prove it against a newer database version.
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.schema_migrations (version) VALUES ($1)`, SchemaVersion+1); err != nil {
		t.Fatalf("bump schema version: %v", err)
	}
	if err := p.Check(ctx); !errors.Is(err, ErrSchemaVersionMismatch) {
		t.Fatalf("Check against a newer schema = %v; want ErrSchemaVersionMismatch", err)
	}
	if err := p.Migrate(ctx); !errors.Is(err, ErrSchemaVersionMismatch) {
		t.Fatalf("Migrate on a newer schema = %v; want ErrSchemaVersionMismatch", err)
	}
	if _, err := p.pool.Exec(ctx, `DELETE FROM agent.schema_migrations WHERE version = $1`, SchemaVersion+1); err != nil {
		t.Fatalf("restore schema version: %v", err)
	}
}

// migrateUpTo applies the migration chain through target exactly as the
// maintenance command would, for building a pre-upgrade v9 fixture.
func migrateUpTo(t *testing.T, p *Pool, target int) {
	t.Helper()
	ctx := context.Background()
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("migrateUpTo begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS agent`); err != nil {
		t.Fatalf("migrateUpTo schema: %v", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS agent.schema_migrations (
		version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatalf("migrateUpTo version table: %v", err)
	}
	for _, m := range migrations {
		if m.version > target {
			continue
		}
		for _, stmt := range m.statements {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				t.Fatalf("migrateUpTo apply v%d: %v", m.version, err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO agent.schema_migrations (version) VALUES ($1)`, m.version); err != nil {
			t.Fatalf("migrateUpTo record v%d: %v", m.version, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("migrateUpTo commit: %v", err)
	}
}

type legacyTurnFixture struct {
	turnID      string
	runID       string
	messageID   string
	state       string
	eventTypes  []string
	createdAt   time.Time
	summary     string
	stopOp      string
	stopOutcome string
}

type legacyFixture struct {
	scope       string
	sessionID   string
	turns       []legacyTurnFixture
	runIDs      []string
	terminalSeq map[string]int64
}

func seedLegacyBackfillFixture(t *testing.T, p *Pool, base time.Time) legacyFixture {
	t.Helper()
	ctx := context.Background()
	fx := legacyFixture{scope: "ej2-backfill-" + ej1UUID(t), sessionID: ej1UUID(t),
		terminalSeq: map[string]int64{}}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.sessions
		(session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at)
		VALUES ($1::uuid, $2, $3, 'Session backfill', 'server', 0, now())`,
		fx.sessionID, "backfill-session-op-"+fx.sessionID, fx.scope); err != nil {
		t.Fatalf("seed backfill session: %v", err)
	}
	specs := []struct {
		state       string
		events      []string
		summary     string
		stopOp      string
		stopOutcome string
	}{
		{"completed", []string{"turn.started", "message.started", "message.delta", "message.completed", "turn.completed"}, "Hello, backfill", "", ""},
		{"stopped", []string{"turn.started", "message.started", "turn.stopping", "message.completed", "turn.stopped"}, "Partial", "stop-stopped", "stop-requested"},
		{"failed", []string{"turn.started", "message.started", "turn.failed"}, "", "", ""},
		{"unknown", []string{"turn.started", "message.started", "turn.unknown"}, "", "", ""},
		{"streaming", []string{"turn.started", "message.started", "message.delta"}, "", "", ""},
		{"stopping", []string{"turn.started", "message.started", "tool_call.settled", "context.compacted", "context.compaction_failed", "turn.stopping"}, "", "stop-active", "stop-requested"},
	}
	for i, spec := range specs {
		runID := ej1UUID(t)
		turnID := ej1UUID(t)
		msgID := ej1UUID(t)
		at := base.Add(time.Duration(i) * time.Second)
		fx.turns = append(fx.turns, legacyTurnFixture{
			turnID: turnID, runID: runID, messageID: msgID, state: spec.state, eventTypes: spec.events,
			createdAt: at, summary: spec.summary, stopOp: spec.stopOp, stopOutcome: spec.stopOutcome,
		})
		fx.runIDs = append(fx.runIDs, runID)
		endedAt := any(nil)
		if isTerminalStateForBackfill(spec.state) {
			endedAt = at.Add(time.Duration(len(spec.events)) * 100 * time.Millisecond)
			fx.terminalSeq[runID] = int64(len(spec.events))
		}
		if _, err := p.pool.Exec(ctx, `INSERT INTO agent.turns
			(turn_id, run_id, session_id, scope, input_operation_id, request_operation_id, state, message_id, last_seq, summary, created_at, started_at, ended_at)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8::uuid, $9, $10, $11, $11, $12)`,
			turnID, runID, fx.sessionID, fx.scope, "backfill-input-"+turnID, "backfill-request-"+turnID,
			spec.state, msgID, len(spec.events), spec.summary, at, endedAt); err != nil {
			t.Fatalf("seed legacy turn %d: %v", i, err)
		}
		messageCompleted := false
		for j, eventType := range spec.events {
			seq := j + 1
			eventAt := at.Add(time.Duration(seq) * 100 * time.Millisecond)
			payload := legacyEventPayload(t, eventType, turnID, runID, fx.sessionID, msgID, "backfill-input-"+turnID)
			if eventType == "message.completed" {
				messageCompleted = true
			}
			if eventType == "message.completed" || eventType == "turn.stopped" {
				// completed message text is carried from agent.messages below.
				_ = messageCompleted
			}
			if _, err := p.pool.Exec(ctx, `INSERT INTO agent.run_events (run_id, scope, seq, event_id, type, at, payload)
				VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::jsonb)`,
				runID, fx.scope, seq, fmt.Sprintf("%s:%d", runID, seq), eventType, eventAt, payload); err != nil {
				t.Fatalf("seed legacy event %s/%d: %v", eventType, seq, err)
			}
		}
		msgState := "streaming"
		var text, digest any
		var length any
		var completedAt any
		if messageCompleted {
			msgState = "completed"
			text = "Hello, backfill"
			digest = "sha256:4ae7c3b6ac0beff671efa8cf57386151c06e58ca53a78d83f36107316cec125f"
			length = 15
			completedAt = at.Add(400 * time.Millisecond)
		}
		if _, err := p.pool.Exec(ctx, `INSERT INTO agent.messages
			(message_id, run_id, role, state, text, digest, length, created_at, completed_at)
			VALUES ($1::uuid, $2::uuid, 'assistant', $3, $4, $5, $6, $7, $8)`,
			msgID, runID, msgState, text, digest, length, at.Add(100*time.Millisecond), completedAt); err != nil {
			t.Fatalf("seed legacy message %d: %v", i, err)
		}
		if spec.stopOp != "" {
			if _, err := p.pool.Exec(ctx, `INSERT INTO agent.run_stops (run_id, scope, operation_id, outcome, requested_at)
				VALUES ($1::uuid, $2, $3, $4, $5)`,
				runID, fx.scope, spec.stopOp, spec.stopOutcome, at.Add(300*time.Millisecond)); err != nil {
				t.Fatalf("seed legacy stop %d: %v", i, err)
			}
		}
	}
	return fx
}

func isTerminalStateForBackfill(state string) bool {
	return state == "completed" || state == "stopped" || state == "failed" || state == "unknown"
}

func legacyEventPayload(t *testing.T, eventType, turnID, runID, sessionID, messageID, inputOp string) string {
	t.Helper()
	var payload any
	switch eventType {
	case "turn.started":
		payload = map[string]any{"turn_id": turnID, "run_id": runID, "session_id": sessionID, "input_operation_id": inputOp}
	case "message.started":
		payload = map[string]any{"message_id": messageID}
	case "message.delta":
		payload = map[string]any{"message_id": messageID, "text": "Hello"}
	case "message.completed":
		payload = map[string]any{"message_id": messageID,
			"digest": "sha256:4ae7c3b6ac0beff671efa8cf57386151c06e58ca53a78d83f36107316cec125f", "length": 15}
	case "turn.stopping":
		payload = map[string]any{"outcome": "stopping"}
	case "turn.completed":
		payload = map[string]any{"outcome": "completed", "reason": "completed"}
	case "turn.stopped":
		payload = map[string]any{"outcome": "stopped", "reason": "stopped"}
	case "turn.failed":
		payload = map[string]any{"outcome": "failed", "reason": "provider_error"}
	case "turn.unknown":
		payload = map[string]any{"outcome": "unknown", "reason": "interrupted"}
	case "tool_call.settled":
		payload = map[string]any{"tool_call_id": "call-1", "tool": "list_files", "tool_version": 1,
			"tool_disposition": "executed", "batch_id": "batch-1", "partial": false,
			"result": map[string]any{"tool_call_id": "call-1", "tool": "list_files", "tool_disposition": "executed"}}
	case "context.compacted":
		payload = map[string]any{"outcome": "compacted", "prefix_hash": "sha256:prefix", "snapshot_bytes": 42,
			"segment": map[string]any{"id": "seg-1", "kind": "noop", "version": "1",
				"governance_version": "dev-context-v1", "base_prefix_hash": "sha256:prefix", "text": "summary"}}
	case "context.compaction_failed":
		payload = map[string]any{"outcome": "failed", "reason": "compaction_failed"}
	default:
		t.Fatalf("unhandled legacy event type %s", eventType)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func legacyFixtureChecksum(t *testing.T, p *Pool) string {
	t.Helper()
	var checksum string
	err := p.pool.QueryRow(context.Background(), `SELECT md5(
		COALESCE((SELECT string_agg(row_to_json(t)::text, '|' ORDER BY run_id, scope) FROM (
			SELECT turn_id, run_id, session_id, scope, input_operation_id, request_operation_id, state, message_id,
				last_seq, summary, created_at, started_at, ended_at FROM agent.turns) t), '') || '#' ||
		COALESCE((SELECT string_agg(row_to_json(e)::text, '|' ORDER BY run_id, seq) FROM (
			SELECT run_id, scope, seq, event_id, type, at, payload FROM agent.run_events) e), '') || '#' ||
		COALESCE((SELECT string_agg(row_to_json(m)::text, '|' ORDER BY run_id, created_at, message_id) FROM (
			SELECT message_id, run_id, role, state, text, digest, length, created_at, completed_at FROM agent.messages) m), '') || '#' ||
		COALESCE((SELECT string_agg(row_to_json(s)::text, '|' ORDER BY run_id, operation_id) FROM (
			SELECT run_id, scope, operation_id, outcome, requested_at FROM agent.run_stops) s), '')
	)`).Scan(&checksum)
	if err != nil {
		t.Fatalf("legacy checksum: %v", err)
	}
	return checksum
}

func journalBackfillChecksum(t *testing.T, p *Pool, runIDs []string) string {
	t.Helper()
	h := sha256.New()
	for _, runID := range runIDs {
		streamID := formatUUID(uuidV5(backfillNamespace, "run:"+runID))
		var part string
		err := p.pool.QueryRow(context.Background(), `SELECT
			COALESCE((SELECT row_to_json(s)::text FROM agent.journal_streams s WHERE s.stream_id = $1::uuid), '') || '#' ||
			COALESCE((SELECT string_agg(row_to_json(f)::text, '|' ORDER BY f.seq) FROM (
				SELECT stream_id, seq, fact_id, kind, at, payload, evidence FROM agent.journal_facts WHERE stream_id = $1::uuid) f), '') || '#' ||
			COALESCE((SELECT string_agg(row_to_json(o)::text, '|' ORDER BY o.op_key) FROM (
				SELECT stream_id, op_kind, op_key, request_sha256, result, fact_seq, created_at FROM agent.journal_ops WHERE stream_id = $1::uuid) o), '')`,
			streamID).Scan(&part)
		if err != nil {
			t.Fatalf("journal checksum for %s: %v", runID, err)
		}
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func verifyBackfillStreams(t *testing.T, p *Pool, fx legacyFixture) {
	t.Helper()
	ctx := context.Background()
	for i, turn := range fx.turns {
		wantStream := formatUUID(uuidV5(backfillNamespace, "run:"+turn.runID))
		wantTrace := formatUUID(uuidV5(backfillNamespace, "trace:"+turn.runID))
		var (
			streamID, traceID, scope, state, summary string
			sessionID, turnID, runID, messageID      string
			ownerEpoch, lastSeq, terminalSeq         int64
			requestOp, inputOp                       string
		)
		err := p.pool.QueryRow(ctx, `SELECT stream_id::text, trace_id::text, scope, state, summary,
				session_id::text, turn_id::text, run_id::text, message_id::text,
				owner_epoch, last_seq, COALESCE(terminal_seq, 0), request_operation_id, input_operation_id
			FROM agent.journal_streams WHERE run_id = $1::uuid`, turn.runID).Scan(
			&streamID, &traceID, &scope, &state, &summary, &sessionID, &turnID, &runID, &messageID,
			&ownerEpoch, &lastSeq, &terminalSeq, &requestOp, &inputOp)
		if err != nil {
			t.Fatalf("read backfilled stream %d: %v", i, err)
		}
		if streamID != wantStream || traceID != wantTrace {
			t.Fatalf("turn %d ids = stream %s trace %s; want deterministic %s/%s", i, streamID, traceID, wantStream, wantTrace)
		}
		if ownerEpoch != 0 {
			t.Fatalf("turn %d owner_epoch = %d; want 0 (legacy no-fencing)", i, ownerEpoch)
		}
		if state != turn.state || summary != turn.summary {
			t.Fatalf("turn %d stream state/summary = %s/%q; want %s/%q", i, state, summary, turn.state, turn.summary)
		}
		if turnID != turn.turnID || runID != turn.runID || messageID != turn.messageID || scope != fx.scope {
			t.Fatalf("turn %d journal identities do not match the legacy turn", i)
		}
		if sessionID != fx.sessionID {
			t.Fatalf("turn %d session = %s; want %s", i, sessionID, fx.sessionID)
		}
		if lastSeq != int64(len(turn.eventTypes)) {
			t.Fatalf("turn %d last_seq = %d; want original event count %d", i, lastSeq, len(turn.eventTypes))
		}
		var facts []journal.Fact
		facts, err = readJournalFacts(ctx, p, streamID)
		if err != nil {
			t.Fatalf("turn %d facts: %v", i, err)
		}
		if len(facts) != len(turn.eventTypes) {
			t.Fatalf("turn %d facts = %d; want %d", i, len(facts), len(turn.eventTypes))
		}
		for j, fact := range facts {
			if fact.Seq != int64(j+1) || fact.FactID != streamID+":"+fmt.Sprint(j+1) {
				t.Fatalf("turn %d fact %d = seq %d id %s; want deterministic seq/id", i, j, fact.Seq, fact.FactID)
			}
			wantKind, kerr := legacyEventFactKind(turn.eventTypes[j])
			if kerr != nil || fact.Kind != wantKind {
				t.Fatalf("turn %d event %s mapped to %s; want %s", i, turn.eventTypes[j], fact.Kind, wantKind)
			}
		}
		if isTerminalStateForBackfill(turn.state) {
			wantSeq := fx.terminalSeq[turn.runID]
			if terminalSeq != wantSeq {
				t.Fatalf("turn %d terminal_seq = %d; want %d", i, terminalSeq, wantSeq)
			}
			lastFact := facts[len(facts)-1]
			wantKind, _ := journal.TerminalFactKind(turn.state)
			if lastFact.Seq != terminalSeq || lastFact.Kind != wantKind {
				t.Fatalf("turn %d terminal fact = seq %d kind %s; want seq %d kind %s", i, lastFact.Seq, lastFact.Kind, terminalSeq, wantKind)
			}
		} else if terminalSeq != 0 {
			t.Fatalf("turn %d non-terminal stream has terminal_seq = %d; want NULL", i, terminalSeq)
		}
		if turn.stopOp != "" {
			var (
				sha, resultText string
				factSeq         *int64
			)
			if err := p.pool.QueryRow(ctx, `SELECT request_sha256, result::text, fact_seq
				FROM agent.journal_ops WHERE stream_id = $1::uuid AND op_kind = 'stop' AND op_key = $2`,
				streamID, turn.stopOp).Scan(&sha, &resultText, &factSeq); err != nil {
				t.Fatalf("turn %d stop op missing: %v", i, err)
			}
			if sha != journal.DigestStop(turn.stopOp) {
				t.Fatalf("turn %d stop op sha = %s; want DigestStop", i, sha)
			}
			var receipt journal.StopReceipt
			if err := json.Unmarshal([]byte(resultText), &receipt); err != nil {
				t.Fatalf("turn %d stop result decode: %v", i, err)
			}
			if receipt.StreamID != streamID || receipt.OperationID != turn.stopOp || string(receipt.Outcome) != turn.stopOutcome {
				t.Fatalf("turn %d stop receipt = %+v; want outcome %s", i, receipt, turn.stopOutcome)
			}
			var stoppingSeq int64
			for _, fact := range facts {
				if fact.Kind == journal.FactRunStopping {
					stoppingSeq = fact.Seq
					break
				}
			}
			if factSeq == nil || *factSeq != stoppingSeq {
				t.Fatalf("turn %d stop op fact_seq = %v; want stopping fact seq %d", i, factSeq, stoppingSeq)
			}
		}
	}
}

// freshBackfillTestDB creates a throwaway database on the configured admin
// server and drops it after the test, so the destructive v9 fixture and schema
// reset can never race other PG-gated tests sharing the base DSN.
func freshBackfillTestDB(t *testing.T, baseDSN string) *Pool {
	t.Helper()
	u, err := url.Parse(baseDSN)
	if err != nil || u.Scheme == "" || u.Host == "" {
		t.Skipf("SKIP (PostgreSQL journal backfill): test DSN must be a URL to create an isolated test database")
	}
	ctx := context.Background()
	adminCfg, err := pgx.ParseConfig(baseDSN)
	if err != nil {
		t.Fatalf("parse admin DSN: %v", err)
	}
	admin, err := pgx.ConnectConfig(ctx, adminCfg)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	name := "ej2_bf_" + strings.ReplaceAll(ej1UUID(t), "-", "")
	if _, err := admin.Exec(ctx, `CREATE DATABASE "`+name+`"`); err != nil {
		_ = admin.Close(ctx)
		t.Fatalf("create isolated backfill database: %v", err)
	}
	childURL := *u
	childURL.Path = "/" + name
	p, err := NewPool(childURL.String())
	if err != nil {
		_ = admin.Close(ctx)
		t.Fatalf("NewPool(isolated): %v", err)
	}
	if err := p.Connect(ctx); err != nil {
		_ = admin.Close(ctx)
		t.Fatalf("Connect(isolated): %v", err)
	}
	t.Cleanup(func() {
		p.Close()
		dropCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = admin.Exec(dropCtx, `DROP DATABASE IF EXISTS "`+name+`" WITH (FORCE)`)
		_ = admin.Close(dropCtx)
	})
	return p
}

// seedMixedJournalTurn creates one real journal-backed, mirrored, completed
// turn after the v10 upgrade (random stream id). It shares the database with
// the legacy fixture to prove backfill skips journal-owned turns idempotently.
func seedMixedJournalTurn(t *testing.T, p *Pool, clock *ej1Clock) (runID, streamID string) {
	t.Helper()
	ctx := context.Background()
	scope := "ej2-mixed-" + ej1UUID(t)
	sessionID := ej1UUID(t)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.sessions
		(session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at)
		VALUES ($1::uuid, $2, $3, 'Session mixed', 'server', 0, now())`,
		sessionID, "mixed-session-op-"+sessionID, scope); err != nil {
		t.Fatalf("seed mixed session: %v", err)
	}
	js := NewJournal(p,
		WithJournalClock(clock.Now),
		WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }),
		WithLegacyMirror(),
		WithProjector(realAuditProjector(p)),
	)
	fence, err := js.AcquireOwner(ctx, scope)
	if err != nil {
		t.Fatalf("mixed AcquireOwner: %v", err)
	}
	at := clock.Now()
	spec := journal.StartSpec{
		Fence: fence, Scope: scope, SessionID: sessionID,
		TurnID: ej1UUID(t), RunID: ej1UUID(t), MessageID: ej1UUID(t),
		RequestOperationID: "mixed-req-" + sessionID, InputOperationID: "mixed-in-" + sessionID,
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 4}},
			{Kind: journal.FactRunStarted, At: at},
		},
	}
	res, err := js.Start(ctx, spec)
	if err != nil {
		t.Fatalf("mixed journal Start: %v", err)
	}
	ref := journal.StreamRef{Kind: journal.KindRun, ID: res.Stream.ID}
	if _, err := js.Record(ctx, fence, ref, "", journal.FactDraft{
		Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": spec.MessageID},
	}); err != nil {
		t.Fatalf("mixed journal Record: %v", err)
	}
	if _, err := js.Finish(ctx, fence, ref, journal.Outcome{
		Terminal: journal.TerminalCompleted, Reason: "completed", Summary: "mixed journal turn", OpKey: "finish-mixed",
	}); err != nil {
		t.Fatalf("mixed journal Finish: %v", err)
	}
	if err := js.Close(); err != nil {
		t.Fatalf("mixed journal close: %v", err)
	}
	return spec.RunID, res.Stream.ID
}

// TestJournalPGMigrationBackfillConflict proves a conflicting journal stream
// that claims one of a legacy turn's run identity unique keys (scope+request
// operation) but belongs to another run_id is reported as ErrConflict instead
// of being silently skipped. The whole batch rolls back (no partial backfill).
func TestJournalPGMigrationBackfillConflict(t *testing.T) {
	ctx := context.Background()
	p := freshBackfillTestDB(t, testDSN(t))
	clock := &ej1Clock{now: time.Now().UTC().Truncate(time.Second)}
	migrateUpTo(t, p, 9)
	ensureJournalPartition(t, p, clock.Now())
	base := clock.Now().Add(-time.Hour)
	fx := seedLegacyBackfillFixture(t, p, base)
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	// One extra legacy turn whose (scope, request_operation_id) unique key is
	// already claimed by a journal stream of a different run_id.
	sessionID := ej1UUID(t)
	turnID := ej1UUID(t)
	legacyRunID := ej1UUID(t)
	legacyRequest := "conflict-request-" + turnID
	conflictAt := base.Add(time.Hour)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.sessions
		(session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at)
		VALUES ($1::uuid, $2, $3, 'Session conflict', 'server', 0, now())`,
		sessionID, "conflict-session-op-"+sessionID, fx.scope); err != nil {
		t.Fatalf("seed conflict session: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.turns
		(turn_id, run_id, session_id, scope, input_operation_id, request_operation_id, state, message_id, last_seq, summary, created_at, started_at, ended_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'streaming', $7::uuid, 2, '', $8, $8, NULL)`,
		turnID, legacyRunID, sessionID, fx.scope, "conflict-input-"+turnID, legacyRequest,
		ej1UUID(t), conflictAt); err != nil {
		t.Fatalf("seed conflict turn: %v", err)
	}
	for seq, eventType := range []string{"turn.started", "message.started"} {
		if _, err := p.pool.Exec(ctx, `INSERT INTO agent.run_events (run_id, scope, seq, event_id, type, at, payload)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, '{}'::jsonb)`,
			legacyRunID, fx.scope, seq+1, legacyRunID+":"+fmt.Sprint(seq+1), eventType,
			conflictAt.Add(time.Duration(seq)*time.Millisecond)); err != nil {
			t.Fatalf("seed conflict event %d: %v", seq, err)
		}
	}
	// A journal-owned stream of a DIFFERENT run claims the same scope+request key.
	otherStream := ej1UUID(t)
	otherTrace := ej1UUID(t)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.journal_traces (trace_id, next_ordinal, created_at)
		VALUES ($1::uuid, 1, now())`, otherTrace); err != nil {
		t.Fatalf("seed conflict trace: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.journal_streams
		(stream_id, kind, scope, session_id, turn_id, run_id, message_id, external_key,
		 request_operation_id, input_operation_id, trace_id, state, last_seq, terminal_seq,
		 owner_epoch, summary, created_at, started_at, ended_at, request_sha256)
		VALUES ($1::uuid, 'run', $2, $3::uuid, $4::uuid, $5::uuid, $6::uuid, NULL,
		 $7, $8, $9::uuid, 'turn-started', 0, NULL, 0, '', now(), now(), NULL, 'sha-conflict')`,
		otherStream, fx.scope, ej1UUID(t), ej1UUID(t), ej1UUID(t), ej1UUID(t),
		legacyRequest, "other-input-"+otherStream, otherTrace); err != nil {
		t.Fatalf("seed conflicting journal stream: %v", err)
	}
	before := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams`)
	_, err := p.BackfillJournal(ctx, BackfillOptions{BatchSize: 50})
	if !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("backfill with conflicting run identity err = %v; want ErrConflict", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams`); got != before {
		t.Fatalf("failed conflict batch committed streams: %d -> %d (want whole batch rollback)", before, got)
	}
	deterministic := formatUUID(uuidV5(backfillNamespace, "run:"+legacyRunID))
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE stream_id = $1::uuid`, deterministic); got != 0 {
		t.Fatalf("conflicting legacy turn still got a deterministic stream: %d", got)
	}
	_ = fx
}

func readJournalFacts(ctx context.Context, p *Pool, streamID string) ([]journal.Fact, error) {
	rows, err := p.pool.Query(ctx, `SELECT seq, fact_id, kind, at, payload::text, evidence::text
		FROM agent.journal_facts WHERE stream_id = $1::uuid ORDER BY seq ASC`, streamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []journal.Fact
	for rows.Next() {
		var (
			fact              journal.Fact
			kind, payloadText string
			evidenceText      string
		)
		if err := rows.Scan(&fact.Seq, &fact.FactID, &kind, &fact.At, &payloadText, &evidenceText); err != nil {
			return nil, err
		}
		fact.Kind = journal.FactKind(kind)
		fact.Payload = json.RawMessage(payloadText)
		if evidenceText != "" {
			if err := json.Unmarshal([]byte(evidenceText), &fact.Evidence); err != nil {
				return nil, err
			}
		}
		out = append(out, fact)
	}
	return out, rows.Err()
}

func legacyTurnsByState(t *testing.T, p *Pool, scope string) map[string]string {
	t.Helper()
	rows, err := p.pool.Query(context.Background(), `SELECT run_id::text, state FROM agent.turns WHERE scope = $1`, scope)
	if err != nil {
		t.Fatalf("legacy turns by state: %v", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, state string
		if err := rows.Scan(&id, &state); err != nil {
			t.Fatal(err)
		}
		out[id] = state
	}
	return out
}

func verifyBackfillRecovery(t *testing.T, p *Pool, js *JournalStore, fx legacyFixture, before map[string]string) {
	t.Helper()
	ctx := context.Background()
	for _, turn := range fx.turns {
		streamID := formatUUID(uuidV5(backfillNamespace, "run:"+turn.runID))
		var (
			state       string
			terminalSeq int64
			ownerEpoch  int64
		)
		if err := p.pool.QueryRow(ctx, `SELECT state, COALESCE(terminal_seq, 0), owner_epoch
			FROM agent.journal_streams WHERE stream_id = $1::uuid`, streamID).Scan(&state, &terminalSeq, &ownerEpoch); err != nil {
			t.Fatalf("read recovered stream %s: %v", turn.runID, err)
		}
		if ownerEpoch != 0 {
			t.Fatalf("recovered legacy stream owner_epoch = %d; want retained 0", ownerEpoch)
		}
		facts, err := readJournalFacts(ctx, p, streamID)
		if err != nil {
			t.Fatal(err)
		}
		lastFact := facts[len(facts)-1]
		if isTerminalStateForBackfill(turn.state) {
			if state != turn.state || terminalSeq != fx.terminalSeq[turn.runID] {
				t.Fatalf("terminal backfilled stream %s rewritten by recovery: state=%s terminal_seq=%d", turn.runID, state, terminalSeq)
			}
			if lastFact.Kind == journal.FactRunUnknown && turn.state != "unknown" {
				t.Fatalf("recovery appended run.unknown to terminal stream %s", turn.runID)
			}
		} else {
			if state != "unknown" || terminalSeq != lastFact.Seq || lastFact.Kind != journal.FactRunUnknown {
				t.Fatalf("non-terminal legacy stream %s after recovery = state %s terminal_seq %d last %s; want unknown terminal",
					turn.runID, state, terminalSeq, lastFact.Kind)
			}
			if len(facts) != len(turn.eventTypes)+1 || lastFact.Seq != int64(len(turn.eventTypes)+1) {
				t.Fatalf("recovery facts for %s = %d; want original %d + one run.unknown", turn.runID, len(facts), len(turn.eventTypes))
			}
			var payload map[string]any
			if err := json.Unmarshal(lastFact.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if payload["reason"] != "interrupted" {
				t.Fatalf("recovered unknown reason = %v; want interrupted", payload["reason"])
			}
		}
		// Legacy mirror after recovery: turns.state matches the stream; only
		// non-terminal streams gained a turn.unknown event.
		var legacyState string
		var legacyLast int64
		if err := p.pool.QueryRow(ctx, `SELECT state, last_seq FROM agent.turns WHERE run_id = $1::uuid`, turn.runID).Scan(&legacyState, &legacyLast); err != nil {
			t.Fatal(err)
		}
		if legacyState != state {
			t.Fatalf("mirror turn %s state = %s; want stream state %s", turn.runID, legacyState, state)
		}
		if isTerminalStateForBackfill(turn.state) {
			if legacyState != before[turn.runID] || legacyLast != int64(len(turn.eventTypes)) {
				t.Fatalf("mirror terminal turn %s changed by recovery: %s/%d", turn.runID, legacyState, legacyLast)
			}
		} else {
			if legacyState != "unknown" || legacyLast != int64(len(turn.eventTypes)+1) {
				t.Fatalf("mirror non-terminal turn %s after recovery = %s/%d; want unknown/%d",
					turn.runID, legacyState, legacyLast, len(turn.eventTypes)+1)
			}
			var eventType string
			if err := p.pool.QueryRow(ctx, `SELECT type FROM agent.run_events WHERE run_id = $1::uuid AND seq = $2`,
				turn.runID, legacyLast).Scan(&eventType); err != nil || eventType != "turn.unknown" {
				t.Fatalf("mirror recovered event = %q, %v; want turn.unknown", eventType, err)
			}
		}
	}
}
