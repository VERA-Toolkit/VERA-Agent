// SPDX-License-Identifier: Apache-2.0

package runsignals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// pgCompactionModel records the derived segments each model request carried and
// replies deterministically.
type pgCompactionModel struct {
	derived [][]runflow.DerivedSegment
}

func (m *pgCompactionModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.derived = append(m.derived, append([]runflow.DerivedSegment(nil), req.DerivedSegments...))
	if err := emit("pg reply"); err != nil {
		return runflow.GenerateResult{}, err
	}
	return runflow.GenerateResult{Text: "pg reply"}, nil
}

type pgCompactionCompactor struct {
	calls atomic.Int64
	fail  bool
}

func (c *pgCompactionCompactor) Compact(_ context.Context, snapshot runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	c.calls.Add(1)
	if c.fail {
		return nil, runflow.NewModelFailure("provider_error", errors.New("pg provider detail must stay internal"))
	}
	segment, err := runflow.NewDerivedSegment(snapshot, "pg-stub", "v1", "postgres persisted summary", time.Now().UTC(), &runflow.CompactionAccounting{
		Model: "fake-model",
		Usage: &runflow.CallUsage{PromptTokens: 4, CompletionTokens: 6, TotalTokens: 10},
		Cost:  &runflow.CallCost{State: "unknown"},
	})
	if err != nil {
		return nil, err
	}
	return &segment, nil
}

func pgCompactionTestUUID(t *testing.T) string {
	t.Helper()
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		t.Fatalf("NewUUIDv4: %v", err)
	}
	return storeid.FormatUUID(raw)
}

// TestCompactionEventsAndSignalsPersistInPostgres is the PG-gated integration
// test. It skips explicitly when VERA_TEST_PG_DSN is unset. With a real
// migrated PostgreSQL database it proves: context.compacted persists in
// agent.run_events alongside the intact original events; the real
// runsignals → signallog writer accepts and stores context_compacted with
// session_id/turn_id association and no summary body; a fresh Service over the
// same store does not retrigger the session and restores the derived segment
// into the next turn's model request; and a failed attempt persists
// context.compaction_failed + its audit signal with a bounded reason and does
// not retry.
func TestCompactionEventsAndSignalsPersistInPostgres(t *testing.T) {
	dsn := os.Getenv("VERA_TEST_PG_DSN")
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL compaction integration): VERA_TEST_PG_DSN is not set; real PostgreSQL behavior is NOT verified by this run")
	}
	ctx := context.Background()
	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("pgstore.NewPool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Connect(ctx); err != nil {
		t.Fatalf("pgstore.Connect: %v", err)
	}
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("pgstore.Migrate: %v", err)
	}
	queryPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(queryPool.Close)
	if _, err := signallog.EnsurePartitions(ctx, queryPool, time.Now()); err != nil {
		t.Fatalf("signallog.EnsurePartitions: %v", err)
	}
	store := pool.NewStore()
	writer := signallog.NewWriter(queryPool)
	scope := sessioninput.Scope("test-compaction-" + pgCompactionTestUUID(t))
	session := createPGCompactionSession(t, store, scope)
	governance := "pg-gov-v1"

	// --- success path: turn 1 compacts, event + signal + accounting persist ---
	firstCompactor := &pgCompactionCompactor{}
	firstModel := &pgCompactionModel{}
	firstSvc := newPGCompactionService(t, store, scope, firstModel, firstCompactor, governance, New(writer))
	turn1 := startPGCompactionTurn(t, firstSvc, scope, session, "pg-req-1-"+pgCompactionTestUUID(t), "pg-in-1-"+pgCompactionTestUUID(t))
	if view := waitPGCompactionTerminal(t, firstSvc, scope, turn1.RunID); view.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn1 state = %s; want completed", view.Turn.State)
	}
	if got := firstCompactor.calls.Load(); got != 1 {
		t.Fatalf("turn1 compactor calls = %d; want 1", got)
	}
	events1 := readPGCompactionEvents(t, store, ctx, scope, turn1.RunID)
	if countEventType(events1, runflow.EventContextCompacted) != 1 || countEventType(events1, runflow.EventContextCompactionFailed) != 0 {
		t.Fatalf("turn1 persisted compaction events = %v; want one context.compacted and no failure", events1)
	}
	if countEventType(events1, runflow.EventTurnStarted) != 1 || countEventType(events1, runflow.EventMessageCompleted) != 1 ||
		events1[len(events1)-1].Type != runflow.EventTurnCompleted {
		t.Fatal("turn1 original events or terminal ordering are missing from PostgreSQL run_events")
	}
	applied := appliedPGRecord(t, events1)
	if applied.Segment.Text != "postgres persisted summary" || applied.Segment.Kind != "pg-stub" ||
		applied.Segment.BasePrefixHash == "" || applied.Segment.BasePrefixHash != applied.PrefixHash ||
		applied.Segment.Accounting == nil || applied.Segment.Accounting.Cost == nil ||
		applied.Segment.Accounting.Cost.State != "unknown" || applied.Segment.Accounting.Usage == nil ||
		applied.Segment.Accounting.Usage.TotalTokens != 10 {
		t.Fatalf("persisted applied record = %+v; want anchored segment with unknown-preserving accounting", applied)
	}
	appliedSignals := pgSignalsForTurn(t, queryPool, ctx, turn1.TurnID)
	pgAssertSignalAssociation(t, appliedSignals, "context_compacted", session, turn1.TurnID, "postgres persisted summary", "pg provider detail")
	if got := appliedSignals["context_compacted"].count; got != 1 {
		t.Fatalf("context_compacted signal rows = %d; want 1", got)
	}
	if got := appliedSignals["context_compacted"].payload["prompt_tokens"]; got != float64(4) || appliedSignals["context_compacted"].payload["total_tokens"] != float64(10) {
		t.Fatalf("context_compacted token metadata = %v; want reported usage", appliedSignals["context_compacted"].payload)
	}

	// --- restart a new Service over the same PG store ---
	firstSvc.Close()
	secondCompactor := &pgCompactionCompactor{}
	secondModel := &pgCompactionModel{}
	secondSvc := newPGCompactionService(t, store, scope, secondModel, secondCompactor, governance, New(writer))
	turn2 := startPGCompactionTurn(t, secondSvc, scope, session, "pg-req-2-"+pgCompactionTestUUID(t), "pg-in-2-"+pgCompactionTestUUID(t))
	if view := waitPGCompactionTerminal(t, secondSvc, scope, turn2.RunID); view.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn2 state = %s; want completed", view.Turn.State)
	}
	if got := secondCompactor.calls.Load(); got != 0 {
		t.Fatalf("turn2 compactor calls = %d; want 0 (persisted PostgreSQL fact suppresses retrigger)", got)
	}
	events2 := readPGCompactionEvents(t, store, ctx, scope, turn2.RunID)
	if countEventType(events2, runflow.EventContextCompacted)+countEventType(events2, runflow.EventContextCompactionFailed) != 0 {
		t.Fatal("turn2 persisted a second compaction attempt")
	}
	secondSignals := pgSignalsForTurn(t, queryPool, ctx, turn2.TurnID)
	for event := range secondSignals {
		if event == "context_compacted" || event == "context_compaction_failed" {
			t.Fatalf("turn2 wrote a %s signal after the persisted once fact", event)
		}
	}
	if len(secondModel.derived) == 0 || len(secondModel.derived[len(secondModel.derived)-1]) != 1 ||
		secondModel.derived[len(secondModel.derived)-1][0].Text != "postgres persisted summary" ||
		secondModel.derived[len(secondModel.derived)-1][0].ID != applied.Segment.ID {
		t.Fatalf("turn2 model request derived segments = %+v; want the persisted PostgreSQL segment", secondModel.derived)
	}

	// --- failure path on a second session: event + audit signal, no retry ---
	scope2 := sessioninput.Scope("test-compaction-" + pgCompactionTestUUID(t))
	session2 := createPGCompactionSession(t, store, scope2)
	failing := &pgCompactionCompactor{fail: true}
	failSvc := newPGCompactionService(t, store, scope2, &pgCompactionModel{}, failing, governance, New(writer))
	turn3 := startPGCompactionTurn(t, failSvc, scope2, session2, "pg-fail-req-1-"+pgCompactionTestUUID(t), "pg-fail-in-1-"+pgCompactionTestUUID(t))
	if view := waitPGCompactionTerminal(t, failSvc, scope2, turn3.RunID); view.Turn.State != runflow.StateCompleted {
		t.Fatalf("failure turn state = %s; want completed", view.Turn.State)
	}
	events3 := readPGCompactionEvents(t, store, ctx, scope2, turn3.RunID)
	if countEventType(events3, runflow.EventContextCompactionFailed) != 1 || countEventType(events3, runflow.EventContextCompacted) != 0 {
		t.Fatalf("failure turn persisted events = %v; want one context.compaction_failed and no applied segment", events3)
	}
	failedSignals := pgSignalsForTurn(t, queryPool, ctx, turn3.TurnID)
	pgAssertSignalAssociation(t, failedSignals, "context_compaction_failed", session2, turn3.TurnID, "postgres persisted summary", "pg provider detail")
	if failedSignals["context_compaction_failed"].payload["reason"] != "provider_error" {
		t.Fatalf("failure signal reason = %v; want provider_error", failedSignals["context_compaction_failed"].payload["reason"])
	}
	failSvc.Close()
	retryCompactor := &pgCompactionCompactor{}
	retrySvc := newPGCompactionService(t, store, scope2, &pgCompactionModel{}, retryCompactor, governance, New(writer))
	turn4 := startPGCompactionTurn(t, retrySvc, scope2, session2, "pg-fail-req-2-"+pgCompactionTestUUID(t), "pg-fail-in-2-"+pgCompactionTestUUID(t))
	waitPGCompactionTerminal(t, retrySvc, scope2, turn4.RunID)
	if got := retryCompactor.calls.Load(); got != 0 {
		t.Fatalf("retry compactor calls = %d; want 0 after persisted context.compaction_failed", got)
	}
}

type pgSignalRow struct {
	count   int
	payload map[string]any
}

func pgAssertSignalAssociation(t *testing.T, signals map[string]*pgSignalRow, event string, session sessioninput.SessionRef, turnID runflow.TurnID, forbidden ...string) {
	t.Helper()
	row, ok := signals[event]
	if !ok {
		t.Fatalf("signal.signal_log has no %s row for turn %s", event, turnID)
	}
	if row.count != 1 {
		t.Fatalf("%s rows = %d; want 1", event, row.count)
	}
	if row.payload["session_id"] != string(session) || row.payload["turn_id"] != string(turnID) {
		t.Fatalf("%s association = (%v,%v); want session_id=%s turn_id=%s", event, row.payload["session_id"], row.payload["turn_id"], session, turnID)
	}
	if _, hasBody := row.payload["text"]; hasBody {
		t.Fatalf("%s payload carries a text key", event)
	}
	raw, _ := json.Marshal(row.payload)
	for _, fragment := range forbidden {
		if fragment != "" && bytes.Contains(raw, []byte(fragment)) {
			t.Fatalf("%s payload leaked content %q: %s", event, fragment, raw)
		}
	}
}

func pgSignalsForTurn(t *testing.T, queryPool *pgxpool.Pool, ctx context.Context, turnID runflow.TurnID) map[string]*pgSignalRow {
	t.Helper()
	rows, err := queryPool.Query(ctx, `SELECT convert_from(payload, 'UTF8') FROM signal.signal_log
		WHERE (convert_from(payload, 'UTF8')::jsonb)->>'turn_id' = $1 ORDER BY created_at ASC, trace_seq ASC`, string(turnID))
	if err != nil {
		t.Fatalf("query signal.signal_log for turn %s: %v", turnID, err)
	}
	defer rows.Close()
	out := make(map[string]*pgSignalRow)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			t.Fatalf("scan signal payload: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatalf("decode signal payload %s: %v", raw, err)
		}
		event, _ := payload["event"].(string)
		if event == "" {
			continue
		}
		row, ok := out[event]
		if !ok {
			row = &pgSignalRow{payload: payload}
			out[event] = row
		}
		row.count++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate signal rows: %v", err)
	}
	return out
}

func newPGCompactionService(t *testing.T, store runflow.Store, scope sessioninput.Scope, model runflow.Model, compactor runflow.Compactor, governance string, sink runflow.SignalSink) *runflow.Service {
	t.Helper()
	svc, err := runflow.NewService(runflow.Config{
		Store:      store,
		Model:      model,
		Signals:    sink,
		Compaction: &runflow.CompactionConfig{Compactor: compactor, ThresholdBytes: 1, GovernanceVersion: governance},
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func createPGCompactionSession(t *testing.T, store *pgstore.Store, scope sessioninput.Scope) sessioninput.SessionRef {
	t.Helper()
	premise, err := sessioninput.FrozenBasisPremise("compaction-basis")
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	identity := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   scope,
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      sessioninput.OperationID("op-" + pgCompactionTestUUID(t)),
	}
	var session sessioninput.SessionRef
	ctx := context.Background()
	if err := store.Tx(ctx, func(tx sessioninput.Tx) error {
		receipt, err := tx.CreateSession(ctx, identity, sessioninput.ContentBinding{
			Target: sessioninput.NewSessionTarget(), Premise: premise, Content: content,
		}, time.Now().UTC())
		if err != nil {
			return err
		}
		session = receipt.Session
		return nil
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return session
}

func startPGCompactionTurn(t *testing.T, svc *runflow.Service, scope sessioninput.Scope, session sessioninput.SessionRef, requestOp, inputOp string) runflow.Turn {
	t.Helper()
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	input := runflow.AdmittedInput{OperationID: inputOp, Scope: scope, Session: session, Content: content}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started, err := svc.StartTurn(ctx, scope, session, requestOp, input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	return started.Turn
}

func waitPGCompactionTerminal(t *testing.T, svc *runflow.Service, scope sessioninput.Scope, runID runflow.RunID) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		view, err := svc.GetRun(context.Background(), scope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("turn did not become terminal: %+v", view.Turn)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readPGCompactionEvents(t *testing.T, store *pgstore.Store, ctx context.Context, scope sessioninput.Scope, runID runflow.RunID) []runflow.Event {
	t.Helper()
	events, err := store.Events(ctx, scope, runID, 0)
	if err != nil {
		t.Fatalf("store.Events: %v", err)
	}
	return events
}

func countEventType(events []runflow.Event, want runflow.EventType) int {
	n := 0
	for _, ev := range events {
		if ev.Type == want {
			n++
		}
	}
	return n
}

type pgAppliedRecord struct {
	Outcome       string                 `json:"outcome"`
	PrefixHash    string                 `json:"prefix_hash"`
	SnapshotBytes int64                  `json:"snapshot_bytes"`
	Segment       runflow.DerivedSegment `json:"segment"`
}

func appliedPGRecord(t *testing.T, events []runflow.Event) pgAppliedRecord {
	t.Helper()
	for _, ev := range events {
		if ev.Type != runflow.EventContextCompacted {
			continue
		}
		var record pgAppliedRecord
		if err := json.Unmarshal(ev.Payload, &record); err != nil {
			t.Fatalf("decode applied payload: %v", err)
		}
		return record
	}
	t.Fatal("no context.compacted event")
	return pgAppliedRecord{}
}
