// SPDX-License-Identifier: Apache-2.0

package sqlitestore_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const (
	sqliteCompactionScope      = sessioninput.Scope("dev:local")
	sqliteCompactionSession    = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
	sqliteCompactionOther      = sessioninput.SessionRef("22222222-2222-4222-8222-222222222222")
	sqliteCompactionGovernance = "sqlite-gov-v1"
)

type sqliteCompactionModel struct {
	mu       sync.Mutex
	requests []runflow.GenerateRequest
}

func (m *sqliteCompactionModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	copied := append([]runflow.DerivedSegment(nil), req.DerivedSegments...)
	req.DerivedSegments = copied
	m.mu.Lock()
	m.requests = append(m.requests, req)
	m.mu.Unlock()
	if err := emit("reply"); err != nil {
		return runflow.GenerateResult{}, err
	}
	return runflow.GenerateResult{Text: "reply"}, nil
}

func (m *sqliteCompactionModel) requestsCopy() []runflow.GenerateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]runflow.GenerateRequest(nil), m.requests...)
}

type sqliteCompactor struct {
	calls atomic.Int64
	fail  bool
}

func (c *sqliteCompactor) Compact(_ context.Context, snapshot runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	c.calls.Add(1)
	if c.fail {
		return nil, runflow.NewModelFailure("provider_error", errors.New("sqlite test failure detail"))
	}
	segment, err := runflow.NewDerivedSegment(snapshot, "sqlite-stub", "v1", "sqlite persisted summary", time.Now().UTC(), &runflow.CompactionAccounting{
		Model: "fake-model",
		Usage: &runflow.CallUsage{PromptTokens: 1, CompletionTokens: 2, TotalTokens: 3},
		Cost:  &runflow.CallCost{State: "unknown"},
	})
	if err != nil {
		return nil, err
	}
	return &segment, nil
}

func sqliteCompactionService(t *testing.T, store runflow.Store, model runflow.Model, compactor runflow.Compactor) *runflow.Service {
	t.Helper()
	svc, err := runflow.NewService(runflow.Config{
		Store: store,
		Model: model,
		Compaction: &runflow.CompactionConfig{
			Compactor:         compactor,
			ThresholdBytes:    1,
			GovernanceVersion: sqliteCompactionGovernance,
		},
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	return svc
}

func startSQLiteCompactionTurn(t *testing.T, svc *runflow.Service, session sessioninput.SessionRef, requestOp, inputOp string) runflow.Turn {
	t.Helper()
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	input := runflow.AdmittedInput{OperationID: inputOp, Scope: sqliteCompactionScope, Session: session, Content: content}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started, err := svc.StartTurn(ctx, sqliteCompactionScope, session, requestOp, input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	return started.Turn
}

func waitSQLiteCompactionTerminal(t *testing.T, svc *runflow.Service, runID runflow.RunID) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		view, err := svc.GetRun(context.Background(), sqliteCompactionScope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("turn did not become terminal: %+v", view.Turn)
		}
		time.Sleep(time.Millisecond)
	}
}

func countSQLiteEvents(events []runflow.Event, want runflow.EventType) int {
	n := 0
	for _, ev := range events {
		if ev.Type == want {
			n++
		}
	}
	return n
}

// TestSQLiteBackendCompactionEventsAndDerivedContext runs against the real
// SQLite bootstrap Store: a completed turn persists context.compacted alongside
// the intact original events; a fresh Service over the same Store does not
// retrigger the session and the next turn's model request carries the persisted
// derived segment. The SQLite bootstrap path keeps run events in its process-
// local runflow store and has no signal sink by design; signal_log durability
// is covered by the PostgreSQL integration test.
func TestSQLiteBackendCompactionEventsAndDerivedContext(t *testing.T) {
	ctx := context.Background()
	store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	firstModel := &sqliteCompactionModel{}
	firstCompactor := &sqliteCompactor{}
	firstSvc := sqliteCompactionService(t, store, firstModel, firstCompactor)
	turn1 := startSQLiteCompactionTurn(t, firstSvc, sqliteCompactionSession, "sqlite-req-1", "sqlite-in-1")
	view1 := waitSQLiteCompactionTerminal(t, firstSvc, turn1.RunID)
	if view1.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn1 state = %s; want completed", view1.Turn.State)
	}
	if firstCompactor.calls.Load() != 1 {
		t.Fatalf("turn1 compactor calls = %d; want 1", firstCompactor.calls.Load())
	}
	events1, err := store.Events(ctx, sqliteCompactionScope, turn1.RunID, 0)
	if err != nil {
		t.Fatalf("store.Events(turn1): %v", err)
	}
	if countSQLiteEvents(events1, runflow.EventContextCompacted) != 1 || countSQLiteEvents(events1, runflow.EventContextCompactionFailed) != 0 {
		t.Fatalf("turn1 persisted compaction events = %v; want one context.compacted and no failure", events1)
	}
	if countSQLiteEvents(events1, runflow.EventTurnStarted) != 1 || countSQLiteEvents(events1, runflow.EventMessageCompleted) != 1 ||
		events1[len(events1)-1].Type != runflow.EventTurnCompleted {
		t.Fatal("turn1 original events or terminal ordering missing from the SQLite-backed event store")
	}
	var applied struct {
		Outcome       string                 `json:"outcome"`
		PrefixHash    string                 `json:"prefix_hash"`
		SnapshotBytes int64                  `json:"snapshot_bytes"`
		Segment       runflow.DerivedSegment `json:"segment"`
	}
	for _, ev := range events1 {
		if ev.Type != runflow.EventContextCompacted {
			continue
		}
		if err := json.Unmarshal(ev.Payload, &applied); err != nil {
			t.Fatalf("decode persisted context.compacted: %v", err)
		}
	}
	if applied.Outcome != "compacted" || applied.Segment.Text != "sqlite persisted summary" ||
		applied.Segment.Kind != "sqlite-stub" || applied.Segment.Accounting == nil ||
		applied.Segment.Accounting.Usage == nil || applied.Segment.Accounting.Usage.TotalTokens != 3 ||
		applied.Segment.Accounting.Cost == nil || applied.Segment.Accounting.Cost.State != "unknown" {
		t.Fatalf("persisted applied record = %+v; want the derived segment and unknown-preserving accounting", applied)
	}
	if applied.Segment.BasePrefixHash == "" || applied.Segment.BasePrefixHash != applied.PrefixHash {
		t.Fatalf("persisted segment anchor = %q, event prefix = %q; want the anchored prefix hash", applied.Segment.BasePrefixHash, applied.PrefixHash)
	}

	// A fresh Service over the same SQLite-backed Store restores the persisted
	// fact set and the derived segment for the next turn's model request.
	secondModel := &sqliteCompactionModel{}
	secondCompactor := &sqliteCompactor{}
	secondSvc := sqliteCompactionService(t, store, secondModel, secondCompactor)
	t.Cleanup(secondSvc.Close)
	turn2 := startSQLiteCompactionTurn(t, secondSvc, sqliteCompactionSession, "sqlite-req-2", "sqlite-in-2")
	view2 := waitSQLiteCompactionTerminal(t, secondSvc, turn2.RunID)
	if view2.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn2 state = %s; want completed", view2.Turn.State)
	}
	if secondCompactor.calls.Load() != 0 {
		t.Fatalf("turn2 compactor calls = %d; want 0 (persisted context.compacted fact suppresses retrigger)", secondCompactor.calls.Load())
	}
	events2, err := store.Events(ctx, sqliteCompactionScope, turn2.RunID, 0)
	if err != nil {
		t.Fatalf("store.Events(turn2): %v", err)
	}
	if countSQLiteEvents(events2, runflow.EventContextCompacted)+countSQLiteEvents(events2, runflow.EventContextCompactionFailed) != 0 {
		t.Fatal("turn2 persisted a second compaction attempt")
	}
	requests := secondModel.requestsCopy()
	if len(requests) == 0 {
		t.Fatal("turn2 made no model request")
	}
	derived := requests[len(requests)-1].DerivedSegments
	if len(derived) != 1 || derived[0].Text != "sqlite persisted summary" || derived[0].ID != applied.Segment.ID {
		t.Fatalf("turn2 model request derived segments = %+v; want the persisted SQLite-backed segment", derived)
	}
	// The original turn events (including the applied payload) are unchanged.
	reloaded, err := store.Events(ctx, sqliteCompactionScope, turn1.RunID, 0)
	if err != nil || len(reloaded) != len(events1) || countSQLiteEvents(reloaded, runflow.EventContextCompacted) != 1 {
		t.Fatalf("turn1 events changed after turn2: len %d (was %d), err %v", len(reloaded), len(events1), err)
	}
}

// TestSQLiteBackendCompactionFailureEventPersists pins the failure arm against
// the real SQLite bootstrap Store: a failed compaction persists one
// context.compaction_failed event with a bounded reason and no derived segment,
// and a fresh Service over the same Store does not retry it.
func TestSQLiteBackendCompactionFailureEventPersists(t *testing.T) {
	ctx := context.Background()
	store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	failing := &sqliteCompactor{fail: true}
	svc := sqliteCompactionService(t, store, &sqliteCompactionModel{}, failing)
	turn1 := startSQLiteCompactionTurn(t, svc, sqliteCompactionOther, "sqlite-fail-req-1", "sqlite-fail-in-1")
	if view := waitSQLiteCompactionTerminal(t, svc, turn1.RunID); view.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn1 state = %s; want completed", view.Turn.State)
	}
	events, err := store.Events(ctx, sqliteCompactionScope, turn1.RunID, 0)
	if err != nil {
		t.Fatalf("store.Events: %v", err)
	}
	if countSQLiteEvents(events, runflow.EventContextCompactionFailed) != 1 || countSQLiteEvents(events, runflow.EventContextCompacted) != 0 {
		t.Fatalf("persisted failure events = %v; want one context.compaction_failed and no applied segment", events)
	}
	var failure struct {
		Outcome string `json:"outcome"`
		Reason  string `json:"reason"`
	}
	for _, ev := range events {
		if ev.Type == runflow.EventContextCompactionFailed {
			if err := json.Unmarshal(ev.Payload, &failure); err != nil {
				t.Fatalf("decode persisted failure payload: %v", err)
			}
		}
	}
	if failure.Outcome != "failed" || failure.Reason != "provider_error" {
		t.Fatalf("persisted failure = %+v; want failed/provider_error", failure)
	}
	svc.Close()

	retryCompactor := &sqliteCompactor{}
	retrySvc := sqliteCompactionService(t, store, &sqliteCompactionModel{}, retryCompactor)
	t.Cleanup(retrySvc.Close)
	turn2 := startSQLiteCompactionTurn(t, retrySvc, sqliteCompactionOther, "sqlite-fail-req-2", "sqlite-fail-in-2")
	waitSQLiteCompactionTerminal(t, retrySvc, turn2.RunID)
	if retryCompactor.calls.Load() != 0 {
		t.Fatalf("retry compactor calls = %d; want 0 after persisted failure", retryCompactor.calls.Load())
	}
}
