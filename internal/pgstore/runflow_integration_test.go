// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

func requestOp(i int) string { return fmt.Sprintf("request-%d", i) }
func inputOp(i int) string   { return fmt.Sprintf("input-%d", i) }

func uuidString(t *testing.T) string {
	t.Helper()
	raw, err := newUUIDv4()
	if err != nil {
		t.Fatalf("newUUIDv4: %v", err)
	}
	return formatUUID(raw)
}

// runflowScope returns a unique trusted scope so a shared test database does not
// mix this test's rows with another test's rows.
func runflowScope(t *testing.T) sessioninput.Scope {
	t.Helper()
	raw, err := newUUIDv4()
	if err != nil {
		t.Fatalf("newUUIDv4: %v", err)
	}
	return sessioninput.Scope("test-runflow-" + formatUUID(raw))
}

// createRunflowSession creates one session through the session-input store so
// the turn/run foreign key has a real parent row.
func createRunflowSession(t *testing.T, store *Store, scope sessioninput.Scope) sessioninput.SessionRef {
	t.Helper()
	raw, err := newUUIDv4()
	if err != nil {
		t.Fatalf("newUUIDv4: %v", err)
	}
	premise, err := sessioninput.FrozenBasisPremise("basis-test")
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
		ID:      sessioninput.OperationID("op-" + formatUUID(raw)),
	}
	var session sessioninput.SessionRef
	ctx := context.Background()
	if err := store.Tx(ctx, func(tx sessioninput.Tx) error {
		receipt, err := tx.CreateSession(ctx, identity, sessioninput.ContentBinding{
			Target:  sessioninput.NewSessionTarget(),
			Premise: premise,
			Content: content,
		}, time.Now().UTC())
		if err != nil {
			return err
		}
		session = receipt.Session
		return nil
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	return session
}

func waitRunflowTerminal(t *testing.T, svc *runflow.Service, scope sessioninput.Scope, runID runflow.RunID) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		view, err := svc.GetRun(context.Background(), scope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			return view
		}
		time.Sleep(5 * time.Millisecond)
	}
	view, _ := svc.GetRun(context.Background(), scope, runID)
	t.Fatalf("run did not reach a terminal state in time: %+v", view)
	return runflow.TurnView{}
}

func waitRunflowState(t *testing.T, svc *runflow.Service, scope sessioninput.Scope, runID runflow.RunID, want runflow.State) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		view, err := svc.GetRun(context.Background(), scope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State == want {
			return view
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("run did not reach state %s in time", want)
	return runflow.TurnView{}
}

func newRunflowService(t *testing.T, store runflow.Store, model runflow.Model) *runflow.Service {
	t.Helper()
	svc, err := runflow.NewService(runflow.Config{Store: store, Model: model})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	return svc
}

// TestRunFlowPostgresDurability proves the acceptance-critical property: turn
// and message facts written by one process are readable by a fresh service over
// the same PostgreSQL database, and the event log replays deterministically.
func TestRunFlowPostgresDurability(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	pool := connectPool(t, dsn)
	store := pool.NewStore()
	scope := runflowScope(t)
	session := createRunflowSession(t, store, scope)
	ctx := context.Background()

	svc := newRunflowService(t, store, runflow.NewFakeModel())
	runs := make([]runflow.RunID, 0, 3)
	for i := 1; i <= 3; i++ {
		started, err := svc.StartTurn(ctx, scope, session, requestOp(i), inputOp(i))
		if err != nil {
			t.Fatalf("StartTurn %d: %v", i, err)
		}
		if started.Replayed {
			t.Fatalf("StartTurn %d unexpectedly replayed", i)
		}
		waitRunflowTerminal(t, svc, scope, started.Turn.RunID)
		runs = append(runs, started.Turn.RunID)
	}
	svc.Close()

	// A fresh service models a process restart: history must not depend on any
	// in-memory replay state.
	fresh := newRunflowService(t, store, runflow.NewFakeModel())
	defer fresh.Close()
	views, hasMore, err := fresh.ListTurns(ctx, scope, session, nil, 10)
	if err != nil {
		t.Fatalf("ListTurns after restart: %v", err)
	}
	if hasMore || len(views) != 3 {
		t.Fatalf("history after restart: len=%d hasMore=%v; want 3,false", len(views), hasMore)
	}
	for i, view := range views {
		if view.Turn.RunID != runs[i] || view.Turn.InputOperationID != inputOp(i+1) {
			t.Fatalf("history[%d] = %s/%s; want %s/%s", i, view.Turn.RunID, view.Turn.InputOperationID, runs[i], inputOp(i+1))
		}
		if view.Turn.State != runflow.StateCompleted {
			t.Fatalf("history[%d] state = %s; want completed", i, view.Turn.State)
		}
		if len(view.Messages) != 1 || !view.Messages[0].Completed() {
			t.Fatalf("history[%d] messages = %+v; want one completed message", i, view.Messages)
		}
		if view.Messages[0].Digest != runflow.DigestText(view.Messages[0].Text) {
			t.Fatalf("history[%d] message digest does not match its text", i)
		}
	}

	stream, err := fresh.OpenStream(ctx, scope, runs[0], 0, false)
	if err != nil {
		t.Fatalf("OpenStream after restart: %v", err)
	}
	defer stream.Cancel()
	if stream.C != nil {
		t.Fatal("terminal run returned a live continuation after restart")
	}
	if len(stream.Events) == 0 {
		t.Fatal("no persisted events replayed after restart")
	}
	var terminals int
	for i, ev := range stream.Events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("event[%d] seq = %d; want %d", i, ev.Seq, i+1)
		}
		if ev.TurnID != views[0].Turn.TurnID {
			t.Fatalf("event[%d] turn id = %s; want %s", i, ev.TurnID, views[0].Turn.TurnID)
		}
		if ev.Type.Terminal() {
			terminals++
		}
	}
	if terminals != 1 || stream.Events[len(stream.Events)-1].Type != runflow.EventTurnCompleted {
		t.Fatalf("terminal events = %d; last = %s; want one turn.completed last", terminals, stream.Events[len(stream.Events)-1].Type)
	}

	// The one-turn-per-input invariant also survives the restart.
	replayed, err := fresh.StartTurn(ctx, scope, session, "request-after-restart", inputOp(1))
	if err != nil {
		t.Fatalf("replay turn after restart: %v", err)
	}
	if !replayed.Replayed || replayed.Turn.RunID != runs[0] {
		t.Fatalf("replay after restart = %+v; want original run %s", replayed, runs[0])
	}
}

// TestRunFlowPostgresStopAndRecovery proves Stop facts are durable and that a
// process restart marks an open run unknown instead of leaving it streaming.
func TestRunFlowPostgresStopAndRecovery(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	pool := connectPool(t, dsn)
	store := pool.NewStore()
	scope := runflowScope(t)
	session := createRunflowSession(t, store, scope)
	ctx := context.Background()

	svc := newRunflowService(t, store, &runflow.FakeModel{ChunkDelay: 20 * time.Millisecond})
	started, err := svc.StartTurn(ctx, scope, session, "request-1", "input-1")
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	waitRunflowState(t, svc, scope, started.Turn.RunID, runflow.StateStreaming)
	receipt, err := svc.Stop(ctx, scope, started.Turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != runflow.StopRequested {
		t.Fatalf("stop outcome = %s; want stop-requested", receipt.Outcome)
	}
	stopped := waitRunflowTerminal(t, svc, scope, started.Turn.RunID)
	if stopped.Turn.State != runflow.StateStopped {
		t.Fatalf("state = %s; want stopped", stopped.Turn.State)
	}
	if stopped.Turn.Summary == "" {
		t.Fatalf("stopped turn summary is empty; want produced partial text")
	}
	events, err := store.Events(ctx, scope, started.Turn.RunID, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	var stopping, stoppedEvents, completed int
	for _, ev := range events {
		switch ev.Type {
		case runflow.EventTurnStopping:
			stopping++
		case runflow.EventTurnStopped:
			stoppedEvents++
		case runflow.EventTurnCompleted:
			completed++
		}
	}
	if stopping != 1 || stoppedEvents != 1 || completed != 0 {
		t.Fatalf("stopping/stopped/completed = %d/%d/%d; want 1/1/0", stopping, stoppedEvents, completed)
	}

	// An open run left behind by a crash becomes unknown, with its own terminal
	// event appended in the same commit as the state change.
	now := time.Now().UTC()
	openTurn := runflow.Turn{
		TurnID:             runflow.TurnID(uuidString(t)),
		RunID:              runflow.RunID(uuidString(t)),
		SessionID:          session,
		Scope:              scope,
		InputOperationID:   "input-open",
		RequestOperationID: "request-open",
		MessageID:          runflow.MessageID(uuidString(t)),
		State:              runflow.StateTurnStarted,
		CreatedAt:          now,
		StartedAt:          now,
	}
	if _, _, _, err := store.CreateTurn(ctx, openTurn, runflow.EventDraft{
		Type:    runflow.EventTurnStarted,
		At:      now,
		Payload: map[string]string{"turn_id": string(openTurn.TurnID), "run_id": string(openTurn.RunID)},
	}); err != nil {
		t.Fatalf("CreateTurn(open): %v", err)
	}
	recovered, err := svc.Recover(ctx, scope)
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if recovered != 1 {
		t.Fatalf("recovered = %d; want 1", recovered)
	}
	svc.Close()

	fresh := newRunflowService(t, store, runflow.NewFakeModel())
	defer fresh.Close()
	view, err := fresh.GetRun(ctx, scope, openTurn.RunID)
	if err != nil {
		t.Fatalf("GetRun after recovery: %v", err)
	}
	if view.Turn.State != runflow.StateUnknown {
		t.Fatalf("state after restart = %s; want unknown", view.Turn.State)
	}
	events, err = store.Events(ctx, scope, openTurn.RunID, 0)
	if err != nil {
		t.Fatalf("Events after recovery: %v", err)
	}
	if events[len(events)-1].Type != runflow.EventTurnUnknown {
		t.Fatalf("last event = %s; want turn.unknown", events[len(events)-1].Type)
	}
}
