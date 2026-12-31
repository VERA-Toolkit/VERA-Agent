// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

func requestOp(i int) string { return fmt.Sprintf("request-%d", i) }
func inputOp(i int) string   { return fmt.Sprintf("input-%d", i) }

// admittedInput builds the already-admitted input value a turn reuses.
func admittedInput(t *testing.T, scope sessioninput.Scope, session sessioninput.SessionRef, op string) runflow.AdmittedInput {
	t.Helper()
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	return runflow.AdmittedInput{OperationID: op, Scope: scope, Session: session, Content: content}
}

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

// waitRunflowDelta waits until the run has persisted its first streamed
// assistant delta. StateStreaming is entered by message.started, before the
// derived-context restore and the first model call, so a Stop issued on that
// state alone can legitimately land before any partial text exists.
func waitRunflowDelta(t *testing.T, store runflow.Store, scope sessioninput.Scope, runID runflow.RunID) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		events, err := store.Events(context.Background(), scope, runID, 0)
		if err != nil {
			t.Fatalf("Events: %v", err)
		}
		for _, ev := range events {
			if ev.Type == runflow.EventMessageDelta {
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("run did not persist a message delta in time")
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
		started, err := svc.StartTurn(ctx, scope, session, requestOp(i), admittedInput(t, scope, session, inputOp(i)))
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
	replayed, err := fresh.StartTurn(ctx, scope, session, "request-after-restart", admittedInput(t, scope, session, inputOp(1)))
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
	started, err := svc.StartTurn(ctx, scope, session, "request-1", admittedInput(t, scope, session, "input-1"))
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	waitRunflowState(t, svc, scope, started.Turn.RunID, runflow.StateStreaming)
	waitRunflowDelta(t, store, scope, started.Turn.RunID)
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

// insertUncommittedWinner opens a transaction and inserts one turn row directly,
// without the store's pre-reads. The row is invisible to other connections until
// the returned transaction commits; that is what forces a concurrent CreateTurn
// past its pre-reads and onto the turn INSERT's unique indexes.
func insertUncommittedWinner(t *testing.T, pool *Pool, session sessioninput.SessionRef, scope sessioninput.Scope, requestOp, inputOp string) (pgx.Tx, runflow.Turn) {
	t.Helper()
	ctx := context.Background()
	tx, err := pool.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin winner transaction: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })

	now := time.Now().UTC().Truncate(time.Microsecond)
	turn := runflow.Turn{
		TurnID:             runflow.TurnID(uuidString(t)),
		RunID:              runflow.RunID(uuidString(t)),
		SessionID:          session,
		Scope:              scope,
		InputOperationID:   inputOp,
		RequestOperationID: requestOp,
		State:              runflow.StateTurnStarted,
		MessageID:          runflow.MessageID(uuidString(t)),
		CreatedAt:          now,
		StartedAt:          now,
	}
	turnUUID, err := parseUUID(string(turn.TurnID))
	if err != nil {
		t.Fatalf("parse turn id: %v", err)
	}
	runUUID, err := parseUUID(string(turn.RunID))
	if err != nil {
		t.Fatalf("parse run id: %v", err)
	}
	sessionUUID, err := parseSessionID(session)
	if err != nil {
		t.Fatalf("parse session id: %v", err)
	}
	messageUUID, err := parseUUID(string(turn.MessageID))
	if err != nil {
		t.Fatalf("parse message id: %v", err)
	}
	if _, err := tx.Exec(ctx, insertTurnSQL,
		pgtype.UUID{Bytes: turnUUID, Valid: true},
		pgtype.UUID{Bytes: runUUID, Valid: true},
		pgtype.UUID{Bytes: sessionUUID, Valid: true},
		string(turn.Scope),
		turn.InputOperationID,
		turn.RequestOperationID,
		string(turn.State),
		pgtype.UUID{Bytes: messageUUID, Valid: true},
		turn.CreatedAt,
		turn.StartedAt,
	); err != nil {
		t.Fatalf("insert uncommitted winner: %v", err)
	}
	return tx, turn
}

// waitForBlockedTurnInsert waits until some connection is blocked on the turn
// INSERT's unique index. Only the uncommitted winner row can block it, so a
// positive reading proves the loser reached the INSERT and is not simply using
// its pre-read path.
func waitForBlockedTurnInsert(t *testing.T, pool *Pool) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var blocked int
		err := pool.pool.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%INSERT INTO agent.turns%'").Scan(&blocked)
		if err != nil {
			t.Fatalf("read pg_stat_activity: %v", err)
		}
		if blocked > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("concurrent CreateTurn never blocked on the agent.turns unique index")
}

func countTurnsForRequest(t *testing.T, pool *Pool, scope sessioninput.Scope, requestOp string) int {
	t.Helper()
	var n int
	if err := pool.pool.QueryRow(context.Background(),
		"SELECT count(*) FROM agent.turns WHERE scope = $1 AND request_operation_id = $2",
		string(scope), requestOp).Scan(&n); err != nil {
		t.Fatalf("count turns for request: %v", err)
	}
	return n
}

type createTurnResult struct {
	turn     runflow.Turn
	replayed bool
	err      error
}

// startCreateTurn runs one CreateTurn in a goroutine so the test can hold the
// winner's transaction open and commit it only once the loser is provably
// blocked on the unique index.
func startCreateTurn(store *Store, turn runflow.Turn) <-chan createTurnResult {
	done := make(chan createTurnResult, 1)
	go func() {
		started := runflow.EventDraft{
			Type:    runflow.EventTurnStarted,
			At:      turn.StartedAt,
			Payload: map[string]string{"turn_id": string(turn.TurnID), "run_id": string(turn.RunID)},
		}
		created, _, replayed, err := store.CreateTurn(context.Background(), turn, started)
		done <- createTurnResult{turn: created, replayed: replayed, err: err}
	}()
	return done
}

// TestRunFlowPostgresConflictRecovery is the PG integration regression for #257:
// after a 23505 on the turn INSERT, the store rolls back to the insert savepoint
// and re-reads the committed winner in the restored transaction. Without the
// savepoint the transaction is aborted, the re-read fails with 25P02 and the
// genuine conflict branch is unreachable. It skips (does not fake a pass) when
// VERA_TEST_PG_DSN is unset.
func TestRunFlowPostgresConflictRecovery(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	pool := connectPool(t, dsn)
	store := pool.NewStore()

	t.Run("reused request with another input is a conflict", func(t *testing.T) {
		scope := runflowScope(t)
		session := createRunflowSession(t, store, scope)
		requestOp := "request-conflict-" + uuidString(t)

		winnerTx, _ := insertUncommittedWinner(t, pool, session, scope, requestOp, "input-winner-"+uuidString(t))
		loser := newTurnForTest(t, session, scope, requestOp, "input-loser-"+uuidString(t))
		done := startCreateTurn(store, loser)
		waitForBlockedTurnInsert(t, pool)
		if err := winnerTx.Commit(context.Background()); err != nil {
			t.Fatalf("commit winner: %v", err)
		}

		result := <-done
		if result.err == nil {
			t.Fatalf("loser CreateTurn succeeded; want ErrConflict")
		}
		if strings.Contains(result.err.Error(), "current transaction is aborted") {
			t.Fatalf("loser read an aborted transaction (25P02): %v", result.err)
		}
		if !errors.Is(result.err, runflow.ErrConflict) {
			t.Fatalf("loser CreateTurn = %v; want runflow.ErrConflict (HTTP 409), not a 503 storage failure", result.err)
		}
		if n := countTurnsForRequest(t, pool, scope, requestOp); n != 1 {
			t.Fatalf("turns for the raced request = %d; want exactly 1", n)
		}
	})

	t.Run("same request and input replays the winner", func(t *testing.T) {
		scope := runflowScope(t)
		session := createRunflowSession(t, store, scope)
		requestOp := "request-replay-" + uuidString(t)
		inputOp := "input-replay-" + uuidString(t)

		winnerTx, winner := insertUncommittedWinner(t, pool, session, scope, requestOp, inputOp)
		loser := newTurnForTest(t, session, scope, requestOp, inputOp)
		done := startCreateTurn(store, loser)
		waitForBlockedTurnInsert(t, pool)
		if err := winnerTx.Commit(context.Background()); err != nil {
			t.Fatalf("commit winner: %v", err)
		}

		result := <-done
		if result.err != nil {
			t.Fatalf("replay CreateTurn = %v; want nil", result.err)
		}
		if !result.replayed {
			t.Fatalf("replayed = false; want true (the same input has exactly one turn)")
		}
		if result.turn.RunID != winner.RunID {
			t.Fatalf("replayed run = %s; want the winner %s", result.turn.RunID, winner.RunID)
		}
		if n := countTurnsForRequest(t, pool, scope, requestOp); n != 1 {
			t.Fatalf("turns for the raced request = %d; want exactly 1", n)
		}
	})
}

func newTurnForTest(t *testing.T, session sessioninput.SessionRef, scope sessioninput.Scope, requestOp, inputOp string) runflow.Turn {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	return runflow.Turn{
		TurnID:             runflow.TurnID(uuidString(t)),
		RunID:              runflow.RunID(uuidString(t)),
		SessionID:          session,
		Scope:              scope,
		InputOperationID:   inputOp,
		RequestOperationID: requestOp,
		State:              runflow.StateTurnStarted,
		MessageID:          runflow.MessageID(uuidString(t)),
		CreatedAt:          now,
		StartedAt:          now,
	}
}
