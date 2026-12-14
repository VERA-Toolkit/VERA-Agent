// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

func storeEvents(t *testing.T, store *runflow.MemoryStore, runID runflow.RunID) []runflow.Event {
	t.Helper()
	events, err := store.Events(context.Background(), testScope, runID, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	return events
}

func eventTypes(events []runflow.Event) []runflow.EventType {
	out := make([]runflow.EventType, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.Type)
	}
	return out
}

func lastPayload(t *testing.T, events []runflow.Event) string {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no events")
	}
	return string(events[len(events)-1].Payload)
}

func decodeCallOfBody(t *testing.T, body []byte) map[string]string {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	var call map[string]string
	if err := json.Unmarshal(doc["call"], &call); err != nil {
		t.Fatalf("decode call: %v", err)
	}
	return call
}

// TestManagedTurnCompletedEndToEnd runs one real Agent turn through the runflow
// service, the managed-call adapter and a fake Router HTTP server, and reads the
// persisted turn, message and event facts back.
func TestManagedTurnCompletedEndToEnd(t *testing.T) {
	svc, store, router := newManagedEnv(t, managedtest.Scenario{Deltas: []string{"Hello", ", world"}})
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")

	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	if len(view.Messages) != 1 {
		t.Fatalf("messages = %d; want 1", len(view.Messages))
	}
	msg := view.Messages[0]
	if !msg.Completed() || msg.Text != "Hello, world" {
		t.Fatalf("message = %+v; want the projected final text", msg)
	}
	if msg.Digest != runflow.DigestText(msg.Text) {
		t.Fatal("message digest does not match its text")
	}

	events := storeEvents(t, store, turn.RunID)
	if len(events) < 5 {
		t.Fatalf("events = %v; want the full projection", eventTypes(events))
	}
	wantPrefix := []runflow.EventType{runflow.EventTurnStarted, runflow.EventMessageStarted}
	for i, want := range wantPrefix {
		if events[i].Type != want {
			t.Fatalf("event[%d] = %s; want %s", i, events[i].Type, want)
		}
	}
	if events[len(events)-1].Type != runflow.EventTurnCompleted {
		t.Fatalf("last event = %s; want turn.completed", events[len(events)-1].Type)
	}
	for _, ev := range events {
		if ev.Type == runflow.EventTurnUnknown || ev.Type == runflow.EventTurnFailed {
			t.Fatalf("completed turn contains %s", ev.Type)
		}
	}

	if admit, dispatch, stop := router.Counts(); admit != 1 || dispatch != 1 || stop != 0 {
		t.Fatalf("router counts = %d/%d/%d; want one admission, one dispatch, no stop", admit, dispatch, stop)
	}
	if !router.SameEnvelope() {
		t.Fatal("dispatch did not re-submit the exact admitted envelope bytes")
	}
}

// TestManagedTurnFailedIsNotWashedIntoSuccess checks that a Router terminal
// failure becomes turn.failed with a readable class and never turn.completed.
func TestManagedTurnFailedIsNotWashedIntoSuccess(t *testing.T) {
	svc, store, router := newManagedEnv(t, managedtest.Scenario{
		Deltas:      []string{"partial"},
		Terminal:    "failed",
		FailureCode: "stream_incomplete",
	})
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateFailed {
		t.Fatalf("state = %s; want failed", view.Turn.State)
	}
	events := storeEvents(t, store, turn.RunID)
	if got := events[len(events)-1].Type; got != runflow.EventTurnFailed {
		t.Fatalf("last event = %s; want turn.failed", got)
	}
	payload := lastPayload(t, events)
	if !strings.Contains(payload, "stream_incomplete") {
		t.Fatalf("turn.failed payload = %s; want a readable reason", payload)
	}
	if admit, dispatch, _ := router.Counts(); admit != 1 || dispatch != 1 {
		t.Fatalf("router counts = %d/%d; want one call", admit, dispatch)
	}
}

// TestManagedTurnLostStreamIsUnknown checks that a dispatch stream that ends
// without a terminal event is reported as turn.unknown, never as success.
func TestManagedTurnLostStreamIsUnknown(t *testing.T) {
	svc, store, _ := newManagedEnv(t, managedtest.Scenario{Deltas: []string{"partial"}, DropAfterDeltas: true})
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateUnknown {
		t.Fatalf("state = %s; want unknown", view.Turn.State)
	}
	events := storeEvents(t, store, turn.RunID)
	if got := events[len(events)-1].Type; got != runflow.EventTurnUnknown {
		t.Fatalf("last event = %s; want turn.unknown", got)
	}
	if payload := lastPayload(t, events); !strings.Contains(payload, "stream_lost") {
		t.Fatalf("turn.unknown payload = %s; want stream_lost", payload)
	}
}

// TestManagedTurnDeadlineIsReportedAsFailure checks the timeout split: the turn
// fails with deadline_exceeded instead of hanging, succeeding or reporting
// unknown.
func TestManagedTurnDeadlineIsReportedAsFailure(t *testing.T) {
	svc, store, _ := newManagedEnvWithTimeout(t, managedtest.Scenario{
		Deltas:     []string{"slow"},
		DeltaDelay: 500 * time.Millisecond,
	}, 80*time.Millisecond)
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateFailed {
		t.Fatalf("state = %s; want failed", view.Turn.State)
	}
	events := storeEvents(t, store, turn.RunID)
	if got := events[len(events)-1].Type; got != runflow.EventTurnFailed {
		t.Fatalf("last event = %s; want turn.failed", got)
	}
	if payload := lastPayload(t, events); !strings.Contains(payload, "deadline_exceeded") {
		t.Fatalf("turn.failed payload = %s; want deadline_exceeded", payload)
	}
}

// waitRouterHold waits for the fake Router to report that its dispatch stream
// has reached the scripted hold point after call.started.
func waitRouterHold(t *testing.T, router *managedtest.Router) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-router.HoldReached():
	case <-timer.C:
		t.Fatal("fake router never reached its dispatch hold point")
	}
}

// TestManagedTurnStopCancelsUpstream checks that an Agent Stop issued while
// the Router dispatch stream is open reaches the Router stop operation and the
// turn ends stopped, not completed. The fake Router holds the stream after
// call.started and signals HoldReached; the Stop is sent only after that
// signal, so the in-flight cancellation path is entered deterministically
// instead of racing a wall-clock in-flight window.
func TestManagedTurnStopCancelsUpstream(t *testing.T) {
	svc, store, router := newManagedEnv(t, managedtest.Scenario{
		Deltas:     []string{"one", "two", "three"},
		HoldStream: true,
	})
	defer router.ReleaseHold()
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	waitRouterHold(t, router)

	receipt, err := svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != runflow.StopRequested {
		t.Fatalf("stop outcome = %s; want stop-requested", receipt.Outcome)
	}

	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateStopped {
		t.Fatalf("state = %s; want stopped", view.Turn.State)
	}
	events := storeEvents(t, store, turn.RunID)
	if got := events[len(events)-1].Type; got != runflow.EventTurnStopped {
		t.Fatalf("last event = %s; want turn.stopped", got)
	}
	var stopping, completed int
	for _, ev := range events {
		switch ev.Type {
		case runflow.EventTurnStopping:
			stopping++
		case runflow.EventTurnCompleted:
			completed++
		}
	}
	if stopping != 1 {
		t.Fatalf("turn.stopping count = %d; want 1", stopping)
	}
	if completed != 0 {
		t.Fatal("stopped turn synthesized turn.completed")
	}

	admit, dispatch, stopCount := router.Counts()
	if admit != 1 || dispatch != 1 || stopCount != 1 {
		t.Fatalf("router counts = %d/%d/%d; want 1/1/1", admit, dispatch, stopCount)
	}
	stopBodies := router.StopBodies()
	call := decodeCallOfBody(t, stopBodies[0])
	dispatchCall := decodeCallOfBody(t, router.DispatchBodies()[0])
	if call["call_id"] != dispatchCall["call_id"] || call["namespace"] != dispatchCall["namespace"] {
		t.Fatalf("stop call = %v; want the dispatched call %v", call, dispatchCall)
	}
}

// TestManagedTurnUnconfirmedStopStaysUnknown covers the other legal branch of
// an in-flight Stop: when the Router does not confirm the stop (result
// unknown), the turn must be recorded as unknown with stop_unconfirmed, never
// washed into stopped or completed. The Stop receipt still reports only that
// the request was accepted, and the held stream ends when the adapter cancels
// it after the unconfirmed stop.
func TestManagedTurnUnconfirmedStopStaysUnknown(t *testing.T) {
	svc, store, router := newManagedEnv(t, managedtest.Scenario{
		Deltas:     []string{"one", "two", "three"},
		HoldStream: true,
		StopResult: "unknown",
	})
	defer router.ReleaseHold()
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	waitRouterHold(t, router)

	receipt, err := svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != runflow.StopRequested {
		t.Fatalf("stop outcome = %s; want stop-requested", receipt.Outcome)
	}

	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateUnknown {
		t.Fatalf("state = %s; want unknown when the Router does not confirm the stop", view.Turn.State)
	}
	events := storeEvents(t, store, turn.RunID)
	if got := events[len(events)-1].Type; got != runflow.EventTurnUnknown {
		t.Fatalf("last event = %s; want turn.unknown", got)
	}
	if payload := lastPayload(t, events); !strings.Contains(payload, "stop_unconfirmed") {
		t.Fatalf("turn.unknown payload = %s; want stop_unconfirmed", payload)
	}
	var completed int
	for _, ev := range events {
		if ev.Type == runflow.EventTurnCompleted {
			completed++
		}
	}
	if completed != 0 {
		t.Fatal("unknown turn synthesized turn.completed")
	}
	admit, dispatch, stopCount := router.Counts()
	if admit != 1 || dispatch != 1 || stopCount != 1 {
		t.Fatalf("router counts = %d/%d/%d; want 1/1/1", admit, dispatch, stopCount)
	}
}

// TestManagedConfigMissingFailsClosed checks the fail-closed configuration gate:
// no Router contact, a failed turn and a readable reason.
func TestManagedConfigMissingFailsClosed(t *testing.T) {
	store := runflow.NewMemoryStore()
	svc, err := runflow.NewService(runflow.Config{
		Store: store,
		Model: NewUnavailable(errors.New("VERA_AGENT_ROUTER_BASE_URL is not set")),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateFailed {
		t.Fatalf("state = %s; want failed", view.Turn.State)
	}
	events := storeEvents(t, store, turn.RunID)
	if got := events[len(events)-1].Type; got != runflow.EventTurnFailed {
		t.Fatalf("last event = %s; want turn.failed", got)
	}
	if payload := lastPayload(t, events); !strings.Contains(payload, "model_unavailable") {
		t.Fatalf("turn.failed payload = %s; want model_unavailable", payload)
	}
}
