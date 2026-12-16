// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// recordedSignal is one draft the fake sink accepted, together with the signal
// id it assigned and its per-trace sequence.
type recordedSignal struct {
	draft SignalDraft
	id    SignalID
	seq   int
}

// fakeSignalSink is the deterministic in-memory sink of the runflow signal
// tests. failEvent makes it refuse the append of that event name (with a
// non-zero failTimes budget), which is how the audit-failure paths are driven.
// failEvents refuses every append of the listed event names without a budget,
// so a test can break both a terminal signal and its retry.
type fakeSignalSink struct {
	mu         sync.Mutex
	records    []recordedSignal
	failEvent  string
	failTimes  int
	failEvents map[string]bool
}

func (f *fakeSignalSink) Emit(_ context.Context, draft SignalDraft) (SignalID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	event, _ := draft.Payload["event"].(string)
	if f.failEvents[event] {
		return "", errors.New("fake signal sink refused the append")
	}
	if f.failEvent != "" && event == f.failEvent && f.failTimes != 0 {
		if f.failTimes > 0 {
			f.failTimes--
		}
		return "", errors.New("fake signal sink refused the append")
	}
	seq := len(f.records) + 1
	id := SignalID(fmt.Sprintf("00000000-0000-4000-8000-%012d", seq))
	f.records = append(f.records, recordedSignal{draft: draft, id: id, seq: seq})
	return id, nil
}

func (f *fakeSignalSink) snapshot() []recordedSignal {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedSignal(nil), f.records...)
}

// signalTestService builds a run service with the fake signal sink injected.
func signalTestService(t *testing.T, model Model, sink SignalSink) *Service {
	t.Helper()
	svc, err := NewService(Config{Store: NewMemoryStore(), Model: model, Signals: sink})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func startSignalTurn(t *testing.T, svc *Service, operationID string) Turn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := svc.StartTurn(ctx, testScope, testSession, "turn-"+operationID, testAdmittedInput(operationID))
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	return result.Turn
}

func waitSignalState(t *testing.T, svc *Service, runID RunID, state State) TurnView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		view, err := svc.GetRun(ctx, testScope, runID)
		cancel()
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State == state {
			return view
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("run %s did not reach state %s in time", runID, state)
	return TurnView{}
}

// signalEvents returns the payload "event" of every accepted draft, in order.
func signalEvents(records []recordedSignal) []string {
	events := make([]string, 0, len(records))
	for _, record := range records {
		event, _ := record.draft.Payload["event"].(string)
		events = append(events, event)
	}
	return events
}

func wantSignalEvents(t *testing.T, records []recordedSignal, want ...string) {
	t.Helper()
	got := signalEvents(records)
	if len(got) != len(want) {
		t.Fatalf("signal events = %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("signal events = %v; want %v", got, want)
		}
	}
}

// assertLinearChain proves the AC1 chain shape on the fake sink: one trace id,
// one assigned sequence starting at 1 with no gap, and each signal's parent link
// pointing at the previously appended signal.
func assertLinearChain(t *testing.T, records []recordedSignal) {
	t.Helper()
	if len(records) < 4 {
		t.Fatalf("signal chain has %d links; want at least 4", len(records))
	}
	traceID := records[0].draft.TraceID
	if traceID == "" || len(traceID) != 36 {
		t.Fatalf("trace id = %q; want a canonical hyphenated UUID", traceID)
	}
	for i, record := range records {
		if record.draft.TraceID != traceID {
			t.Fatalf("signal %d trace id = %q; want the one trace %q", i, record.draft.TraceID, traceID)
		}
		if record.seq != i+1 {
			t.Fatalf("signal %d assigned sequence = %d; want %d", i, record.seq, i+1)
		}
		wantParent := SignalID("")
		if i > 0 {
			wantParent = records[i-1].id
		}
		if record.draft.ParentSignalID != wantParent {
			t.Fatalf("signal %d parent = %q; want %q", i, record.draft.ParentSignalID, wantParent)
		}
		if record.draft.ChannelType != SignalChannelAgent {
			t.Fatalf("signal %d channel = %q; want %q", i, record.draft.ChannelType, SignalChannelAgent)
		}
		if record.draft.Priority != SignalPriorityP1 {
			t.Fatalf("signal %d priority = %q; want %q", i, record.draft.Priority, SignalPriorityP1)
		}
	}
}

// auditPayloadKeys is the closed metadata whitelist the run is allowed to use.
// The production guard lives in internal/signallog; this list keeps the unit
// test independent of that package.
var auditPayloadKeys = map[string]bool{
	"event": true, "status": true, "reason": true, "kind": true,
	"content_length": true, "content_sha256": true, "duration_ms": true,
	"attempt": true, "model": true, "tool": true, "tool_call_id": true,
}

// assertAuditPayloads proves no draft payload carries a body key or the
// admitted/model text itself.
func assertAuditPayloads(t *testing.T, records []recordedSignal) {
	t.Helper()
	for i, record := range records {
		raw, err := json.Marshal(record.draft.Payload)
		if err != nil {
			t.Fatalf("marshal signal %d payload: %v", i, err)
		}
		for key := range record.draft.Payload {
			if !auditPayloadKeys[key] {
				t.Fatalf("signal %d payload key %q is not bounded audit metadata", i, key)
			}
		}
		lower := strings.ToLower(string(raw))
		for _, forbidden := range []string{"assistant reply", "hello", "prompt", "completion"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("signal %d payload carries body-ish text %q: %s", i, forbidden, raw)
			}
		}
	}
}

// TestSignalChainForTextTurn is the linear-chain proof for the M1 text path: one
// trace, one opening signal per boundary, one dispatch/reply pair and one
// completion signal.
func TestSignalChainForTextTurn(t *testing.T) {
	sink := &fakeSignalSink{}
	svc := signalTestService(t, NewFakeModel(), sink)
	turn := startSignalTurn(t, svc, "input-1")
	waitSignalState(t, svc, turn.RunID, StateCompleted)

	records := sink.snapshot()
	wantSignalEvents(t, records,
		SignalEventClientInputAccepted,
		SignalEventTurnStarted,
		SignalEventRouterDispatch,
		SignalEventProviderReply,
		SignalEventTurnCompleted,
	)
	assertLinearChain(t, records)
	assertAuditPayloads(t, records)

	last := records[len(records)-1].draft
	if last.Payload["status"] != SignalStatusCompleted {
		t.Fatalf("terminal signal status = %v; want %q", last.Payload["status"], SignalStatusCompleted)
	}
	if last.Source != SignalSourceAgent || last.Destination != SignalDestinationClient || last.Topic != SignalTopicTurn {
		t.Fatalf("terminal signal envelope = %q -> %q (%q); want agent -> vera-client (turn)",
			last.Source, last.Destination, last.Topic)
	}
	reply := records[3].draft
	if reply.Payload["status"] != SignalStatusReceived {
		t.Fatalf("provider reply status = %v; want %q", reply.Payload["status"], SignalStatusReceived)
	}
	if reply.Payload["attempt"] != 1 {
		t.Fatalf("provider reply attempt = %v; want 1", reply.Payload["attempt"])
	}
}

// TestClientInputAcceptedSignalKinds proves both content branches of the first
// signal: an inline body is recorded as kind=body with its length, while a
// persistent content reference is recorded as kind=reference and carries no
// length (the referenced content is never read or measured by the audit seam).
func TestClientInputAcceptedSignalKinds(t *testing.T) {
	body, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	reference, err := sessioninput.ReferenceContent("content-ref-1")
	if err != nil {
		t.Fatalf("ReferenceContent: %v", err)
	}
	cases := []struct {
		name       string
		content    sessioninput.Content
		wantKind   string
		wantLength int
	}{
		{name: "body", content: body, wantKind: "body", wantLength: len("hello")},
		{name: "reference", content: reference, wantKind: "reference"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSignalSink{}
			chain, err := newSignalChain(sink, time.Now())
			if err != nil {
				t.Fatalf("newSignalChain: %v", err)
			}
			if err := chain.clientInputAccepted(context.Background(), time.Now(), tc.content); err != nil {
				t.Fatalf("clientInputAccepted: %v", err)
			}
			records := sink.snapshot()
			if len(records) != 1 {
				t.Fatalf("signals = %d; want the one opening signal", len(records))
			}
			payload := records[0].draft.Payload
			if payload["event"] != SignalEventClientInputAccepted {
				t.Fatalf("event = %v; want %q", payload["event"], SignalEventClientInputAccepted)
			}
			if payload["kind"] != tc.wantKind {
				t.Fatalf("kind = %v; want %q", payload["kind"], tc.wantKind)
			}
			length, hasLength := payload["content_length"]
			if tc.wantLength > 0 {
				if !hasLength || length != tc.wantLength {
					t.Fatalf("content_length = %v (present=%v); want %d", length, hasLength, tc.wantLength)
				}
				return
			}
			if hasLength {
				t.Fatalf("reference-kind signal carries content_length=%v; want none", length)
			}
			if _, ok := payload["content_sha256"]; ok {
				t.Fatal("reference-kind signal carries content_sha256; want none")
			}
		})
	}
}

// TestSignalChainM2ToolLoopAuditsEveryRound proves the M2 tool loop is covered:
// every model round gets its own dispatch/reply pair and the chain stays linear.
func TestSignalChainM2ToolLoopAuditsEveryRound(t *testing.T) {
	model := &roundModel{results: []roundResult{
		{toolCalls: []ToolCall{{ToolCallID: "call-1", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`)}}},
		{text: "final answer"},
	}}
	sink := &fakeSignalSink{}
	svc := signalTestService(t, model, sink)
	// The tool executor is absent, so the proposal is closed as unavailable and
	// the turn still completes after its second round; the audit chain shape is
	// what this test asserts.
	turn := startSignalTurn(t, svc, "input-1")
	waitSignalState(t, svc, turn.RunID, StateCompleted)

	records := sink.snapshot()
	wantSignalEvents(t, records,
		SignalEventClientInputAccepted,
		SignalEventTurnStarted,
		SignalEventRouterDispatch,
		SignalEventProviderReply,
		SignalEventRouterDispatch,
		SignalEventProviderReply,
		SignalEventTurnCompleted,
	)
	assertLinearChain(t, records)
	assertAuditPayloads(t, records)
	if records[4].draft.Payload["attempt"] != 2 {
		t.Fatalf("second dispatch attempt = %v; want 2", records[4].draft.Payload["attempt"])
	}
}

// TestSignalChainFailureWritesFailedStatus proves AC2: a failed provider round
// writes provider_reply/turn_failed with a failed status and never a completed
// or passed status.
func TestSignalChainFailureWritesFailedStatus(t *testing.T) {
	model := &roundModel{results: []roundResult{{err: NewModelFailure("provider_stream_failed", nil)}}}
	sink := &fakeSignalSink{}
	svc := signalTestService(t, model, sink)
	turn := startSignalTurn(t, svc, "input-1")
	view := waitSignalState(t, svc, turn.RunID, StateFailed)
	if view.Turn.State != StateFailed {
		t.Fatalf("turn state = %s; want failed", view.Turn.State)
	}

	records := sink.snapshot()
	wantSignalEvents(t, records,
		SignalEventClientInputAccepted,
		SignalEventTurnStarted,
		SignalEventRouterDispatch,
		SignalEventProviderReply,
		SignalEventTurnFailed,
	)
	assertLinearChain(t, records)
	assertAuditPayloads(t, records)

	reply := records[3].draft
	if reply.Payload["status"] != SignalStatusFailed || reply.Payload["reason"] != "provider_stream_failed" {
		t.Fatalf("failed reply status/reason = %v/%v; want failed/provider_stream_failed",
			reply.Payload["status"], reply.Payload["reason"])
	}
	last := records[len(records)-1].draft
	if last.Payload["status"] != SignalStatusFailed {
		t.Fatalf("terminal status = %v; want failed", last.Payload["status"])
	}
	for _, record := range records {
		raw, _ := json.Marshal(record.draft.Payload)
		if strings.Contains(strings.ToLower(string(raw)), "passed") {
			t.Fatalf("a failure signal carries a passed-like value: %s", raw)
		}
		if record.draft.Payload["event"] == SignalEventTurnCompleted {
			t.Fatal("a failed turn emitted a turn_completed signal")
		}
	}
}

// TestSignalChainInterruptedTurnWritesInterrupted proves the Stop path names its
// signal as interrupted, never as a failure of the provider.
func TestSignalChainInterruptedTurnWritesInterrupted(t *testing.T) {
	model := &stopModel{started: make(chan struct{})}
	sink := &fakeSignalSink{}
	svc := signalTestService(t, model, sink)
	turn := startSignalTurn(t, svc, "input-1")
	select {
	case <-model.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the model never started")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := svc.Stop(ctx, testScope, turn.RunID, "stop-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	waitSignalState(t, svc, turn.RunID, StateStopped)

	records := sink.snapshot()
	wantSignalEvents(t, records,
		SignalEventClientInputAccepted,
		SignalEventTurnStarted,
		SignalEventRouterDispatch,
		SignalEventProviderReply,
		SignalEventTurnInterrupted,
	)
	assertLinearChain(t, records)
	if records[3].draft.Payload["status"] != SignalStatusInterrupted {
		t.Fatalf("interrupted reply status = %v; want interrupted", records[3].draft.Payload["status"])
	}
	if records[4].draft.Payload["status"] != SignalStatusInterrupted {
		t.Fatalf("interrupted terminal status = %v; want interrupted", records[4].draft.Payload["status"])
	}
}

// TestLegacySignalSinkRouterDispatchFailureFailsTheTurn pins the legacy
// synchronous SignalSink path retained only for M3/group and legacy unit tests
// until their migrations (design §6.1/§6.2). M2/M1 PostgreSQL runs no longer
// use this path: their audit is a journal outbox projection and a projection
// failure leaves a gap without rewriting the turn; the new contract is covered
// by TestJournalPGAdmissionFailClosed / TestJournalPGM2CutoverParity.
func TestLegacySignalSinkRouterDispatchFailureFailsTheTurn(t *testing.T) {
	model := &roundModel{results: []roundResult{{text: "answer"}}}
	sink := &fakeSignalSink{failEvent: SignalEventRouterDispatch, failTimes: 1}
	svc := signalTestService(t, model, sink)
	turn := startSignalTurn(t, svc, "input-1")
	view := waitSignalState(t, svc, turn.RunID, StateFailed)
	if view.Turn.State != StateFailed {
		t.Fatalf("turn state = %s; want failed", view.Turn.State)
	}

	events := readTurnEvents(t, svc, turn.RunID)
	if types := terminalTypes(events); len(types) != 1 || types[0] != EventTurnFailed {
		t.Fatalf("terminal events = %v; want exactly [turn.failed]", types)
	}
	var payload map[string]any
	for _, ev := range events {
		if ev.Type == EventTurnFailed {
			if err := json.Unmarshal(ev.Payload, &payload); err != nil {
				t.Fatalf("decode turn.failed payload: %v", err)
			}
		}
	}
	if payload["reason"] != signalReasonAuditWriteFailed {
		t.Fatalf("turn.failed reason = %v; want %q", payload["reason"], signalReasonAuditWriteFailed)
	}
	if model.calls() != 0 {
		t.Fatalf("model calls = %d; want 0 (an unaudited round must not be dispatched)", model.calls())
	}
}

// TestLegacySignalSinkCompletionWriteFailureFailsTheTurn pins the legacy
// synchronous SignalSink terminal rule (M3/group/legacy path only; M2/M1 uses
// the journal outbox where a projection failure never rewrites a committed
// terminal outcome).
func TestLegacySignalSinkCompletionWriteFailureFailsTheTurn(t *testing.T) {
	model := &roundModel{results: []roundResult{{text: "answer"}}}
	sink := &fakeSignalSink{failEvent: SignalEventTurnCompleted, failTimes: 1}
	svc := signalTestService(t, model, sink)
	turn := startSignalTurn(t, svc, "input-1")
	view := waitSignalState(t, svc, turn.RunID, StateFailed)
	if view.Turn.State != StateFailed {
		t.Fatalf("turn state = %s; want failed", view.Turn.State)
	}

	records := sink.snapshot()
	wantSignalEvents(t, records,
		SignalEventClientInputAccepted,
		SignalEventTurnStarted,
		SignalEventRouterDispatch,
		SignalEventProviderReply,
		SignalEventTurnFailed,
	)
	assertLinearChain(t, records)
	events := readTurnEvents(t, svc, turn.RunID)
	if types := terminalTypes(events); len(types) != 1 || types[0] != EventTurnFailed {
		t.Fatalf("terminal events = %v; want exactly [turn.failed]", types)
	}
}

// TestLegacySignalSinkOpeningWriteFailureFailsTheTurn proves the legacy
// SignalSink opening chain arm:
// when either of the first two signals cannot be written, StartTurn reports an
// explicit signal-unavailable failure, the turn is durably recorded as failed
// with one terminal event, and no model round ever runs. This is the negative
// case of "a success without a chain" (std-2).
func TestLegacySignalSinkOpeningWriteFailureFailsTheTurn(t *testing.T) {
	for _, event := range []string{SignalEventClientInputAccepted, SignalEventTurnStarted} {
		t.Run(event, func(t *testing.T) {
			model := &roundModel{results: []roundResult{{text: "answer"}}}
			sink := &fakeSignalSink{failEvent: event, failTimes: 1}
			svc := signalTestService(t, model, sink)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			result, err := svc.StartTurn(ctx, testScope, testSession, "turn-"+event, testAdmittedInput("input-"+event))
			if !errors.Is(err, ErrSignalUnavailable) {
				t.Fatalf("StartTurn error = %v; want ErrSignalUnavailable", err)
			}
			if result.Turn.RunID != "" || result.Replayed {
				t.Fatalf("StartTurn returned %+v alongside the failure; want no turn", result)
			}

			views, _, err := svc.ListTurns(ctx, testScope, testSession, nil, 10)
			if err != nil {
				t.Fatalf("ListTurns: %v", err)
			}
			if len(views) != 1 {
				t.Fatalf("turns in session = %d; want the one failed turn", len(views))
			}
			turn := views[0].Turn
			if turn.State != StateFailed {
				t.Fatalf("turn state = %s; want failed", turn.State)
			}
			events := readTurnEvents(t, svc, turn.RunID)
			if types := terminalTypes(events); len(types) != 1 || types[0] != EventTurnFailed {
				t.Fatalf("terminal events = %v; want exactly [turn.failed]", types)
			}
			if reason := terminalReason(t, events); reason != signalReasonAuditWriteFailed {
				t.Fatalf("turn.failed reason = %q; want %q", reason, signalReasonAuditWriteFailed)
			}
			if model.calls() != 0 {
				t.Fatalf("model calls = %d; want 0 (an untraced turn must not run)", model.calls())
			}
		})
	}
}

// TestLegacySignalSinkProviderReplyWriteFailureFailsTheTurn proves the legacy
// SignalSink provider_reply arm (M3/group/legacy path only).
func TestLegacySignalSinkProviderReplyWriteFailureFailsTheTurn(t *testing.T) {
	model := &roundModel{results: []roundResult{{text: "answer"}}}
	sink := &fakeSignalSink{failEvent: SignalEventProviderReply, failTimes: 1}
	svc := signalTestService(t, model, sink)
	turn := startSignalTurn(t, svc, "input-1")
	waitSignalState(t, svc, turn.RunID, StateFailed)

	if model.calls() != 1 {
		t.Fatalf("model calls = %d; want 1 (the round was dispatched)", model.calls())
	}
	wantSignalEvents(t, sink.snapshot(),
		SignalEventClientInputAccepted,
		SignalEventTurnStarted,
		SignalEventRouterDispatch,
		SignalEventTurnFailed,
	)
	events := readTurnEvents(t, svc, turn.RunID)
	if types := terminalTypes(events); len(types) != 1 || types[0] != EventTurnFailed {
		t.Fatalf("terminal events = %v; want exactly [turn.failed]", types)
	}
	if reason := terminalReason(t, events); reason != signalReasonAuditWriteFailed {
		t.Fatalf("turn.failed reason = %q; want %q", reason, signalReasonAuditWriteFailed)
	}
}

// TestLegacySignalSinkTerminalWriteFailureRecordsAuditGap proves the legacy
// SignalSink terminal
// fail-closed rule together with its audit-gap arms (std-3/spec-2):
//
//   - a failed turn_completed signal is replaced by one failed terminal fact,
//     never a completion;
//   - when the turn_failed replacement cannot be written either, or when a
//     non-completed terminal signal cannot be written, the already honest
//     terminal fact is kept and the gap is logged explicitly.
func TestLegacySignalSinkTerminalWriteFailureRecordsAuditGap(t *testing.T) {
	t.Run("completed_then_failed_retry", func(t *testing.T) {
		logs := captureLogs(t)
		model := &roundModel{results: []roundResult{{text: "answer"}}}
		sink := &fakeSignalSink{failEvents: map[string]bool{
			SignalEventTurnCompleted: true,
			SignalEventTurnFailed:    true,
		}}
		svc := signalTestService(t, model, sink)
		turn := startSignalTurn(t, svc, "input-1")
		waitSignalState(t, svc, turn.RunID, StateFailed)

		events := readTurnEvents(t, svc, turn.RunID)
		if types := terminalTypes(events); len(types) != 1 || types[0] != EventTurnFailed {
			t.Fatalf("terminal events = %v; want exactly one [turn.failed]", types)
		}
		if hasEvent(events, EventTurnCompleted) {
			t.Fatal("an audited completion was persisted although the turn_completed signal failed")
		}
		if reason := terminalReason(t, events); reason != signalReasonAuditWriteFailed {
			t.Fatalf("turn.failed reason = %q; want %q", reason, signalReasonAuditWriteFailed)
		}
		wantSignalEvents(t, sink.snapshot(),
			SignalEventClientInputAccepted,
			SignalEventTurnStarted,
			SignalEventRouterDispatch,
			SignalEventProviderReply,
		)
		logged := logs.String()
		if !strings.Contains(logged, "cannot append the turn_completed signal") {
			t.Fatalf("audit-gap log does not name the failed completion signal: %q", logged)
		}
		if !strings.Contains(logged, "cannot append the turn_failed signal either; the audit chain has an explicit gap") {
			t.Fatalf("audit-gap log does not record the explicit gap: %q", logged)
		}
	})

	t.Run("completed_only", func(t *testing.T) {
		logs := captureLogs(t)
		model := &roundModel{results: []roundResult{{text: "answer"}}}
		sink := &fakeSignalSink{failEvent: SignalEventTurnCompleted, failTimes: 1}
		svc := signalTestService(t, model, sink)
		turn := startSignalTurn(t, svc, "input-1")
		waitSignalState(t, svc, turn.RunID, StateFailed)

		events := readTurnEvents(t, svc, turn.RunID)
		if types := terminalTypes(events); len(types) != 1 || types[0] != EventTurnFailed {
			t.Fatalf("terminal events = %v; want exactly one [turn.failed]", types)
		}
		if hasEvent(events, EventTurnCompleted) {
			t.Fatal("a completion was persisted although its signal failed")
		}
		// The replacement turn_failed signal is appended; the completion is not
		// silently rewritten as a success.
		wantSignalEvents(t, sink.snapshot(),
			SignalEventClientInputAccepted,
			SignalEventTurnStarted,
			SignalEventRouterDispatch,
			SignalEventProviderReply,
			SignalEventTurnFailed,
		)
		if !strings.Contains(logs.String(), "cannot append the turn_completed signal") {
			t.Fatalf("audit-gap log does not name the failed completion signal: %q", logs.String())
		}
	})

	t.Run("non_completed_terminal_gap", func(t *testing.T) {
		logs := captureLogs(t)
		model := &roundModel{results: []roundResult{{err: NewModelFailure("provider_stream_failed", nil)}}}
		sink := &fakeSignalSink{failEvents: map[string]bool{SignalEventTurnFailed: true}}
		svc := signalTestService(t, model, sink)
		turn := startSignalTurn(t, svc, "input-1")
		view := waitSignalState(t, svc, turn.RunID, StateFailed)
		if view.Turn.State != StateFailed {
			t.Fatalf("turn state = %s; want failed", view.Turn.State)
		}

		events := readTurnEvents(t, svc, turn.RunID)
		if types := terminalTypes(events); len(types) != 1 || types[0] != EventTurnFailed {
			t.Fatalf("terminal events = %v; want exactly one [turn.failed]", types)
		}
		// The honest provider failure is not rewritten into an audit failure.
		if reason := terminalReason(t, events); reason != "provider_stream_failed" {
			t.Fatalf("turn.failed reason = %q; want the original provider_stream_failed", reason)
		}
		for i, record := range sink.snapshot() {
			if record.draft.Payload["event"] == SignalEventTurnFailed {
				t.Fatalf("signal %d with event turn_failed was accepted; it was refused", i)
			}
		}
		if !strings.Contains(logs.String(), "cannot append the turn.failed signal; the audit chain has an explicit gap") {
			t.Fatalf("audit-gap log does not record the explicit gap: %q", logs.String())
		}
	})
}

// TestTerminalSignalVocabulary covers the turn_unknown and default arms of the
// terminal event/status mapping, so an unexpected terminal type can never be
// recorded as a completion.
func TestTerminalSignalVocabulary(t *testing.T) {
	cases := []struct {
		eventType EventType
		event     string
		status    string
	}{
		{EventTurnCompleted, SignalEventTurnCompleted, SignalStatusCompleted},
		{EventTurnStopped, SignalEventTurnInterrupted, SignalStatusInterrupted},
		{EventTurnUnknown, SignalEventTurnUnknown, SignalStatusUnknown},
		{EventTurnFailed, SignalEventTurnFailed, SignalStatusFailed},
		{EventType("turn.unexpected"), SignalEventTurnFailed, SignalStatusFailed},
	}
	for _, tc := range cases {
		event, status := terminalSignal(tc.eventType)
		if event != tc.event || status != tc.status {
			t.Errorf("terminalSignal(%q) = %s/%s; want %s/%s", tc.eventType, event, status, tc.event, tc.status)
		}
	}
}

// captureLogs redirects the standard logger into a buffer for one test. Package
// tests do not run in parallel, so swapping the global logger is safe here.
func captureLogs(t *testing.T) *strings.Builder {
	t.Helper()
	var buf strings.Builder
	previous := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &buf
}

// terminalReason decodes the reason of the one turn.failed event.
func terminalReason(t *testing.T, events []Event) string {
	t.Helper()
	for _, ev := range events {
		if ev.Type != EventTurnFailed {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(ev.Payload, &payload); err != nil {
			t.Fatalf("decode turn.failed payload: %v", err)
		}
		reason, _ := payload["reason"].(string)
		return reason
	}
	return ""
}

// roundResult is one scripted model round.
type roundResult struct {
	text      string
	toolCalls []ToolCall
	err       error
}

// roundModel returns its scripted rounds in order.
type roundModel struct {
	mu      sync.Mutex
	results []roundResult
	used    int
}

func (m *roundModel) Generate(_ context.Context, _ GenerateRequest, emit func(string) error) (GenerateResult, error) {
	m.mu.Lock()
	index := m.used
	m.used++
	m.mu.Unlock()
	if index >= len(m.results) {
		return GenerateResult{Text: "done"}, nil
	}
	result := m.results[index]
	if result.err != nil {
		return GenerateResult{}, result.err
	}
	if result.text != "" {
		if err := emit(result.text); err != nil {
			return GenerateResult{}, err
		}
	}
	return GenerateResult{Text: result.text, ToolCalls: result.toolCalls}, nil
}

func (m *roundModel) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.used
}

// stopModel waits for the accepted Stop before returning.
type stopModel struct {
	started chan struct{}
}

func (m *stopModel) Generate(_ context.Context, req GenerateRequest, _ func(string) error) (GenerateResult, error) {
	close(m.started)
	<-req.Stop
	return GenerateResult{}, ErrStopRequested
}

// readTurnEvents reads one run's persisted events.
func readTurnEvents(t *testing.T, svc *Service, runID RunID) []Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	events, err := svc.cfg.Store.Events(ctx, testScope, runID, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	return events
}
