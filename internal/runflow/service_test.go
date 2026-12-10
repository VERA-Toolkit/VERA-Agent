// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

var (
	testScope   = sessioninput.Scope("dev:local")
	testSession = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
)

// testAdmittedInput builds the already-admitted input value a turn reuses. The
// content is the original admitted text, never a re-admission.
func testAdmittedInput(op string) AdmittedInput {
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		panic(err)
	}
	return AdmittedInput{
		OperationID: op,
		Scope:       testScope,
		Session:     testSession,
		Content:     content,
	}
}

type harness struct {
	svc        *Service
	store      Store
	modelCalls *atomic.Int64
	toolCalls  *atomic.Int64
}

func newHarness(t *testing.T, model Model, replayLimit int) *harness {
	t.Helper()
	return newHarnessWithStore(t, NewMemoryStore(), model, replayLimit)
}

// newHarnessWithStore is newHarness with an injectable Store seam: a test can
// wrap MemoryStore to pause the service between a commit and its publish.
func newHarnessWithStore(t *testing.T, store Store, model Model, replayLimit int) *harness {
	t.Helper()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	svc, err := NewService(Config{
		Store:       store,
		Model:       model,
		Counters:    Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ReplayLimit: replayLimit,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return &harness{svc: svc, store: store, modelCalls: modelCalls, toolCalls: toolCalls}
}

func (h *harness) start(t *testing.T, session sessioninput.SessionRef, requestOp, inputOp string) Turn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := h.svc.StartTurn(ctx, testScope, session, requestOp, testAdmittedInput(inputOp))
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	return result.Turn
}

func (h *harness) run(t *testing.T, runID RunID) TurnView {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	view, err := h.svc.GetRun(ctx, testScope, runID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	return view
}

func (h *harness) waitTerminal(t *testing.T, runID RunID) TurnView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		view := h.run(t, runID)
		if view.Turn.State.Terminal() {
			return view
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("run %s did not reach a terminal state in time: %+v", runID, h.run(t, runID))
	return TurnView{}
}

func (h *harness) waitState(t *testing.T, runID RunID, state State) TurnView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		view := h.run(t, runID)
		if view.Turn.State == state {
			return view
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("run %s did not reach state %s in time: %+v", runID, state, h.run(t, runID))
	return TurnView{}
}

func (h *harness) events(t *testing.T, runID RunID) []Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	events, err := h.store.Events(ctx, testScope, runID, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	return events
}

func terminalTypes(events []Event) []EventType {
	out := make([]EventType, 0, 1)
	for _, ev := range events {
		if ev.Type.Terminal() {
			out = append(out, ev.Type)
		}
	}
	return out
}

func hasEvent(events []Event, want EventType) bool {
	for _, ev := range events {
		if ev.Type == want {
			return true
		}
	}
	return false
}

func countEvents(events []Event, want EventType) int {
	n := 0
	for _, ev := range events {
		if ev.Type == want {
			n++
		}
	}
	return n
}

func TestStartTurnIsIdempotent(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)

	first := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, first.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d; want 1", got)
	}

	ctx := context.Background()
	// Replaying the same input operation (with a new request operation id) must
	// return the original turn and must not call the model again.
	replayed, err := h.svc.StartTurn(ctx, testScope, testSession, "request-2", testAdmittedInput("input-1"))
	if err != nil {
		t.Fatalf("replay by input: %v", err)
	}
	if !replayed.Replayed || replayed.Turn.RunID != first.RunID {
		t.Fatalf("replay by input = %+v; want replayed original run %s", replayed, first.RunID)
	}
	// Replaying the original request operation id is idempotent too.
	replayedAgain, err := h.svc.StartTurn(ctx, testScope, testSession, "request-1", testAdmittedInput("input-1"))
	if err != nil {
		t.Fatalf("replay by request: %v", err)
	}
	if !replayedAgain.Replayed || replayedAgain.Turn.RunID != first.RunID {
		t.Fatalf("replay by request = %+v; want replayed original run %s", replayedAgain, first.RunID)
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls after replay = %d; want 1", got)
	}
}

func TestStartTurnConflictWhenOperationReused(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	h.start(t, testSession, "request-1", "input-1")
	h.waitTerminal(t, h.start(t, testSession, "request-2", "input-2").RunID)

	_, err := h.svc.StartTurn(context.Background(), testScope, testSession, "request-1", testAdmittedInput("input-3"))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("StartTurn(reused request) = %v; want ErrConflict", err)
	}
}

func TestThreeTurnsAssociationAndHistory(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	runs := []Turn{
		h.start(t, testSession, "request-1", "input-1"),
		h.start(t, testSession, "request-2", "input-2"),
		h.start(t, testSession, "request-3", "input-3"),
	}
	for _, turn := range runs {
		h.waitTerminal(t, turn.RunID)
	}

	ctx := context.Background()
	page, hasMore, err := h.svc.ListTurns(ctx, testScope, testSession, nil, 2)
	if err != nil {
		t.Fatalf("ListTurns first page: %v", err)
	}
	if !hasMore || len(page) != 2 {
		t.Fatalf("first page len=%d hasMore=%v; want 2,true", len(page), hasMore)
	}
	next := Cursor{CreatedAt: page[len(page)-1].Turn.CreatedAt, TurnID: page[len(page)-1].Turn.TurnID}
	page2, hasMore2, err := h.svc.ListTurns(ctx, testScope, testSession, &next, 2)
	if err != nil {
		t.Fatalf("ListTurns second page: %v", err)
	}
	if hasMore2 || len(page2) != 1 {
		t.Fatalf("second page len=%d hasMore=%v; want 1,false", len(page2), hasMore2)
	}

	all := append(page, page2...)
	for i, view := range all {
		want := runs[i]
		if view.Turn.RunID != want.RunID || view.Turn.TurnID != want.TurnID {
			t.Fatalf("page[%d] run/turn = %s/%s; want %s/%s", i, view.Turn.RunID, view.Turn.TurnID, want.RunID, want.TurnID)
		}
		if view.Turn.InputOperationID != want.InputOperationID {
			t.Fatalf("page[%d] input operation = %s; want %s", i, view.Turn.InputOperationID, want.InputOperationID)
		}
		if len(view.Messages) != 1 {
			t.Fatalf("page[%d] messages = %d; want 1", i, len(view.Messages))
		}
		msg := view.Messages[0]
		if msg.State != MessageStateCompleted || msg.Text != "assistant reply for input-"+strings.TrimPrefix(want.InputOperationID, "input-") {
			t.Fatalf("page[%d] message = %+v", i, msg)
		}
		if msg.Digest != DigestText(msg.Text) || msg.Length != len(msg.Text) {
			t.Fatalf("page[%d] message digest/length mismatch", i)
		}
		if msg.RunID != want.RunID {
			t.Fatalf("page[%d] message run = %s; want %s", i, msg.RunID, want.RunID)
		}
	}
}

func TestEventSequenceAndSingleTerminal(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}

	events := h.events(t, turn.RunID)
	if len(events) == 0 {
		t.Fatal("no events persisted")
	}
	for i, ev := range events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("event[%d] seq = %d; want %d", i, ev.Seq, i+1)
		}
		if ev.EventID != NewEventID(turn.RunID, ev.Seq) {
			t.Fatalf("event[%d] id = %s; want %s", i, ev.EventID, NewEventID(turn.RunID, ev.Seq))
		}
		if ev.RunID != turn.RunID || ev.TurnID != turn.TurnID {
			t.Fatalf("event[%d] run/turn = %s/%s", i, ev.RunID, ev.TurnID)
		}
	}
	if events[0].Type != EventTurnStarted {
		t.Fatalf("first event = %s; want %s", events[0].Type, EventTurnStarted)
	}
	terminals := terminalTypes(events)
	if len(terminals) != 1 || terminals[0] != EventTurnCompleted {
		t.Fatalf("terminal events = %v; want exactly [%s]", terminals, EventTurnCompleted)
	}
	if last := events[len(events)-1]; !last.Type.Terminal() {
		t.Fatalf("last event = %s; want terminal", last.Type)
	}
	for _, want := range []EventType{EventMessageStarted, EventMessageDelta, EventMessageCompleted} {
		if !hasEvent(events, want) {
			t.Fatalf("missing event type %s in %v", want, events)
		}
	}
}

func TestStopDuringStreaming(t *testing.T) {
	model := &FakeModel{ChunkDelay: 20 * time.Millisecond}
	h := newHarness(t, model, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitState(t, turn.RunID, StateStreaming)

	receipt, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != StopRequested {
		t.Fatalf("stop outcome = %s; want %s", receipt.Outcome, StopRequested)
	}

	// A replay of the same stop operation is idempotent and must not append a
	// second turn.stopping event.
	again, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop replay: %v", err)
	}
	if again.Outcome != StopRequested {
		t.Fatalf("stop replay outcome = %s; want %s", again.Outcome, StopRequested)
	}

	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateStopped {
		t.Fatalf("state = %s; want stopped", view.Turn.State)
	}
	events := h.events(t, turn.RunID)
	if countEvents(events, EventTurnStopping) != 1 {
		t.Fatalf("turn.stopping count = %d; want 1", countEvents(events, EventTurnStopping))
	}
	terminals := terminalTypes(events)
	if len(terminals) != 1 || terminals[0] != EventTurnStopped {
		t.Fatalf("terminal events = %v; want [%s]", terminals, EventTurnStopped)
	}
	if hasEvent(events, EventTurnCompleted) {
		t.Fatal("stopped run synthesized turn.completed")
	}
	if len(view.Messages) != 1 || !view.Messages[0].Completed() {
		t.Fatalf("stopped run messages = %+v; want one completed message", view.Messages)
	}
	if view.Messages[0].Text == "" {
		t.Fatal("stopped run lost its partial message text")
	}

	// A new stop operation on an already stopped run reports stopped without
	// rewriting history.
	late, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-2")
	if err != nil {
		t.Fatalf("late Stop: %v", err)
	}
	if late.Outcome != StopStopped {
		t.Fatalf("late stop outcome = %s; want %s", late.Outcome, StopStopped)
	}
	if got := countEvents(h.events(t, turn.RunID), EventTurnStopped); got != 1 {
		t.Fatalf("turn.stopped count = %d; want 1", got)
	}
}

func TestStopAfterCompletedIsAlreadyFinished(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	before := h.events(t, turn.RunID)

	receipt, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != StopAlreadyFinished {
		t.Fatalf("stop outcome = %s; want %s", receipt.Outcome, StopAlreadyFinished)
	}
	after := h.events(t, turn.RunID)
	if len(after) != len(before) {
		t.Fatalf("stop after completion appended events: %d -> %d", len(before), len(after))
	}
	if got := h.run(t, turn.RunID); got.Turn.State != StateCompleted {
		t.Fatalf("state rewritten to %s; want completed", got.Turn.State)
	}
}

func TestStopUnknownRun(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	now := time.Now().UTC()
	turn := Turn{
		TurnID:             "turn-unknown",
		RunID:              "run-unknown",
		SessionID:          testSession,
		Scope:              testScope,
		InputOperationID:   "input-unknown",
		RequestOperationID: "request-unknown",
		MessageID:          "message-unknown",
		State:              StateTurnStarted,
		CreatedAt:          now,
		StartedAt:          now,
	}
	if _, _, _, err := h.store.CreateTurn(context.Background(), turn, EventDraft{Type: EventTurnStarted, At: now}); err != nil {
		t.Fatalf("CreateTurn: %v", err)
	}
	if _, err := h.store.AppendEvent(context.Background(), testScope, turn.RunID,
		EventDraft{Type: EventTurnUnknown, At: now, Payload: map[string]string{"outcome": "unknown"}},
		&Transition{State: StateUnknown, EndedAt: now}); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}

	receipt, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != StopUnknown {
		t.Fatalf("stop outcome = %s; want %s", receipt.Outcome, StopUnknown)
	}
}

func TestFailedRun(t *testing.T) {
	h := newHarness(t, &FakeModel{FailAfterChunks: 1}, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed", view.Turn.State)
	}
	events := h.events(t, turn.RunID)
	terminals := terminalTypes(events)
	if len(terminals) != 1 || terminals[0] != EventTurnFailed {
		t.Fatalf("terminal events = %v; want [%s]", terminals, EventTurnFailed)
	}
	last := events[len(events)-1]
	if !strings.Contains(string(last.Payload), "model_failure") {
		t.Fatalf("turn.failed payload = %s; want a readable reason", last.Payload)
	}
	if len(view.Messages) != 1 || !view.Messages[0].Completed() || view.Messages[0].Text == "" {
		t.Fatalf("failed run messages = %+v; want one completed partial message", view.Messages)
	}
}

func TestReadsDoNotCallModel(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitTerminal(t, turn.RunID)
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d; want 1", got)
	}

	ctx := context.Background()
	if _, err := h.svc.GetRun(ctx, testScope, turn.RunID); err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if _, _, err := h.svc.ListTurns(ctx, testScope, testSession, nil, 10); err != nil {
		t.Fatalf("ListTurns: %v", err)
	}
	stream, err := h.svc.OpenStream(ctx, testScope, turn.RunID, 0, false)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	stream.Cancel()
	if len(stream.Events) == 0 {
		t.Fatal("static replay returned no events")
	}

	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls after reads = %d; want 1", got)
	}
	if got := h.toolCalls.Load(); got != 0 {
		t.Fatalf("tool calls = %d; want 0", got)
	}
}

func TestStaticReplayOfCompletedRun(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitTerminal(t, turn.RunID)
	persisted := h.events(t, turn.RunID)

	stream, err := h.svc.OpenStream(context.Background(), testScope, turn.RunID, 0, false)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Cancel()
	if stream.C != nil {
		t.Fatal("finished run returned a live continuation channel")
	}
	if len(stream.Events) != len(persisted) {
		t.Fatalf("replay events = %d; want %d", len(stream.Events), len(persisted))
	}
	if stream.Events[len(stream.Events)-1].Type != EventTurnCompleted {
		t.Fatalf("last replay event = %s; want turn.completed", stream.Events[len(stream.Events)-1].Type)
	}
}

func TestResumeUnavailableBeyondReplayWindow(t *testing.T) {
	model := &FakeModel{ChunkDelay: 25 * time.Millisecond}
	h := newHarness(t, model, 2)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitState(t, turn.RunID, StateStreaming)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if int64(len(h.events(t, turn.RunID))) >= 5 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	_, err := h.svc.OpenStream(context.Background(), testScope, turn.RunID, 1, true)
	if !errors.Is(err, ErrResumeUnavailable) {
		t.Fatalf("OpenStream(resume far behind) = %v; want ErrResumeUnavailable", err)
	}
	// A snapshot-style replay from the start is still allowed.
	stream, err := h.svc.OpenStream(context.Background(), testScope, turn.RunID, 0, false)
	if err != nil {
		t.Fatalf("OpenStream(snapshot): %v", err)
	}
	if len(stream.Events) == 0 {
		t.Fatal("snapshot replay returned no events")
	}
	stream.Cancel()
}

func TestHistoryReadableByFreshService(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitTerminal(t, turn.RunID)

	// A new service over the same durable store reads the history without any
	// live replay state.
	fresh, err := NewService(Config{Store: h.store, Model: NewFakeModel()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer fresh.Close()
	views, _, err := fresh.ListTurns(context.Background(), testScope, testSession, nil, 10)
	if err != nil {
		t.Fatalf("ListTurns: %v", err)
	}
	if len(views) != 1 || views[0].Turn.RunID != turn.RunID {
		t.Fatalf("fresh service views = %+v; want the original turn", views)
	}
}

type blockingModel struct {
	started chan struct{}
	release chan struct{}
}

func (m *blockingModel) Generate(ctx context.Context, _ GenerateRequest, _ func(string) error) (GenerateResult, error) {
	close(m.started)
	select {
	case <-ctx.Done():
		return GenerateResult{}, ctx.Err()
	case <-m.release:
		return GenerateResult{}, nil
	}
}

func TestRecoverOpenRunsMarksUnknown(t *testing.T) {
	model := &blockingModel{started: make(chan struct{}), release: make(chan struct{})}
	h := newHarness(t, model, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	select {
	case <-model.started:
	case <-time.After(5 * time.Second):
		t.Fatal("model did not start")
	}

	// A process restart is modelled by a fresh service over the same store.
	fresh, err := NewService(Config{Store: h.store, Model: NewFakeModel()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer fresh.Close()
	recovered, err := fresh.Recover(context.Background(), testScope)
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if recovered != 1 {
		t.Fatalf("recovered = %d; want 1", recovered)
	}
	view, err := fresh.GetRun(context.Background(), testScope, turn.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if view.Turn.State != StateUnknown {
		t.Fatalf("state after recovery = %s; want unknown", view.Turn.State)
	}
	events := h.events(t, turn.RunID)
	if events[len(events)-1].Type != EventTurnUnknown {
		t.Fatalf("last event after recovery = %s; want turn.unknown", events[len(events)-1].Type)
	}
	close(model.release)
}

func TestStartTurnValidation(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	cases := []struct {
		name    string
		scope   sessioninput.Scope
		session sessioninput.SessionRef
		request string
		input   string
	}{
		{"no scope", "", testSession, "request-1", "input-1"},
		{"no session", testScope, "", "request-1", "input-1"},
		{"no request op", testScope, testSession, "", "input-1"},
		{"no input op", testScope, testSession, "request-1", ""},
		{"bad session", testScope, "not-a-uuid", "request-1", "input-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := testAdmittedInput(tc.input)
			input.Scope = tc.scope
			input.Session = tc.session
			_, err := h.svc.StartTurn(context.Background(), tc.scope, tc.session, tc.request, input)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("StartTurn = %v; want ErrInvalid", err)
			}
		})
	}
}

// pausingStore wraps MemoryStore and parks the first message.delta after it is
// committed, before AppendEvent returns. In the "commit then publish" design this
// is exactly the window where a concurrent Stop could publish a later seq first;
// the test uses it to make that interleaving deterministic instead of hoping for
// a scheduler race.
type pausingStore struct {
	*MemoryStore
	deltaCommitted chan struct{}
	releaseDelta   chan struct{}
	once           sync.Once
}

func newPausingStore() *pausingStore {
	return &pausingStore{
		MemoryStore:    NewMemoryStore(),
		deltaCommitted: make(chan struct{}),
		releaseDelta:   make(chan struct{}),
	}
}

func (s *pausingStore) AppendEvent(ctx context.Context, scope sessioninput.Scope, runID RunID, draft EventDraft, transition *Transition) (Event, error) {
	ev, err := s.MemoryStore.AppendEvent(ctx, scope, runID, draft, transition)
	if err == nil && ev.Type == EventMessageDelta {
		s.once.Do(func() {
			close(s.deltaCommitted)
			<-s.releaseDelta
		})
	}
	return ev, err
}

// collectStream drains the window and then the live continuation of a stream.
func collectStream(t *testing.T, stream Stream) []Event {
	t.Helper()
	events := append([]Event(nil), stream.Events...)
	if stream.C == nil {
		stream.Cancel()
		return events
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for ch := stream.C; ch != nil; {
		select {
		case ev, ok := <-ch:
			if !ok {
				ch = nil
				continue
			}
			events = append(events, ev)
		case <-deadline.C:
			stream.Cancel()
			t.Fatal("live stream did not close after the terminal event")
		}
	}
	stream.Cancel()
	return events
}

// assertEventOrder asserts the delivered stream is strictly increasing in seq,
// has exactly one terminal event, and that terminal is last.
func assertEventOrder(t *testing.T, events []Event) {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no events delivered")
	}
	var last int64
	terminals := 0
	for i, ev := range events {
		if ev.Seq <= last {
			t.Fatalf("event[%d] seq = %d after %d; live delivery must be strictly increasing", i, ev.Seq, last)
		}
		last = ev.Seq
		if ev.Type.Terminal() {
			terminals++
		}
	}
	if terminals != 1 {
		t.Fatalf("terminal events = %d; want exactly 1", terminals)
	}
	if !events[len(events)-1].Type.Terminal() {
		t.Fatalf("last delivered event = %s; want the terminal event", events[len(events)-1].Type)
	}
}

// TestPublishOrderIsCommitOrder pins the fix for #256: a Stop committed between a
// delta's commit and its publish must not be delivered before that delta. The
// old code published both after their own commits without a shared lock, so the
// parked delta was fanned out after turn.stopping.
func TestPublishOrderIsCommitOrder(t *testing.T) {
	store := newPausingStore()
	h := newHarnessWithStore(t, store, NewFakeModel(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")

	stream, err := h.svc.OpenStream(context.Background(), testScope, turn.RunID, 0, false)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	select {
	case <-store.deltaCommitted:
	case <-time.After(5 * time.Second):
		t.Fatal("the first message.delta was never committed")
	}

	stopDone := make(chan error, 1)
	go func() {
		_, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
		stopDone <- err
	}()
	// The fixed service blocks the Stop on the per-run publish lock. The broken
	// one commits and publishes turn.stopping while the delta is still parked.
	select {
	case <-stopDone:
	case <-time.After(200 * time.Millisecond):
	}
	close(store.releaseDelta)
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the parked delta was released")
	}

	delivered := collectStream(t, stream)
	assertEventOrder(t, delivered)

	// The live delivery must agree with the durable event log: same seq order and
	// the same types. A regression where the window moves backwards would show up
	// as a mismatch here even if the channel were drained monotonically.
	persisted := h.events(t, turn.RunID)
	if len(delivered) != len(persisted) {
		t.Fatalf("delivered %d live events; durable log has %d", len(delivered), len(persisted))
	}
	var stoppingSeen bool
	for i := range delivered {
		if delivered[i].Seq != persisted[i].Seq || delivered[i].Type != persisted[i].Type {
			t.Fatalf("event[%d] live = %d/%s; durable = %d/%s", i, delivered[i].Seq, delivered[i].Type, persisted[i].Seq, persisted[i].Type)
		}
		switch delivered[i].Type {
		case EventTurnStopping:
			stoppingSeen = true
		case EventTurnStopped:
			if !stoppingSeen {
				t.Fatal("turn.stopped was delivered before turn.stopping")
			}
		}
	}
}

// TestConcurrentStopKeepsStreamMonotonic runs concurrent Stop operations against a
// streaming run and asserts the live SSE delivery stays strictly increasing with
// a single terminal event last. It is the -race companion of
// TestPublishOrderIsCommitOrder.
func TestConcurrentStopKeepsStreamMonotonic(t *testing.T) {
	model := &FakeModel{ChunkDelay: 20 * time.Millisecond}
	h := newHarness(t, model, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitState(t, turn.RunID, StateStreaming)

	stream, err := h.svc.OpenStream(context.Background(), testScope, turn.RunID, 0, false)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Stops racing the delta commits: all but the first append nothing.
			_, _ = h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-concurrent-"+string(rune('a'+i)))
		}(i)
	}
	delivered := collectStream(t, stream)
	wg.Wait()
	assertEventOrder(t, delivered)

	persisted := h.events(t, turn.RunID)
	if len(delivered) != len(persisted) {
		t.Fatalf("delivered %d live events; durable log has %d", len(delivered), len(persisted))
	}
	for i := range persisted {
		if delivered[i].Seq != persisted[i].Seq || delivered[i].Type != persisted[i].Type {
			t.Fatalf("event[%d] live = %d/%s; durable = %d/%s", i, delivered[i].Seq, delivered[i].Type, persisted[i].Seq, persisted[i].Type)
		}
	}
	if got := countEvents(persisted, EventTurnStopping); got != 1 {
		t.Fatalf("turn.stopping count = %d; want exactly 1", got)
	}
}

// failingCreateTurnStore injects a Store failure at the CreateTurn commit point.
type failingCreateTurnStore struct {
	*MemoryStore
	err error
}

func (s *failingCreateTurnStore) CreateTurn(context.Context, Turn, EventDraft) (Turn, Event, bool, error) {
	return Turn{}, Event{}, false, s.err
}

// TestStartTurnCommitFailureIsNotConflict is the service-side regression for
// #253: a technical store failure is passed through unchanged and never becomes a
// domain ErrConflict.
func TestStartTurnCommitFailureIsNotConflict(t *testing.T) {
	commitErr := errors.New("pgstore: commit turn outcome unknown: connection reset")
	h := newHarnessWithStore(t, &failingCreateTurnStore{MemoryStore: NewMemoryStore(), err: commitErr}, NewFakeModel(), 0)
	_, err := h.svc.StartTurn(context.Background(), testScope, testSession, "request-1", testAdmittedInput("input-1"))
	if err == nil {
		t.Fatal("StartTurn = nil error; want the injected commit failure")
	}
	if errors.Is(err, ErrConflict) {
		t.Fatalf("StartTurn commit failure = %v; must not be ErrConflict (HTTP 409)", err)
	}
	if !errors.Is(err, commitErr) {
		t.Fatalf("StartTurn commit failure = %v; want the injected error preserved", err)
	}
}

func TestReadUnknownRun(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	missing := RunID("99999999-9999-4999-8999-999999999999")
	if _, err := h.svc.GetRun(context.Background(), testScope, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRun(unknown) = %v; want ErrNotFound", err)
	}
	if _, err := h.svc.OpenStream(context.Background(), testScope, missing, 0, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("OpenStream(unknown) = %v; want ErrNotFound", err)
	}
	if _, err := h.svc.Stop(context.Background(), testScope, missing, "stop-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stop(unknown) = %v; want ErrNotFound", err)
	}
}

// unknownModel delivers one delta and then reports an unconfirmed outcome.
type unknownModel struct{ emit string }

func (m *unknownModel) Generate(_ context.Context, _ GenerateRequest, emit func(string) error) (GenerateResult, error) {
	if m.emit != "" {
		if err := emit(m.emit); err != nil {
			return GenerateResult{Text: m.emit}, err
		}
	}
	return GenerateResult{Text: m.emit}, NewModelUnknown("stream_lost", nil)
}

func TestUnknownOutcomeIsNeverSuccess(t *testing.T) {
	h := newHarness(t, &unknownModel{emit: "partial"}, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateUnknown {
		t.Fatalf("state = %s; want unknown", view.Turn.State)
	}
	events := h.events(t, turn.RunID)
	terminal := terminalTypes(events)
	if len(terminal) != 1 || terminal[0] != EventTurnUnknown {
		t.Fatalf("terminal events = %v; want [%s]", terminal, EventTurnUnknown)
	}
	if hasEvent(events, EventTurnCompleted) {
		t.Fatal("unknown outcome synthesized turn.completed")
	}
	if payload := string(events[len(events)-1].Payload); !strings.Contains(payload, "stream_lost") {
		t.Fatalf("turn.unknown payload = %s; want a readable reason", payload)
	}
}

// lateCompleteModel emits a delta, blocks until released and then completes
// normally. A Stop accepted while it is blocked must not rewrite the completion.
type lateCompleteModel struct {
	started chan struct{}
	release chan struct{}
}

func (m *lateCompleteModel) Generate(_ context.Context, _ GenerateRequest, emit func(string) error) (GenerateResult, error) {
	if err := emit("late"); err != nil {
		return GenerateResult{Text: "late"}, err
	}
	close(m.started)
	<-m.release
	return GenerateResult{Text: "late"}, nil
}

func TestCompletedWinsStopRace(t *testing.T) {
	model := &lateCompleteModel{started: make(chan struct{}), release: make(chan struct{})}
	h := newHarness(t, model, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	select {
	case <-model.started:
	case <-time.After(5 * time.Second):
		t.Fatal("model did not start")
	}
	receipt, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != StopRequested {
		t.Fatalf("stop outcome = %s; want stop-requested while the run is active", receipt.Outcome)
	}
	close(model.release)

	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed: a completed call is never rewritten as stopped", view.Turn.State)
	}
	events := h.events(t, turn.RunID)
	if hasEvent(events, EventTurnStopped) {
		t.Fatal("completed run synthesized turn.stopped")
	}
	if !hasEvent(events, EventTurnCompleted) {
		t.Fatal("completed run has no turn.completed event")
	}
}

// reasonFailureModel reports a classified failure with a bounded reason.
type reasonFailureModel struct{ reason string }

func (m *reasonFailureModel) Generate(context.Context, GenerateRequest, func(string) error) (GenerateResult, error) {
	return GenerateResult{}, NewModelFailure(m.reason, nil)
}

func TestModelFailureReasonIsCarried(t *testing.T) {
	h := newHarness(t, &reasonFailureModel{reason: "provider_error"}, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed", view.Turn.State)
	}
	events := h.events(t, turn.RunID)
	if payload := string(events[len(events)-1].Payload); !strings.Contains(payload, "provider_error") {
		t.Fatalf("turn.failed payload = %s; want the classified reason", payload)
	}
}

// inputCaptureModel records the request the run hands it.
type inputCaptureModel struct {
	mu  sync.Mutex
	req GenerateRequest
}

func (m *inputCaptureModel) Generate(_ context.Context, req GenerateRequest, _ func(string) error) (GenerateResult, error) {
	m.mu.Lock()
	m.req = req
	m.mu.Unlock()
	return GenerateResult{Text: "ok"}, nil
}

func TestModelReceivesAdmittedInputAndStopSignal(t *testing.T) {
	model := &inputCaptureModel{}
	h := newHarness(t, model, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitTerminal(t, turn.RunID)

	model.mu.Lock()
	req := model.req
	model.mu.Unlock()
	if req.Input.OperationID != "input-1" || req.Input.Content.Text != "hello" {
		t.Fatalf("carried admitted input = %+v; want input-1 with its admitted text", req.Input)
	}
	if req.Input.Scope != testScope || req.Input.Session != testSession {
		t.Fatalf("carried input scope/session = %s/%s; want %s/%s", req.Input.Scope, req.Input.Session, testScope, testSession)
	}
	if req.Stop == nil {
		t.Fatal("model did not receive the accepted-Stop signal")
	}
}

// TestClosedLiveRunHandsOutClosedSubscription pins the shutdown side of the live
// subscriber set: a subscription taken after closeAll must be handed a closed
// channel instead of registering one nobody will ever close. Without this, a
// watcher that opens its stream while the service is shutting down waits
// forever and leaks its goroutine (#354).
func TestClosedLiveRunHandsOutClosedSubscription(t *testing.T) {
	live := newLiveRun(8)
	live.prime(Event{Seq: 1, Type: EventTurnStarted})
	live.closeAll()

	_, _, ch := live.subscribe(0)
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("a subscription taken after closeAll delivered an event")
		}
	default:
		t.Fatal("a subscription taken after closeAll is still open; its consumer would block forever")
	}
}

// TestCloseAllConcurrentSubscribeNeverLeavesAnOpenChannel stresses the
// subscribe/closeAll interleaving that the run lifecycle race hits: every
// channel handed out concurrently with the shutdown must end up closed, so no
// consumer can wait forever.
func TestCloseAllConcurrentSubscribeNeverLeavesAnOpenChannel(t *testing.T) {
	const subscriptions = 32
	live := newLiveRun(8)
	live.prime(Event{Seq: 1, Type: EventTurnStarted})

	channels := make(chan chan Event, subscriptions)
	var wg sync.WaitGroup
	wg.Add(subscriptions)
	for i := 0; i < subscriptions; i++ {
		go func() {
			defer wg.Done()
			_, _, ch := live.subscribe(0)
			channels <- ch
		}()
	}
	live.closeAll()
	wg.Wait()
	close(channels)

	for ch := range channels {
		select {
		case _, ok := <-ch:
			if ok {
				t.Fatal("a subscription survived the concurrent closeAll")
			}
		default:
			t.Fatal("a subscription handed out around closeAll is still open")
		}
	}
}
