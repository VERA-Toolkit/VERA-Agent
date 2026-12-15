// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// replacementModel records the derived segments each model request carried and
// returns a deterministic text reply.
type replacementModel struct {
	mu       sync.Mutex
	requests []runflow.GenerateRequest
}

func (m *replacementModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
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

func (m *replacementModel) Requests() []runflow.GenerateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]runflow.GenerateRequest(nil), m.requests...)
}

// replaceArm is one assembly arm: the same kernel/runner (runflow.Service),
// the same threshold and governance version and the same deterministic model,
// differing only in the Compactor implementation chosen by the assembly layer.
// Two turns run in one session: turn 1 may compact, and turn 2's model request
// shows whether the derived segment actually entered the model-visible surface.
type replaceArm struct {
	events            []runflow.Event
	secondEvents      []runflow.Event
	state             runflow.State
	callerCalls       int
	compacted         int
	failed            int
	secondCompacted   int
	secondFailed      int
	originalKept      bool
	firstDerived      []runflow.DerivedSegment
	secondDerived     []runflow.DerivedSegment
	firstTurnRequests int
}

func waitArmTerminal(t *testing.T, svc *runflow.Service, runID runflow.RunID) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		view, err := svc.GetRun(context.Background(), compactionTestScope, runID)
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

func runReplaceArm(t *testing.T, compactor runflow.Compactor, caller *fakeSummaryCaller) replaceArm {
	t.Helper()
	store := runflow.NewMemoryStore()
	model := &replacementModel{}
	svc, err := runflow.NewService(runflow.Config{
		Store: store,
		Model: model,
		Compaction: &runflow.CompactionConfig{
			Compactor:         compactor,
			ThresholdBytes:    1,
			GovernanceVersion: "gov-v1",
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runTurn := func(index int, requestOp, inputOp string) (runflow.Turn, runflow.TurnView) {
		content, err := sessioninput.BodyContent("hello")
		if err != nil {
			t.Fatalf("BodyContent: %v", err)
		}
		input := runflow.AdmittedInput{OperationID: inputOp, Scope: compactionTestScope, Session: compactionTestSession, Content: content}
		started, err := svc.StartTurn(ctx, compactionTestScope, compactionTestSession, requestOp, input)
		if err != nil {
			t.Fatalf("StartTurn turn %d: %v", index, err)
		}
		return started.Turn, waitArmTerminal(t, svc, started.Turn.RunID)
	}
	turn1, view1 := runTurn(1, "req-1", "in-1")
	reqsAfterTurn1 := len(model.Requests())
	turn2, view2 := runTurn(2, "req-2", "in-2")

	events, err := store.Events(ctx, compactionTestScope, turn1.RunID, 0)
	if err != nil {
		t.Fatalf("Events(turn1): %v", err)
	}
	events2, err := store.Events(ctx, compactionTestScope, turn2.RunID, 0)
	if err != nil {
		t.Fatalf("Events(turn2): %v", err)
	}
	arm := replaceArm{events: events, secondEvents: events2, state: view2.Turn.State, firstTurnRequests: reqsAfterTurn1}
	if view1.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn1 state = %s; want completed", view1.Turn.State)
	}
	seen := map[runflow.EventType]bool{}
	for _, ev := range events {
		seen[ev.Type] = true
		switch ev.Type {
		case runflow.EventContextCompacted:
			arm.compacted++
		case runflow.EventContextCompactionFailed:
			arm.failed++
		}
	}
	arm.secondCompacted, arm.secondFailed = 0, 0
	for _, ev := range events2 {
		switch ev.Type {
		case runflow.EventContextCompacted:
			arm.secondCompacted++
		case runflow.EventContextCompactionFailed:
			arm.secondFailed++
		}
	}
	arm.originalKept = seen[runflow.EventTurnStarted] && seen[runflow.EventMessageCompleted] &&
		hasEventType(events2, runflow.EventTurnStarted) && hasEventType(events2, runflow.EventMessageCompleted)
	arm.callerCalls = len(caller.Requests())
	requests := model.Requests()
	arm.firstDerived = requests[0].DerivedSegments
	arm.secondDerived = requests[len(requests)-1].DerivedSegments
	return arm
}

func hasEventType(events []runflow.Event, want runflow.EventType) bool {
	for _, ev := range events {
		if ev.Type == want {
			return true
		}
	}
	return false
}

// TestSwappingCompactorAtAssemblyChangesBehavior proves AC4: the same kernel
// and runner code runs two turns whose only difference is the Compactor value
// the assembly puts into runflow.Config.Compaction:
//   - llm-summary-v0 makes one managed summary call and appends one derived
//     context.compacted segment on turn 1; turn 2's model request then carries
//     that persisted summary as a derived segment;
//   - Noop makes zero calls, appends no derived segment, and turn 2's model
//     request carries none; both turns complete with their original events.
func TestSwappingCompactorAtAssemblyChangesBehavior(t *testing.T) {
	llmCaller := &fakeSummaryCaller{result: summaryTestResult()}
	llm := newLLMSummaryV0(llmCaller, summaryTestConfig())
	llmArm := runReplaceArm(t, llm, llmCaller)
	if llmArm.state != runflow.StateCompleted {
		t.Fatalf("llm-summary-v0 turn2 state = %s; want completed", llmArm.state)
	}
	if llmArm.callerCalls != 1 || llmArm.compacted != 1 || llmArm.failed != 0 || llmArm.secondCompacted != 0 || llmArm.secondFailed != 0 {
		t.Fatalf("llm arm = (calls=%d turn1 compacted=%d failed=%d; turn2 compacted=%d failed=%d); want one call/one segment total and no retrigger",
			llmArm.callerCalls, llmArm.compacted, llmArm.failed, llmArm.secondCompacted, llmArm.secondFailed)
	}
	if !llmArm.originalKept {
		t.Fatal("llm arm lost original turn/message events")
	}
	if len(llmArm.firstDerived) != 0 {
		t.Fatalf("turn1 derived segments = %+v; want none before compaction", llmArm.firstDerived)
	}
	if len(llmArm.secondDerived) != 1 || llmArm.secondDerived[0].Kind != NameLLMSummaryV0 || llmArm.secondDerived[0].Text == "" {
		t.Fatalf("turn2 model request derived segments = %+v; want the persisted llm-summary-v0 segment", llmArm.secondDerived)
	}
	var applied struct {
		Segment runflow.DerivedSegment `json:"segment"`
	}
	for _, ev := range llmArm.events {
		if ev.Type == runflow.EventContextCompacted {
			if err := json.Unmarshal(ev.Payload, &applied); err != nil {
				t.Fatalf("decode context.compacted: %v", err)
			}
			if applied.Segment.Kind != NameLLMSummaryV0 || applied.Segment.Text == "" || applied.Segment.Accounting == nil {
				t.Fatalf("applied segment = %+v; want summary text and accounting", applied.Segment)
			}
		}
	}
	if last := llmArm.events[len(llmArm.events)-1]; last.Type != runflow.EventTurnCompleted {
		t.Fatalf("last llm-arm turn1 event = %s; want turn.completed", last.Type)
	}
	if last := llmArm.secondEvents[len(llmArm.secondEvents)-1]; last.Type != runflow.EventTurnCompleted {
		t.Fatalf("last llm-arm turn2 event = %s; want turn.completed", last.Type)
	}

	noopCaller := &fakeSummaryCaller{result: summaryTestResult()}
	noopArm := runReplaceArm(t, Noop{}, noopCaller)
	if noopArm.state != runflow.StateCompleted {
		t.Fatalf("noop turn2 state = %s; want completed", noopArm.state)
	}
	if noopArm.callerCalls != 0 || noopArm.compacted != 0 || noopArm.failed != 0 || noopArm.secondCompacted != 0 || noopArm.secondFailed != 0 {
		t.Fatalf("noop arm = (calls=%d compacted=%d failed=%d second=%d/%d); want zero calls and zero derived/failed events",
			noopArm.callerCalls, noopArm.compacted, noopArm.failed, noopArm.secondCompacted, noopArm.secondFailed)
	}
	if !noopArm.originalKept {
		t.Fatal("noop arm lost original turn/message events")
	}
	if len(noopArm.firstDerived) != 0 || len(noopArm.secondDerived) != 0 {
		t.Fatalf("noop model-visible derived segments = %+v / %+v; want none", noopArm.firstDerived, noopArm.secondDerived)
	}
	if llmArm.callerCalls == noopArm.callerCalls || llmArm.compacted == noopArm.compacted || len(llmArm.secondDerived) == len(noopArm.secondDerived) {
		t.Fatal("swapping the Compactor did not change observable calls/events/model-visible context")
	}
}

// TestNoopAndDescriptorsAreStable pins the no-op component: it derives nothing,
// makes no error and declares itself as having no model call.
func TestNoopAndDescriptorsAreStable(t *testing.T) {
	snapshot := compactionTestSnapshot(t)
	segment, err := Noop{}.Compact(context.Background(), snapshot)
	if err != nil || segment != nil {
		t.Fatalf("Noop.Compact = (%v,%v); want (nil,nil)", segment, err)
	}
	desc, ok := Describe(Noop{})
	if !ok || desc.Name != NameNoop || desc.Version != VersionNoop || desc.DerivesSegment || desc.ManagedModelCall {
		t.Fatalf("noop descriptor = (%+v,%v); want noop with no derivation/model call", desc, ok)
	}
	if _, ok := Describe(unknownCompactor{}); ok {
		t.Fatal("Describe reported a descriptor for a compactor that has none")
	}
}

type unknownCompactor struct{}

func (unknownCompactor) Compact(context.Context, runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	return nil, errors.New("not used")
}
