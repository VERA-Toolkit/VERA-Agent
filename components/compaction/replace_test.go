// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// replaceArm is one assembly arm: the same kernel/runner (runflow.Service),
// the same model, threshold and governance version, differing only in the
// Compactor implementation chosen by the assembly layer.
type replaceArm struct {
	events       []runflow.Event
	state        runflow.State
	callerCalls  int
	compacted    int
	failed       int
	originalKept bool
}

func runReplaceArm(t *testing.T, compactor runflow.Compactor, caller *fakeSummaryCaller) replaceArm {
	t.Helper()
	store := runflow.NewMemoryStore()
	svc, err := runflow.NewService(runflow.Config{
		Store: store,
		Model: runflow.NewFakeModel(),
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
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	input := runflow.AdmittedInput{OperationID: "in-1", Scope: compactionTestScope, Session: compactionTestSession, Content: content}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started, err := svc.StartTurn(ctx, compactionTestScope, compactionTestSession, "req-1", input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	var view runflow.TurnView
	for {
		view, err = svc.GetRun(ctx, compactionTestScope, started.Turn.RunID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("turn did not become terminal: %+v", view.Turn)
		}
		time.Sleep(2 * time.Millisecond)
	}
	events, err := store.Events(ctx, compactionTestScope, started.Turn.RunID, 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	arm := replaceArm{events: events, state: view.Turn.State}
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
	arm.originalKept = seen[runflow.EventTurnStarted] && seen[runflow.EventMessageCompleted]
	arm.callerCalls = len(caller.Requests())
	return arm
}

// TestSwappingCompactorAtAssemblyChangesBehavior proves AC4: the same kernel
// and runner code runs two turns whose only difference is the Compactor value
// the assembly puts into runflow.Config.Compaction:
//   - llm-summary-v0 makes one managed summary call and appends one derived
//     context.compacted segment before the terminal event;
//   - Noop makes zero calls, appends no derived segment, and leaves the turn
//     completed with all original events intact.
func TestSwappingCompactorAtAssemblyChangesBehavior(t *testing.T) {
	llmCaller := &fakeSummaryCaller{result: summaryTestResult()}
	llm := newLLMSummaryV0(llmCaller, summaryTestConfig())
	llmArm := runReplaceArm(t, llm, llmCaller)
	if llmArm.state != runflow.StateCompleted {
		t.Fatalf("llm-summary-v0 turn state = %s; want completed", llmArm.state)
	}
	if llmArm.callerCalls != 1 || llmArm.compacted != 1 || llmArm.failed != 0 {
		t.Fatalf("llm arm = (calls=%d compacted=%d failed=%d); want one call and one appended derived segment", llmArm.callerCalls, llmArm.compacted, llmArm.failed)
	}
	if !llmArm.originalKept {
		t.Fatal("llm arm lost the original turn/message events")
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
		t.Fatalf("last llm-arm event = %s; want turn.completed", last.Type)
	}

	noopCaller := &fakeSummaryCaller{result: summaryTestResult()}
	noopArm := runReplaceArm(t, Noop{}, noopCaller)
	if noopArm.state != runflow.StateCompleted {
		t.Fatalf("noop turn state = %s; want completed", noopArm.state)
	}
	if noopArm.callerCalls != 0 || noopArm.compacted != 0 || noopArm.failed != 0 {
		t.Fatalf("noop arm = (calls=%d compacted=%d failed=%d); want zero calls and zero derived/failed events", noopArm.callerCalls, noopArm.compacted, noopArm.failed)
	}
	if !noopArm.originalKept {
		t.Fatal("noop arm lost the original turn/message events")
	}
	if llmArm.callerCalls == noopArm.callerCalls || llmArm.compacted == noopArm.compacted {
		t.Fatal("swapping the Compactor did not change observable behavior")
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
