// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

func cpFact(seq int64, kind journal.FactKind, payload string) journal.Fact {
	fact := journal.Fact{Seq: seq, Kind: kind}
	if payload != "" {
		fact.Payload = json.RawMessage(payload)
	}
	return fact
}

func cpSegment(state journal.State, rounds []ModelRound, facts []journal.Fact) *lineageSegment {
	last := int64(0)
	if len(facts) > 0 {
		last = facts[len(facts)-1].Seq
	}
	return &lineageSegment{
		view: journal.StreamView{
			ID: "stream-1", Kind: journal.KindRun, RunID: "run-1", Scope: "scope-1",
			State: state, LastSeq: last, TerminalSeq: last,
		},
		facts:   facts,
		history: ModelHistory{Rounds: rounds},
	}
}

func openingFacts() []journal.Fact {
	return []journal.Fact{
		cpFact(1, journal.FactInputAccepted, `{}`),
		cpFact(2, journal.FactRunStarted, `{}`),
	}
}

func withFacts(extra ...journal.Fact) []journal.Fact {
	base := openingFacts()
	seq := int64(len(base))
	for i := range extra {
		if extra[i].Seq == 0 {
			seq++
			extra[i].Seq = seq
		}
		base = append(base, extra[i])
	}
	return base
}

func unknownFact(reason string) journal.Fact {
	return journal.Fact{Kind: journal.FactRunUnknown, Payload: json.RawMessage(`{"reason":"` + reason + `"}`)}
}

// TestValidateCleanCheckpointRefusalClasses pins the clean-checkpoint boundary
// classification without a database: only a terminal unknown(interrupted) run
// that ends either before any model dispatch or after a fully settled tool
// batch is continuable; stopping, in-flight dispatch, unsettled intents,
// incomplete batches and non-interrupted terminals are refused.
func TestValidateCleanCheckpointRefusalClasses(t *testing.T) {
	validToolFacts := withFacts(
		cpFact(0, journal.FactModelDispatched, `{"attempt":1}`),
		cpFact(0, journal.FactModelReplied, `{"attempt":1}`),
		cpFact(0, journal.FactToolCallIntent, `{"tool_call_id":"c1"}`),
		cpFact(0, journal.FactToolCallSettled, `{"tool_call_id":"c1","batch_id":"b1"}`),
		cpFact(0, journal.FactToolBatchSettled, `{"batch_id":"b1","round":1,"calls":1,"executed":1}`),
		unknownFact("interrupted"),
	)
	validRound := []ModelRound{{
		Attempt: 1, Round: 0, Status: SignalStatusReceived, BatchID: "b1",
		ToolCalls:   []ToolCall{{ToolCallID: "c1", Tool: "read_file"}},
		ToolResults: []ToolCallResult{{ToolCallID: "c1", ToolDisposition: ToolExecuted}},
	}}
	partialBatchFacts := withFacts(
		cpFact(0, journal.FactModelDispatched, `{"attempt":1}`),
		cpFact(0, journal.FactModelReplied, `{"attempt":1}`),
		cpFact(0, journal.FactToolCallIntent, `{"tool_call_id":"c1"}`),
		cpFact(0, journal.FactToolCallIntent, `{"tool_call_id":"c2"}`),
		cpFact(0, journal.FactToolCallSettled, `{"tool_call_id":"c1","batch_id":"b1"}`),
		cpFact(0, journal.FactToolCallSettled, `{"tool_call_id":"c2","batch_id":"b1"}`),
		cpFact(0, journal.FactToolBatchSettled, `{"batch_id":"b1","round":1,"calls":2,"executed":1,"partial":true}`),
		unknownFact("interrupted"),
	)
	partialRound := []ModelRound{{
		Attempt: 1, Round: 0, Status: SignalStatusReceived, BatchID: "b1",
		ToolCalls: []ToolCall{{ToolCallID: "c1", Tool: "read_file"}, {ToolCallID: "c2", Tool: "read_file"}},
		ToolResults: []ToolCallResult{
			{ToolCallID: "c1", ToolDisposition: ToolExecuted},
			{ToolCallID: "c2", ToolDisposition: ToolDenied},
		},
	}}
	cases := []struct {
		name    string
		segment *lineageSegment
		wantErr error
	}{
		{"zero-round pre-dispatch clean", cpSegment(journal.StateUnknown, nil, withFacts(
			cpFact(0, journal.FactMessageStarted, `{"message_id":"m"}`), unknownFact("interrupted"))), nil},
		{"valid settled tool round", cpSegment(journal.StateUnknown, validRound, validToolFacts), nil},
		{"valid settled partial batch", cpSegment(journal.StateUnknown, partialRound, partialBatchFacts), nil},
		{"active streaming state", cpSegment(journal.StateStreaming, nil, openingFacts()), ErrNotContinuable},
		{"completed state", cpSegment(journal.StateCompleted, nil, openingFacts()), ErrNotContinuable},
		{"unknown model_unknown", cpSegment(journal.StateUnknown, nil, withFacts(unknownFact("model_unknown"))), ErrNotContinuable},
		{"stopping recorded", cpSegment(journal.StateUnknown, nil, withFacts(
			cpFact(0, journal.FactRunStopping, `{}`), unknownFact("interrupted"))), ErrUncleanCheckpoint},
		{"dispatch without reply", cpSegment(journal.StateUnknown, nil, withFacts(
			cpFact(0, journal.FactModelDispatched, `{"attempt":1}`), unknownFact("interrupted"))), ErrUncleanCheckpoint},
		{"intent without settled", cpSegment(journal.StateUnknown, nil, withFacts(
			cpFact(0, journal.FactModelDispatched, `{"attempt":1}`),
			cpFact(0, journal.FactModelReplied, `{"attempt":1}`),
			cpFact(0, journal.FactToolCallIntent, `{"tool_call_id":"c1"}`),
			unknownFact("interrupted"))), ErrUncleanCheckpoint},
		{"half batch without batch settled", cpSegment(journal.StateUnknown, []ModelRound{{
			Attempt: 1, Status: SignalStatusReceived, BatchID: "b1",
			ToolCalls:   []ToolCall{{ToolCallID: "c1"}},
			ToolResults: []ToolCallResult{{ToolCallID: "c1", ToolDisposition: ToolExecuted}},
		}}, withFacts(
			cpFact(0, journal.FactModelDispatched, `{"attempt":1}`),
			cpFact(0, journal.FactModelReplied, `{"attempt":1}`),
			cpFact(0, journal.FactToolCallIntent, `{"tool_call_id":"c1"}`),
			cpFact(0, journal.FactToolCallSettled, `{"tool_call_id":"c1","batch_id":"b1"}`),
			unknownFact("interrupted"))), ErrUncleanCheckpoint},
		{"reply without tool calls is not a boundary", cpSegment(journal.StateUnknown, []ModelRound{{
			Attempt: 1, Status: SignalStatusReceived,
		}}, withFacts(
			cpFact(0, journal.FactModelDispatched, `{"attempt":1}`),
			cpFact(0, journal.FactModelReplied, `{"attempt":1}`),
			unknownFact("interrupted"))), ErrUncleanCheckpoint},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCleanCheckpoint(tc.segment)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("validateCleanCheckpoint() = %v; want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) || !errors.Is(err, ErrContinueRejected) {
				t.Fatalf("validateCleanCheckpoint() = %v; want %v (and ErrContinueRejected)", err, tc.wantErr)
			}
		})
	}
}

// fakeBoundedJournal is a minimal in-memory journalRunBackend with an optional
// bounded page seam for exercising the kernel read budgets without PostgreSQL.
type fakeBoundedJournal struct {
	journal.Journal
	streams map[string]journal.StreamView
	facts   map[string][]journal.Fact
	pages   int
	maxPage int
	hasPage bool
}

func (f *fakeBoundedJournal) RunStream(_ context.Context, scope sessioninput.Scope, runID RunID) (journal.StreamRef, error) {
	for _, view := range f.streams {
		if view.RunID == string(runID) && view.Scope == string(scope) {
			return journal.StreamRef{Kind: journal.KindRun, ID: view.ID}, nil
		}
	}
	return journal.StreamRef{}, journal.ErrNotFound
}

func (f *fakeBoundedJournal) Get(_ context.Context, ref journal.StreamRef) (journal.StreamView, error) {
	view, ok := f.streams[ref.ID]
	if !ok {
		return journal.StreamView{}, journal.ErrNotFound
	}
	return view, nil
}

func (f *fakeBoundedJournal) FinishUnknown(context.Context, journal.OwnerFence, journal.StreamRef, journal.Outcome) (journal.FinishResult, error) {
	return journal.FinishResult{}, nil
}

// fakeNoBoundedJournal implements only the plain journalRunBackend seam (no
// FactsPage method), so the bounded-reader requirement fails closed.
type fakeNoBoundedJournal struct {
	journal.Journal
	view journal.StreamView
}

func (f *fakeNoBoundedJournal) RunStream(context.Context, sessioninput.Scope, RunID) (journal.StreamRef, error) {
	return journal.StreamRef{Kind: journal.KindRun, ID: f.view.ID}, nil
}

func (f *fakeNoBoundedJournal) Get(context.Context, journal.StreamRef) (journal.StreamView, error) {
	return f.view, nil
}

func (f *fakeNoBoundedJournal) FinishUnknown(context.Context, journal.OwnerFence, journal.StreamRef, journal.Outcome) (journal.FinishResult, error) {
	return journal.FinishResult{}, nil
}

func (f *fakeBoundedJournal) FactsPage(_ context.Context, ref journal.StreamRef, after int64, limit int, maxBytes int64) ([]journal.Fact, bool, error) {
	f.pages++
	var remaining []journal.Fact
	for _, fact := range f.facts[ref.ID] {
		if fact.Seq > after {
			remaining = append(remaining, fact)
		}
	}
	more := len(remaining) > limit
	if more {
		remaining = remaining[:limit]
	}
	var total int64
	for _, fact := range remaining {
		total += int64(len(fact.Payload))
		if total > maxBytes {
			return nil, false, journal.ErrTooLarge
		}
	}
	if len(remaining) > f.maxPage {
		f.maxPage = len(remaining)
	}
	return remaining, more, nil
}

func newLineageBudgetFixture(factCount int, payloadSize int) (*Service, *fakeBoundedJournal) {
	session := "00000000-0000-4000-8000-000000000001"
	fake := &fakeBoundedJournal{
		streams: map[string]journal.StreamView{
			"stream-1": {ID: "stream-1", Kind: journal.KindRun, Scope: "scope-1", SessionID: session, RunID: "run-1", LastSeq: int64(factCount), OwnerEpoch: 1},
		},
		facts:   map[string][]journal.Fact{},
		hasPage: true,
	}
	facts := make([]journal.Fact, 0, factCount)
	pad := strings.Repeat("a", payloadSize)
	for i := 1; i <= factCount; i++ {
		facts = append(facts, journal.Fact{Seq: int64(i), Kind: journal.FactMessageDelta, Payload: json.RawMessage(`{"text":"` + pad + `"}`)})
	}
	fake.facts["stream-1"] = facts
	svc := &Service{
		journal: fake,
		cfg:     Config{Fence: journal.OwnerFence{Scope: "scope-1", Epoch: 2}},
	}
	return svc, fake
}

// TestLoadLineageFactAndByteBudgets proves the kernel lineage read is truly
// paged/bounded: more than 4096 facts fails with ErrRecoveryBound without any
// page exceeding the remaining budget, an oversized payload is refused before
// being returned, and an adapter without the bounded seam fails closed.
func TestLoadLineageFactAndByteBudgets(t *testing.T) {
	ctx := context.Background()
	session := sessioninput.SessionRef("00000000-0000-4000-8000-000000000001")
	t.Run("facts over 4096 refused in bounded pages", func(t *testing.T) {
		svc, fake := newLineageBudgetFixture(maxLineageFacts+1, 4)
		_, err := svc.loadLineage(ctx, "scope-1", session, "run-1")
		if !errors.Is(err, ErrRecoveryBound) || !errors.Is(err, ErrContinueRejected) {
			t.Fatalf("loadLineage(4097 facts) = %v; want ErrRecoveryBound", err)
		}
		if fake.maxPage > 128 {
			t.Fatalf("largest fact page = %d; want <= 128 (the read must be paged)", fake.maxPage)
		}
		if fake.pages == 0 {
			t.Fatal("bounded reader was never called")
		}
	})
	t.Run("single payload over 32MiB refused", func(t *testing.T) {
		svc, fake := newLineageBudgetFixture(3, maxLineageBytes+16)
		_, err := svc.loadLineage(ctx, "scope-1", session, "run-1")
		if !errors.Is(err, ErrRecoveryBound) {
			t.Fatalf("loadLineage(oversized payload) = %v; want ErrRecoveryBound", err)
		}
		if fake.pages != 1 {
			t.Fatalf("bounded pages read for oversized payload = %d; want 1 refused page", fake.pages)
		}
	})
	t.Run("adapter without bounded seam fails closed", func(t *testing.T) {
		svc, fake := newLineageBudgetFixture(2, 1)
		svc.journal = &fakeNoBoundedJournal{view: fake.streams["stream-1"]}
		_, err := svc.loadLineage(ctx, "scope-1", session, "run-1")
		if !errors.Is(err, ErrRecoveryBound) {
			t.Fatalf("loadLineage(no bounded reader) = %v; want ErrRecoveryBound", err)
		}
	})
}
