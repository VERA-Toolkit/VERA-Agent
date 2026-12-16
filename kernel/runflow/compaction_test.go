// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
)

const (
	compactionTestVersion = "gov-v1"
	compactionTestKind    = "stub-compactor"
	compactionTestCompVer = "v1"
)

func compactionTestAccounting() *CompactionAccounting {
	cached := int64(2)
	return &CompactionAccounting{
		Model: "summary-model",
		Usage: &CallUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8, CachedTokens: &cached},
		Cost: &CallCost{
			State:    "unknown",
			Estimate: &PriceEstimate{Currency: "USD", Unit: "micro-USD", InputTokens: 3, OutputTokens: 5, InputMicroUSD: 1, OutputMicroUSD: 2, TotalMicroUSD: 3, Basis: "fixed-local-price, not a provider bill", Settled: false},
		},
	}
}

func compactionTestBatches() []ToolBatchSummary {
	return []ToolBatchSummary{{
		BatchID: "batch-1",
		Text:    "assistant calling a tool",
		Calls: []ToolCall{{
			ToolCallID: "call-1",
			Tool:       "read_file",
			Arguments:  json.RawMessage(`{"path":"a.txt"}`),
		}},
		Results: []ToolCallResult{{
			ToolCallID:      "call-1",
			Tool:            "read_file",
			ToolDisposition: ToolExecuted,
			Output:          json.RawMessage(`{"content":"abc"}`),
			Error:           &ToolCallError{Code: "ignored", Message: "detail"},
		}},
	}}
}

// TestContextSnapshotFreezesPairedSequence pins AC1's frozen input: the
// snapshot deep-copies the prompt/batches, rejects broken call/result pairing,
// and mutating the caller's slices afterwards cannot change its prefix hash.
func TestContextSnapshotFreezesPairedSequence(t *testing.T) {
	batches := compactionTestBatches()
	snapshot, err := NewContextSnapshot(compactionTestVersion, testScope, testSession, "hello", batches)
	if err != nil {
		t.Fatalf("NewContextSnapshot: %v", err)
	}
	if !strings.HasPrefix(snapshot.PrefixHash, "sha256:") || snapshot.SizeBytes <= 0 {
		t.Fatalf("snapshot hash/size = (%q,%d); want a sha256 prefix hash and positive size", snapshot.PrefixHash, snapshot.SizeBytes)
	}
	if err := snapshot.VerifyFrozen(); err != nil {
		t.Fatalf("VerifyFrozen: %v", err)
	}
	originalHash, originalSize := snapshot.PrefixHash, snapshot.SizeBytes

	// Mutate the caller's own copies in every mutable part.
	batches[0].Text = "mutated"
	batches[0].Calls[0].ToolCallID = "mutated-call"
	batches[0].Calls[0].Arguments[0] = 'X'
	batches[0].Results[0].Output[0] = 'X'
	batches[0].Results[0].Error.Code = "mutated"
	if err := snapshot.VerifyFrozen(); err != nil {
		t.Fatalf("VerifyFrozen after caller mutation: %v", err)
	}
	if snapshot.PrefixHash != originalHash || snapshot.SizeBytes != originalSize {
		t.Fatal("caller mutation changed the frozen prefix hash or size")
	}
	kept := snapshot.ToolBatches[0]
	if kept.Text != "assistant calling a tool" || kept.Calls[0].ToolCallID != "call-1" ||
		string(kept.Calls[0].Arguments) != `{"path":"a.txt"}` || string(kept.Results[0].Output) != `{"content":"abc"}` ||
		kept.Results[0].Error.Code != "ignored" {
		t.Fatalf("snapshot did not deep-copy the original sequence: %+v", kept)
	}

	// Broken pairing is refused: wrong result count, mismatched call id, tool.
	for _, tc := range []struct {
		name   string
		mutate func([]ToolBatchSummary)
	}{
		{"missing result", func(b []ToolBatchSummary) { b[0].Results = nil }},
		{"call id mismatch", func(b []ToolBatchSummary) { b[0].Results[0].ToolCallID = "other" }},
		{"tool mismatch", func(b []ToolBatchSummary) { b[0].Results[0].Tool = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := compactionTestBatches()
			tc.mutate(broken)
			if _, err := NewContextSnapshot(compactionTestVersion, testScope, testSession, "hello", broken); !errors.Is(err, ErrInvalid) {
				t.Fatalf("NewContextSnapshot error = %v; want ErrInvalid", err)
			}
		})
	}
}

// TestDerivedSegmentAnchorsToFrozenPrefix pins AC1: a derived segment has a
// stable id and is anchored to the original prompt/prefix hash/pairing; creating
// or verifying it never mutates the snapshot, and foreign/tampered anchors are
// refused.
func TestDerivedSegmentAnchorsToFrozenPrefix(t *testing.T) {
	snapshot, err := NewContextSnapshot(compactionTestVersion, testScope, testSession, "hello", compactionTestBatches())
	if err != nil {
		t.Fatalf("NewContextSnapshot: %v", err)
	}
	originalHash := snapshot.PrefixHash
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	segment, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "derived summary", at, compactionTestAccounting())
	if err != nil {
		t.Fatalf("NewDerivedSegment: %v", err)
	}
	if segment.ID != DerivedSegmentID(snapshot, compactionTestKind, compactionTestCompVer) {
		t.Fatalf("segment id = %q; want deterministic id", segment.ID)
	}
	if segment.BasePrefixHash != originalHash || segment.GovernanceVersion != compactionTestVersion {
		t.Fatalf("segment anchor = (%q,%q); want the frozen prefix/governance version", segment.BasePrefixHash, segment.GovernanceVersion)
	}
	again, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "a different summary text", at.Add(time.Hour), nil)
	if err != nil {
		t.Fatalf("NewDerivedSegment again: %v", err)
	}
	if again.ID != segment.ID {
		t.Fatalf("same snapshot+implementation produced different ids (%q vs %q); want a stable id", segment.ID, again.ID)
	}
	if other, _ := NewDerivedSegment(snapshot, "other-compactor", compactionTestCompVer, "x", at, nil); other.ID == segment.ID {
		t.Fatal("a different compactor kind produced the same derived segment id")
	}
	if err := VerifyDerivedSegment(snapshot, segment); err != nil {
		t.Fatalf("VerifyDerivedSegment: %v", err)
	}
	if snapshot.PrefixHash != originalHash || snapshot.Prompt != "hello" ||
		len(snapshot.ToolBatches) != 1 || snapshot.ToolBatches[0].Calls[0].ToolCallID != "call-1" ||
		snapshot.ToolBatches[0].Results[0].ToolCallID != "call-1" {
		t.Fatal("deriving a segment changed the original snapshot/pairing")
	}
	if err := snapshot.VerifyFrozen(); err != nil {
		t.Fatalf("VerifyFrozen after derive: %v", err)
	}

	// A segment anchored to another prefix, or a mutated snapshot, is refused.
	foreign := snapshot
	foreign.Prompt = "other prompt"
	foreign.PrefixHash = "sha256:foreign"
	if err := VerifyDerivedSegment(foreign, segment); err == nil {
		t.Fatal("VerifyDerivedSegment accepted a segment anchored to a foreign prefix")
	}
	tampered := snapshot
	tampered.Prompt = "changed after freeze"
	if err := VerifyDerivedSegment(tampered, segment); err == nil {
		t.Fatal("VerifyDerivedSegment accepted a snapshot mutated after freeze")
	}
	if err := VerifyDerivedSegment(snapshot, DerivedSegment{ID: "random-id", Kind: compactionTestKind, Version: compactionTestCompVer, GovernanceVersion: compactionTestVersion, BasePrefixHash: originalHash, Text: "x", CreatedAt: at}); err == nil {
		t.Fatal("VerifyDerivedSegment accepted a non-stable id")
	}
}

// TestDerivedSegmentKeepsUnknownAccounting pins the unknown-not-zero rule at
// the kernel boundary: missing usage and estimate stay nil/null and the cost
// state stays "unknown". Reported usage without cache details keeps them null.
func TestDerivedSegmentKeepsUnknownAccounting(t *testing.T) {
	snapshot, err := NewContextSnapshot(compactionTestVersion, testScope, testSession, "hello", nil)
	if err != nil {
		t.Fatalf("NewContextSnapshot: %v", err)
	}
	segment, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "summary", time.Now().UTC(), &CompactionAccounting{
		Cost: &CallCost{State: "unknown"},
	})
	if err != nil {
		t.Fatalf("NewDerivedSegment: %v", err)
	}
	if err := VerifyDerivedSegment(snapshot, segment); err != nil {
		t.Fatalf("VerifyDerivedSegment(unknown accounting): %v", err)
	}
	raw, err := json.Marshal(segment)
	if err != nil {
		t.Fatalf("marshal segment: %v", err)
	}
	payload := string(raw)
	if !strings.Contains(payload, `"usage":null`) || !strings.Contains(payload, `"state":"unknown"`) || !strings.Contains(payload, `"estimate":null`) {
		t.Fatalf("unknown accounting was defaulted instead of preserved: %s", payload)
	}
	if strings.Contains(payload, `"cached_tokens"`) {
		t.Fatalf("unknown usage defaulted cached tokens: %s", payload)
	}
	reported, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "summary", time.Now().UTC(), &CompactionAccounting{
		Usage: &CallUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8},
		Cost:  &CallCost{State: "unknown"},
	})
	if err != nil {
		t.Fatalf("NewDerivedSegment(reported): %v", err)
	}
	rawReported, _ := json.Marshal(reported)
	if !strings.Contains(string(rawReported), `"usage":{"prompt_tokens":3,"completion_tokens":5,"total_tokens":8,"cached_tokens":null}`) {
		t.Fatalf("reported usage without cache details did not keep cached_tokens unknown: %s", rawReported)
	}
}

// stubCompactor is a deterministic Compactor for service-level trigger tests.
type stubCompactor struct {
	mu    sync.Mutex
	calls int
	fn    func(context.Context, ContextSnapshot) (*DerivedSegment, error)
}

func (s *stubCompactor) Compact(ctx context.Context, snapshot ContextSnapshot) (*DerivedSegment, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	if s.fn != nil {
		return s.fn(ctx, snapshot)
	}
	segment, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "derived summary", time.Now().UTC(), compactionTestAccounting())
	if err != nil {
		return nil, err
	}
	return &segment, nil
}

func (s *stubCompactor) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func newCompactionHarness(t *testing.T, compactor Compactor, threshold int64, sink SignalSink) (*harness, *Service) {
	t.Helper()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	store := NewMemoryStore()
	var cfg *CompactionConfig
	if compactor != nil {
		cfg = &CompactionConfig{Compactor: compactor, ThresholdBytes: threshold, GovernanceVersion: compactionTestVersion}
	}
	svc, err := NewService(Config{
		Store:      store,
		Model:      NewFakeModel(),
		Counters:   Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		Compaction: cfg,
		Signals:    sink,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return &harness{svc: svc, store: store, modelCalls: modelCalls, toolCalls: toolCalls}, svc
}

func TestCompactionInvalidConfigIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *CompactionConfig
	}{
		{"nil compactor", &CompactionConfig{ThresholdBytes: 10, GovernanceVersion: compactionTestVersion}},
		{"zero threshold", &CompactionConfig{Compactor: &stubCompactor{}, GovernanceVersion: compactionTestVersion}},
		{"negative threshold", &CompactionConfig{Compactor: &stubCompactor{}, ThresholdBytes: -1, GovernanceVersion: compactionTestVersion}},
		{"missing governance version", &CompactionConfig{Compactor: &stubCompactor{}, ThresholdBytes: 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewService(Config{Store: NewMemoryStore(), Model: NewFakeModel(), Compaction: tc.cfg}); !errors.Is(err, ErrInvalid) {
				t.Fatalf("NewService error = %v; want ErrInvalid", err)
			}
		})
	}
}

// TestCompactionDisabledByDefault pins AC3 at the run service: with no
// Compaction config there is no snapshot, no Compactor invocation, no
// context.* event, and the only model call is the turn's own call.
func TestCompactionDisabledByDefault(t *testing.T) {
	h, _ := newCompactionHarness(t, nil, 0, nil)
	turn := h.start(t, testSession, "req-1", "in-1")
	h.waitTerminal(t, turn.RunID)
	events := h.events(t, turn.RunID)
	for _, ev := range events {
		if ev.Type == EventContextCompacted || ev.Type == EventContextCompactionFailed {
			t.Fatalf("default assembly emitted %s; want zero compaction events", ev.Type)
		}
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d; want only the turn's own model call", got)
	}
}

// TestCompactionDisabledNeverSuppliesDerivedSegments pins that with the
// default off configuration even later turns receive no derived segments in
// their model requests (nothing to restore, no snapshot, no compaction call).
func TestCompactionDisabledNeverSuppliesDerivedSegments(t *testing.T) {
	store := NewMemoryStore()
	model := &captureModel{}
	svc, err := NewService(Config{Store: store, Model: model})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	h := &harness{svc: svc, store: store}
	for i := 1; i <= 2; i++ {
		turn := h.start(t, testSession, fmt.Sprintf("off-req-%d", i), fmt.Sprintf("off-in-%d", i))
		if view := h.waitTerminal(t, turn.RunID); view.Turn.State != StateCompleted {
			t.Fatalf("turn %d state = %s; want completed", i, view.Turn.State)
		}
		for _, ev := range h.events(t, turn.RunID) {
			if ev.Type == EventContextCompacted || ev.Type == EventContextCompactionFailed {
				t.Fatalf("turn %d emitted %s with compaction disabled", i, ev.Type)
			}
		}
	}
	requests := model.Requests()
	if len(requests) != 2 {
		t.Fatalf("model requests = %d; want the two turn calls only", len(requests))
	}
	for i, req := range requests {
		if len(req.DerivedSegments) != 0 {
			t.Fatalf("request %d derived segments = %+v; want none with compaction off", i, req.DerivedSegments)
		}
	}
}

// TestCompactionTriggersOnceOverThresholdPerSession pins AC2's trigger: over
// the configured threshold the compactor is invoked once, one derived segment
// event (with its accounting) is appended before the terminal event, original
// events remain, and a second over-threshold turn in the same session does not
// trigger a second call.
func TestCompactionTriggersOnceOverThresholdPerSession(t *testing.T) {
	compactor := &stubCompactor{}
	h, _ := newCompactionHarness(t, compactor, 1, nil)
	first := h.start(t, testSession, "req-1", "in-1")
	h.waitTerminal(t, first.RunID)
	events := h.events(t, first.RunID)
	if len(events) == 0 || events[len(events)-1].Type != EventTurnCompleted {
		t.Fatalf("last event is not turn.completed: %+v", events)
	}
	if got := compactor.Calls(); got != 1 {
		t.Fatalf("compactor calls after first over-threshold turn = %d; want 1", got)
	}
	if got := countEvents(events, EventContextCompacted); got != 1 {
		t.Fatalf("context.compacted events = %d; want 1", got)
	}
	if got := countEvents(events, EventContextCompactionFailed); got != 0 {
		t.Fatalf("context.compaction_failed events = %d; want 0", got)
	}
	if !hasEvent(events, EventTurnStarted) || !hasEvent(events, EventMessageCompleted) {
		t.Fatal("original turn events disappeared after appending a derived segment")
	}
	var compactedAt, completedAt, terminalAt int64
	var applied compactionAppliedRecord
	for _, ev := range events {
		switch ev.Type {
		case EventContextCompacted:
			compactedAt = ev.Seq
			if err := json.Unmarshal(ev.Payload, &applied); err != nil {
				t.Fatalf("decode context.compacted payload: %v", err)
			}
		case EventMessageCompleted:
			completedAt = ev.Seq
		case EventTurnCompleted:
			terminalAt = ev.Seq
		}
	}
	if compactedAt <= completedAt || compactedAt >= terminalAt {
		t.Fatalf("context.compacted seq = %d; want after message.completed (%d) and before terminal (%d)", compactedAt, completedAt, terminalAt)
	}
	wantSegment, err := NewContextSnapshot(compactionTestVersion, testScope, testSession, "hello", nil)
	if err != nil {
		t.Fatalf("rebuild snapshot: %v", err)
	}
	if applied.Outcome != "compacted" || applied.PrefixHash != wantSegment.PrefixHash || applied.Segment.BasePrefixHash != wantSegment.PrefixHash {
		t.Fatalf("applied event anchor = (%q,%q,%q); want the unchanged snapshot prefix %q", applied.Outcome, applied.PrefixHash, applied.Segment.BasePrefixHash, wantSegment.PrefixHash)
	}
	if applied.Segment.Kind != compactionTestKind || applied.Segment.Version != compactionTestCompVer ||
		applied.Segment.ID != DerivedSegmentID(wantSegment, compactionTestKind, compactionTestCompVer) {
		t.Fatalf("applied segment = %+v; want the stub segment with stable id", applied.Segment)
	}
	accounting := applied.Segment.Accounting
	if accounting == nil || accounting.Usage == nil || accounting.Usage.TotalTokens != 8 ||
		accounting.Cost == nil || accounting.Cost.State != "unknown" ||
		accounting.Cost.Estimate == nil || accounting.Cost.Estimate.Settled {
		t.Fatalf("applied accounting = %+v; want reported usage, unknown cost state and a non-settled estimate", accounting)
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("service model counter after compaction = %d; want 1 (the compaction call is counted by its owning component, not the turn)", got)
	}

	second := h.start(t, testSession, "req-2", "in-2")
	h.waitTerminal(t, second.RunID)
	if got := compactor.Calls(); got != 1 {
		t.Fatalf("compactor calls after second over-threshold turn = %d; want 1 (once per session)", got)
	}
	if got := countEvents(h.events(t, second.RunID), EventContextCompacted); got != 0 {
		t.Fatalf("second turn context.compacted events = %d; want 0", got)
	}
}

// TestCompactionBelowThresholdDoesNotTrigger pins that the threshold is real
// configuration: no call and no event when the snapshot stays within it.
func TestCompactionBelowThresholdDoesNotTrigger(t *testing.T) {
	compactor := &stubCompactor{}
	h, _ := newCompactionHarness(t, compactor, 1<<20, nil)
	turn := h.start(t, testSession, "req-1", "in-1")
	h.waitTerminal(t, turn.RunID)
	if got := compactor.Calls(); got != 0 {
		t.Fatalf("compactor calls below threshold = %d; want 0", got)
	}
	if got := countEvents(h.events(t, turn.RunID), EventContextCompacted); got != 0 {
		t.Fatalf("context.compacted events below threshold = %d; want 0", got)
	}
}

// TestCompactionFailureReportsFailureWithoutSegment pins AC2's failure arm: a
// failed call appends a bounded failure event, never a derived segment; the
// turn itself still completes normally and the failed attempt is not retried.
func TestCompactionFailureReportsFailureWithoutSegment(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"provider failure", NewModelFailure("provider_error", errors.New("provider said no")), "provider_error"},
		{"unknown outcome", NewModelUnknown("stream_lost", errors.New("stream ended")), "stream_lost"},
		{"plain error", errors.New("unclassified"), CompactionReasonFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compactor := &stubCompactor{fn: func(context.Context, ContextSnapshot) (*DerivedSegment, error) {
				return nil, tc.err
			}}
			h, _ := newCompactionHarness(t, compactor, 1, nil)
			turn := h.start(t, testSession, "req-1", "in-1")
			view := h.waitTerminal(t, turn.RunID)
			if view.Turn.State != StateCompleted {
				t.Fatalf("turn state = %s; want completed despite compaction failure", view.Turn.State)
			}
			events := h.events(t, turn.RunID)
			if got := countEvents(events, EventContextCompacted); got != 0 {
				t.Fatalf("context.compacted events on failure = %d; want 0 (no derived segment)", got)
			}
			failed := 0
			for _, ev := range events {
				if ev.Type != EventContextCompactionFailed {
					continue
				}
				failed++
				var record compactionFailedRecord
				if err := json.Unmarshal(ev.Payload, &record); err != nil {
					t.Fatalf("decode context.compaction_failed payload: %v", err)
				}
				if record.Outcome != "failed" || record.Reason != tc.want {
					t.Fatalf("failure record = %+v; want outcome=failed reason=%q", record, tc.want)
				}
				if strings.Contains(string(ev.Payload), "segment") {
					t.Fatalf("failure record carries a segment field: %s", ev.Payload)
				}
			}
			if failed != 1 {
				t.Fatalf("context.compaction_failed events = %d; want 1", failed)
			}
			if got := compactor.Calls(); got != 1 {
				t.Fatalf("compactor calls after failed attempt = %d; want 1", got)
			}
			second := h.start(t, testSession, "req-2", "in-2")
			h.waitTerminal(t, second.RunID)
			if got := compactor.Calls(); got != 1 {
				t.Fatalf("compactor calls after a failed attempt + new turn = %d; want no automatic retry", got)
			}
		})
	}
}

// TestCompactionRejectsUnanchoredSegment pins that the kernel, not the
// component's self-report, verifies a derived segment before appending it.
func TestCompactionRejectsUnanchoredSegment(t *testing.T) {
	compactor := &stubCompactor{fn: func(_ context.Context, snapshot ContextSnapshot) (*DerivedSegment, error) {
		segment, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "derived summary", time.Now().UTC(), nil)
		if err != nil {
			return nil, err
		}
		segment.BasePrefixHash = "sha256:not-the-snapshot-prefix"
		return &segment, nil
	}}
	h, _ := newCompactionHarness(t, compactor, 1, nil)
	turn := h.start(t, testSession, "req-1", "in-1")
	h.waitTerminal(t, turn.RunID)
	events := h.events(t, turn.RunID)
	if got := countEvents(events, EventContextCompacted); got != 0 {
		t.Fatalf("context.compacted events for an unanchored segment = %d; want 0", got)
	}
	if got := countEvents(events, EventContextCompactionFailed); got != 1 {
		t.Fatalf("context.compaction_failed events = %d; want 1", got)
	}
	for _, ev := range events {
		if ev.Type == EventContextCompactionFailed {
			var record compactionFailedRecord
			_ = json.Unmarshal(ev.Payload, &record)
			if record.Reason != CompactionReasonInvalidSegment {
				t.Fatalf("failure reason = %q; want %q", record.Reason, CompactionReasonInvalidSegment)
			}
		}
	}
}

// TestCompactionAuditSignalCarriesNoText pins ADR-081's audit trace: a
// successful compaction appends one bounded context_compacted signal between
// provider_reply and the terminal signal, carrying digest/length and usage
// counts but never the derived text.
func TestCompactionAuditSignalCarriesNoText(t *testing.T) {
	sink := &fakeSignalSink{}
	compactor := &stubCompactor{}
	h, _ := newCompactionHarness(t, compactor, 1, sink)
	turn := h.start(t, testSession, "req-1", "in-1")
	h.waitTerminal(t, turn.RunID)
	signals := sink.snapshot()
	compactionIndex, terminalIndex := -1, -1
	for i, signal := range signals {
		event, _ := signal.draft.Payload["event"].(string)
		switch event {
		case SignalEventContextCompacted:
			compactionIndex = i
			if signal.draft.Payload["session_id"] != string(turn.SessionID) || signal.draft.Payload["turn_id"] != string(turn.TurnID) {
				t.Fatalf("compaction signal association = (%v,%v); want session_id=%s turn_id=%s",
					signal.draft.Payload["session_id"], signal.draft.Payload["turn_id"], turn.SessionID, turn.TurnID)
			}
			if signal.draft.Payload["content_length"] != len("derived summary") {
				t.Fatalf("signal content_length = %v; want the derived text length", signal.draft.Payload["content_length"])
			}
			if _, hasText := signal.draft.Payload["text"]; hasText {
				t.Fatal("compaction audit signal carried the derived text")
			}
			if strings.Contains(fmt.Sprint(signal.draft.Payload), "derived summary") {
				t.Fatalf("compaction audit payload contains the derived text: %v", signal.draft.Payload)
			}
			if signal.draft.Payload["prompt_tokens"] != int64(3) || signal.draft.Payload["total_tokens"] != int64(8) {
				t.Fatalf("compaction audit signal usage = %v; want the reported token counts", signal.draft.Payload)
			}
		case SignalEventTurnCompleted:
			terminalIndex = i
		}
	}
	if compactionIndex < 0 || terminalIndex < 0 || compactionIndex > terminalIndex {
		t.Fatalf("signal order = (compaction=%d, terminal=%d); want context_compacted before the terminal signal", compactionIndex, terminalIndex)
	}
	if _, ok := signals[compactionIndex].draft.Payload["content_sha256"].(string); !ok {
		t.Fatalf("compaction signal missing content digest: %v", signals[compactionIndex].draft.Payload)
	}
}

// TestCompactionSnapshotFromToolRoundPreservesPairing shows the real trigger
// path: after a tool round the frozen snapshot carries the paired call/result,
// the compacted event anchors to the same prefix hash, and the original
// tool_call.settled / tool_batch.settled events remain untouched.
func TestCompactionSnapshotFromToolRoundPreservesPairing(t *testing.T) {
	executor, root := readOnlyExecutor(t)
	rootPtr, err := tools.NewRoot(root)
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	compiled, err := tools.New(rootPtr)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	definitions, err := ToolDefinitions(compiled.Tools())
	if err != nil {
		t.Fatalf("ToolDefinitions: %v", err)
	}
	propose := scriptedStep(func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
		if err := emit("Looking up "); err != nil {
			return GenerateResult{}, err
		}
		return GenerateResult{Text: "Looking up ", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")}}, nil
	})
	model := newScriptedModel(propose, textStep("All done."))
	captured := make(chan ContextSnapshot, 1)
	compactor := &stubCompactor{fn: func(_ context.Context, snapshot ContextSnapshot) (*DerivedSegment, error) {
		captured <- snapshot
		segment, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "derived after tool round", time.Now().UTC(), compactionTestAccounting())
		if err != nil {
			return nil, err
		}
		return &segment, nil
	}}
	store := NewMemoryStore()
	svc, err := newLegacyServiceForTest(Config{
		Store:           store,
		Model:           model,
		ToolExecutor:    executor,
		ToolPermit:      readOnlyPermit(),
		ToolDefinitions: definitions,
		Compaction:      &CompactionConfig{Compactor: compactor, ThresholdBytes: 1, GovernanceVersion: compactionTestVersion},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	h := &harness{svc: svc, store: store}
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("turn state = %s; want completed", view.Turn.State)
	}
	snapshot := <-captured
	if err := snapshot.VerifyFrozen(); err != nil {
		t.Fatalf("captured snapshot is not frozen: %v", err)
	}
	if snapshot.Prompt != "hello" || len(snapshot.ToolBatches) != 1 {
		t.Fatalf("snapshot = (prompt %q, batches %d); want the admitted prompt and one tool round", snapshot.Prompt, len(snapshot.ToolBatches))
	}
	batch := snapshot.ToolBatches[0]
	if batch.Text != "Looking up " || len(batch.Calls) != 1 || len(batch.Results) != 1 ||
		batch.Calls[0].ToolCallID != "call-1" || batch.Results[0].ToolCallID != "call-1" ||
		batch.Calls[0].Tool != "read_file" || batch.Results[0].Tool != "read_file" ||
		batch.Results[0].ToolDisposition != ToolExecuted {
		t.Fatalf("snapshot tool batch lost its paired call/result: %+v", batch)
	}
	events := h.events(t, turn.RunID)
	if countEvents(events, EventToolCallSettled) != 1 || countEvents(events, EventToolBatchSettled) != 1 {
		t.Fatal("original tool settlement events disappeared after compaction")
	}
	var applied compactionAppliedRecord
	for _, ev := range events {
		if ev.Type == EventContextCompacted {
			if err := json.Unmarshal(ev.Payload, &applied); err != nil {
				t.Fatalf("decode context.compacted: %v", err)
			}
		}
	}
	if applied.PrefixHash != snapshot.PrefixHash || applied.Segment.BasePrefixHash != snapshot.PrefixHash {
		t.Fatalf("compacted event prefix = %q/%q; want captured snapshot prefix %q", applied.PrefixHash, applied.Segment.BasePrefixHash, snapshot.PrefixHash)
	}
	if last := events[len(events)-1]; last.Type != EventTurnCompleted {
		t.Fatalf("last event = %s; want turn.completed", last.Type)
	}
}

// captureModel records every GenerateRequest (with its derived segments) and
// returns a deterministic text reply. It lets tests prove what reaches the
// model seam without any provider.
type captureModel struct {
	mu       sync.Mutex
	requests []GenerateRequest
}

func (m *captureModel) Generate(_ context.Context, req GenerateRequest, emit func(string) error) (GenerateResult, error) {
	copied := append([]DerivedSegment(nil), req.DerivedSegments...)
	req.DerivedSegments = copied
	m.mu.Lock()
	m.requests = append(m.requests, req)
	m.mu.Unlock()
	if err := emit("captured reply"); err != nil {
		return GenerateResult{}, err
	}
	return GenerateResult{Text: "captured reply"}, nil
}

func (m *captureModel) Requests() []GenerateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]GenerateRequest(nil), m.requests...)
}

// waitTerminalTight waits for a terminal turn with a short poll so tests that
// drive many sessions stay fast.
func waitTerminalTight(t *testing.T, h *harness, runID RunID) TurnView {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		view := h.run(t, runID)
		if view.Turn.State.Terminal() {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s did not reach a terminal state in time: %+v", runID, view.Turn)
		}
		runtime.Gosched()
		time.Sleep(50 * time.Microsecond)
	}
}

func newPersistentCompactionService(t *testing.T, store Store, model Model, compactor Compactor) *Service {
	t.Helper()
	svc, err := NewService(Config{
		Store:      store,
		Model:      model,
		Compaction: &CompactionConfig{Compactor: compactor, ThresholdBytes: 1, GovernanceVersion: compactionTestVersion},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// TestCompactionOnceIsPersistedAcrossServiceRestart pins the durable
// once-per-session fact check: a brand-new Service over the same Store must see
// the first turn's context.compacted event and refuse a second attempt, while
// the second turn's model request receives the persisted derived segment in
// history order. The first turn's original events stay intact.
func TestCompactionOnceIsPersistedAcrossServiceRestart(t *testing.T) {
	store := NewMemoryStore()
	firstCompactor := &stubCompactor{}
	firstModel := &captureModel{}
	firstSvc := newPersistentCompactionService(t, store, firstModel, firstCompactor)
	firstHarness := &harness{svc: firstSvc, store: store}
	turn1 := firstHarness.start(t, testSession, "restart-req-1", "restart-in-1")
	if view := firstHarness.waitTerminal(t, turn1.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("turn1 state = %s; want completed", view.Turn.State)
	}
	if got := firstCompactor.Calls(); got != 1 {
		t.Fatalf("first service compactor calls = %d; want 1", got)
	}
	reqs1 := firstModel.Requests()
	if len(reqs1) == 0 || len(reqs1[0].DerivedSegments) != 0 {
		t.Fatalf("first turn request derived segments = %+v; want none before any compaction", reqs1)
	}
	firstSvc.Close()

	secondCompactor := &stubCompactor{}
	secondModel := &captureModel{}
	secondSvc := newPersistentCompactionService(t, store, secondModel, secondCompactor)
	secondHarness := &harness{svc: secondSvc, store: store}
	turn2 := secondHarness.start(t, testSession, "restart-req-2", "restart-in-2")
	if view := secondHarness.waitTerminal(t, turn2.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("turn2 state = %s; want completed", view.Turn.State)
	}
	if got := secondCompactor.Calls(); got != 0 {
		t.Fatalf("second service compactor calls = %d; want 0 (persisted context.compacted fact must suppress retrigger)", got)
	}
	events2 := secondHarness.events(t, turn2.RunID)
	if countEvents(events2, EventContextCompacted) != 0 || countEvents(events2, EventContextCompactionFailed) != 0 {
		t.Fatalf("turn2 emitted compaction events %v; want none", events2)
	}
	reqs2 := secondModel.Requests()
	if len(reqs2) == 0 {
		t.Fatal("second turn made no model request")
	}
	derived := reqs2[len(reqs2)-1].DerivedSegments
	if len(derived) != 1 || derived[0].ID != DerivedSegmentID(mustSnapshot(t, "hello", nil), compactionTestKind, compactionTestCompVer) ||
		derived[0].Text != "derived summary" || derived[0].Kind != compactionTestKind {
		t.Fatalf("second turn model request derived segments = %+v; want the persisted summary", derived)
	}
	events1 := secondHarness.events(t, turn1.RunID)
	if !hasEvent(events1, EventTurnStarted) || !hasEvent(events1, EventMessageCompleted) || countEvents(events1, EventContextCompacted) != 1 {
		t.Fatal("first turn original events or applied compaction event changed after restart")
	}
}

func mustSnapshot(t *testing.T, prompt string, batches []ToolBatchSummary) ContextSnapshot {
	t.Helper()
	snapshot, err := NewContextSnapshot(compactionTestVersion, testScope, testSession, prompt, batches)
	if err != nil {
		t.Fatalf("NewContextSnapshot: %v", err)
	}
	return snapshot
}

// TestCompactionFailureIsPersistedAcrossServiceRestart pins that a failed
// attempt (context.compaction_failed) also consumes the session's one attempt:
// a new Service over the same Store does not retry, even with a working
// compactor, and no derived segment is visible to the next model request.
func TestCompactionFailureIsPersistedAcrossServiceRestart(t *testing.T) {
	store := NewMemoryStore()
	failing := &stubCompactor{fn: func(context.Context, ContextSnapshot) (*DerivedSegment, error) {
		return nil, NewModelFailure("provider_error", errors.New("provider detail"))
	}}
	firstSvc := newPersistentCompactionService(t, store, NewFakeModel(), failing)
	firstHarness := &harness{svc: firstSvc, store: store}
	turn1 := firstHarness.start(t, testSession, "fail-restart-req-1", "fail-restart-in-1")
	firstHarness.waitTerminal(t, turn1.RunID)
	if got := countEvents(firstHarness.events(t, turn1.RunID), EventContextCompactionFailed); got != 1 {
		t.Fatalf("turn1 failure events = %d; want 1", got)
	}
	firstSvc.Close()

	secondCompactor := &stubCompactor{}
	secondModel := &captureModel{}
	secondSvc := newPersistentCompactionService(t, store, secondModel, secondCompactor)
	secondHarness := &harness{svc: secondSvc, store: store}
	turn2 := secondHarness.start(t, testSession, "fail-restart-req-2", "fail-restart-in-2")
	secondHarness.waitTerminal(t, turn2.RunID)
	if got := secondCompactor.Calls(); got != 0 {
		t.Fatalf("second service compactor calls after persisted failure = %d; want 0 (no automatic retry)", got)
	}
	events2 := secondHarness.events(t, turn2.RunID)
	if countEvents(events2, EventContextCompacted) != 0 || countEvents(events2, EventContextCompactionFailed) != 0 {
		t.Fatalf("turn2 events = %v; want no compaction attempt", events2)
	}
	if derived := secondModel.Requests()[0].DerivedSegments; len(derived) != 0 {
		t.Fatalf("second turn derived segments = %+v; want none after a failed attempt", derived)
	}
}

func newUUIDForCompactionTest(t *testing.T) string {
	t.Helper()
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		t.Fatalf("NewUUIDv4: %v", err)
	}
	return storeid.FormatUUID(raw)
}

// TestCompactionOnceIsNotEvictedByManyOtherSessions pins the removal of the
// old bounded in-memory FIFO latch: after more than 1024 other sessions have
// triggered their own compaction, the original session still does not trigger
// again because its applied event is a persistent Store fact.
func TestCompactionOnceIsNotEvictedByManyOtherSessions(t *testing.T) {
	store := NewMemoryStore()
	compactor := &stubCompactor{}
	model := &captureModel{}
	svc := newPersistentCompactionService(t, store, model, compactor)
	h := &harness{svc: svc, store: store}

	original := testSession
	turn1 := h.start(t, original, "flood-original-req-1", "flood-original-in-1")
	waitTerminalTight(t, h, turn1.RunID)
	if got := compactor.Calls(); got != 1 {
		t.Fatalf("original session compactor calls = %d; want 1", got)
	}
	const otherSessions = 1030
	for i := 0; i < otherSessions; i++ {
		session := sessioninput.SessionRef(newUUIDForCompactionTest(t))
		turn := startCompactionTurn(t, svc, session, fmt.Sprintf("flood-req-%d", i), fmt.Sprintf("flood-in-%d", i))
		if view := waitTerminalTight(t, h, turn.RunID); view.Turn.State != StateCompleted {
			t.Fatalf("other session %d state = %s; want completed", i, view.Turn.State)
		}
	}
	if got := compactor.Calls(); got != 1+otherSessions {
		t.Fatalf("compactor calls after %d other sessions = %d; want %d", otherSessions, got, 1+otherSessions)
	}
	turn2 := h.start(t, original, "flood-original-req-2", "flood-original-in-2")
	if view := waitTerminalTight(t, h, turn2.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("original second turn state = %s; want completed", view.Turn.State)
	}
	if got := compactor.Calls(); got != 1+otherSessions {
		t.Fatalf("original session retriggered after other sessions (%d calls); the once fact must not be evicted", got-otherSessions)
	}
	if got := countEvents(h.events(t, turn2.RunID), EventContextCompacted); got != 0 {
		t.Fatalf("original second turn applied events = %d; want 0", got)
	}
	reqs := model.Requests()
	if derived := reqs[len(reqs)-1].DerivedSegments; len(derived) != 1 || derived[0].Text != "derived summary" {
		t.Fatalf("original second turn derived segments = %+v; want its persisted summary", derived)
	}
}

// startCompactionTurn starts one turn for an arbitrary session with an
// admitted input that belongs to that session.
func startCompactionTurn(t *testing.T, svc *Service, session sessioninput.SessionRef, requestOp, inputOp string) Turn {
	t.Helper()
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	input := AdmittedInput{OperationID: inputOp, Scope: testScope, Session: session, Content: content}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := svc.StartTurn(ctx, testScope, session, requestOp, input)
	if err != nil {
		t.Fatalf("StartTurn(%s): %v", session, err)
	}
	return result.Turn
}

// blockingCompactor blocks its first Compact until released, proving two
// concurrent over-threshold turns of one session are serialized and only one
// managed compaction happens.
type blockingCompactor struct {
	calls   atomic.Int64
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingCompactor) Compact(_ context.Context, snapshot ContextSnapshot) (*DerivedSegment, error) {
	n := b.calls.Add(1)
	if n == 1 {
		b.once.Do(func() { close(b.entered) })
		<-b.release
	}
	segment, err := NewDerivedSegment(snapshot, compactionTestKind, compactionTestCompVer, "derived summary", time.Now().UTC(), nil)
	if err != nil {
		return nil, err
	}
	return &segment, nil
}

// TestCompactionConcurrentTurnsOfOneSessionTriggerOnce pins the in-process
// serialization around the persistent fact check: two over-threshold runs of the
// same session racing through maybeCompact yield one compactor call and one
// context.compacted event.
func TestCompactionConcurrentTurnsOfOneSessionTriggerOnce(t *testing.T) {
	store := NewMemoryStore()
	compactor := &blockingCompactor{entered: make(chan struct{}), release: make(chan struct{})}
	svc := newPersistentCompactionService(t, store, NewFakeModel(), compactor)
	h := &harness{svc: svc, store: store}
	turn1 := h.start(t, testSession, "race-req-1", "race-in-1")
	turn2 := h.start(t, testSession, "race-req-2", "race-in-2")
	select {
	case <-compactor.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking compactor was never entered")
	}
	close(compactor.release)
	view1 := waitTerminalTight(t, h, turn1.RunID)
	view2 := waitTerminalTight(t, h, turn2.RunID)
	if view1.Turn.State != StateCompleted || view2.Turn.State != StateCompleted {
		t.Fatalf("turn states = (%s,%s); want both completed", view1.Turn.State, view2.Turn.State)
	}
	if got := compactor.calls.Load(); got != 1 {
		t.Fatalf("concurrent compactor calls = %d; want 1", got)
	}
	total := countEvents(h.events(t, turn1.RunID), EventContextCompacted) + countEvents(h.events(t, turn2.RunID), EventContextCompacted)
	if total != 1 {
		t.Fatalf("concurrent context.compacted events = %d; want 1", total)
	}
}

// TestCompactionFailureSignalCarriesAssociationMetadataAndNoText pins the
// failure audit path: context_compaction_failed carries session_id/turn_id and
// the bounded reason, but never the provider detail or a summary body.
func TestCompactionFailureSignalCarriesAssociationMetadataAndNoText(t *testing.T) {
	sink := &fakeSignalSink{}
	failing := &stubCompactor{fn: func(context.Context, ContextSnapshot) (*DerivedSegment, error) {
		return nil, NewModelFailure("provider_error", errors.New("secret-provider-detail"))
	}}
	modelCalls := &atomic.Int64{}
	svc, err := NewService(Config{
		Store:      NewMemoryStore(),
		Model:      NewFakeModel(),
		Counters:   Counters{ModelCalls: modelCalls},
		Signals:    sink,
		Compaction: &CompactionConfig{Compactor: failing, ThresholdBytes: 1, GovernanceVersion: compactionTestVersion},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	turn := startSignalTurn(t, svc, "failure-signal-op")
	waitSignalState(t, svc, turn.RunID, StateCompleted)
	found := 0
	for _, signal := range sink.snapshot() {
		if signal.draft.Payload["event"] != SignalEventContextCompactionFailed {
			continue
		}
		found++
		if signal.draft.Payload["session_id"] != string(turn.SessionID) || signal.draft.Payload["turn_id"] != string(turn.TurnID) {
			t.Fatalf("failure signal association = (%v,%v); want session_id/turn_id of the compacted turn",
				signal.draft.Payload["session_id"], signal.draft.Payload["turn_id"])
		}
		if signal.draft.Payload["reason"] != "provider_error" || signal.draft.Payload["status"] != SignalStatusFailed {
			t.Fatalf("failure signal payload = %v; want bounded reason/status", signal.draft.Payload)
		}
		payloadText := fmt.Sprint(signal.draft.Payload)
		if strings.Contains(payloadText, "secret-provider-detail") || strings.Contains(payloadText, "derived summary") {
			t.Fatalf("failure signal leaked provider/summary text: %s", payloadText)
		}
	}
	if found != 1 {
		t.Fatalf("context_compaction_failed signals = %d; want 1", found)
	}
}
