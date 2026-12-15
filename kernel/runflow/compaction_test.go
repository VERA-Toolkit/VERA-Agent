// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

// TestDerivedSegmentAppendsWithoutRewritingPrefix pins AC1: a derived segment
// has a stable id, cannot change the original prompt/prefix hash/pairing, is
// appended (never rewriting existing segments), and is idempotent by id.
func TestDerivedSegmentAppendsWithoutRewritingPrefix(t *testing.T) {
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

	var existing []DerivedSegment
	appended, err := AppendDerivedSegment(existing, snapshot, segment)
	if err != nil || len(appended) != 1 || appended[0].ID != segment.ID {
		t.Fatalf("AppendDerivedSegment = (%d,%v); want one appended segment", len(appended), err)
	}
	if len(existing) != 0 {
		t.Fatal("AppendDerivedSegment mutated the caller's existing slice")
	}
	if snapshot.PrefixHash != originalHash || snapshot.Prompt != "hello" ||
		len(snapshot.ToolBatches) != 1 || snapshot.ToolBatches[0].Calls[0].ToolCallID != "call-1" ||
		snapshot.ToolBatches[0].Results[0].ToolCallID != "call-1" {
		t.Fatal("appending a derived segment changed the original snapshot/pairing")
	}
	if err := snapshot.VerifyFrozen(); err != nil {
		t.Fatalf("VerifyFrozen after append: %v", err)
	}
	replayed, err := AppendDerivedSegment(appended, snapshot, segment)
	if err != nil || len(replayed) != 1 || replayed[0].ID != segment.ID {
		t.Fatalf("idempotent append = (%d,%v); want the unchanged one-segment log", len(replayed), err)
	}
	conflicting := segment
	conflicting.Text = "rewritten"
	if _, err := AppendDerivedSegment(appended, snapshot, conflicting); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting same-id append error = %v; want ErrConflict", err)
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
	if _, err := AppendDerivedSegment(appended, snapshot, DerivedSegment{ID: "random-id", Kind: compactionTestKind, Version: compactionTestCompVer, GovernanceVersion: compactionTestVersion, BasePrefixHash: originalHash, Text: "x", CreatedAt: at}); err == nil {
		t.Fatal("AppendDerivedSegment accepted a non-stable id")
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
			if signal.draft.Payload["content_length"] != len("derived summary") {
				t.Fatalf("signal content_length = %v; want the derived text length", signal.draft.Payload["content_length"])
			}
			if _, hasText := signal.draft.Payload["text"]; hasText {
				t.Fatal("compaction audit signal carried the derived text")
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
	svc, err := NewService(Config{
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
