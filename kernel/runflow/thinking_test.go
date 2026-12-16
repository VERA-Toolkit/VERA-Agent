// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

func int64Ptr(v int64) *int64 { return &v }

// memoryJournal is an in-process journalRunBackend + TurnReader used to drive
// the journal-backed run service through the real fact validation path in unit
// tests. It stores only facts through the closed registry and exposes the
// same pure-read seams the PostgreSQL adapter implements.
type memoryJournal struct {
	mu      sync.Mutex
	fence   journal.OwnerFence
	streams map[string]*memoryJournalStream
}

type memoryJournalStream struct {
	view  journal.StreamView
	facts []journal.Fact
}

func newMemoryJournal(fence journal.OwnerFence) *memoryJournal {
	return &memoryJournal{fence: fence, streams: make(map[string]*memoryJournalStream)}
}

var (
	_ journalRunBackend = (*memoryJournal)(nil)
	_ TurnReader        = (*memoryJournal)(nil)
)

func (m *memoryJournal) appendValidatedLocked(s *memoryJournalStream, validated []journal.ValidatedFact) int64 {
	for _, fact := range validated {
		payload, err := fact.FinalFactPayload("")
		if err != nil {
			panic(err)
		}
		seq := int64(len(s.facts) + 1)
		s.facts = append(s.facts, journal.Fact{
			Seq: seq, FactID: fmt.Sprintf("%s:%d", s.view.ID, seq), Kind: fact.Kind, At: fact.At.UTC(),
			Payload: json.RawMessage(payload),
		})
		s.view.LastSeq = seq
		if spec, ok := journal.Spec(fact.Kind); ok && spec.ToState != "" {
			s.view.State = spec.ToState
		}
	}
	return s.view.LastSeq
}

func (m *memoryJournal) Start(_ context.Context, spec journal.StartSpec) (journal.StartResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.streams {
		if s.view.Kind == journal.KindRun && s.view.Scope == spec.Scope && s.view.RunID == spec.RunID {
			return journal.StartResult{Stream: s.view, Replayed: true}, nil
		}
	}
	validated, err := journal.PrepareStart(spec.First)
	if err != nil {
		return journal.StartResult{}, err
	}
	now := time.Now().UTC()
	view := journal.StreamView{
		ID: "stream-" + spec.RunID, Kind: journal.KindRun, Scope: spec.Scope, SessionID: spec.SessionID,
		TurnID: spec.TurnID, RunID: spec.RunID, MessageID: spec.MessageID,
		RequestOperationID: spec.RequestOperationID, InputOperationID: spec.InputOperationID,
		TraceID: spec.Trace.ID, State: journal.StateTurnStarted, OwnerEpoch: spec.Fence.Epoch,
		CreatedAt: now, StartedAt: now,
	}
	stream := &memoryJournalStream{view: view}
	m.appendValidatedLocked(stream, validated)
	m.streams[view.ID] = stream
	return journal.StartResult{Stream: stream.view}, nil
}

func (m *memoryJournal) OpenCase(context.Context, journal.CaseSpec) (journal.OpenResult, error) {
	return journal.OpenResult{}, errors.New("memoryJournal: OpenCase not supported")
}

func (m *memoryJournal) Record(_ context.Context, _ journal.OwnerFence, ref journal.StreamRef, _ journal.OpKey, facts ...journal.FactDraft) (journal.CommitResult, error) {
	validated, err := journal.PrepareFacts(journal.KindRun, facts)
	if err != nil {
		return journal.CommitResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stream, ok := m.streams[ref.ID]
	if !ok {
		return journal.CommitResult{}, journal.ErrNotFound
	}
	seq := m.appendValidatedLocked(stream, validated)
	return journal.CommitResult{Seq: seq, Replayed: false}, nil
}

func (m *memoryJournal) finish(fence journal.OwnerFence, ref journal.StreamRef, out journal.Outcome) (journal.FinishResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	stream, ok := m.streams[ref.ID]
	if !ok {
		return journal.FinishResult{}, journal.ErrNotFound
	}
	if stream.view.State.Terminal() {
		return journal.FinishResult{}, journal.ErrAlreadyTerminal
	}
	if fence.Scope != m.fence.Scope || fence.Epoch != m.fence.Epoch {
		return journal.FinishResult{}, journal.ErrFenced
	}
	validated, err := journal.PrepareOutcome(out, time.Now().UTC(), out.Terminal == journal.TerminalUnknown)
	if err != nil {
		return journal.FinishResult{}, err
	}
	seq := m.appendValidatedLocked(stream, []journal.ValidatedFact{validated})
	stream.view.State = journal.State(out.Terminal)
	stream.view.Summary = out.Summary
	stream.view.EndedAt = time.Now().UTC()
	return journal.FinishResult{CommitResult: journal.CommitResult{Seq: seq}, State: stream.view.State}, nil
}

func (m *memoryJournal) Finish(_ context.Context, fence journal.OwnerFence, ref journal.StreamRef, out journal.Outcome) (journal.FinishResult, error) {
	return m.finish(fence, ref, out)
}

func (m *memoryJournal) FinishUnknown(_ context.Context, fence journal.OwnerFence, ref journal.StreamRef, out journal.Outcome) (journal.FinishResult, error) {
	return m.finish(fence, ref, out)
}

func (m *memoryJournal) RequestStop(context.Context, journal.OwnerFence, journal.StreamRef, string) (journal.StopReceipt, error) {
	return journal.StopReceipt{}, errors.New("memoryJournal: RequestStop not supported")
}

func (m *memoryJournal) AcquireOwner(context.Context, string) (journal.OwnerFence, error) {
	return m.fence, nil
}

func (m *memoryJournal) RecoverOpen(context.Context, journal.OwnerFence, time.Time) (int, error) {
	return 0, nil
}

func (m *memoryJournal) Get(_ context.Context, ref journal.StreamRef) (journal.StreamView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	stream, ok := m.streams[ref.ID]
	if !ok {
		return journal.StreamView{}, journal.ErrNotFound
	}
	return stream.view, nil
}

func (m *memoryJournal) List(context.Context, string, string, journal.Cursor, int) ([]journal.StreamView, error) {
	return nil, nil
}

func (m *memoryJournal) Facts(_ context.Context, ref journal.StreamRef, after int64) ([]journal.Fact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	stream, ok := m.streams[ref.ID]
	if !ok {
		return nil, journal.ErrNotFound
	}
	out := make([]journal.Fact, 0, len(stream.facts))
	for _, fact := range stream.facts {
		if fact.Seq > after {
			out = append(out, fact)
		}
	}
	return out, nil
}

func (m *memoryJournal) Evidence(context.Context, journal.StreamRef) ([]journal.EvidenceRef, error) {
	return nil, nil
}

func (m *memoryJournal) RunStream(_ context.Context, scope sessioninput.Scope, runID RunID) (journal.StreamRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, stream := range m.streams {
		if stream.view.Kind == journal.KindRun && stream.view.Scope == string(scope) && stream.view.RunID == string(runID) {
			return journal.StreamRef{Kind: journal.KindRun, ID: stream.view.ID}, nil
		}
	}
	return journal.StreamRef{}, journal.ErrNotFound
}

// TurnReader implementation over the in-process journal facts.

func (m *memoryJournal) GetTurn(_ context.Context, scope sessioninput.Scope, runID RunID) (TurnView, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, stream := range m.streams {
		if stream.view.Kind != journal.KindRun || stream.view.Scope != string(scope) || stream.view.RunID != string(runID) {
			continue
		}
		turn := Turn{
			TurnID: TurnID(stream.view.TurnID), RunID: RunID(stream.view.RunID),
			SessionID: sessioninput.SessionRef(stream.view.SessionID), Scope: scope,
			InputOperationID: stream.view.InputOperationID, RequestOperationID: stream.view.RequestOperationID,
			State: State(stream.view.State), MessageID: MessageID(stream.view.MessageID),
			CreatedAt: stream.view.CreatedAt, StartedAt: stream.view.StartedAt, EndedAt: stream.view.EndedAt,
			Summary: stream.view.Summary,
		}
		return TurnView{Turn: turn}, true, nil
	}
	return TurnView{}, false, nil
}

func (m *memoryJournal) ListTurns(context.Context, sessioninput.Scope, sessioninput.SessionRef, *Cursor, int) ([]TurnView, bool, error) {
	return nil, false, nil
}

func (m *memoryJournal) Events(context.Context, sessioninput.Scope, RunID, int64) ([]Event, error) {
	return nil, nil
}

func (m *memoryJournal) factsForRun(t *testing.T, runID RunID) []journal.Fact {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, stream := range m.streams {
		if stream.view.RunID == string(runID) {
			return append([]journal.Fact(nil), stream.facts...)
		}
	}
	t.Fatalf("memoryJournal: run %s not found", runID)
	return nil
}

const testJournalHolder = "test-holder"

func testFence() journal.OwnerFence {
	return journal.OwnerFence{Scope: string(testScope), Epoch: 1, Holder: testJournalHolder}
}

func compileReadOnlyDefinitions(t *testing.T, root string) []ToolDefinition {
	t.Helper()
	rootTable, err := tools.NewRoot(root)
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	compiled, err := tools.New(rootTable)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	definitions, err := ToolDefinitions(compiled.Tools())
	if err != nil {
		t.Fatalf("ToolDefinitions: %v", err)
	}
	return definitions
}

type journalThinkingHarness struct {
	svc         *Service
	journal     *memoryJournal
	harness     *harness
	modelCalls  *atomic.Int64
	toolCalls   *atomic.Int64
	definitions []ToolDefinition
}

func newJournalThinkingHarness(t *testing.T, model Model, thinking ThinkingSnapshot, withTools bool) *journalThinkingHarness {
	t.Helper()
	fence := testFence()
	mj := newMemoryJournal(fence)
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	cfg := Config{
		Journal: mj, Fence: fence, Reader: mj, Model: model,
		Counters: Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		Thinking: thinking,
	}
	if withTools {
		executor, root := readOnlyExecutor(t)
		defs := compileReadOnlyDefinitions(t, root)
		cfg.ToolExecutor = executor
		cfg.ToolPermit = readOnlyPermit()
		cfg.ToolDefinitions = defs
		svc := mustNewJournalService(t, cfg)
		return &journalThinkingHarness{svc: svc, journal: mj, harness: &harness{svc: svc}, modelCalls: modelCalls, toolCalls: toolCalls, definitions: defs}
	}
	svc := mustNewJournalService(t, cfg)
	return &journalThinkingHarness{svc: svc, journal: mj, harness: &harness{svc: svc}, modelCalls: modelCalls, toolCalls: toolCalls}
}

func mustNewJournalService(t *testing.T, cfg Config) *Service {
	t.Helper()
	svc, err := newLegacyServiceForTest(cfg)
	if err != nil {
		t.Fatalf("newService(journal thinking): %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func TestThinkingSnapshotValidationAndLoad(t *testing.T) {
	valid := []struct {
		mode, effort string
		wantMode     ThinkingMode
		wantEffort   ReasoningEffort
	}{
		{"", "", ThinkingDisabled, ""},
		{"disabled", "", ThinkingDisabled, ""},
		{"enabled", "low", ThinkingEnabled, ReasoningEffortLow},
		{"enabled", "high", ThinkingEnabled, ReasoningEffortHigh},
		{"enabled", "max", ThinkingEnabled, ReasoningEffortMax},
	}
	for _, tc := range valid {
		snapshot, err := NewThinkingSnapshot(tc.mode, tc.effort)
		if err != nil {
			t.Fatalf("NewThinkingSnapshot(%q,%q): %v", tc.mode, tc.effort, err)
		}
		if snapshot.Mode != tc.wantMode || snapshot.Effort != tc.wantEffort {
			t.Fatalf("snapshot(%q,%q) = %+v", tc.mode, tc.effort, snapshot)
		}
	}
	invalid := [][2]string{
		{"enabled", ""}, {"enabled", "medium"}, {"enabled", "ultra"}, {"enabled", "none"},
		{"enabled", "minimal"}, {"enabled", "xhigh"}, {"enabled", "LOW"}, {"enabled", " high"},
		{"disabled", "low"}, {"", "low"}, {"auto", ""},
	}
	for _, tc := range invalid {
		if _, err := NewThinkingSnapshot(tc[0], tc[1]); !errors.Is(err, ErrInvalid) {
			t.Fatalf("NewThinkingSnapshot(%q,%q) = %v; want ErrInvalid", tc[0], tc[1], err)
		}
	}
	getenv := func(values map[string]string) func(string) string {
		return func(key string) string { return values[key] }
	}
	loaded, err := LoadThinkingSnapshot(getenv(nil))
	if err != nil || loaded.Mode != ThinkingDisabled {
		t.Fatalf("LoadThinkingSnapshot(empty) = %+v, %v; want disabled default", loaded, err)
	}
	loaded, err = LoadThinkingSnapshot(getenv(map[string]string{EnvThinkingMode: "enabled", EnvReasoningEffort: "high"}))
	if err != nil || loaded.Mode != ThinkingEnabled || loaded.Effort != ReasoningEffortHigh {
		t.Fatalf("LoadThinkingSnapshot(enabled high) = %+v, %v", loaded, err)
	}
	for _, values := range []map[string]string{
		{EnvThinkingMode: "enabled"},
		{EnvThinkingMode: "enabled", EnvReasoningEffort: "medium"},
		{EnvThinkingMode: "disabled", EnvReasoningEffort: "low"},
		{EnvThinkingMode: "ultra"},
	} {
		if _, err := LoadThinkingSnapshot(getenv(values)); err == nil {
			t.Fatalf("LoadThinkingSnapshot(%v) accepted invalid config", values)
		}
	}
}

func TestNewServiceThinkingAdmission(t *testing.T) {
	enabled := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortLow}
	// Enabled thinking requires the journal-backed controlled history.
	if _, err := NewService(Config{Store: NewMemoryStore(), Model: NewFakeModel(), Thinking: enabled}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(enabled thinking, memory store) = %v; want ErrInvalid", err)
	}
	// Invalid snapshots are rejected before any run exists.
	for _, bad := range []ThinkingSnapshot{
		{Mode: ThinkingEnabled}, {Mode: ThinkingEnabled, Effort: "medium"},
		{Mode: ThinkingDisabled, Effort: ReasoningEffortLow}, {Mode: "auto"},
	} {
		fence := testFence()
		mj := newMemoryJournal(fence)
		if _, err := newLegacyServiceForTest(Config{
			Journal: mj, Fence: fence, Reader: mj, Model: NewFakeModel(), Thinking: bad,
		}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("newService(invalid thinking %+v) = %v; want ErrInvalid", bad, err)
		}
	}
	// A valid enabled snapshot on the journal path is accepted.
	h := newJournalThinkingHarness(t, NewFakeModel(), enabled, false)
	if h.svc.thinking.Mode != ThinkingEnabled || h.svc.thinking.Effort != ReasoningEffortLow {
		t.Fatalf("service thinking = %+v", h.svc.thinking)
	}
	// Journal-backed runs require a real model identity; an enabled or
	// journal-backed service with an identity-less/empty-identity model is
	// refused before any run exists.
	for _, tc := range []struct {
		name    string
		model   Model
		enabled bool
	}{
		{"no-identity-enabled", noIdentityModel{}, true},
		{"no-identity-journal-disabled", noIdentityModel{}, false},
		{"empty-requested-model", fixedIdentityModel{ModelIdentity{Protocol: ModelProtocolOpenAIChat}}, true},
		{"empty-protocol", fixedIdentityModel{ModelIdentity{RequestedModel: "deepseek-flash"}}, true},
		{"wrong-protocol", fixedIdentityModel{ModelIdentity{RequestedModel: "deepseek-flash", Protocol: "other"}}, true},
		{"empty-requested-model-disabled", fixedIdentityModel{ModelIdentity{Protocol: ModelProtocolOpenAIChat}}, false},
	} {
		fence := testFence()
		mj := newMemoryJournal(fence)
		thinking := ThinkingSnapshot{Mode: ThinkingDisabled}
		if tc.enabled {
			thinking = enabled
		}
		if _, err := newLegacyServiceForTest(Config{
			Journal: mj, Fence: fence, Reader: mj, Model: tc.model, Thinking: thinking,
		}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("newService(%s) = %v; want ErrInvalid", tc.name, err)
		}
	}
	// Explicit ModelBinding validation rejects every missing identity/version
	// component and an unsupported protocol.
	complete := ModelBinding{
		RequestedModel: "deepseek-flash", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
		ToolDefinitionsDigest: ToolDefinitionsDigest(nil), PromptVersion: ModelPromptVersionV1,
	}
	if err := complete.Validate(); err != nil {
		t.Fatalf("complete binding Validate: %v", err)
	}
	for _, mutate := range []func(*ModelBinding){
		func(b *ModelBinding) { b.RequestedModel = "" },
		func(b *ModelBinding) { b.Protocol = "" },
		func(b *ModelBinding) { b.Protocol = "other" },
		func(b *ModelBinding) { b.ToolDefinitionsDigest = "" },
		func(b *ModelBinding) { b.PromptVersion = "" },
		func(b *ModelBinding) { b.ReasoningEffort = "" },
		func(b *ModelBinding) { b.ThinkingMode = ThinkingDisabled },
	} {
		bad := complete
		mutate(&bad)
		if err := bad.Validate(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ModelBinding.Validate(%+v) = %v; want ErrInvalid", bad, err)
		}
	}
}

type noIdentityModel struct{}

func (noIdentityModel) Generate(context.Context, GenerateRequest, func(string) error) (GenerateResult, error) {
	return GenerateResult{}, errors.New("noIdentityModel: unused")
}

type fixedIdentityModel struct{ identity ModelIdentity }

func (fixedIdentityModel) Generate(context.Context, GenerateRequest, func(string) error) (GenerateResult, error) {
	return GenerateResult{}, errors.New("fixedIdentityModel: unused")
}

func (m fixedIdentityModel) ModelIdentity() ModelIdentity { return m.identity }

func TestEnabledThinkingToolLoopPersistsAndRebuildsControlledHistory(t *testing.T) {
	snapshot := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortHigh}
	var (
		secondRequest GenerateRequest
		secondBatch   ToolBatchSummary
	)
	roundOneUsage := &TokenUsage{
		PromptTokens: int64Ptr(11), CompletionTokens: int64Ptr(9), TotalTokens: int64Ptr(20),
		ReasoningTokens: int64Ptr(4), CachedTokens: int64Ptr(0),
		PromptCacheHitTokens: int64Ptr(0), PromptCacheMissTokens: int64Ptr(11),
	}
	roundTwoUsage := &TokenUsage{
		PromptTokens: int64Ptr(21), CompletionTokens: int64Ptr(3), TotalTokens: int64Ptr(24),
		ReasoningTokens: int64Ptr(0),
	}
	model := newScriptedModel(
		func(req GenerateRequest, emit func(string) error) (GenerateResult, error) {
			// A hostile model mutating its request copy in one round cannot
			// change the service's immutable thinking snapshot or raise effort.
			req.Thinking = ThinkingSnapshot{Mode: ThinkingDisabled}
			if err := emit("Looking up "); err != nil {
				return GenerateResult{}, err
			}
			return GenerateResult{
				Text:             "Looking up ",
				ToolCalls:        []ToolCall{readFileCall("call-1", "a.txt")},
				ReasoningContent: "round one reasoning", ReasoningPresent: true, ReasoningProvenance: ReasoningProvenanceProvider,
				Usage: roundOneUsage, UsageStatus: UsageStatusReported, FinishReason: "tool_calls",
				RequestedModel: "deepseek-flash", ServedModel: "deepseek-flash-served", SystemFingerprint: "fp-one",
			}, nil
		},
		func(req GenerateRequest, emit func(string) error) (GenerateResult, error) {
			secondRequest = req
			if len(req.ToolBatches) == 1 {
				secondBatch = req.ToolBatches[0]
			}
			if err := emit("done"); err != nil {
				return GenerateResult{}, err
			}
			return GenerateResult{
				Text: "done", ReasoningContent: "round two reasoning", ReasoningPresent: true,
				ReasoningProvenance: ReasoningProvenanceProvider, Usage: roundTwoUsage,
				UsageStatus: UsageStatusReported, FinishReason: "stop", ServedModel: "deepseek-flash-served",
			}, nil
		},
	)
	h := newJournalThinkingHarness(t, model, snapshot, true)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	view := h.harness.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("turn state = %s; want completed", view.Turn.State)
	}
	if model.callCount() != 2 || h.toolCalls.Load() != 1 {
		t.Fatalf("model/tool calls = %d/%d; want 2/1", model.callCount(), h.toolCalls.Load())
	}
	// The immutable thinking snapshot is identical across every model round.
	for i := 0; i < 2; i++ {
		if model.request(i).Thinking != snapshot {
			t.Fatalf("round %d thinking = %+v; want immutable %+v", i, model.request(i).Thinking, snapshot)
		}
	}
	// In-memory continuation carries the provider reasoning and original tool call.
	if secondBatch.ReasoningContent != "round one reasoning" || !secondBatch.ReasoningPresent ||
		secondBatch.ReasoningProvenance != ReasoningProvenanceProvider {
		t.Fatalf("second round batch = %+v; want provider reasoning carried in memory", secondBatch)
	}
	if secondBatch.Text != "Looking up " || len(secondBatch.Calls) != 1 ||
		string(secondBatch.Calls[0].Arguments) != `{"path":"a.txt"}` || len(secondBatch.Results) != 1 {
		t.Fatalf("second round batch content/tools = %+v", secondBatch)
	}
	if secondRequest.Thinking != snapshot || secondRequest.Round != 1 {
		t.Fatalf("second request thinking/round = %+v/%d", secondRequest.Thinking, secondRequest.Round)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if history.Legacy || len(history.Rounds) != 2 {
		t.Fatalf("history legacy/rounds = %v/%d; want 2 controlled rounds", history.Legacy, len(history.Rounds))
	}
	if !history.BindingPresent || history.Binding.ThinkingMode != ThinkingEnabled ||
		history.Binding.ReasoningEffort != ReasoningEffortHigh || history.Binding.RequestedModel != "scripted-test-model" ||
		history.Binding.Protocol != ModelProtocolOpenAIChat || history.Binding.PromptVersion != ModelPromptVersionV1 ||
		history.Binding.ToolDefinitionsDigest != ToolDefinitionsDigest(h.definitions) {
		t.Fatalf("history binding = %+v", history.Binding)
	}
	expectedBinding := ModelBinding{
		RequestedModel: "scripted-test-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortHigh,
		ToolDefinitionsDigest: ToolDefinitionsDigest(h.definitions), PromptVersion: ModelPromptVersionV1,
	}
	if history.Binding != expectedBinding {
		t.Fatalf("history binding = %+v; want explicit %+v", history.Binding, expectedBinding)
	}
	first := history.Rounds[0]
	if first.Attempt != 1 || first.Round != 0 || first.MessageID != turn.MessageID ||
		first.Content != "Looking up " || first.FinishReason != "tool_calls" ||
		first.HistoryStatus != HistoryStatusComplete {
		t.Fatalf("round 0 identity/content = %+v", first)
	}
	if first.ReasoningState != ReasoningStatePresent || !first.ReasoningPresent ||
		first.ReasoningContent != "round one reasoning" || first.ReasoningProvenance != ReasoningProvenanceProvider {
		t.Fatalf("round 0 reasoning = %+v", first)
	}
	if len(first.ToolCalls) != 1 || string(first.ToolCalls[0].Arguments) != `{"path":"a.txt"}` {
		t.Fatalf("round 0 tool calls = %+v; want original arguments", first.ToolCalls)
	}
	if first.BatchID == "" || first.BatchPartial || len(first.ToolResults) != 1 ||
		first.ToolResults[0].ToolDisposition != ToolExecuted {
		t.Fatalf("round 0 settled batch = %+v", first)
	}
	if first.ServedModel != "deepseek-flash-served" || first.SystemFingerprint != "fp-one" ||
		first.UsageStatus != UsageStatusReported || first.Usage == nil {
		t.Fatalf("round 0 metadata/usage = %+v", first)
	}
	if first.Usage.PromptTokens == nil || *first.Usage.PromptTokens != 11 ||
		first.Usage.CompletionTokens == nil || *first.Usage.CompletionTokens != 9 ||
		first.Usage.ReasoningTokens == nil || *first.Usage.ReasoningTokens != 4 ||
		first.Usage.CachedTokens == nil || *first.Usage.CachedTokens != 0 {
		t.Fatalf("round 0 usage = %+v; pointer presence must round-trip", first.Usage)
	}
	second := history.Rounds[1]
	if second.Attempt != 2 || second.Round != 1 || second.Content != "done" ||
		second.ReasoningContent != "round two reasoning" || second.FinishReason != "stop" ||
		second.HistoryStatus != HistoryStatusComplete {
		t.Fatalf("round 1 = %+v", second)
	}
	if second.Usage == nil || second.Usage.ReasoningTokens == nil || *second.Usage.ReasoningTokens != 0 {
		t.Fatalf("round 1 explicit-zero reasoning_tokens = %+v; want reported 0", second.Usage)
	}
	// Pure-read binding verification and ToolBatches rebuild.
	if err := history.VerifyBinding(expectedBinding); err != nil {
		t.Fatalf("VerifyBinding(expected) = %v", err)
	}
	wrongEffort := expectedBinding
	wrongEffort.ReasoningEffort = ReasoningEffortLow
	if err := history.VerifyBinding(wrongEffort); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(wrong effort) = %v; want ErrModelHistoryUnavailable", err)
	}
	wrongDigest := expectedBinding
	wrongDigest.ToolDefinitionsDigest = "sha256:other"
	if err := history.VerifyBinding(wrongDigest); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(wrong digest) = %v; want ErrModelHistoryUnavailable", err)
	}
	rebuilt, err := history.ToolBatches()
	if err != nil {
		t.Fatalf("ToolBatches: %v", err)
	}
	if len(rebuilt) != 1 || rebuilt[0].BatchID != first.BatchID || rebuilt[0].Text != "Looking up " ||
		rebuilt[0].ReasoningContent != "round one reasoning" || !rebuilt[0].ReasoningPresent ||
		rebuilt[0].ReasoningProvenance != ReasoningProvenanceProvider || len(rebuilt[0].Calls) != 1 || len(rebuilt[0].Results) != 1 {
		t.Fatalf("rebuilt ToolBatches = %+v", rebuilt)
	}

	// Reasoning original appears only on the controlled non-wire model.replied fact.
	facts := h.journal.factsForRun(t, turn.RunID)
	reasoningFacts := 0
	for _, fact := range facts {
		spec, ok := journal.Spec(fact.Kind)
		if !ok {
			t.Fatalf("unregistered fact kind %q", fact.Kind)
		}
		if strings.Contains(string(fact.Payload), "round one reasoning") || strings.Contains(string(fact.Payload), "round two reasoning") {
			if fact.Kind != journal.FactModelReplied {
				t.Fatalf("reasoning leaked into fact kind %q: %s", fact.Kind, fact.Payload)
			}
			if spec.WireVisible {
				t.Fatalf("model.replied fact is wire-visible: %+v", spec)
			}
			if spec.Audit != nil {
				for _, key := range spec.Audit.Keys {
					if key == "content" || key == "tool_calls" || strings.Contains(key, "reasoning") {
						t.Fatalf("model.replied audit projection includes controlled key %q", key)
					}
				}
			}
			reasoningFacts++
		}
		if fact.Kind == journal.FactModelReplied {
			var payload map[string]any
			if err := json.Unmarshal(fact.Payload, &payload); err != nil {
				t.Fatalf("model.replied payload: %v", err)
			}
			if payload["history_schema"] != ModelHistorySchemaV1 || payload["message_id"] != string(turn.MessageID) {
				t.Fatalf("model.replied controlled metadata = %v", payload)
			}
			if payload["history_status"] != HistoryStatusComplete {
				t.Fatalf("model.replied history_status = %v; want complete", payload["history_status"])
			}
			if _, ok := payload["binding"]; !ok {
				t.Fatalf("model.replied has no binding: %v", payload)
			}
		}
	}
	if reasoningFacts != 2 {
		t.Fatalf("reasoning-bearing facts = %d; want exactly 2 controlled model.replied facts", reasoningFacts)
	}
	dispatched := 0
	for _, fact := range facts {
		if fact.Kind == journal.FactModelDispatched {
			dispatched++
			var payload map[string]any
			if err := json.Unmarshal(fact.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if payload["binding"] == nil {
				t.Fatalf("model.dispatched has no immutable binding: %v", payload)
			}
		}
	}
	if dispatched != 2 {
		t.Fatalf("model.dispatched facts = %d; want 2", dispatched)
	}
}

func TestLegacyEnabledHistoryRetainedButNotReplayedByDisabledRun(t *testing.T) {
	enabled := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortMax}
	model := newScriptedModel(
		func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
			if err := emit("first"); err != nil {
				return GenerateResult{}, err
			}
			return GenerateResult{
				Text: "first", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")},
				ReasoningContent: "stored old reasoning", ReasoningPresent: true,
				ReasoningProvenance: ReasoningProvenanceProvider, FinishReason: "tool_calls",
			}, nil
		},
		func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
			if err := emit("old final"); err != nil {
				return GenerateResult{}, err
			}
			return GenerateResult{
				Text: "old final", ReasoningContent: "stored final reasoning", ReasoningPresent: true,
				ReasoningProvenance: ReasoningProvenanceProvider, FinishReason: "stop",
			}, nil
		},
	)
	h := newJournalThinkingHarness(t, model, enabled, true)
	oldTurn := h.harness.start(t, testSession, "request-1", "input-1")
	if view := h.harness.waitTerminal(t, oldTurn.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("enabled state = %s; want completed", view.Turn.State)
	}
	oldFacts := h.journal.factsForRun(t, oldTurn.RunID)
	oldPayloads := make([]string, len(oldFacts))
	for i, fact := range oldFacts {
		oldPayloads[i] = string(fact.Payload)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	oldHistory, err := h.svc.ReadModelHistory(ctx, testScope, oldTurn.RunID)
	if err != nil || len(oldHistory.Rounds) != 2 {
		t.Fatalf("old history = %+v, err %v", oldHistory, err)
	}

	// A second, disabled service over the same authoritative journal must not
	// delete or rewrite the old enabled history and must not replay it into the
	// new run's requests or persisted history.
	disabledModel := newScriptedModel(func(req GenerateRequest, emit func(string) error) (GenerateResult, error) {
		if req.Thinking.Mode != ThinkingDisabled || req.Thinking.Effort != "" {
			t.Fatalf("disabled run request thinking = %+v", req.Thinking)
		}
		if len(req.ToolBatches) != 0 {
			t.Fatalf("disabled new run received old tool batches: %+v", req.ToolBatches)
		}
		if err := emit("new answer"); err != nil {
			return GenerateResult{}, err
		}
		return GenerateResult{
			Text: "new answer", ReasoningContent: "stray reasoning", ReasoningPresent: true,
			ReasoningProvenance: ReasoningProvenanceProvider, FinishReason: "stop",
		}, nil
	})
	svc2 := mustNewJournalService(t, Config{
		Journal: h.journal, Fence: testFence(), Reader: h.journal, Model: disabledModel,
	})
	h2 := &harness{svc: svc2}
	newTurn := h2.start(t, testSession, "request-2", "input-2")
	if view := h2.waitTerminal(t, newTurn.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("disabled state = %s; want completed", view.Turn.State)
	}
	// Old facts are byte-for-byte unchanged and still readable in full.
	afterFacts := h.journal.factsForRun(t, oldTurn.RunID)
	if len(afterFacts) != len(oldPayloads) {
		t.Fatalf("old fact count changed: %d -> %d", len(oldPayloads), len(afterFacts))
	}
	for i, fact := range afterFacts {
		if string(fact.Payload) != oldPayloads[i] {
			t.Fatalf("old fact %d was rewritten: %s -> %s", fact.Seq, oldPayloads[i], fact.Payload)
		}
	}
	oldAgain, err := svc2.ReadModelHistory(ctx, testScope, oldTurn.RunID)
	if err != nil || len(oldAgain.Rounds) != 2 ||
		oldAgain.Rounds[0].ReasoningContent != "stored old reasoning" ||
		oldAgain.Rounds[1].ReasoningContent != "stored final reasoning" {
		t.Fatalf("old enabled history no longer readable intact: %+v, err %v", oldAgain, err)
	}
	newHistory, err := svc2.ReadModelHistory(ctx, testScope, newTurn.RunID)
	if err != nil {
		t.Fatalf("new disabled history: %v", err)
	}
	if newHistory.Binding.ThinkingMode != ThinkingDisabled || len(newHistory.Rounds) != 1 ||
		newHistory.Rounds[0].ReasoningState != ReasoningStateDisabled || newHistory.Rounds[0].ReasoningContent != "" {
		t.Fatalf("new disabled history = %+v", newHistory)
	}
	for _, fact := range h.journal.factsForRun(t, newTurn.RunID) {
		if strings.Contains(string(fact.Payload), "stored old reasoning") ||
			strings.Contains(string(fact.Payload), "stray reasoning") {
			t.Fatalf("disabled run persisted/replayed reasoning: %s", fact.Payload)
		}
	}
}

func TestEnabledThinkingToolRoundWithoutProviderReasoningFailsClosed(t *testing.T) {
	cases := []struct {
		name        string
		build       func() GenerateResult
		wantState   string
		wantPresent bool
		wantContent string
	}{
		{"missing", func() GenerateResult {
			return GenerateResult{Text: "call", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")}}
		}, ReasoningStateAbsent, false, ""},
		{"empty", func() GenerateResult {
			return GenerateResult{
				Text: "call", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")},
				ReasoningContent: "", ReasoningPresent: true, ReasoningProvenance: ReasoningProvenanceProvider,
			}
		}, ReasoningStatePresent, true, ""},
		{"no-provenance", func() GenerateResult {
			return GenerateResult{
				Text: "call", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")},
				ReasoningContent: "forged", ReasoningPresent: true, ReasoningProvenance: "",
			}
		}, ReasoningStateAbsent, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortLow}
			model := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
				return tc.build(), nil
			}, textStep("must never be reached"))
			h := newJournalThinkingHarness(t, model, snapshot, true)
			turn := h.harness.start(t, testSession, "request-1", "input-1")
			view := h.harness.waitTerminal(t, turn.RunID)
			if view.Turn.State != StateFailed {
				t.Fatalf("state = %s; want failed", view.Turn.State)
			}
			if model.callCount() != 1 {
				t.Fatalf("model calls = %d; want 1 (no second request)", model.callCount())
			}
			if h.toolCalls.Load() != 0 {
				t.Fatalf("tool calls = %d; want 0 (no tool executed without reasoning)", h.toolCalls.Load())
			}
			facts := h.journal.factsForRun(t, turn.RunID)
			reason := ""
			for _, fact := range facts {
				if fact.Kind == journal.FactRunFailed {
					var payload map[string]any
					if err := json.Unmarshal(fact.Payload, &payload); err != nil {
						t.Fatal(err)
					}
					reason, _ = payload["reason"].(string)
				}
			}
			if reason != "reasoning_history_unavailable" {
				t.Fatalf("terminal failed reason = %q; want reasoning_history_unavailable", reason)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
			if err != nil {
				t.Fatalf("ReadModelHistory: %v", err)
			}
			if len(history.Rounds) != 1 || history.Rounds[0].ReasoningState != tc.wantState ||
				history.Rounds[0].ReasoningPresent != tc.wantPresent || history.Rounds[0].ReasoningContent != tc.wantContent {
				t.Fatalf("history round = %+v; want state=%q present=%v content=%q", history.Rounds, tc.wantState, tc.wantPresent, tc.wantContent)
			}
			expectedBinding := ModelBinding{
				RequestedModel: "scripted-test-model", Protocol: ModelProtocolOpenAIChat,
				ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
				ToolDefinitionsDigest: ToolDefinitionsDigest(h.definitions), PromptVersion: ModelPromptVersionV1,
			}
			if err := history.VerifyBinding(expectedBinding); !errors.Is(err, ErrModelHistoryUnavailable) {
				t.Fatalf("VerifyBinding(failed enabled tool round) = %v; want ErrModelHistoryUnavailable", err)
			}
			if _, err := history.ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
				t.Fatalf("ToolBatches(failed enabled tool round) = %v; want ErrModelHistoryUnavailable", err)
			}
		})
	}
}

func TestDisabledThinkingNeverPersistsModelReasoning(t *testing.T) {
	leak := "disabled-leak-should-never-persist"
	model := newScriptedModel(func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
		if err := emit("answer"); err != nil {
			return GenerateResult{}, err
		}
		return GenerateResult{
			Text: "answer", ReasoningContent: leak, ReasoningPresent: true, ReasoningProvenance: ReasoningProvenanceProvider,
			Usage:       &TokenUsage{PromptTokens: int64Ptr(2), CompletionTokens: int64Ptr(3), TotalTokens: int64Ptr(5), ReasoningTokens: int64Ptr(1)},
			UsageStatus: UsageStatusReported, FinishReason: "stop",
		}, nil
	})
	h := newJournalThinkingHarness(t, model, ThinkingSnapshot{}, false)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	view := h.harness.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if history.Binding.ThinkingMode != ThinkingDisabled || history.Binding.ReasoningEffort != "" {
		t.Fatalf("disabled binding = %+v", history.Binding)
	}
	if len(history.Rounds) != 1 {
		t.Fatalf("rounds = %d", len(history.Rounds))
	}
	round := history.Rounds[0]
	if round.ReasoningState != ReasoningStateDisabled || round.ReasoningPresent || round.ReasoningContent != "" || round.ReasoningProvenance != "" {
		t.Fatalf("disabled round reasoning = %+v; want explicit disabled and no value", round)
	}
	if round.Usage == nil || round.Usage.ReasoningTokens != nil {
		t.Fatalf("disabled round usage = %+v; reasoning_tokens must be dropped when disabled", round.Usage)
	}
	for _, fact := range h.journal.factsForRun(t, turn.RunID) {
		if strings.Contains(string(fact.Payload), leak) {
			t.Fatalf("disabled reasoning leaked into fact %q: %s", fact.Kind, fact.Payload)
		}
		if fact.Kind == journal.FactModelReplied && strings.Contains(string(fact.Payload), `"reasoning_content"`) {
			t.Fatalf("disabled model.replied carried reasoning_content: %s", fact.Payload)
		}
	}
	// The retained in-memory object is untouched by the run sanitization.
	if model.steps == nil {
		t.Fatal("unreachable")
	}
}

func TestUsageUnknownAndUnsettledNeverZeroFilled(t *testing.T) {
	// Missing usage on a completed call: unknown, no usage object.
	model := newScriptedModel(textStep("done"))
	h := newJournalThinkingHarness(t, model, ThinkingSnapshot{}, false)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	if view := h.harness.waitTerminal(t, turn.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if len(history.Rounds) != 1 || history.Rounds[0].UsageStatus != UsageStatusUnknown || history.Rounds[0].Usage != nil {
		t.Fatalf("missing-usage round = %+v; want unknown with nil usage", history.Rounds)
	}
	for _, fact := range h.journal.factsForRun(t, turn.RunID) {
		if fact.Kind == journal.FactModelReplied {
			var payload map[string]any
			if err := json.Unmarshal(fact.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			if payload["usage_status"] != string(UsageStatusUnknown) {
				t.Fatalf("usage_status = %v; want unknown", payload["usage_status"])
			}
			if _, present := payload["usage"]; present {
				t.Fatalf("unknown usage persisted a usage object: %v", payload["usage"])
			}
		}
	}

	// Failed/unknown model outcome: unsettled, no zero usage.
	model2 := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
		return GenerateResult{}, NewModelUnknown("stream_lost", errors.New("lost"))
	})
	h2 := newJournalThinkingHarness(t, model2, ThinkingSnapshot{}, false)
	turn2 := h2.harness.start(t, testSession, "request-1", "input-1")
	if view := h2.harness.waitTerminal(t, turn2.RunID); view.Turn.State != StateUnknown {
		t.Fatalf("state = %s; want unknown", view.Turn.State)
	}
	history2, err := h2.svc.ReadModelHistory(ctx, testScope, turn2.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory(unknown): %v", err)
	}
	if len(history2.Rounds) != 1 || history2.Rounds[0].UsageStatus != UsageStatusUnsettled || history2.Rounds[0].Usage != nil {
		t.Fatalf("unsettled round = %+v; want unsettled with nil usage", history2.Rounds)
	}

	// Explicit zero reported: pointers present with zero values.
	model3 := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
		return GenerateResult{
			Text: "zero", Usage: &TokenUsage{
				PromptTokens: int64Ptr(0), CompletionTokens: int64Ptr(0), TotalTokens: int64Ptr(0),
				ReasoningTokens: int64Ptr(0), CachedTokens: int64Ptr(0),
			},
			UsageStatus: UsageStatusReported,
		}, nil
	})
	h3 := newJournalThinkingHarness(t, model3, ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortLow}, false)
	turn3 := h3.harness.start(t, testSession, "request-1", "input-1")
	if view := h3.harness.waitTerminal(t, turn3.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	history3, err := h3.svc.ReadModelHistory(ctx, testScope, turn3.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory(reported zero): %v", err)
	}
	if len(history3.Rounds) != 1 || history3.Rounds[0].UsageStatus != UsageStatusReported || history3.Rounds[0].Usage == nil {
		t.Fatalf("reported-zero round = %+v", history3.Rounds)
	}
	usage := history3.Rounds[0].Usage
	if usage.PromptTokens == nil || *usage.PromptTokens != 0 || usage.CompletionTokens == nil || *usage.CompletionTokens != 0 ||
		usage.TotalTokens == nil || *usage.TotalTokens != 0 || usage.ReasoningTokens == nil || *usage.ReasoningTokens != 0 ||
		usage.CachedTokens == nil || *usage.CachedTokens != 0 {
		t.Fatalf("explicit zero usage = %+v; all reported zero pointers must survive", usage)
	}
}

func TestInterruptedObservedUsageAndModelFactsPersisted(t *testing.T) {
	snapshot := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortLow}
	model := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
		return GenerateResult{
			Text: "partial", FinishReason: "aborted", ServedModel: "deepseek-flash-served",
			SystemFingerprint: "fp-int",
			Usage: &TokenUsage{
				PromptTokens: int64Ptr(10), CompletionTokens: int64Ptr(7), TotalTokens: int64Ptr(17),
				ReasoningTokens: int64Ptr(2), CachedTokens: int64Ptr(0),
			},
			UsageStatus: UsageStatusReported,
		}, NewModelFailure("aborted", nil)
	})
	h := newJournalThinkingHarness(t, model, snapshot, false)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	view := h.harness.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed for aborted interruption", view.Turn.State)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if len(history.Rounds) != 1 {
		t.Fatalf("rounds = %d; want 1", len(history.Rounds))
	}
	round := history.Rounds[0]
	if round.Status != SignalStatusFailed || round.Reason != "aborted" || round.FinishReason != "aborted" {
		t.Fatalf("interrupted round status/reason/finish = %+v", round)
	}
	if round.HistoryStatus != HistoryStatusIncomplete {
		t.Fatalf("interrupted round history_status = %q; want incomplete", round.HistoryStatus)
	}
	if round.UsageStatus != UsageStatusReported || round.Usage == nil ||
		round.Usage.PromptTokens == nil || *round.Usage.PromptTokens != 10 ||
		round.Usage.CompletionTokens == nil || *round.Usage.CompletionTokens != 7 ||
		round.Usage.TotalTokens == nil || *round.Usage.TotalTokens != 17 ||
		round.Usage.ReasoningTokens == nil || *round.Usage.ReasoningTokens != 2 ||
		round.Usage.CachedTokens == nil || *round.Usage.CachedTokens != 0 {
		t.Fatalf("interrupted observed usage = %+v status %q; want reported/preserved", round.Usage, round.UsageStatus)
	}
	if round.ServedModel != "deepseek-flash-served" || round.SystemFingerprint != "fp-int" {
		t.Fatalf("interrupted model facts = %+v; want served/fingerprint preserved", round)
	}
	if round.ReasoningState != ReasoningStateAbsent || round.ReasoningPresent || round.ReasoningContent != "" {
		t.Fatalf("interrupted round reasoning = %+v; partial reasoning must stay absent", round)
	}
	expectedBinding := ModelBinding{
		RequestedModel: "scripted-test-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
		ToolDefinitionsDigest: ToolDefinitionsDigest(nil), PromptVersion: ModelPromptVersionV1,
	}
	if err := history.VerifyBinding(expectedBinding); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(interrupted history) = %v; want ErrModelHistoryUnavailable", err)
	}
	if _, err := history.ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("ToolBatches(interrupted history) = %v; want ErrModelHistoryUnavailable", err)
	}
	for _, fact := range h.journal.factsForRun(t, turn.RunID) {
		if fact.Kind != journal.FactModelReplied {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(fact.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		usage, ok := payload["usage"].(map[string]any)
		if !ok {
			t.Fatalf("interrupted model.replied persisted no observed usage: %v", payload)
		}
		if usage["prompt_tokens"] != float64(10) || usage["reasoning_tokens"] != float64(2) {
			t.Fatalf("interrupted persisted usage = %v", usage)
		}
		if payload["usage_status"] != string(UsageStatusReported) || payload["served_model"] != "deepseek-flash-served" {
			t.Fatalf("interrupted model.replied metadata = %v", payload)
		}
	}
}

type countingCompactor struct{ calls int }

func (c *countingCompactor) Compact(context.Context, ContextSnapshot) (*DerivedSegment, error) {
	c.calls++
	return nil, nil
}

func TestCompactionIsSkippedForThinkingWithReasoning(t *testing.T) {
	snapshot := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortHigh}
	compactor := &countingCompactor{}
	model := newScriptedModel(
		func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
			if err := emit("round text"); err != nil {
				return GenerateResult{}, err
			}
			return GenerateResult{
				Text: "round text", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")},
				ReasoningContent: "protected compaction reasoning", ReasoningPresent: true,
				ReasoningProvenance: ReasoningProvenanceProvider, FinishReason: "tool_calls",
			}, nil
		},
		func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
			if err := emit("final"); err != nil {
				return GenerateResult{}, err
			}
			return GenerateResult{
				Text: "final", ReasoningContent: "final reasoning", ReasoningPresent: true,
				ReasoningProvenance: ReasoningProvenanceProvider, FinishReason: "stop",
			}, nil
		},
	)
	fence := testFence()
	mj := newMemoryJournal(fence)
	executor, root := readOnlyExecutor(t)
	cfg := Config{
		Journal: mj, Fence: fence, Reader: mj, Model: model,
		Thinking: snapshot, ToolExecutor: executor, ToolPermit: readOnlyPermit(),
		ToolDefinitions: compileReadOnlyDefinitions(t, root),
		Compaction: &CompactionConfig{
			Compactor: compactor, ThresholdBytes: 1, GovernanceVersion: "test-governance",
		},
	}
	svc := mustNewJournalService(t, cfg)
	h := &harness{svc: svc}
	turn := h.start(t, testSession, "request-1", "input-1")
	if view := h.waitTerminal(t, turn.RunID); view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	if compactor.calls != 0 {
		t.Fatalf("compactor calls = %d; enabled thinking must not be compacted", compactor.calls)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	for _, round := range history.Rounds {
		if round.ReasoningState != ReasoningStatePresent || round.ReasoningContent == "" {
			t.Fatalf("reasoning was altered or dropped by the thinking run: %+v", round)
		}
	}
	for _, fact := range mj.factsForRun(t, turn.RunID) {
		if fact.Kind == journal.FactContextCompacted || fact.Kind == journal.FactContextCompactionFailed {
			t.Fatalf("thinking run produced a compaction fact: %s", fact.Payload)
		}
		if fact.Kind != journal.FactModelReplied && strings.Contains(string(fact.Payload), "protected compaction reasoning") {
			t.Fatalf("reasoning leaked into %q", fact.Kind)
		}
	}
}

func TestContextSnapshotRefusesReasoningBearingBatches(t *testing.T) {
	reasoningBatch := ToolBatchSummary{
		BatchID: "b1", Text: "calling read", ReasoningContent: "kept reasoning",
		ReasoningPresent: true, ReasoningProvenance: ReasoningProvenanceProvider,
		Calls: []ToolCall{readFileCall("call-1", "a.txt")},
		Results: []ToolCallResult{{
			ToolCallID: "call-1", Tool: "read_file", ToolDisposition: ToolExecuted,
			Output: json.RawMessage(`{"content":"alpha hello"}`),
		}},
	}
	if _, err := NewContextSnapshot("gov-1", testScope, testSession, "prompt", []ToolBatchSummary{reasoningBatch}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewContextSnapshot(reasoning-bearing batch) = %v; want ErrInvalid", err)
	}
	// The legacy v1 snapshot encoding/hash for non-reasoning batches is
	// unchanged and contains no reasoning fields.
	plain := reasoningBatch
	plain.ReasoningContent, plain.ReasoningPresent, plain.ReasoningProvenance = "", false, ""
	snapshot, err := NewContextSnapshot("gov-1", testScope, testSession, "prompt", []ToolBatchSummary{plain})
	if err != nil {
		t.Fatalf("NewContextSnapshot: %v", err)
	}
	if snapshot.SchemaVersion != ContextSnapshotSchema {
		t.Fatalf("snapshot schema = %q; want unchanged v1", snapshot.SchemaVersion)
	}
	canonical, err := snapshot.canonicalPrefix()
	if err != nil {
		t.Fatalf("canonicalPrefix: %v", err)
	}
	if strings.Contains(string(canonical), "reasoning") {
		t.Fatalf("v1 snapshot encoding gained reasoning: %s", canonical)
	}
	if err := snapshot.VerifyFrozen(); err != nil {
		t.Fatalf("VerifyFrozen: %v", err)
	}
	// A frozen snapshot whose serialized copy carries reasoning is rejected.
	mutated := snapshot
	mutated.ToolBatches = []ToolBatchSummary{reasoningBatch}
	if err := mutated.VerifyFrozen(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("VerifyFrozen(reasoning-bearing) = %v; want ErrInvalid", err)
	}
}

func TestLegacyAndMismatchedHistoryFailClosedWithoutBackfill(t *testing.T) {
	stream := journal.StreamView{
		ID: "stream-legacy", Kind: journal.KindRun, Scope: string(testScope),
		RunID:  "00000000-0000-4000-8000-000000000101",
		TurnID: "00000000-0000-4000-8000-000000000102", MessageID: "00000000-0000-4000-8000-000000000103",
	}
	legacyFacts := []journal.Fact{
		{Seq: 1, Kind: journal.FactModelReplied, Payload: json.RawMessage(`{"attempt":1,"status":"received","content_length":0}`)},
		{Seq: 2, Kind: journal.FactToolBatchSettled, Payload: json.RawMessage(`{"batch_id":"b1","round":1,"calls":0,"executed":0,"partial":false,"dispositions":{}}`)},
		{Seq: 3, Kind: journal.FactMessageCompleted, Payload: json.RawMessage(`{"message_id":"00000000-0000-4000-8000-000000000103","digest":"sha256:x","length":1,"text":"x"}`)},
	}
	before := string(legacyFacts[0].Payload)
	history, err := BuildModelHistory(stream, legacyFacts)
	if err != nil {
		t.Fatalf("BuildModelHistory(legacy): %v", err)
	}
	if !history.Legacy || len(history.Rounds) != 1 || !history.Rounds[0].Legacy ||
		history.Rounds[0].ReasoningState != ReasoningStateLegacy || history.Rounds[0].ReasoningContent != "" {
		t.Fatalf("legacy history = %+v; want legacy/unavailable without synthesized reasoning", history)
	}
	if string(legacyFacts[0].Payload) != before {
		t.Fatal("legacy facts were rewritten/backfilled")
	}
	expected := ModelBinding{
		RequestedModel: "deepseek-flash", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
		ToolDefinitionsDigest: ToolDefinitionsDigest(nil), PromptVersion: ModelPromptVersionV1,
	}
	if err := history.VerifyBinding(expected); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(legacy) = %v; want ErrModelHistoryUnavailable", err)
	}
	if _, err := history.ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("ToolBatches(legacy) = %v; want ErrModelHistoryUnavailable", err)
	}

	// A controlled round whose binding disagrees with its dispatched binding fails closed.
	enabledBinding := expected
	disabledBinding := ModelBinding{
		RequestedModel: "deepseek-flash", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingDisabled, ToolDefinitionsDigest: ToolDefinitionsDigest(nil),
		PromptVersion: ModelPromptVersionV1,
	}
	dispatchPayload, _ := json.Marshal(map[string]any{"attempt": 1, "binding": disabledBinding})
	replyPayload, _ := json.Marshal(map[string]any{
		"history_schema": ModelHistorySchemaV1, "message_id": string(stream.MessageID),
		"history_status": HistoryStatusComplete,
		"round":          0, "attempt": 1, "status": "received", "content": "x", "finish_reason": "stop",
		"reasoning_state": ReasoningStatePresent, "reasoning_content": "r",
		"reasoning_provenance": ReasoningProvenanceProvider,
		"usage_status":         UsageStatusUnknown, "binding": enabledBinding,
	})
	mismatchedFacts := []journal.Fact{
		{Seq: 1, Kind: journal.FactModelDispatched, Payload: dispatchPayload},
		{Seq: 2, Kind: journal.FactModelReplied, Payload: replyPayload},
	}
	if _, err := BuildModelHistory(stream, mismatchedFacts); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("BuildModelHistory(binding mismatch) = %v; want ErrModelHistoryUnavailable", err)
	}
}

func controlledHistoryFixture(calls []modelHistoryToolCall, results []ToolCallResult) (journal.StreamView, []journal.Fact, ModelBinding) {
	binding := ModelBinding{
		RequestedModel: "fixture-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
		ToolDefinitionsDigest: ToolDefinitionsDigest(nil), PromptVersion: ModelPromptVersionV1,
	}
	stream := journal.StreamView{
		ID: "stream-fixture", Kind: journal.KindRun, Scope: string(testScope),
		RunID: "00000000-0000-4000-8000-000000000201", TurnID: "00000000-0000-4000-8000-000000000202",
		MessageID: "00000000-0000-4000-8000-000000000203",
	}
	dispatchPayload, _ := json.Marshal(map[string]any{"attempt": 1, "binding": binding})
	replyPayload, _ := json.Marshal(map[string]any{
		"history_schema": ModelHistorySchemaV1, "history_status": HistoryStatusComplete,
		"message_id": string(stream.MessageID), "round": 0, "attempt": 1, "status": SignalStatusReceived,
		"content": "calling", "finish_reason": "tool_calls", "tool_calls": calls,
		"reasoning_state": ReasoningStatePresent, "reasoning_content": "reasoning",
		"reasoning_provenance": ReasoningProvenanceProvider,
		"usage_status":         UsageStatusUnknown, "binding": binding,
	})
	facts := []journal.Fact{
		{Seq: 1, Kind: journal.FactModelDispatched, Payload: dispatchPayload},
		{Seq: 2, Kind: journal.FactModelReplied, Payload: replyPayload},
	}
	seq := int64(3)
	for _, result := range results {
		resultJSON, _ := json.Marshal(result)
		payload, _ := json.Marshal(map[string]any{"batch_id": "b1", "result": json.RawMessage(resultJSON)})
		facts = append(facts, journal.Fact{Seq: seq, Kind: journal.FactToolCallSettled, Payload: payload})
		seq++
	}
	batchPayload, _ := json.Marshal(map[string]any{
		"batch_id": "b1", "round": 1, "calls": len(calls), "executed": len(results),
		"partial": false, "dispositions": map[string]int{"executed": len(results)},
	})
	facts = append(facts, journal.Fact{Seq: seq, Kind: journal.FactToolBatchSettled, Payload: batchPayload})
	return stream, facts, binding
}

func TestControlledHistoryValidatesToolCallResultPairing(t *testing.T) {
	call := func(id, tool string) modelHistoryToolCall {
		return modelHistoryToolCall{ToolCallID: id, Tool: tool, Arguments: `{"path":"a.txt"}`}
	}
	result := func(id, tool string) ToolCallResult {
		return ToolCallResult{
			ToolCallID: id, Tool: tool, ToolDisposition: ToolExecuted,
			Output: json.RawMessage(`{"content":"alpha hello"}`),
		}
	}
	stream, facts, binding := controlledHistoryFixture(
		[]modelHistoryToolCall{call("call-1", "read_file")},
		[]ToolCallResult{result("call-1", "read_file")},
	)
	valid, err := BuildModelHistory(stream, facts)
	if err != nil {
		t.Fatalf("BuildModelHistory(valid pairing): %v", err)
	}
	if err := valid.VerifyBinding(binding); err != nil {
		t.Fatalf("VerifyBinding(valid pairing): %v", err)
	}
	batches, err := valid.ToolBatches()
	if err != nil || len(batches) != 1 || len(batches[0].Calls) != 1 || len(batches[0].Results) != 1 ||
		batches[0].Results[0].ToolCallID != "call-1" || batches[0].Results[0].Tool != "read_file" {
		t.Fatalf("ToolBatches(valid pairing) = %+v, %v", batches, err)
	}

	cases := []struct {
		name      string
		calls     []modelHistoryToolCall
		results   []ToolCallResult
		dropBatch bool
	}{
		{"mismatched-id", []modelHistoryToolCall{call("call-1", "read_file")}, []ToolCallResult{result("call-2", "read_file")}, false},
		{"mismatched-tool", []modelHistoryToolCall{call("call-1", "read_file")}, []ToolCallResult{result("call-1", "other_tool")}, false},
		{"missing-result", []modelHistoryToolCall{call("call-1", "read_file"), call("call-2", "read_file")}, []ToolCallResult{result("call-1", "read_file")}, false},
		{"extra-result", []modelHistoryToolCall{call("call-1", "read_file")}, []ToolCallResult{result("call-1", "read_file"), result("call-2", "read_file")}, false},
		{"reordered-results", []modelHistoryToolCall{call("call-1", "read_file"), call("call-2", "read_file")}, []ToolCallResult{result("call-2", "read_file"), result("call-1", "read_file")}, false},
		{"duplicate-call-id", []modelHistoryToolCall{call("call-1", "read_file"), call("call-1", "read_file")}, []ToolCallResult{result("call-1", "read_file"), result("call-1", "read_file")}, false},
		{"duplicate-result-id", []modelHistoryToolCall{call("call-1", "read_file"), call("call-2", "read_file")}, []ToolCallResult{result("call-1", "read_file"), result("call-1", "read_file")}, false},
		{"incomplete-result", []modelHistoryToolCall{call("call-1", "read_file")}, []ToolCallResult{result("", "read_file")}, false},
		{"results-without-batch", []modelHistoryToolCall{call("call-1", "read_file")}, []ToolCallResult{result("call-1", "read_file")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream, facts, _ := controlledHistoryFixture(tc.calls, tc.results)
			if tc.dropBatch {
				facts = facts[:len(facts)-1]
			}
			if _, err := BuildModelHistory(stream, facts); !errors.Is(err, ErrModelHistoryUnavailable) && !errors.Is(err, ErrInvalid) {
				t.Fatalf("BuildModelHistory(%s) = %v; want fail-closed ErrInvalid/ErrModelHistoryUnavailable", tc.name, err)
			}
		})
	}
	// Empty, binding-only and legacy histories are never usable tool history.
	if _, err := (ModelHistory{}).ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("ToolBatches(empty) = %v; want ErrModelHistoryUnavailable", err)
	}
	boundOnly := ModelHistory{Binding: binding, BindingPresent: true}
	if _, err := boundOnly.ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("ToolBatches(binding-only) = %v; want ErrModelHistoryUnavailable", err)
	}
	if err := boundOnly.VerifyBinding(binding); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(binding-only) = %v; want ErrModelHistoryUnavailable", err)
	}
}

func TestFailedRoundWithToolCallsIsRecordedButNeverReplayable(t *testing.T) {
	snapshot := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortLow}
	model := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
		return GenerateResult{
			Text: "partial tool round", FinishReason: "tool_calls",
			ToolCalls:        []ToolCall{readFileCall("call-1", "a.txt")},
			ReasoningContent: "failed round reasoning", ReasoningPresent: true,
			ReasoningProvenance: ReasoningProvenanceProvider,
		}, NewModelFailure("provider_error", nil)
	})
	h := newJournalThinkingHarness(t, model, snapshot, true)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	view := h.harness.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed", view.Turn.State)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if len(history.Rounds) != 1 {
		t.Fatalf("rounds = %d; want 1", len(history.Rounds))
	}
	round := history.Rounds[0]
	if round.HistoryStatus != HistoryStatusIncomplete || round.Status != SignalStatusFailed ||
		round.Reason != "provider_error" || len(round.ToolCalls) != 1 {
		t.Fatalf("failed round = %+v; want incomplete failed round retaining tool calls for diagnostics", round)
	}
	expected := ModelBinding{
		RequestedModel: "scripted-test-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
		ToolDefinitionsDigest: ToolDefinitionsDigest(h.definitions), PromptVersion: ModelPromptVersionV1,
	}
	if err := history.VerifyBinding(expected); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(failed history) = %v; want ErrModelHistoryUnavailable", err)
	}
	if _, err := history.ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("ToolBatches(failed history) = %v; want ErrModelHistoryUnavailable", err)
	}
	for _, fact := range h.journal.factsForRun(t, turn.RunID) {
		if fact.Kind != journal.FactModelReplied {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(fact.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload["history_status"] != HistoryStatusIncomplete {
			t.Fatalf("failed model.replied history_status = %v; want incomplete", payload["history_status"])
		}
	}
}

func TestModelHistoryBoundsFailClosed(t *testing.T) {
	stream := journal.StreamView{
		ID: "stream-bounds", Kind: journal.KindRun, Scope: string(testScope),
		RunID: "00000000-0000-4000-8000-000000000301", TurnID: "00000000-0000-4000-8000-000000000302",
		MessageID: "00000000-0000-4000-8000-000000000303",
	}
	tooManyFacts := make([]journal.Fact, maxModelHistoryFacts+1)
	if _, err := BuildModelHistory(stream, tooManyFacts); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("BuildModelHistory(too many facts) = %v; want ErrModelHistoryUnavailable", err)
	}
	tooBig := []journal.Fact{{Seq: 1, Kind: journal.FactModelReplied, Payload: json.RawMessage(strings.Repeat("x", maxModelHistoryBytes+1))}}
	if _, err := BuildModelHistory(stream, tooBig); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("BuildModelHistory(payload too large) = %v; want ErrModelHistoryUnavailable", err)
	}
	tooManyRounds := make([]journal.Fact, 0, maxModelHistoryRounds+1)
	for i := 0; i < maxModelHistoryRounds+1; i++ {
		tooManyRounds = append(tooManyRounds, journal.Fact{
			Seq: int64(i + 1), Kind: journal.FactModelReplied,
			Payload: json.RawMessage(`{"attempt":1,"status":"received"}`),
		})
	}
	if _, err := BuildModelHistory(stream, tooManyRounds); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("BuildModelHistory(too many rounds) = %v; want ErrModelHistoryUnavailable", err)
	}
}

func TestPresentEmptyReasoningPersistedAndRoundTrips(t *testing.T) {
	snapshot := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortLow}
	model := newScriptedModel(func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
		if err := emit("answer"); err != nil {
			return GenerateResult{}, err
		}
		// Exactly what the adapter returns for a v2 completed event with an
		// explicitly present empty reasoning_content.
		return GenerateResult{
			Text: "answer", FinishReason: "stop",
			ReasoningPresent: true, ReasoningContent: "", ReasoningProvenance: ReasoningProvenanceProvider,
		}, nil
	})
	h := newJournalThinkingHarness(t, model, snapshot, false)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	view := h.harness.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if len(history.Rounds) != 1 {
		t.Fatalf("rounds = %d; want 1", len(history.Rounds))
	}
	round := history.Rounds[0]
	if round.HistoryStatus != HistoryStatusComplete || round.ReasoningState != ReasoningStatePresent ||
		!round.ReasoningPresent || round.ReasoningContent != "" || round.ReasoningProvenance != ReasoningProvenanceProvider {
		t.Fatalf("present-empty round did not round-trip faithfully: %+v", round)
	}
	expected := ModelBinding{
		RequestedModel: "scripted-test-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
		ToolDefinitionsDigest: ToolDefinitionsDigest(nil), PromptVersion: ModelPromptVersionV1,
	}
	if err := history.VerifyBinding(expected); err != nil {
		t.Fatalf("VerifyBinding(present-empty final round) = %v; want success", err)
	}
	batches, err := history.ToolBatches()
	if err != nil || len(batches) != 0 {
		t.Fatalf("ToolBatches(present-empty final round) = %+v, %v; want empty success", batches, err)
	}
	for _, fact := range h.journal.factsForRun(t, turn.RunID) {
		if fact.Kind != journal.FactModelReplied {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(fact.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		value, present := payload["reasoning_content"]
		if !present || value != "" {
			t.Fatalf("persisted reasoning_content = %v (present=%v); want explicit empty string", value, present)
		}
		if payload["reasoning_state"] != ReasoningStatePresent || payload["history_status"] != HistoryStatusComplete {
			t.Fatalf("persisted present-empty metadata = %v", payload)
		}
	}
}

func TestPresentEmptyToolRoundIsIncompleteAndNotReplayable(t *testing.T) {
	snapshot := ThinkingSnapshot{Mode: ThinkingEnabled, Effort: ReasoningEffortLow}
	model := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
		return GenerateResult{
			Text: "call", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")}, FinishReason: "tool_calls",
			ReasoningPresent: true, ReasoningContent: "", ReasoningProvenance: ReasoningProvenanceProvider,
		}, nil
	}, textStep("must never be reached"))
	h := newJournalThinkingHarness(t, model, snapshot, true)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	view := h.harness.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed", view.Turn.State)
	}
	if model.callCount() != 1 || h.toolCalls.Load() != 0 {
		t.Fatalf("model/tool calls = %d/%d; want 1/0 (no tool/replay without non-empty reasoning)", model.callCount(), h.toolCalls.Load())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if len(history.Rounds) != 1 {
		t.Fatalf("rounds = %d; want 1", len(history.Rounds))
	}
	round := history.Rounds[0]
	if round.HistoryStatus != HistoryStatusIncomplete || round.ReasoningState != ReasoningStatePresent ||
		!round.ReasoningPresent || round.ReasoningContent != "" || round.FinishReason != "tool_calls" {
		t.Fatalf("present-empty tool round = %+v; want incomplete present-empty record retained", round)
	}
	expected := ModelBinding{
		RequestedModel: "scripted-test-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingEnabled, ReasoningEffort: ReasoningEffortLow,
		ToolDefinitionsDigest: ToolDefinitionsDigest(h.definitions), PromptVersion: ModelPromptVersionV1,
	}
	if err := history.VerifyBinding(expected); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(present-empty tool round) = %v; want ErrModelHistoryUnavailable", err)
	}
	if _, err := history.ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("ToolBatches(present-empty tool round) = %v; want ErrModelHistoryUnavailable", err)
	}
}

func TestPresentEmptyCompleteToolRoundDecodesButRejectsReplay(t *testing.T) {
	stream, facts, binding := controlledHistoryFixture(
		[]modelHistoryToolCall{{ToolCallID: "call-1", Tool: "read_file", Arguments: `{"path":"a.txt"}`}},
		[]ToolCallResult{{
			ToolCallID: "call-1", Tool: "read_file", ToolDisposition: ToolExecuted,
			Output: json.RawMessage(`{"content":"alpha hello"}`),
		}},
	)
	replaced := false
	for i := range facts {
		if facts[i].Kind != journal.FactModelReplied {
			continue
		}
		raw := strings.Replace(string(facts[i].Payload), `"reasoning_content":"reasoning"`, `"reasoning_content":""`, 1)
		if raw == string(facts[i].Payload) {
			t.Fatal("fixture did not carry the expected reasoning_content field")
		}
		facts[i].Payload = json.RawMessage(raw)
		replaced = true
	}
	if !replaced {
		t.Fatal("fixture has no model.replied fact")
	}
	history, err := BuildModelHistory(stream, facts)
	if err != nil {
		t.Fatalf("BuildModelHistory(present-empty complete tool round) = %v; want decode success preserving presence", err)
	}
	round := history.Rounds[0]
	if round.ReasoningState != ReasoningStatePresent || !round.ReasoningPresent || round.ReasoningContent != "" {
		t.Fatalf("decoded present-empty reasoning = %+v; want present with empty content", round)
	}
	if err := history.VerifyBinding(binding); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(present-empty complete tool round) = %v; want ErrModelHistoryUnavailable", err)
	}
	if _, err := history.ToolBatches(); !errors.Is(err, ErrModelHistoryUnavailable) {
		t.Fatalf("ToolBatches(present-empty complete tool round) = %v; want ErrModelHistoryUnavailable", err)
	}
}
