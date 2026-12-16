// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// thinkingHistoryPGModel is a deterministic model that exercises a full
// enabled-thinking tool loop through the real PostgreSQL ExecutionJournal.
type thinkingHistoryPGModel struct {
	mu       sync.Mutex
	calls    int
	sawBatch bool
}

func (m *thinkingHistoryPGModel) ModelIdentity() runflow.ModelIdentity {
	return runflow.ModelIdentity{RequestedModel: "deepseek-flash", Protocol: runflow.ModelProtocolOpenAIChat}
}

func (m *thinkingHistoryPGModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.mu.Lock()
	call := m.calls
	m.calls++
	m.mu.Unlock()
	prompt, completion, total := int64(11), int64(9), int64(20)
	reasoning := int64(4)
	switch call {
	case 0:
		if err := emit("calling the host tool"); err != nil {
			return runflow.GenerateResult{}, err
		}
		return runflow.GenerateResult{
			Text: "calling the host tool",
			ToolCalls: []runflow.ToolCall{{
				ToolCallID: "call-1", Tool: "lookup", Arguments: json.RawMessage(`{"q":"x"}`),
			}},
			ReasoningContent: "pg reasoning one", ReasoningPresent: true,
			ReasoningProvenance: runflow.ReasoningProvenanceProvider,
			Usage: &runflow.TokenUsage{
				PromptTokens: &prompt, CompletionTokens: &completion, TotalTokens: &total,
				ReasoningTokens: &reasoning,
			},
			UsageStatus: runflow.UsageStatusReported, FinishReason: "tool_calls",
			RequestedModel: "deepseek-flash", ServedModel: "deepseek-flash-served", SystemFingerprint: "fp-pg",
		}, nil
	default:
		if len(req.ToolBatches) == 1 && req.ToolBatches[0].ReasoningContent == "pg reasoning one" &&
			req.ToolBatches[0].ReasoningPresent && req.ToolBatches[0].ReasoningProvenance == runflow.ReasoningProvenanceProvider {
			m.mu.Lock()
			m.sawBatch = true
			m.mu.Unlock()
		}
		if err := emit("done pg"); err != nil {
			return runflow.GenerateResult{}, err
		}
		zero := int64(0)
		return runflow.GenerateResult{
			Text: "done pg", ReasoningContent: "pg reasoning two", ReasoningPresent: true,
			ReasoningProvenance: runflow.ReasoningProvenanceProvider,
			Usage: &runflow.TokenUsage{
				PromptTokens: &prompt, CompletionTokens: &completion, TotalTokens: &total,
				ReasoningTokens: &zero,
			},
			UsageStatus: runflow.UsageStatusReported, FinishReason: "stop",
		}, nil
	}
}

func TestPGThinkingControlledHistoryRoundTripAndNoLeak(t *testing.T) {
	p, js, _, fence, scope := ej2Setup(t)
	session := ej2SeedSession(t, p, scope)
	model := &thinkingHistoryPGModel{}
	cfg := runflow.Config{
		Journal: js, Fence: fence, Reader: p.NewStore(), Model: model,
		Thinking: runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh},
		Now:      time.Now,
	}
	svc, err := runflow.NewService(cfg)
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	input := ej2AdmittedInput(t, sessioninput.Scope(scope), session, "thinking-history-input-1")
	result, err := svc.StartTurn(context.Background(), sessioninput.Scope(scope), session, "thinking-history-request-1", input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	view := ej2WaitTerminal(t, svc, sessioninput.Scope(scope), result.Turn.RunID)
	if view.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn state = %s; want completed", view.Turn.State)
	}
	model.mu.Lock()
	sawBatch, calls := model.sawBatch, model.calls
	model.mu.Unlock()
	if !sawBatch || calls != 2 {
		t.Fatalf("model sawBatch/calls = %v/%d; want true/2", sawBatch, calls)
	}

	history, err := svc.ReadModelHistory(context.Background(), sessioninput.Scope(scope), result.Turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if history.Legacy || len(history.Rounds) != 2 || !history.BindingPresent {
		t.Fatalf("history = %+v; want two controlled rounds with binding", history)
	}
	first, second := history.Rounds[0], history.Rounds[1]
	if first.Content != "calling the host tool" || first.ReasoningContent != "pg reasoning one" || !first.ReasoningPresent ||
		first.ReasoningProvenance != runflow.ReasoningProvenanceProvider || len(first.ToolCalls) != 1 ||
		string(first.ToolCalls[0].Arguments) != `{"q":"x"}` || len(first.ToolResults) != 1 ||
		first.Usage == nil || first.Usage.ReasoningTokens == nil || *first.Usage.ReasoningTokens != 4 {
		t.Fatalf("round 0 = %+v", first)
	}
	if second.Content != "done pg" || second.ReasoningContent != "pg reasoning two" ||
		second.Usage == nil || second.Usage.ReasoningTokens == nil || *second.Usage.ReasoningTokens != 0 {
		t.Fatalf("round 1 = %+v", second)
	}
	if history.Binding.RequestedModel != "deepseek-flash" || history.Binding.Protocol != "openai-chat" ||
		history.Binding.PromptVersion != runflow.ModelPromptVersionV1 || history.Binding.ThinkingMode != runflow.ThinkingEnabled ||
		history.Binding.ReasoningEffort != runflow.ReasoningEffortHigh {
		t.Fatalf("history binding = %+v; want explicit requested model/protocol/thinking/prompt version", history.Binding)
	}
	expected := runflow.ModelBinding{
		RequestedModel: "deepseek-flash", Protocol: runflow.ModelProtocolOpenAIChat,
		ThinkingMode: runflow.ThinkingEnabled, ReasoningEffort: runflow.ReasoningEffortHigh,
		ToolDefinitionsDigest: runflow.ToolDefinitionsDigest(nil), PromptVersion: runflow.ModelPromptVersionV1,
	}
	if err := history.VerifyBinding(expected); err != nil {
		t.Fatalf("VerifyBinding(expected explicit binding): %v", err)
	}
	wrongModel := expected
	wrongModel.RequestedModel = "another-model"
	if err := history.VerifyBinding(wrongModel); !errors.Is(err, runflow.ErrModelHistoryUnavailable) {
		t.Fatalf("VerifyBinding(wrong requested model) = %v; want ErrModelHistoryUnavailable", err)
	}
	wrongProtocol := expected
	wrongProtocol.Protocol = "another-protocol"
	if err := history.VerifyBinding(wrongProtocol); !errors.Is(err, runflow.ErrInvalid) {
		t.Fatalf("VerifyBinding(wrong protocol) = %v; want ErrInvalid", err)
	}
	if err := history.VerifyBinding(expected); err != nil {
		t.Fatalf("VerifyBinding after mismatches: %v", err)
	}
	rebuilt, err := history.ToolBatches()
	if err != nil || len(rebuilt) != 1 || rebuilt[0].ReasoningContent != "pg reasoning one" {
		t.Fatalf("ToolBatches from PG history = %+v, %v", rebuilt, err)
	}

	// A fresh service over the same PostgreSQL authority (no live state) reads
	// the same controlled history: reconstruction is a pure read.
	readerSvc, err := runflow.NewService(cfg)
	if err != nil {
		t.Fatalf("second runflow.NewService: %v", err)
	}
	t.Cleanup(readerSvc.Close)
	fresh, err := readerSvc.ReadModelHistory(context.Background(), sessioninput.Scope(scope), result.Turn.RunID)
	if err != nil || len(fresh.Rounds) != 2 || fresh.Rounds[0].ReasoningContent != "pg reasoning one" ||
		fresh.Rounds[1].ReasoningContent != "pg reasoning two" {
		t.Fatalf("fresh-service history = %+v, err %v", fresh, err)
	}

	// PostgreSQL fact-plane holds the controlled original; the legacy run_events
	// mirror never receives reasoning text.
	ctx := context.Background()
	var factsText string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(f.payload::text, ''), '')
		FROM agent.journal_facts f JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.run_id = $1::uuid AND s.kind = 'run' AND f.kind = 'model.replied'`, string(result.Turn.RunID)).Scan(&factsText); err != nil {
		t.Fatalf("query journal facts: %v", err)
	}
	for _, want := range []string{"pg reasoning one", "pg reasoning two", "calling the host tool", `tool_call_id`, "usage_status"} {
		if !strings.Contains(factsText, want) {
			t.Fatalf("PostgreSQL model.replied fact-plane missing %q: %s", want, factsText)
		}
	}
	var runEventsText string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(payload::text, ''), '')
		FROM agent.run_events WHERE run_id = $1::uuid`, string(result.Turn.RunID)).Scan(&runEventsText); err != nil {
		t.Fatalf("query run_events: %v", err)
	}
	if strings.Contains(runEventsText, "pg reasoning") || strings.Contains(runEventsText, "reasoning_content") {
		t.Fatalf("run_events mirror leaked reasoning: %s", runEventsText)
	}
	// The committed audit outbox payloads carry only bounded metadata, never
	// the reasoning or assistant body text. (They are the exact bytes the
	// signal_log projector delivers after signallog's payload guard.)
	var traceID string
	if err := p.pool.QueryRow(ctx, `SELECT trace_id::text FROM agent.journal_streams
		WHERE run_id = $1::uuid AND kind = 'run'`, string(result.Turn.RunID)).Scan(&traceID); err != nil {
		t.Fatalf("query run trace id: %v", err)
	}
	var auditText string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(signal_payload::text, ''), '')
		FROM agent.journal_outbox WHERE trace_id = $1::uuid`, traceID).Scan(&auditText); err != nil {
		t.Fatalf("query journal outbox payloads: %v", err)
	}
	if !strings.Contains(auditText, "provider_reply") {
		t.Fatalf("audit outbox has no provider_reply projection: %s", auditText)
	}
	if strings.Contains(auditText, "pg reasoning") || strings.Contains(auditText, "calling the host tool") {
		t.Fatalf("signal_log provider_reply leaked controlled content: %s", auditText)
	}
}

// TestPGThinkingPresentEmptyReasoningAdapterRoundTrip covers the real
// adapter→runflow→PostgreSQL journal→ReadModelHistory path for the v2
// pointer-presence rule: an enabled tool round with provider reasoning is
// replayable, and the final non-tool round's explicitly present empty
// reasoning_content is persisted/read as present+"" (never rewritten absent),
// while an empty value is still never replayed into a tool history.
func TestPGThinkingPresentEmptyReasoningAdapterRoundTrip(t *testing.T) {
	p, js, _, fence, scope := ej2Setup(t)
	session := ej2SeedSession(t, p, scope)
	router := managedtest.New()
	t.Cleanup(router.Close)
	empty := ""
	router.ConfigureSequence([]managedtest.Scenario{
		{
			ProjectionVersion: 2,
			ReasoningDeltas:   []string{"tool reasoning"},
			Deltas:            []string{"calling"},
			ToolCalls: []managedtest.ToolCallDelta{{
				Index: 0, ToolCallID: "call-1", Name: "lookup", Arguments: `{"q":"x"}`,
			}},
		},
		{ProjectionVersion: 2, Deltas: []string{"done"}, ReasoningContent: &empty},
	})
	adapter, err := managedcall.NewAdapter(managedcall.Config{
		BaseURL: router.URL, Credential: "test-credential", Model: "deepseek-flash",
	})
	if err != nil {
		t.Fatalf("managedcall.NewAdapter: %v", err)
	}
	cfg := runflow.Config{
		Journal: js, Fence: fence, Reader: p.NewStore(), Model: adapter,
		Thinking: runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortLow},
		Now:      time.Now,
	}
	svc, err := runflow.NewService(cfg)
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	input := ej2AdmittedInput(t, sessioninput.Scope(scope), session, "thinking-present-empty-input-1")
	result, err := svc.StartTurn(context.Background(), sessioninput.Scope(scope), session, "thinking-present-empty-request-1", input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	view := ej2WaitTerminal(t, svc, sessioninput.Scope(scope), result.Turn.RunID)
	if view.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn state = %s; want completed", view.Turn.State)
	}
	if admit, dispatch, _ := router.Counts(); admit != 2 || dispatch != 2 {
		t.Fatalf("router admit/dispatch = %d/%d; want 2/2", admit, dispatch)
	}
	history, err := svc.ReadModelHistory(context.Background(), sessioninput.Scope(scope), result.Turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if history.Legacy || len(history.Rounds) != 2 {
		t.Fatalf("history = %+v; want two controlled rounds", history)
	}
	first, second := history.Rounds[0], history.Rounds[1]
	if first.HistoryStatus != runflow.HistoryStatusComplete || first.ReasoningState != runflow.ReasoningStatePresent ||
		first.ReasoningContent != "tool reasoning" || len(first.ToolCalls) != 1 || len(first.ToolResults) != 1 {
		t.Fatalf("tool round = %+v", first)
	}
	if second.HistoryStatus != runflow.HistoryStatusComplete || second.ReasoningState != runflow.ReasoningStatePresent ||
		!second.ReasoningPresent || second.ReasoningContent != "" || second.FinishReason != "stop" {
		t.Fatalf("present-empty final round = %+v; want complete present-empty reasoning preserved", second)
	}
	expected := runflow.ModelBinding{
		RequestedModel: "deepseek-flash", Protocol: runflow.ModelProtocolOpenAIChat,
		ThinkingMode: runflow.ThinkingEnabled, ReasoningEffort: runflow.ReasoningEffortLow,
		ToolDefinitionsDigest: runflow.ToolDefinitionsDigest(nil), PromptVersion: runflow.ModelPromptVersionV1,
	}
	if history.Binding != expected {
		t.Fatalf("history binding = %+v; want explicit %+v", history.Binding, expected)
	}
	if err := history.VerifyBinding(expected); err != nil {
		t.Fatalf("VerifyBinding(present-empty final round) = %v; want success", err)
	}
	batches, err := history.ToolBatches()
	if err != nil || len(batches) != 1 || batches[0].ReasoningContent != "tool reasoning" {
		t.Fatalf("ToolBatches = %+v, %v; want one replayable tool batch", batches, err)
	}
	// PostgreSQL fact-plane preserves explicit present-empty; run_events never
	// receives any reasoning content.
	ctx := context.Background()
	var factsText string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(f.payload::text, ''), '')
		FROM agent.journal_facts f JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.run_id = $1::uuid AND s.kind = 'run' AND f.kind = 'model.replied'`,
		string(result.Turn.RunID)).Scan(&factsText); err != nil {
		t.Fatalf("query journal facts: %v", err)
	}
	if !regexp.MustCompile(`"reasoning_content":\s*""`).MatchString(factsText) ||
		!regexp.MustCompile(`"reasoning_state":\s*"present"`).MatchString(factsText) {
		t.Fatalf("present-empty reasoning was not persisted as present+empty: %s", factsText)
	}
	var runEventsText string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(payload::text, ''), '')
		FROM agent.run_events WHERE run_id = $1::uuid`, string(result.Turn.RunID)).Scan(&runEventsText); err != nil {
		t.Fatalf("query run_events: %v", err)
	}
	if strings.Contains(runEventsText, "tool reasoning") || strings.Contains(runEventsText, "reasoning_content") {
		t.Fatalf("run_events mirror leaked reasoning: %s", runEventsText)
	}
}
