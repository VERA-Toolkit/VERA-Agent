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

func int64Value(v int64) *int64 { return &v }

func enabledSnapshot(effort runflow.ReasoningEffort) runflow.ThinkingSnapshot {
	return runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: effort}
}

func thinkingRequest(runID string, snapshot runflow.ThinkingSnapshot) runflow.GenerateRequest {
	req := testGenerateRequest(runID, "the admitted input")
	req.Thinking = snapshot
	return req
}

func reasoningBatch(reasoning string, present bool, provenance string) runflow.ToolBatchSummary {
	return runflow.ToolBatchSummary{
		BatchID: "run:tool:1",
		Text:    "calling read",
		Calls: []runflow.ToolCall{{
			ToolCallID: "call-1", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`),
		}},
		Results: []runflow.ToolCallResult{{
			ToolCallID: "call-1", Tool: "read_file", ToolDisposition: runflow.ToolExecuted,
			Output: json.RawMessage(`{"content":"alpha hello"}`),
		}},
		ReasoningContent: reasoning, ReasoningPresent: present, ReasoningProvenance: provenance,
	}
}

func runAdapter(t *testing.T, router *managedtest.Router, req runflow.GenerateRequest) (runflow.GenerateResult, error, []string) {
	t.Helper()
	a := newTestAdapter(t, router.URL, 5*time.Second)
	var emitted []string
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := a.Generate(ctx, req, func(delta string) error {
		emitted = append(emitted, delta)
		return nil
	})
	return result, err, emitted
}

func lastChat(t *testing.T, router *managedtest.Router) map[string]any {
	t.Helper()
	bodies := router.DispatchBodies()
	if len(bodies) == 0 {
		t.Fatal("no dispatch body captured")
	}
	return decodeAdmissionBody(t, bodies[len(bodies)-1]).Chat
}

func chatMessageAt(t *testing.T, chat map[string]any, index int) map[string]any {
	t.Helper()
	messages, ok := chat["messages"].([]any)
	if !ok || index >= len(messages) {
		t.Fatalf("chat messages = %v; want index %d", chat["messages"], index)
	}
	message, _ := messages[index].(map[string]any)
	return message
}

func TestThinkingEnabledRequestResponseAndUsage(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{
		ReasoningDeltas:   []string{"think-", "more"},
		Deltas:            []string{"ans"},
		RequestedModel:    testModel,
		ServedModel:       "deepseek-flash-served",
		SystemFingerprint: "fp-1",
		Usage: map[string]any{
			"prompt_tokens": 10, "completion_tokens": 7, "total_tokens": 17,
			"prompt_tokens_details":     map[string]any{"cached_tokens": 0},
			"completion_tokens_details": map[string]any{"reasoning_tokens": 3},
			"prompt_cache_hit_tokens":   0,
			"prompt_cache_miss_tokens":  10,
		},
	})
	result, err, emitted := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortHigh)))
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if result.Text != "ans" || result.ReasoningContent != "think-more" || !result.ReasoningPresent {
		t.Fatalf("result = %+v; want separate content and accumulated reasoning", result)
	}
	if result.ReasoningProvenance != runflow.ReasoningProvenanceProvider {
		t.Fatalf("reasoning provenance = %q", result.ReasoningProvenance)
	}
	if strings.Join(emitted, "") != "ans" {
		t.Fatalf("emitted content deltas = %v; reasoning must not mix into content", emitted)
	}
	if result.FinishReason != "stop" || result.RequestedModel != testModel ||
		result.ServedModel != "deepseek-flash-served" || result.SystemFingerprint != "fp-1" {
		t.Fatalf("result metadata = %+v", result)
	}
	if result.UsageStatus != runflow.UsageStatusReported || result.Usage == nil {
		t.Fatalf("usage status/object = %q/%+v; want reported", result.UsageStatus, result.Usage)
	}
	usage := result.Usage
	if usage.PromptTokens == nil || *usage.PromptTokens != 10 || usage.CompletionTokens == nil || *usage.CompletionTokens != 7 ||
		usage.TotalTokens == nil || *usage.TotalTokens != 17 || usage.ReasoningTokens == nil || *usage.ReasoningTokens != 3 {
		t.Fatalf("usage = %+v; reasoning_tokens is a breakdown and must not be added to completion/total", usage)
	}
	if usage.CachedTokens == nil || *usage.CachedTokens != 0 || usage.PromptCacheHitTokens == nil || *usage.PromptCacheHitTokens != 0 ||
		usage.PromptCacheMissTokens == nil || *usage.PromptCacheMissTokens != 10 {
		t.Fatalf("cache usage = %+v; explicit zeros must survive", usage)
	}
	chat := lastChat(t, router)
	thinking, _ := chat["thinking"].(map[string]any)
	if thinking["type"] != "enabled" || chat["reasoning_effort"] != "high" {
		t.Fatalf("chat thinking/effort = %v / %v; want enabled high", chat["thinking"], chat["reasoning_effort"])
	}
	allowed := map[string]bool{
		"model": true, "messages": true, "tools": true, "stream": true,
		"stream_options": true, "thinking": true, "reasoning_effort": true,
	}
	for key := range chat {
		if !allowed[key] {
			t.Fatalf("request carried unexpected top-level key %q", key)
		}
	}
}

func TestThinkingDisabledDiscardsUpstreamReasoning(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	injected := "secret upstream reasoning"
	router.Configure(managedtest.Scenario{
		ReasoningDeltas:  []string{"secret ", "upstream reasoning"},
		ReasoningContent: &injected,
		Deltas:           []string{"answer"},
		Usage: map[string]any{
			"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8,
			"completion_tokens_details": map[string]any{"reasoning_tokens": 2},
		},
	})
	for _, snapshot := range []runflow.ThinkingSnapshot{{}, {Mode: runflow.ThinkingDisabled}} {
		router.Configure(managedtest.Scenario{
			ReasoningDeltas:  []string{"secret ", "upstream reasoning"},
			ReasoningContent: &injected,
			Deltas:           []string{"answer"},
			Usage: map[string]any{
				"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8,
				"completion_tokens_details": map[string]any{"reasoning_tokens": 2},
			},
		})
		result, err, emitted := runAdapter(t, router, thinkingRequest(testRunID, snapshot))
		if err != nil {
			t.Fatalf("Generate(disabled): %v", err)
		}
		if result.ReasoningPresent || result.ReasoningContent != "" || result.ReasoningProvenance != "" {
			t.Fatalf("disabled result carried reasoning: %+v", result)
		}
		if strings.Join(emitted, "") != "answer" {
			t.Fatalf("disabled emitted deltas = %v; want content only", emitted)
		}
		if result.Usage == nil || result.Usage.ReasoningTokens != nil {
			t.Fatalf("disabled usage = %+v; reasoning_tokens must not be carried when thinking is disabled", result.Usage)
		}
		chat := lastChat(t, router)
		thinking, _ := chat["thinking"].(map[string]any)
		if thinking["type"] != "disabled" {
			t.Fatalf("thinking = %v; want disabled", chat["thinking"])
		}
		if _, present := chat["reasoning_effort"]; present {
			t.Fatalf("disabled request carried reasoning_effort: %v", chat["reasoning_effort"])
		}
		if _, present := chat["messages"].([]any)[1].(map[string]any)["reasoning_content"]; present {
			t.Fatal("disabled request carried reasoning_content")
		}
	}
}

func TestThinkingSnapshotLocalRejectionBeforeUpstream(t *testing.T) {
	invalid := []runflow.ThinkingSnapshot{
		{Mode: runflow.ThinkingEnabled},
		{Mode: runflow.ThinkingEnabled, Effort: "medium"},
		{Mode: runflow.ThinkingEnabled, Effort: "ultra"},
		{Mode: runflow.ThinkingEnabled, Effort: "none"},
		{Mode: runflow.ThinkingEnabled, Effort: "minimal"},
		{Mode: runflow.ThinkingEnabled, Effort: "xhigh"},
		{Mode: runflow.ThinkingEnabled, Effort: "LOW"},
		{Mode: runflow.ThinkingEnabled, Effort: " high"},
		{Mode: runflow.ThinkingDisabled, Effort: runflow.ReasoningEffortLow},
		{Mode: "auto"},
	}
	for _, snapshot := range invalid {
		router := managedtest.New()
		router.Configure(managedtest.Scenario{Deltas: []string{"must not happen"}})
		_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, snapshot))
		if err == nil {
			t.Fatalf("Generate(%+v) succeeded; want local rejection", snapshot)
		}
		if got := runflow.ModelErrorReason(err); got != "thinking_config_invalid" {
			t.Fatalf("Generate(%+v) reason = %q; want thinking_config_invalid", snapshot, got)
		}
		if admit, dispatch, stop := router.Counts(); admit != 0 || dispatch != 0 || stop != 0 {
			t.Fatalf("invalid thinking snapshot reached the Router: %d/%d/%d", admit, dispatch, stop)
		}
		router.Close()
	}
	for _, effort := range []runflow.ReasoningEffort{runflow.ReasoningEffortLow, runflow.ReasoningEffortHigh, runflow.ReasoningEffortMax} {
		raw, err := buildChatRequestWithThinking(testModel, "hi", nil, nil, nil, enabledSnapshot(effort))
		if err != nil {
			t.Fatalf("valid effort %q rejected: %v", effort, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["reasoning_effort"] != string(effort) {
			t.Fatalf("request effort = %v; want %q", doc["reasoning_effort"], effort)
		}
	}
}

func TestEnabledToolHistoryFailsClosedBeforeUpstream(t *testing.T) {
	cases := []struct {
		name  string
		batch runflow.ToolBatchSummary
	}{
		{"missing", reasoningBatch("", false, "")},
		{"empty", reasoningBatch("", true, runflow.ReasoningProvenanceProvider)},
		{"no-provenance", reasoningBatch("forged", true, "")},
		{"foreign-provenance", reasoningBatch("forged", true, "user")},
		{"present-flag-missing", reasoningBatch("forged", false, runflow.ReasoningProvenanceProvider)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := managedtest.New()
			defer router.Close()
			router.Configure(managedtest.Scenario{Deltas: []string{"must not happen"}})
			req := thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortHigh))
			req.Round = 1
			req.ToolBatches = []runflow.ToolBatchSummary{tc.batch}
			_, err, _ := runAdapter(t, router, req)
			if err == nil {
				t.Fatal("Generate succeeded with unusable reasoning history")
			}
			if got := runflow.ModelErrorReason(err); got != "reasoning_history_unavailable" {
				t.Fatalf("reason = %q; want reasoning_history_unavailable", got)
			}
			if admit, dispatch, stop := router.Counts(); admit != 0 || dispatch != 0 || stop != 0 {
				t.Fatalf("unusable reasoning history reached the Router: %d/%d/%d", admit, dispatch, stop)
			}
		})
	}
}

func TestEnabledToolHistoryReplaysOriginalReasoningAndTools(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Deltas: []string{"final"}})
	req := thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortMax))
	req.Round = 1
	batch := reasoningBatch("original thinking", true, runflow.ReasoningProvenanceProvider)
	original := batch
	req.ToolBatches = []runflow.ToolBatchSummary{batch}
	result, err, _ := runAdapter(t, router, req)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if result.Text != "final" {
		t.Fatalf("result text = %q", result.Text)
	}
	if batch.ReasoningContent != original.ReasoningContent || batch.ReasoningPresent != original.ReasoningPresent {
		t.Fatal("adapter mutated the caller's batch")
	}
	chat := lastChat(t, router)
	if chat["reasoning_effort"] != "max" {
		t.Fatalf("effort = %v; want max", chat["reasoning_effort"])
	}
	assistant := chatMessageAt(t, chat, 2)
	if assistant["role"] != "assistant" || assistant["reasoning_content"] != "original thinking" || assistant["content"] != "calling read" {
		t.Fatalf("assistant history = %v; want sibling reasoning_content and original content", assistant)
	}
	calls, _ := assistant["tool_calls"].([]any)
	if len(calls) != 1 {
		t.Fatalf("assistant tool_calls = %v; want one replayed call", assistant["tool_calls"])
	}
	tool := chatMessageAt(t, chat, 3)
	if tool["role"] != "tool" || tool["tool_call_id"] != "call-1" {
		t.Fatalf("tool result message = %v", tool)
	}
	if _, present := tool["reasoning_content"]; present {
		t.Fatal("tool message carried reasoning_content")
	}
}

func TestDisabledRequestNeverReplaysReasoningHistory(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Deltas: []string{"final"}})
	req := thinkingRequest(testRunID, runflow.ThinkingSnapshot{})
	req.Round = 1
	batch := reasoningBatch("old enabled reasoning", true, runflow.ReasoningProvenanceProvider)
	req.ToolBatches = []runflow.ToolBatchSummary{batch}
	if _, err, _ := runAdapter(t, router, req); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	chat := lastChat(t, router)
	assistant := chatMessageAt(t, chat, 2)
	if _, present := assistant["reasoning_content"]; present {
		t.Fatalf("disabled request replayed reasoning_content: %v", assistant["reasoning_content"])
	}
	if assistant["content"] != "calling read" || assistant["tool_calls"] == nil {
		t.Fatalf("disabled replay lost content/tool_calls: %v", assistant)
	}
	if chat["reasoning_effort"] != nil {
		t.Fatalf("disabled request carried reasoning_effort: %v", chat["reasoning_effort"])
	}
	if batch.ReasoningContent != "old enabled reasoning" {
		t.Fatal("disabled replay mutated the retained batch reasoning")
	}
}

func TestEnabledReasoningFinalMustMatchAccumulation(t *testing.T) {
	call := testCall(testRunID)
	started := testStartedFrame(call)
	cases := []struct {
		name        string
		raw         string
		wantErr     bool
		wantPresent bool
		wantContent string
	}{
		{"match", started +
			testFrame("reasoning.delta", testEventData(call, "reasoning.delta", map[string]any{"delta": "ab"})) +
			testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "reasoning_content": "ab"})),
			false, true, "ab"},
		{"v2-match", started +
			testFrame("reasoning.delta", testEventData(call, "reasoning.delta", map[string]any{"version": 2, "delta": "ab"})) +
			testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"version": 2, "finish_reason": "stop", "reasoning_content": "ab"})),
			false, true, "ab"},
		{"present-empty", started +
			testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"version": 2, "finish_reason": "stop", "reasoning_content": ""})),
			false, true, ""},
		{"absent-no-deltas", started + testCompletedFrame(call), false, false, ""},
		{"mismatch", started +
			testFrame("reasoning.delta", testEventData(call, "reasoning.delta", map[string]any{"delta": "a"})) +
			testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "reasoning_content": "b"})), true, false, ""},
		{"deltas-without-final", started +
			testFrame("reasoning.delta", testEventData(call, "reasoning.delta", map[string]any{"delta": "a"})) +
			testCompletedFrame(call), true, false, ""},
		{"final-without-deltas", started +
			testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "reasoning_content": "only-final"})), true, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			projection, err := readDispatchStreamWithReasoning(strings.NewReader(tc.raw), testCall(testRunID), true, nil)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("stream accepted; projection = %+v", projection)
				}
				if !errors.Is(err, errProtocol) {
					t.Fatalf("error = %v; want a protocol error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("stream rejected: %v", err)
			}
			if projection.ReasoningPresent != tc.wantPresent || projection.ReasoningContent != tc.wantContent {
				t.Fatalf("projection reasoning = %+v; want present=%v content=%q", projection, tc.wantPresent, tc.wantContent)
			}
			if tc.wantPresent && projection.ReasoningProvenance != runflow.ReasoningProvenanceProvider {
				t.Fatalf("projection reasoning provenance = %q; want provider", projection.ReasoningProvenance)
			}
			if !tc.wantPresent && projection.ReasoningProvenance != "" {
				t.Fatalf("absent reasoning carried provenance %q", projection.ReasoningProvenance)
			}
		})
	}
}

func TestProjectionVersion2NegotiationAndPresentEmptyReasoning(t *testing.T) {
	// Every dispatch POST (enabled or disabled turn, title and summary) sends
	// the explicit projection version header.
	t.Run("header-enabled-turn", func(t *testing.T) {
		router := managedtest.New()
		defer router.Close()
		router.Configure(managedtest.Scenario{ProjectionVersion: 2, Deltas: []string{"answer"}})
		result, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
		if err != nil || result.Text != "answer" {
			t.Fatalf("v2 Generate = %+v, %v", result, err)
		}
		if got := router.DispatchProjectionVersions(); len(got) != 1 || got[0] != "2" {
			t.Fatalf("dispatch projection versions = %v; want [2]", got)
		}
	})
	t.Run("header-disabled-turn", func(t *testing.T) {
		router := managedtest.New()
		defer router.Close()
		router.Configure(managedtest.Scenario{Deltas: []string{"answer"}})
		if _, err, _ := runAdapter(t, router, thinkingRequest(testRunID, runflow.ThinkingSnapshot{})); err != nil {
			t.Fatalf("disabled Generate: %v", err)
		}
		if got := router.DispatchProjectionVersions(); len(got) != 1 || got[0] != "2" {
			t.Fatalf("disabled dispatch projection versions = %v; want [2]", got)
		}
	})
	t.Run("header-title", func(t *testing.T) {
		router := managedtest.New()
		defer router.Close()
		router.Configure(managedtest.Scenario{ProjectionVersion: 2, Deltas: []string{"Fix bug"}})
		adapter := newTestAdapter(t, router.URL, 5*time.Second)
		if _, err := adapter.GenerateTitle(context.Background(), TitleRequest{
			Session: string(testSession), Scope: string(testScope), CallID: testTitleCallID, Text: "fix the bug",
		}); err != nil {
			t.Fatalf("GenerateTitle v2: %v", err)
		}
		if got := router.DispatchProjectionVersions(); len(got) != 1 || got[0] != "2" {
			t.Fatalf("title dispatch projection versions = %v; want [2]", got)
		}
	})
	t.Run("header-summary", func(t *testing.T) {
		router := managedtest.New()
		defer router.Close()
		router.Configure(managedtest.Scenario{ProjectionVersion: 2, Deltas: []string{"summary text"}})
		adapter := newTestAdapter(t, router.URL, 5*time.Second)
		if _, err := adapter.GenerateSummary(context.Background(), summaryTestRequest("USER:\nfix the bug")); err != nil {
			t.Fatalf("GenerateSummary v2: %v", err)
		}
		if got := router.DispatchProjectionVersions(); len(got) != 1 || got[0] != "2" {
			t.Fatalf("summary dispatch projection versions = %v; want [2]", got)
		}
	})
	// End-to-end v2 projection: separate reasoning.delta accumulation and
	// reasoning_content pointer presence, including explicit present-empty.
	t.Run("v2-present-empty-end-to-end", func(t *testing.T) {
		router := managedtest.New()
		defer router.Close()
		empty := ""
		router.Configure(managedtest.Scenario{
			ProjectionVersion: 2, Deltas: []string{"answer"},
			ReasoningDeltas: []string{"reasoning ", "text"}, ReasoningContent: &empty,
		})
		// Deltas non-empty with an empty final must mismatch (present-empty
		// is only consistent when the accumulated reasoning is empty too).
		if _, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow))); runflow.ModelErrorReason(err) != "protocol_error" {
			t.Fatalf("non-empty reasoning deltas with empty final = %v; want protocol_error", err)
		}
		router2 := managedtest.New()
		defer router2.Close()
		router2.Configure(managedtest.Scenario{
			ProjectionVersion: 2, Deltas: []string{"answer"}, ReasoningContent: &empty,
		})
		result, err, _ := runAdapter(t, router2, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
		if err != nil {
			t.Fatalf("v2 present-empty Generate: %v", err)
		}
		if !result.ReasoningPresent || result.ReasoningContent != "" ||
			result.ReasoningProvenance != runflow.ReasoningProvenanceProvider || result.Text != "answer" {
			t.Fatalf("v2 present-empty result = %+v; want present empty provider reasoning", result)
		}
	})
	t.Run("v2-absent-end-to-end", func(t *testing.T) {
		router := managedtest.New()
		defer router.Close()
		router.Configure(managedtest.Scenario{ProjectionVersion: 2, Deltas: []string{"answer"}})
		result, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
		if err != nil {
			t.Fatalf("v2 absent Generate: %v", err)
		}
		if result.ReasoningPresent || result.ReasoningContent != "" || result.ReasoningProvenance != "" {
			t.Fatalf("v2 absent result = %+v; want absent reasoning", result)
		}
	})
}

func TestProjectionUnknownSemanticsFailExplicitly(t *testing.T) {
	call := testCall(testRunID)
	started := testStartedFrame(call)
	badSHA := strings.Repeat("z", 64)
	cases := []struct {
		name       string
		stream     string
		enabled    bool
		wantReason string
	}{
		{"unknown-completed-field", started + testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "future_field": true})), false, "protocol_error"},
		{"unknown-event-type", started + testFrame("reasoning.summary", testEventData(call, "reasoning.summary", map[string]any{"delta": "x"})) + testCompletedFrame(call), true, "protocol_error"},
		{"unknown-usage-field", started + testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "usage": map[string]any{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2, "future": 2}})), true, "protocol_error"},
		{"reasoning-content-on-failed", started + testFrame("call.failed", testEventData(call, "call.failed", map[string]any{"error": map[string]string{"code": "provider_error", "message": "x"}, "reasoning_content": "x"})), true, "protocol_error"},
		{"server-tool-field-on-completed", started + testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "server_tool_calls": []any{}})), true, "protocol_error"},
		{"diagnostics-on-completed", started + testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "diagnostics": []any{map[string]any{"path": "$.x", "length": 1, "sha256": strings.Repeat("a", 64)}}})), true, "protocol_error"},
		{"invalid-diagnostic-sha", started + testFrame("call.failed", testEventData(call, "call.failed", map[string]any{"error": map[string]string{"code": "unsupported_response_field", "message": "x"}, "diagnostics": []any{map[string]any{"path": "$.x", "length": 1, "sha256": badSHA}}})), true, "protocol_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readDispatchStreamWithReasoning(strings.NewReader(tc.stream), call, tc.enabled, nil)
			if err == nil {
				t.Fatal("malformed projection was accepted")
			}
			if !errors.Is(err, errProtocol) {
				t.Fatalf("error = %v; want a protocol error", err)
			}
			if !strings.Contains(err.Error(), "protocol error") {
				t.Fatalf("error = %v; want the protocol error prefix", err)
			}
		})
	}
}

func TestUnsupportedResponseFieldDiagnosticsAreExplicitFailure(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	sha := strings.Repeat("a", 64)
	router.Configure(managedtest.Scenario{
		Terminal: "failed", FailureCode: "unsupported_response_field",
		Diagnostics: []managedtest.ScenarioDiagnostic{{Path: "$.choices[0].message.server_tool_calls", Length: 12, SHA256: sha}},
	})
	_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
	if err == nil {
		t.Fatal("unsupported response field was accepted silently")
	}
	if got := runflow.ModelErrorReason(err); got != "unsupported_response_field" {
		t.Fatalf("reason = %q; want unsupported_response_field", got)
	}
	var diagErr *ProjectionDiagnosticError
	if !errors.As(err, &diagErr) || len(diagErr.Diagnostics) != 1 {
		t.Fatalf("diagnostic cause = %v; want one bounded diagnostic", err)
	}
	if diagErr.Diagnostics[0].Path != "$.choices[0].message.server_tool_calls" || diagErr.Diagnostics[0].Length != 12 || diagErr.Diagnostics[0].SHA256 != sha {
		t.Fatalf("diagnostic = %+v", diagErr.Diagnostics[0])
	}
	if strings.Contains(err.Error(), "$.choices") || strings.Contains(err.Error(), "server_tool_calls") {
		t.Fatalf("error text leaked diagnostic metadata: %v", err)
	}
}

func TestFinishReasonNewValuesMapToExplicitIncomplete(t *testing.T) {
	for _, reason := range []string{"aborted", "insufficient_system_resource"} {
		t.Run(reason+"-interrupted", func(t *testing.T) {
			router := managedtest.New()
			defer router.Close()
			router.Configure(managedtest.Scenario{Terminal: "interrupted", InterruptReason: reason, FinishReason: reason})
			_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
			if err == nil {
				t.Fatal("interrupted finish_reason was accepted as success")
			}
			if got := runflow.ModelErrorReason(err); got != reason {
				t.Fatalf("reason = %q; want %q (not decode_error)", got, reason)
			}
			if got := runflow.ModelErrorReason(err); got == "decode_error" || got == "provider_failure" {
				t.Fatalf("new finish_reason fell through to %q", got)
			}
			if !errors.Is(err, runflow.ErrModelFailure) {
				t.Fatalf("interrupted outcome is not a classified model failure: %v", err)
			}
		})
		t.Run(reason+"-completed-event", func(t *testing.T) {
			router := managedtest.New()
			defer router.Close()
			router.Configure(managedtest.Scenario{FinishReason: reason})
			_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, runflow.ThinkingSnapshot{}))
			if err == nil || runflow.ModelErrorReason(err) != reason {
				t.Fatalf("call.completed with finish_reason %q = %v; want explicit %q failure", reason, err, reason)
			}
		})
	}
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{FinishReason: "future_reason"})
	if _, err, _ := runAdapter(t, router, thinkingRequest(testRunID, runflow.ThinkingSnapshot{})); runflow.ModelErrorReason(err) != "protocol_error" {
		t.Fatalf("unknown finish_reason = %v; want protocol_error", err)
	}
	router2 := managedtest.New()
	defer router2.Close()
	router2.Configure(managedtest.Scenario{Terminal: "failed", FailureCode: "provider_error"})
	if _, err, _ := runAdapter(t, router2, thinkingRequest(testRunID, runflow.ThinkingSnapshot{})); runflow.ModelErrorReason(err) != "provider_error" {
		t.Fatalf("provider_error mapping changed: %v", err)
	}
}

func TestInterruptedCarriesReportedUsageAndModelFacts(t *testing.T) {
	for _, reason := range []string{"aborted", "insufficient_system_resource"} {
		t.Run(reason, func(t *testing.T) {
			router := managedtest.New()
			defer router.Close()
			router.Configure(managedtest.Scenario{
				Terminal: "interrupted", InterruptReason: reason, FinishReason: reason,
				InterruptedFacts: true,
				ReasoningDeltas:  []string{"partial reasoning must be dropped"},
				RequestedModel:   testModel, ServedModel: "deepseek-flash-served", SystemFingerprint: "fp-int",
				Usage: map[string]any{
					"prompt_tokens": 10, "completion_tokens": 7, "total_tokens": 17,
					"prompt_tokens_details":     map[string]any{"cached_tokens": 0},
					"completion_tokens_details": map[string]any{"reasoning_tokens": 2},
					"prompt_cache_hit_tokens":   0,
					"prompt_cache_miss_tokens":  10,
				},
			})
			result, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
			if err == nil || runflow.ModelErrorReason(err) != reason {
				t.Fatalf("interrupted result err = %v; want explicit %q failure (not protocol_error)", err, reason)
			}
			if result.FinishReason != reason || result.RequestedModel != testModel ||
				result.ServedModel != "deepseek-flash-served" || result.SystemFingerprint != "fp-int" {
				t.Fatalf("interrupted metadata = %+v; want reported finish/model facts preserved", result)
			}
			if result.ReasoningPresent || result.ReasoningContent != "" || result.ReasoningProvenance != "" {
				t.Fatalf("interrupted result kept partial reasoning: %+v", result)
			}
			if result.UsageStatus != runflow.UsageStatusReported || result.Usage == nil {
				t.Fatalf("interrupted usage status = %q / %+v; want reported observed usage", result.UsageStatus, result.Usage)
			}
			usage := result.Usage
			if usage.PromptTokens == nil || *usage.PromptTokens != 10 ||
				usage.CompletionTokens == nil || *usage.CompletionTokens != 7 ||
				usage.TotalTokens == nil || *usage.TotalTokens != 17 ||
				usage.ReasoningTokens == nil || *usage.ReasoningTokens != 2 ||
				usage.CachedTokens == nil || *usage.CachedTokens != 0 ||
				usage.PromptCacheHitTokens == nil || *usage.PromptCacheHitTokens != 0 ||
				usage.PromptCacheMissTokens == nil || *usage.PromptCacheMissTokens != 10 {
				t.Fatalf("interrupted usage = %+v; observed pointer fields must survive", usage)
			}
		})
	}
	// An interrupted projection without reported facts stays unsettled/unknown
	// (never zero-filled) and still fails with the exact reason.
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Terminal: "interrupted", InterruptReason: "aborted", FinishReason: "aborted"})
	result, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
	if err == nil || runflow.ModelErrorReason(err) != "aborted" || result.Usage != nil ||
		result.UsageStatus != runflow.UsageStatusUnsettled {
		t.Fatalf("interrupted without facts = %+v, %v; want unsettled/no usage with aborted reason", result, err)
	}
}

func TestUsageVendorBreakdownDecodeTolerated(t *testing.T) {
	call := testCall(testRunID)
	started := testStartedFrame(call)
	completedWithUsage := func(usage map[string]any) string {
		return started + testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop", "usage": usage}))
	}
	baseUsage := func(details map[string]any) map[string]any {
		return map[string]any{
			"prompt_tokens": 10, "completion_tokens": 7, "total_tokens": 17,
			"completion_tokens_details": details,
		}
	}

	t.Run("safety-zero-preserved", func(t *testing.T) {
		projection, err := readDispatchStreamWithReasoning(strings.NewReader(completedWithUsage(baseUsage(map[string]any{"reasoning_tokens": 0, "safety_tokens": 0}))), call, true, nil)
		if err != nil {
			t.Fatalf("readDispatchStreamWithReasoning: %v", err)
		}
		if !projection.UsageReported || projection.Usage.CompletionTokensDetails == nil {
			t.Fatalf("usage details missing: %+v", projection.Usage)
		}
		details := projection.Usage.CompletionTokensDetails
		if details.SafetyTokens == nil || *details.SafetyTokens != 0 {
			t.Fatalf("safety_tokens = %v; want explicit zero preserved", details.SafetyTokens)
		}
		if details.ReasoningTokens == nil || *details.ReasoningTokens != 0 {
			t.Fatalf("reasoning_tokens = %v; want explicit zero preserved", details.ReasoningTokens)
		}
	})

	t.Run("safety-positive-not-added-to-totals", func(t *testing.T) {
		projection, err := readDispatchStreamWithReasoning(strings.NewReader(completedWithUsage(baseUsage(map[string]any{"reasoning_tokens": 4, "safety_tokens": 7}))), call, true, nil)
		if err != nil {
			t.Fatalf("readDispatchStreamWithReasoning: %v", err)
		}
		details := projection.Usage.CompletionTokensDetails
		if details == nil || details.SafetyTokens == nil || *details.SafetyTokens != 7 {
			t.Fatalf("safety_tokens = %+v; want 7", details)
		}
		if *projection.Usage.CompletionTokens != 7 || *projection.Usage.TotalTokens != 17 {
			t.Fatalf("usage totals = %+v; breakdown must not be added", projection.Usage)
		}
	})

	t.Run("unknown-vendor-detail-keys-tolerated", func(t *testing.T) {
		usage := baseUsage(map[string]any{"reasoning_tokens": 2, "audio_tokens": 3, "future_completion_breakdown": 9})
		usage["prompt_tokens_details"] = map[string]any{"cached_tokens": 1, "audio_tokens": 4, "future_prompt_breakdown": 8}
		projection, err := readDispatchStreamWithReasoning(strings.NewReader(completedWithUsage(usage)), call, true, nil)
		if err != nil {
			t.Fatalf("unknown vendor breakdown rejected: %v", err)
		}
		details := projection.Usage.CompletionTokensDetails
		if details == nil || details.ReasoningTokens == nil || *details.ReasoningTokens != 2 || details.SafetyTokens != nil {
			t.Fatalf("completion details = %+v; want reasoning=2 and absent safety", details)
		}
		prompt := projection.Usage.PromptTokensDetails
		if prompt == nil || prompt.CachedTokens == nil || *prompt.CachedTokens != 1 {
			t.Fatalf("prompt details = %+v; want cached=1", prompt)
		}
	})

	t.Run("absent-safety-key-is-nil", func(t *testing.T) {
		projection, err := readDispatchStreamWithReasoning(strings.NewReader(completedWithUsage(baseUsage(map[string]any{"reasoning_tokens": 2}))), call, true, nil)
		if err != nil {
			t.Fatalf("readDispatchStreamWithReasoning: %v", err)
		}
		details := projection.Usage.CompletionTokensDetails
		if details == nil || details.SafetyTokens != nil {
			t.Fatalf("safety_tokens = %+v; want nil when absent", details)
		}
	})

	for _, tc := range []struct {
		name  string
		usage map[string]any
	}{
		{"unknown-top-level-usage-key-fails", map[string]any{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2, "future": 2}},
		{"wrong-typed-known-detail-key-fails", baseUsage(map[string]any{"safety_tokens": "many"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readDispatchStreamWithReasoning(strings.NewReader(completedWithUsage(tc.usage)), call, true, nil)
			if err == nil || !errors.Is(err, errProtocol) {
				t.Fatalf("err = %v; want protocol error", err)
			}
		})
	}
}

func TestUsageVendorBreakdownAdapterProjection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		details map[string]any
	}{
		{"safety-zero", map[string]any{"reasoning_tokens": 2, "safety_tokens": 0}},
		{"safety-positive", map[string]any{"reasoning_tokens": 2, "safety_tokens": 7}},
		{"unknown-vendor-keys", map[string]any{"reasoning_tokens": 2, "audio_tokens": 3, "future_breakdown": 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := managedtest.New()
			defer router.Close()
			router.Configure(managedtest.Scenario{Usage: map[string]any{
				"prompt_tokens": 10, "completion_tokens": 7, "total_tokens": 17,
				"prompt_tokens_details":     map[string]any{"cached_tokens": 4, "future_prompt_breakdown": 8},
				"completion_tokens_details": tc.details,
				"prompt_cache_hit_tokens":   4, "prompt_cache_miss_tokens": 6,
			}})
			result, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if result.UsageStatus != runflow.UsageStatusReported || result.Usage == nil {
				t.Fatalf("usage status = %q / %+v; want reported", result.UsageStatus, result.Usage)
			}
			u := result.Usage
			if u.PromptTokens == nil || *u.PromptTokens != 10 || u.CompletionTokens == nil || *u.CompletionTokens != 7 ||
				u.TotalTokens == nil || *u.TotalTokens != 17 || u.ReasoningTokens == nil || *u.ReasoningTokens != 2 ||
				u.CachedTokens == nil || *u.CachedTokens != 4 || u.PromptCacheHitTokens == nil || *u.PromptCacheHitTokens != 4 ||
				u.PromptCacheMissTokens == nil || *u.PromptCacheMissTokens != 6 {
				t.Fatalf("usage = %+v; counts must match reported projection", u)
			}
		})
	}
}

func TestUsagePresenceExplicitZeroVsMissingAndUnsettled(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Usage: map[string]any{
		"prompt_tokens": 0, "completion_tokens": 5, "total_tokens": 5,
		"prompt_tokens_details":     map[string]any{"cached_tokens": 0},
		"completion_tokens_details": map[string]any{"reasoning_tokens": 0},
		"prompt_cache_hit_tokens":   0,
	}})
	result, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if result.UsageStatus != runflow.UsageStatusReported || result.Usage == nil {
		t.Fatalf("usage status = %q / %+v; want reported", result.UsageStatus, result.Usage)
	}
	u := result.Usage
	if u.PromptTokens == nil || *u.PromptTokens != 0 || u.CompletionTokens == nil || *u.CompletionTokens != 5 ||
		u.TotalTokens == nil || *u.TotalTokens != 5 || u.ReasoningTokens == nil || *u.ReasoningTokens != 0 ||
		u.CachedTokens == nil || *u.CachedTokens != 0 || u.PromptCacheHitTokens == nil || *u.PromptCacheHitTokens != 0 ||
		u.PromptCacheMissTokens != nil {
		t.Fatalf("usage = %+v; explicit zeros must be present and absent fields nil", u)
	}

	router2 := managedtest.New()
	defer router2.Close()
	router2.Configure(managedtest.Scenario{Deltas: []string{"x"}, OmitUsage: true})
	result2, err, _ := runAdapter(t, router2, thinkingRequest(testRunID, runflow.ThinkingSnapshot{}))
	if err != nil {
		t.Fatalf("Generate(no usage): %v", err)
	}
	if result2.Usage != nil || result2.UsageStatus != runflow.UsageStatusUnknown {
		t.Fatalf("missing usage = %+v status %q; want nil/unknown, never zeros", result2.Usage, result2.UsageStatus)
	}

	router3 := managedtest.New()
	defer router3.Close()
	router3.Configure(managedtest.Scenario{Terminal: "interrupted", InterruptReason: "aborted", FinishReason: "aborted"})
	result3, err, _ := runAdapter(t, router3, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
	if err == nil {
		t.Fatal("interrupted call returned success")
	}
	if result3.Usage != nil || result3.UsageStatus != runflow.UsageStatusUnsettled {
		t.Fatalf("interrupted usage = %+v status %q; want nil/unsettled", result3.Usage, result3.UsageStatus)
	}

	router4 := managedtest.New()
	defer router4.Close()
	router4.Configure(managedtest.Scenario{Deltas: []string{"partial"}, DropAfterDeltas: true})
	result4, err, _ := runAdapter(t, router4, thinkingRequest(testRunID, runflow.ThinkingSnapshot{}))
	if err == nil {
		t.Fatal("lost stream returned success")
	}
	if result4.Usage != nil || result4.UsageStatus != runflow.UsageStatusUnsettled {
		t.Fatalf("lost-stream usage = %+v status %q; want nil/unsettled", result4.Usage, result4.UsageStatus)
	}
}

func TestRequestsDeclareOnlyHostFunctionTools(t *testing.T) {
	definitions := []runflow.ToolDefinition{
		{Name: "read_file", Description: "read", Parameters: json.RawMessage(`{"type":"object"}`)},
		{Name: "list_files", Parameters: json.RawMessage(`{"type":"object"}`)},
	}
	raw, err := buildChatRequestWithThinking(testModel, "hi", nil, definitions, nil, enabledSnapshot(runflow.ReasoningEffortLow))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "deepseek_web_search") || strings.Contains(text, "deepseek_read_url") {
		t.Fatalf("request declared a provider server tool: %s", text)
	}
	if strings.Contains(text, "server_tool") {
		t.Fatalf("request carried a server tool field: %s", text)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	tools, _ := doc["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("tools = %v; want two host tools", doc["tools"])
	}
	for _, entry := range tools {
		tool, _ := entry.(map[string]any)
		if tool["type"] != "function" {
			t.Fatalf("tool type = %v; want function only", tool["type"])
		}
		function, _ := tool["function"].(map[string]any)
		name, _ := function["name"].(string)
		if name != "read_file" && name != "list_files" {
			t.Fatalf("unexpected tool name %q", name)
		}
	}
	for _, forbidden := range []string{"deepseek_web_search", "deepseek_read_url"} {
		_, err := buildChatRequestWithThinking(testModel, "hi", nil, []runflow.ToolDefinition{{Name: forbidden}}, nil, runflow.ThinkingSnapshot{})
		if err == nil {
			t.Fatalf("server tool name %q was accepted", forbidden)
		}
	}
}

func TestTitleAndSummaryRequestsRemainExplicitlyDisabled(t *testing.T) {
	titleRaw, err := buildTitleChatRequest(testModel, "hello")
	if err != nil {
		t.Fatalf("buildTitleChatRequest: %v", err)
	}
	summaryRaw, err := buildSummaryChatRequest(testModel, "hello")
	if err != nil {
		t.Fatalf("buildSummaryChatRequest: %v", err)
	}
	for name, raw := range map[string][]byte{"title": titleRaw, "summary": summaryRaw} {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s request: %v", name, err)
		}
		thinking, _ := doc["thinking"].(map[string]any)
		if thinking["type"] != "disabled" {
			t.Fatalf("%s thinking = %v; want explicit disabled", name, doc["thinking"])
		}
		if _, present := doc["reasoning_effort"]; present {
			t.Fatalf("%s request carried reasoning_effort", name)
		}
		if _, present := doc["tools"]; present {
			t.Fatalf("%s request carried tools", name)
		}
	}
}

func TestAdapterExposesModelIdentity(t *testing.T) {
	a, err := NewAdapter(Config{BaseURL: "http://127.0.0.1:1", Credential: "c", Model: testModel})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	identity := a.ModelIdentity()
	if identity.RequestedModel != testModel || identity.Protocol != protocolOpenAIChat {
		t.Fatalf("ModelIdentity = %+v", identity)
	}
}

// TestRouterV2WireFixturesDecodeStrictly uses wire-shaped JSON matching the
// merged Router PR17 (5dce2ac) projection: version 2 envelopes, reasoning.delta,
// pointer-presence reasoning_content, usage breakdown/cache pointers,
// interrupted observed facts, diagnostics and tool_call.delta index fragments.
// Router rejects a response-only tool_calls[].index in request history; the
// Agent request fixture below asserts it never emits one.
func TestRouterV2WireFixturesDecodeStrictly(t *testing.T) {
	call := `{"namespace":"dev:local","generation":"00000000-0000-4000-8000-000000000001","call_id":"` + testRunID + `"}`
	knowledgeOpen := `{"p1":"committed","dispatch":"started","content":"open","cost":"unknown"}`
	knowledgeEnded := `{"p1":"committed","dispatch":"started","content":"ended","cost":"pending"}`
	knowledgeInterrupted := `{"p1":"committed","dispatch":"started","content":"interrupted","cost":"pending"}`
	knowledgeFailed := `{"p1":"committed","dispatch":"started","content":"unknown","cost":"unknown"}`
	estimate := `{"currency":"USD","unit":"micro-USD","input_tokens":10,"output_tokens":5,"input_micro_usd":5,"output_micro_usd":10,"total_micro_usd":15,"basis":"fixed-local-price, not a provider bill","settled":false}`
	usage := `{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":3},"prompt_cache_hit_tokens":4,"prompt_cache_miss_tokens":6}`
	started := testFrame("call.started", `{"version":2,"type":"call.started","call":`+call+`,"knowledge":`+knowledgeOpen+`}`)
	wantCall := testCall(testRunID)

	t.Run("completed-reasoning-usage", func(t *testing.T) {
		stream := started +
			testFrame("reasoning.delta", `{"version":2,"type":"reasoning.delta","call":`+call+`,"delta":"First think. ","knowledge":`+knowledgeOpen+`}`) +
			testFrame("reasoning.delta", `{"version":2,"type":"reasoning.delta","call":`+call+`,"delta":"Second step.","knowledge":`+knowledgeOpen+`}`) +
			testFrame("content.delta", `{"version":2,"type":"content.delta","call":`+call+`,"delta":"hi","knowledge":`+knowledgeOpen+`}`) +
			testFrame("call.completed", `{"version":2,"type":"call.completed","call":`+call+`,"finish_reason":"stop","usage":`+usage+`,"knowledge":`+knowledgeEnded+`,"local_price_estimate":`+estimate+`,"reasoning_content":"First think. Second step.","requested_model":"deepseek-flash","served_model":"deepseek-flash","system_fingerprint":"fp_sse"}`)
		projection, err := readDispatchStreamWithReasoning(strings.NewReader(stream), wantCall, true, nil)
		if err != nil {
			t.Fatalf("Router v2 completed fixture rejected: %v", err)
		}
		if projection.ReasoningContent != "First think. Second step." || !projection.ReasoningPresent ||
			projection.ReasoningProvenance != runflow.ReasoningProvenanceProvider || projection.Text != "hi" {
			t.Fatalf("completed projection = %+v", projection)
		}
		if projection.RequestedModel != "deepseek-flash" || projection.ServedModel != "deepseek-flash" ||
			projection.SystemFingerprint != "fp_sse" || projection.CostEstimate == nil {
			t.Fatalf("completed metadata = %+v", projection)
		}
		if !projection.UsageReported || projection.Usage.PromptTokens == nil || *projection.Usage.PromptTokens != 10 ||
			projection.Usage.CompletionTokens == nil || *projection.Usage.CompletionTokens != 5 ||
			projection.Usage.TotalTokens == nil || *projection.Usage.TotalTokens != 15 ||
			projection.Usage.CompletionTokensDetails == nil || projection.Usage.CompletionTokensDetails.ReasoningTokens == nil ||
			*projection.Usage.CompletionTokensDetails.ReasoningTokens != 3 ||
			projection.Usage.PromptTokensDetails == nil || projection.Usage.PromptTokensDetails.CachedTokens == nil ||
			*projection.Usage.PromptTokensDetails.CachedTokens != 4 ||
			projection.Usage.PromptCacheHitTokens == nil || *projection.Usage.PromptCacheHitTokens != 4 ||
			projection.Usage.PromptCacheMissTokens == nil || *projection.Usage.PromptCacheMissTokens != 6 {
			t.Fatalf("completed usage = %+v", projection.Usage)
		}
	})

	t.Run("interrupted-aborted-observed-facts", func(t *testing.T) {
		stream := started +
			testFrame("reasoning.delta", `{"version":2,"type":"reasoning.delta","call":`+call+`,"delta":"partial","knowledge":`+knowledgeOpen+`}`) +
			testFrame("call.interrupted", `{"version":2,"type":"call.interrupted","call":`+call+`,"finish_reason":"aborted","usage":`+usage+`,"knowledge":`+knowledgeInterrupted+`,"reason":"aborted","local_price_estimate":`+estimate+`,"requested_model":"deepseek-flash","served_model":"deepseek-flash","system_fingerprint":"fp_abort"}`)
		projection, err := readDispatchStreamWithReasoning(strings.NewReader(stream), wantCall, true, nil)
		if err == nil || runflow.ModelErrorReason(err) != "aborted" {
			t.Fatalf("interrupted fixture err = %v; want aborted", err)
		}
		if !projection.UsageReported || projection.Usage.CompletionTokensDetails == nil ||
			projection.Usage.CompletionTokensDetails.ReasoningTokens == nil ||
			*projection.Usage.CompletionTokensDetails.ReasoningTokens != 3 {
			t.Fatalf("interrupted observed usage lost: %+v", projection)
		}
		if projection.ServedModel != "deepseek-flash" || projection.SystemFingerprint != "fp_abort" ||
			projection.CostEstimate == nil || projection.Knowledge.Cost != "pending" || projection.Knowledge.Content != "interrupted" {
			t.Fatalf("interrupted observed metadata = %+v", projection)
		}
		if projection.ReasoningPresent || projection.ReasoningContent != "" {
			t.Fatalf("interrupted fixture kept partial reasoning: %+v", projection)
		}
	})

	t.Run("failed-unsupported-diagnostics", func(t *testing.T) {
		diag := `[{"path":"$.choices[0].message.annotations","length":12,"sha256":"` + strings.Repeat("a", 64) + `"}]`
		stream := started +
			testFrame("call.failed", `{"version":2,"type":"call.failed","call":`+call+`,"knowledge":`+knowledgeFailed+`,"error":{"code":"unsupported_response_field","message":"bounded"},"diagnostics":`+diag+`}`)
		_, err := readDispatchStreamWithReasoning(strings.NewReader(stream), wantCall, true, nil)
		if err == nil || runflow.ModelErrorReason(err) != "unsupported_response_field" {
			t.Fatalf("failed fixture err = %v; want unsupported_response_field", err)
		}
		var diagErr *ProjectionDiagnosticError
		if !errors.As(err, &diagErr) || len(diagErr.Diagnostics) != 1 ||
			diagErr.Diagnostics[0].Path != "$.choices[0].message.annotations" {
			t.Fatalf("failed fixture diagnostics = %v", err)
		}
	})

	t.Run("tool-call-delta-index-and-request-without-index", func(t *testing.T) {
		stream := started +
			testFrame("tool_call.delta", `{"version":2,"type":"tool_call.delta","call":`+call+`,"tool_call":{"index":0,"tool_call_id":"call_a","name":"read_file","arguments":"{\"path\":\"a.txt\"}"},"knowledge":`+knowledgeOpen+`}`) +
			testFrame("call.completed", `{"version":2,"type":"call.completed","call":`+call+`,"finish_reason":"tool_calls","knowledge":`+knowledgeEnded+`,"requested_model":"deepseek-flash"}`)
		projection, err := readDispatchStreamWithReasoning(strings.NewReader(stream), wantCall, false, nil)
		if err != nil {
			t.Fatalf("tool_call.delta fixture rejected: %v", err)
		}
		if len(projection.ToolCalls) != 1 || projection.ToolCalls[0].ToolCallID != "call_a" ||
			projection.ToolCalls[0].Tool != "read_file" || string(projection.ToolCalls[0].Arguments) != `{"path":"a.txt"}` {
			t.Fatalf("tool_call.delta projection = %+v", projection.ToolCalls)
		}
		batch := reasoningBatch("reasoning", true, runflow.ReasoningProvenanceProvider)
		raw, err := buildChatRequestWithThinking(testModel, "hi", []runflow.ToolBatchSummary{batch}, nil, nil, enabledSnapshot(runflow.ReasoningEffortLow))
		if err != nil {
			t.Fatalf("build request for history fixture: %v", err)
		}
		var chat map[string]any
		if err := json.Unmarshal(raw, &chat); err != nil {
			t.Fatal(err)
		}
		messages := chat["messages"].([]any)
		assistant := messages[2].(map[string]any)
		calls := assistant["tool_calls"].([]any)
		callObj := calls[0].(map[string]any)
		for _, forbidden := range []string{"index"} {
			if _, present := callObj[forbidden]; present {
				t.Fatalf("Agent request history emitted Router-rejected response-only field %q: %v", forbidden, callObj)
			}
		}
		if callObj["id"] != "call-1" || callObj["type"] != "function" {
			t.Fatalf("assistant tool_call fixture = %v", callObj)
		}
	})
}
