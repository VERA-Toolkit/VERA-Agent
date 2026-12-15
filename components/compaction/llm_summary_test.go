// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const (
	compactionTestScope   = sessioninput.Scope("dev:local")
	compactionTestSession = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
	compactionTestCallID  = "3f0e4a7c-1c2b-4c3d-8e9f-0000000000dd"
)

type fakeSummaryCaller struct {
	mu       sync.Mutex
	requests []managedcall.SummaryRequest
	result   managedcall.SummaryResult
	err      error
}

func (f *fakeSummaryCaller) GenerateSummary(_ context.Context, req managedcall.SummaryRequest) (managedcall.SummaryResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)
	return f.result, f.err
}

func (f *fakeSummaryCaller) Requests() []managedcall.SummaryRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]managedcall.SummaryRequest(nil), f.requests...)
}

func compactionTestSnapshot(t *testing.T) runflow.ContextSnapshot {
	t.Helper()
	batches := []runflow.ToolBatchSummary{{
		BatchID: "batch-1",
		Text:    "let me read the file",
		Calls: []runflow.ToolCall{{
			ToolCallID: "call-1",
			Tool:       "read_file",
			Arguments:  json.RawMessage(`{"path":"a.txt"}`),
		}},
		Results: []runflow.ToolCallResult{{
			ToolCallID:      "call-1",
			Tool:            "read_file",
			ToolDisposition: runflow.ToolExecuted,
			Output:          json.RawMessage(`{"content":"important fact"}`),
		}},
	}}
	snapshot, err := runflow.NewContextSnapshot("gov-v1", compactionTestScope, compactionTestSession, "please fix the parser", batches)
	if err != nil {
		t.Fatalf("NewContextSnapshot: %v", err)
	}
	return snapshot
}

func fixedSummaryNow() time.Time { return time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC) }

func summaryTestConfig() LLMSummaryConfig {
	return LLMSummaryConfig{
		NewCallID: func() (string, error) { return compactionTestCallID, nil },
		Now:       fixedSummaryNow,
	}
}

func summaryTestResult() managedcall.SummaryResult {
	cached := int64(2)
	return managedcall.SummaryResult{
		Summary: "  Goal: fix the parser; file a.txt says important fact  ",
		Model:   "deepseek-flash",
		Usage:   &managedcall.SummaryUsage{PromptTokens: 11, CompletionTokens: 7, TotalTokens: 18, CachedTokens: &cached},
		Cost: managedcall.SummaryCost{
			State: "unknown",
			Estimate: &managedcall.PriceEstimate{
				Currency: "USD", Unit: "micro-USD", InputTokens: 11, OutputTokens: 7,
				InputMicroUSD: 1, OutputMicroUSD: 2, TotalMicroUSD: 3,
				Basis: "fixed-local-price, not a provider bill", Settled: false,
			},
		},
	}
}

// TestLLMSummaryV0CompactsWithOneManagedCall pins AC2's success path at the
// component: exactly one managed summary call with the snapshot identity and
// rendered paired transcript, a derived segment with stable id, trimmed summary
// text, and usage/cost/unknown accounting preserved on the segment.
func TestLLMSummaryV0CompactsWithOneManagedCall(t *testing.T) {
	caller := &fakeSummaryCaller{result: summaryTestResult()}
	modelCalls := 0
	cfg := summaryTestConfig()
	cfg.OnModelCall = func() { modelCalls++ }
	compactor := newLLMSummaryV0(caller, cfg)
	snapshot := compactionTestSnapshot(t)

	segment, err := compactor.Compact(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if segment == nil {
		t.Fatal("Compact returned no segment; want a derived summary")
	}
	if segment.Kind != NameLLMSummaryV0 || segment.Version != VersionLLMSummaryV0 {
		t.Fatalf("segment kind/version = (%q,%q); want llm-summary-v0/v0", segment.Kind, segment.Version)
	}
	if segment.ID != runflow.DerivedSegmentID(snapshot, NameLLMSummaryV0, VersionLLMSummaryV0) {
		t.Fatalf("segment id = %q; want the stable derived id", segment.ID)
	}
	if segment.BasePrefixHash != snapshot.PrefixHash || segment.GovernanceVersion != snapshot.GovernanceVersion {
		t.Fatalf("segment anchor = (%q,%q); want snapshot prefix/governance version", segment.BasePrefixHash, segment.GovernanceVersion)
	}
	if segment.Text != "Goal: fix the parser; file a.txt says important fact" {
		t.Fatalf("segment text = %q; want trimmed summary text", segment.Text)
	}
	if !segment.CreatedAt.Equal(fixedSummaryNow()) {
		t.Fatalf("segment created_at = %v; want the injected clock", segment.CreatedAt)
	}
	if err := runflow.VerifyDerivedSegment(snapshot, *segment); err != nil {
		t.Fatalf("VerifyDerivedSegment: %v", err)
	}
	if err := snapshot.VerifyFrozen(); err != nil || snapshot.PrefixHash != segment.BasePrefixHash {
		t.Fatalf("snapshot changed during compaction: %v", err)
	}

	requests := caller.Requests()
	if len(requests) != 1 {
		t.Fatalf("summary calls = %d; want exactly 1", len(requests))
	}
	req := requests[0]
	if req.Session != string(compactionTestSession) || req.Scope != string(compactionTestScope) || req.CallID != compactionTestCallID {
		t.Fatalf("summary request identity = %+v; want snapshot session/scope and generated call id", req)
	}
	for _, want := range []string{"please fix the parser", "TOOL_CALL id=call-1 tool=read_file", `{"path":"a.txt"}`, "TOOL_RESULT id=call-1", "important fact", "tool_disposition", "executed"} {
		if !strings.Contains(req.Text, want) {
			t.Fatalf("rendered transcript missing %q:\n%s", want, req.Text)
		}
	}
	if modelCalls != 1 {
		t.Fatalf("OnModelCall count = %d; want 1 (one managed call)", modelCalls)
	}

	accounting := segment.Accounting
	if accounting == nil || accounting.Model != "deepseek-flash" {
		t.Fatalf("accounting = %+v; want the summary model recorded", accounting)
	}
	if accounting.Usage == nil || accounting.Usage.PromptTokens != 11 || accounting.Usage.CompletionTokens != 7 ||
		accounting.Usage.TotalTokens != 18 || accounting.Usage.CachedTokens == nil || *accounting.Usage.CachedTokens != 2 {
		t.Fatalf("accounting usage = %+v; want reported usage with cached tokens", accounting.Usage)
	}
	if accounting.Cost == nil || accounting.Cost.State != "unknown" || accounting.Cost.Estimate == nil ||
		accounting.Cost.Estimate.Settled || accounting.Cost.Estimate.TotalMicroUSD != 3 {
		t.Fatalf("accounting cost = %+v; want unknown state and the non-settled estimate", accounting.Cost)
	}
	if desc, ok := Describe(compactor); !ok || !desc.DerivesSegment || !desc.ManagedModelCall || desc.Name != NameLLMSummaryV0 {
		t.Fatalf("descriptor = (%+v,%v); want the llm-summary-v0 capability declaration", desc, ok)
	}
}

// TestLLMSummaryV0KeepsUnknownAccounting pins that unknown usage and cost stay
// unknown on the derived segment (nil usage, nil estimate, state "unknown")
// and never become zero amounts.
func TestLLMSummaryV0KeepsUnknownAccounting(t *testing.T) {
	caller := &fakeSummaryCaller{result: managedcall.SummaryResult{
		Summary: "a summary without reported usage",
		Model:   "deepseek-flash",
		Usage:   nil,
		Cost:    managedcall.SummaryCost{State: "unknown"},
	}}
	compactor := newLLMSummaryV0(caller, summaryTestConfig())
	segment, err := compactor.Compact(context.Background(), compactionTestSnapshot(t))
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if segment.Accounting == nil || segment.Accounting.Usage != nil {
		t.Fatalf("accounting usage = %+v; want nil (unknown), never zeros", segment.Accounting)
	}
	if segment.Accounting.Cost == nil || segment.Accounting.Cost.State != "unknown" || segment.Accounting.Cost.Estimate != nil {
		t.Fatalf("accounting cost = %+v; want unknown state and nil estimate", segment.Accounting.Cost)
	}
	raw, err := json.Marshal(segment.Accounting)
	if err != nil {
		t.Fatalf("marshal accounting: %v", err)
	}
	if !strings.Contains(string(raw), `"usage":null`) || !strings.Contains(string(raw), `"estimate":null`) {
		t.Fatalf("unknown accounting defaulted: %s", raw)
	}
}

// TestLLMSummaryV0FailureProducesNoSegment pins AC2's failure arm end to end at
// the component: provider failure, unknown outcome, empty output and
// over-long output all return an error and a nil segment.
func TestLLMSummaryV0FailureProducesNoSegment(t *testing.T) {
	cases := []struct {
		name   string
		result managedcall.SummaryResult
		err    error
		want   string
	}{
		{"provider failure", managedcall.SummaryResult{}, runflow.NewModelFailure("provider_error", errors.New("provider detail")), "provider_error"},
		{"unknown stream", managedcall.SummaryResult{}, runflow.NewModelUnknown("stream_lost", errors.New("eof")), "stream_lost"},
		{"empty summary", managedcall.SummaryResult{Summary: "  \n\t ", Model: "m", Usage: &managedcall.SummaryUsage{TotalTokens: 1}}, nil, reasonEmptySummary},
		{"over-long summary", managedcall.SummaryResult{Summary: strings.Repeat("x", maxSummaryTextBytes+1), Model: "m"}, nil, reasonSummaryTooLong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caller := &fakeSummaryCaller{result: tc.result, err: tc.err}
			compactor := newLLMSummaryV0(caller, summaryTestConfig())
			segment, err := compactor.Compact(context.Background(), compactionTestSnapshot(t))
			if err == nil {
				t.Fatal("Compact error = nil; want a reported failure")
			}
			if segment != nil {
				t.Fatalf("Compact segment = %+v; want nil on failure", segment)
			}
			if tc.want != "" && runflow.ModelErrorReason(err) != tc.want {
				t.Fatalf("failure reason = %q; want %q (err=%v)", runflow.ModelErrorReason(err), tc.want, err)
			}
			if got := len(caller.Requests()); got != 1 {
				t.Fatalf("summary calls = %d; want 1 (no retry)", got)
			}
		})
	}
}

// TestLLMSummaryV0UsesManagedAdapterOverRouter exercises the production path
// with the deterministic fake Router: one P1 admission + one dispatch of the
// same envelope, projected usage/cost mapped onto the segment, and no tools.
func TestLLMSummaryV0UsesManagedAdapterOverRouter(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Deltas: []string{"Goal: ", "summarized from router"}})
	t.Cleanup(router.Close)
	adapter, err := managedcall.NewAdapter(managedcall.Config{
		BaseURL: router.URL, Credential: "test-credential", Model: "deepseek-flash", Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	compactor, err := NewLLMSummaryV0(adapter, summaryTestConfig())
	if err != nil {
		t.Fatalf("NewLLMSummaryV0: %v", err)
	}
	if _, err := NewLLMSummaryV0(nil, LLMSummaryConfig{}); err == nil {
		t.Fatal("NewLLMSummaryV0(nil) = nil error; want refusal")
	}
	segment, err := compactor.Compact(context.Background(), compactionTestSnapshot(t))
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if segment.Text != "Goal: summarized from router" {
		t.Fatalf("segment text = %q; want projected model text", segment.Text)
	}
	if admit, dispatch, stop := router.Counts(); admit != 1 || dispatch != 1 || stop != 0 {
		t.Fatalf("router counts = (%d,%d,%d); want one admit, one dispatch, no stop", admit, dispatch, stop)
	}
	if !router.SameEnvelope() {
		t.Fatal("admission and dispatch envelopes differ")
	}
	accounting := segment.Accounting
	if accounting == nil || accounting.Usage == nil || accounting.Usage.TotalTokens != 8 ||
		accounting.Usage.PromptTokens != 3 || accounting.Usage.CompletionTokens != 5 {
		t.Fatalf("accounting usage = %+v; want fake-router projected usage 3/5/8", accounting)
	}
	if accounting.Cost == nil || accounting.Cost.State != "unknown" || accounting.Cost.Estimate == nil || accounting.Cost.Estimate.Settled {
		t.Fatalf("accounting cost = %+v; want unknown state and non-settled local estimate", accounting.Cost)
	}
	segment2, err := compactor.Compact(context.Background(), compactionTestSnapshot(t))
	if err != nil {
		t.Fatalf("second Compact: %v", err)
	}
	if segment2.ID != segment.ID {
		t.Fatalf("same snapshot+implementation produced different ids (%q vs %q)", segment.ID, segment2.ID)
	}
}

// TestRenderTranscriptAndBound pins the deterministic rendering: tool calls
// and results are shown as pairs with their ids, and truncation happens on a
// UTF-8 rune boundary with an explicit marker.
func TestRenderTranscriptAndBound(t *testing.T) {
	snapshot := compactionTestSnapshot(t)
	rendered := renderTranscript(snapshot, maxTranscriptBytes)
	if !strings.Contains(rendered, "governance_version: gov-v1") {
		t.Fatalf("rendered transcript missing governance version: %s", rendered)
	}
	callIndex := strings.Index(rendered, "TOOL_CALL id=call-1")
	resultIndex := strings.Index(rendered, "TOOL_RESULT id=call-1")
	if callIndex < 0 || resultIndex < 0 || callIndex > resultIndex {
		t.Fatalf("rendering did not keep call before paired result:\n%s", rendered)
	}
	long := strings.Repeat("好", 40)
	cut := boundTranscript(long, 40)
	if len(cut) > 40 || !strings.HasSuffix(cut, transcriptCutMarker) {
		t.Fatalf("boundTranscript = %q (len %d); want bounded text with truncation marker", cut, len(cut))
	}
	if len(cut) != 38 {
		t.Fatalf("boundTranscript length = %d; want the rune-boundary cut plus marker (38)", len(cut))
	}
	small := boundTranscript(long, 7)
	if len(small) > 7 || small != "好好" {
		t.Fatalf("boundTranscript(small) = %q (len %d); want the largest rune-boundary prefix", small, len(small))
	}
	if got := boundTranscript("short", 100); got != "short" {
		t.Fatalf("boundTranscript(short) = %q; want unchanged", got)
	}
}

// TestRenderTranscriptTruncatesOnWholeBatchBoundaries pins the bounded
// rendering over many tool rounds: a transcript over the limit is cut only
// between whole batch blocks, with a visible marker, and never leaves a
// TOOL_CALL without its paired TOOL_RESULT.
func TestRenderTranscriptTruncatesOnWholeBatchBoundaries(t *testing.T) {
	batches := make([]runflow.ToolBatchSummary, 0, 40)
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("call-%d", i)
		batches = append(batches, runflow.ToolBatchSummary{
			BatchID: fmt.Sprintf("batch-%d", i),
			Text:    fmt.Sprintf("turn %d", i),
			Calls:   []runflow.ToolCall{{ToolCallID: id, Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`)}},
			Results: []runflow.ToolCallResult{{ToolCallID: id, Tool: "read_file", ToolDisposition: runflow.ToolExecuted, Output: json.RawMessage(`{"content":"` + strings.Repeat("x", 40) + `"}`)}},
		})
	}
	snapshot, err := runflow.NewContextSnapshot("gov-v1", compactionTestScope, compactionTestSession, "hello", batches)
	if err != nil {
		t.Fatalf("NewContextSnapshot: %v", err)
	}
	const limit = 700
	rendered := renderTranscript(snapshot, limit)
	if len(rendered) > limit {
		t.Fatalf("rendered length = %d; want <= %d", len(rendered), limit)
	}
	if !strings.HasSuffix(rendered, transcriptCutMarker) {
		t.Fatalf("rendered transcript missing truncation marker: %q", rendered[maxInt(0, len(rendered)-60):])
	}
	calls := strings.Count(rendered, "TOOL_CALL id=")
	results := strings.Count(rendered, "TOOL_RESULT id=")
	if calls == 0 || calls != results || calls >= len(batches) {
		t.Fatalf("rendered calls/results = (%d,%d) of %d batches; want equal, non-zero and truncated", calls, results, len(batches))
	}
	for i := 0; i < calls; i++ {
		call := fmt.Sprintf("TOOL_CALL id=call-%d ", i)
		result := fmt.Sprintf("TOOL_RESULT id=call-%d ", i)
		callAt, resultAt := strings.Index(rendered, call), strings.Index(rendered, result)
		if callAt < 0 || resultAt < 0 || callAt > resultAt {
			t.Fatalf("rendered pair %d is missing or out of order (call=%d result=%d)", i, callAt, resultAt)
		}
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
