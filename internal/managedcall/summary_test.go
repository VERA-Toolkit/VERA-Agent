// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const testSummaryCallID = "3f0e4a7c-1c2b-4c3d-8e9f-0000000000cc"

func summaryTestRequest(text string) SummaryRequest {
	return SummaryRequest{Session: string(testSession), Scope: string(testScope), CallID: testSummaryCallID, Text: text}
}

// TestGenerateSummaryUsesADedicatedSummaryRequest pins the summary call: a
// dedicated versioned summary instruction (not the assistant or title prompt),
// the bounded rendered snapshot as the only user message, no tools, the same
// managed envelope bytes for admission and dispatch, and usage/cost projected
// into the result without pretending the estimate is a settled bill.
func TestGenerateSummaryUsesADedicatedSummaryRequest(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Deltas: []string{"Goal: ", "fix parser"}})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := adapter.GenerateSummary(context.Background(), summaryTestRequest("USER:\nplease fix the parser bug"))
	if err != nil {
		t.Fatalf("GenerateSummary: %v", err)
	}
	if result.Summary != "Goal: fix parser" || result.Model != testModel {
		t.Fatalf("result = (%q,%q); want the model text and configured model", result.Summary, result.Model)
	}
	if result.Usage == nil {
		t.Fatal("usage = nil; want the projected provider usage")
	}
	if *result.Usage != (SummaryUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8}) {
		t.Fatalf("usage = %+v; want the projected provider usage with no cached details", result.Usage)
	}
	if result.Usage.CachedTokens != nil {
		t.Fatalf("cached tokens = %d; want nil when prompt token details were not reported", *result.Usage.CachedTokens)
	}
	if result.Cost.State != "unknown" {
		t.Fatalf("cost state = %q; want the Router-reported unknown state kept verbatim", result.Cost.State)
	}
	if result.Cost.Estimate == nil || result.Cost.Estimate.Settled || result.Cost.Estimate.TotalMicroUSD != 3 || result.Cost.Estimate.Currency != "USD" {
		t.Fatalf("cost estimate = %+v; want the non-settled local estimate preserved", result.Cost.Estimate)
	}

	admit, dispatch, stop := router.Counts()
	if admit != 1 || dispatch != 1 || stop != 0 {
		t.Fatalf("router counts = (%d,%d,%d); want one admission, one dispatch, no stop", admit, dispatch, stop)
	}
	if !router.SameEnvelope() {
		t.Fatal("admission and dispatch envelopes differ; the managed original-bytes invariant is broken")
	}
	envelope := decodeTitleEnvelope(t, router.AdmissionBodies()[0])
	if envelope.Call.Namespace != string(testScope) || envelope.Call.Generation != devGeneration || envelope.Call.CallID != testSummaryCallID {
		t.Fatalf("call identity = %+v; want the requested namespace/generation/call id", envelope.Call)
	}
	chat := decodeTitleChat(t, envelope.RequestB64)
	if chat["model"] != testModel || chat["stream"] != true {
		t.Fatalf("chat = %v; want the configured model with streaming", chat)
	}
	if _, present := chat["tools"]; present {
		t.Fatalf("summary request carries tools: %v", chat["tools"])
	}
	messages := decodedChatMessages(t, chat)
	if len(messages) != 2 {
		t.Fatalf("messages = %d; want the summary instruction and the rendered snapshot", len(messages))
	}
	if messages[0]["role"] != "system" || messages[0]["content"] != summarySystemPromptV0 {
		t.Fatalf("system message = %v; want the dedicated summary instruction", messages[0])
	}
	if messages[1]["role"] != "user" || messages[1]["content"] != "USER:\nplease fix the parser bug" {
		t.Fatalf("user message = %v; want the rendered snapshot", messages[1])
	}
}

// TestGenerateSummaryPreservesUnknownUsageAndCost pins the unknown-not-zero
// contract: when the completed projection carries no usage object and no local
// price estimate, the result keeps them nil/unknown instead of filling zeros.
func TestGenerateSummaryPreservesUnknownUsageAndCost(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Deltas: []string{"summary text"}, OmitUsage: true, OmitPriceEstimate: true})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := adapter.GenerateSummary(context.Background(), summaryTestRequest("USER:\nhello"))
	if err != nil {
		t.Fatalf("GenerateSummary: %v", err)
	}
	if result.Summary != "summary text" {
		t.Fatalf("summary = %q; want the model text", result.Summary)
	}
	if result.Usage != nil {
		t.Fatalf("usage = %+v; want nil (unknown), never zero-filled", result.Usage)
	}
	if result.Cost.Estimate != nil {
		t.Fatalf("cost estimate = %+v; want nil (unknown), never zero-filled", result.Cost.Estimate)
	}
	if result.Cost.State != "unknown" {
		t.Fatalf("cost state = %q; want unknown preserved", result.Cost.State)
	}
	if admit, dispatch, _ := router.Counts(); admit != 1 || dispatch != 1 {
		t.Fatalf("router counts = (%d,%d); want one admission and one dispatch", admit, dispatch)
	}
}

// TestGenerateSummaryFailsClosedWithoutTextOrIdentity proves an unusable
// summary request never reaches the Router.
func TestGenerateSummaryFailsClosedWithoutTextOrIdentity(t *testing.T) {
	router := managedtest.New()
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	cases := []SummaryRequest{
		{Session: string(testSession), Scope: string(testScope), CallID: testSummaryCallID, Text: "   "},
		{Session: "", Scope: string(testScope), CallID: testSummaryCallID, Text: "text"},
		{Session: string(testSession), Scope: "", CallID: testSummaryCallID, Text: "text"},
		{Session: string(testSession), Scope: string(testScope), CallID: "", Text: "text"},
	}
	for _, req := range cases {
		result, err := adapter.GenerateSummary(context.Background(), req)
		if err == nil {
			t.Fatalf("GenerateSummary(%+v) = nil error; want a structural refusal", req)
		}
		if result != (SummaryResult{}) {
			t.Fatalf("GenerateSummary(%+v) result = %+v; want zero result", req, result)
		}
	}
	if admit, dispatch, stop := router.Counts(); admit != 0 || dispatch != 0 || stop != 0 {
		t.Fatalf("router counts = (%d,%d,%d); want no request", admit, dispatch, stop)
	}
}

// TestGenerateSummaryReturnsNoSummaryOnProviderFailure proves a terminal
// failure never becomes a summary and leaves no usage pretending to be known.
func TestGenerateSummaryReturnsNoSummaryOnProviderFailure(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Terminal: "failed", FailureCode: "provider_error"})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := adapter.GenerateSummary(context.Background(), summaryTestRequest("USER:\nfix it"))
	if err == nil {
		t.Fatal("GenerateSummary = nil error; want the provider failure")
	}
	if !errors.Is(err, runflow.ErrModelFailure) || runflow.ModelErrorReason(err) != "provider_error" {
		t.Fatalf("error = %v (reason %q); want a classified provider_error failure", err, runflow.ModelErrorReason(err))
	}
	if result != (SummaryResult{}) {
		t.Fatalf("result = %+v; want no summary on failure", result)
	}
}

// TestGenerateSummaryTimeout proves a hung summary call is a bounded failure.
func TestGenerateSummaryTimeout(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Deltas: []string{"late"}, DeltaDelay: 5 * time.Second})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 50*time.Millisecond)

	result, err := adapter.GenerateSummary(context.Background(), summaryTestRequest("USER:\nfix it"))
	if err == nil {
		t.Fatal("GenerateSummary = nil error; want the deadline failure")
	}
	if got := runflow.ModelErrorReason(err); got != reasonDeadlineExceeded {
		t.Fatalf("failure reason = %q; want %q", got, reasonDeadlineExceeded)
	}
	if result != (SummaryResult{}) {
		t.Fatalf("result = %+v; want zero result on timeout", result)
	}
}

// TestGenerateSummaryLostStreamIsUnknown proves a dispatch that ends without
// its terminal event is reported as unknown, never as a partial summary.
func TestGenerateSummaryLostStreamIsUnknown(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Deltas: []string{"partial"}, DropAfterDeltas: true})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := adapter.GenerateSummary(context.Background(), summaryTestRequest("USER:\nfix it"))
	if err == nil {
		t.Fatal("GenerateSummary = nil error; want unknown stream_lost")
	}
	if !errors.Is(err, runflow.ErrModelUnknown) || runflow.ModelErrorReason(err) != reasonStreamLost {
		t.Fatalf("error = %v (reason %q); want unknown stream_lost", err, runflow.ModelErrorReason(err))
	}
	if result != (SummaryResult{}) {
		t.Fatalf("result = %+v; want no partial summary on a lost stream", result)
	}
}

// TestBoundSummaryInput proves the summary prompt is bounded on a rune boundary.
func TestBoundSummaryInput(t *testing.T) {
	if got := boundSummaryInput("  hello  "); got != "hello" {
		t.Fatalf("boundSummaryInput(short) = %q; want the trimmed text", got)
	}
	long := strings.Repeat("a", maxSummaryInputBytes-1) + "好" + strings.Repeat("b", 100)
	got := boundSummaryInput(long)
	if len(got) > maxSummaryInputBytes {
		t.Fatalf("bounded length = %d; want <= %d", len(got), maxSummaryInputBytes)
	}
	if !utf8.ValidString(got) {
		t.Fatal("bounded summary input is not valid UTF-8")
	}
	if strings.Contains(got, "好") {
		t.Fatal("bounded summary input includes a rune that crosses the byte bound")
	}
}
