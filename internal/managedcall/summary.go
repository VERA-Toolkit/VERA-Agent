// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// summarySystemPromptV0 is the whole instruction of the llm-summary-v0
// compaction call. It is separate from the assistant prompt and from the title
// prompt: a summary call produces a context note for the model, never a reply
// to the user and never tool calls. The request carries no tools.
const summarySystemPromptV0 = `You write a compact context note that an AI assistant keeps while continuing its work.
Keep only facts present in the transcript: the user's goal and constraints, decisions made, facts learned from tool results, completed actions, and open, failed or unfinished items with their identifiers.
Use the same language as the transcript. Be concise and concrete. Do not invent facts, do not call tools, do not answer the user, and do not give advice.
Output only the summary text: plain text or short bullet points, no preamble, no code fences.`

// maxSummaryInputBytes bounds the rendered snapshot sent to the summary model.
// The full transcript always stays in the durable log; this only bounds the
// prompt of one auxiliary call.
const maxSummaryInputBytes = 24 << 10

// SummaryRequest is one managed context-summary call over the managed-call
// surface. Session and Scope identify the session the summary belongs to, CallID
// is the caller-generated canonical UUID v4 of this attempt, and Text is the
// rendered frozen snapshot (bounded again here).
type SummaryRequest struct {
	Session string
	Scope   string
	CallID  string
	Text    string
}

// SummaryUsage is the provider usage reported for one summary call. A nil
// *SummaryUsage on SummaryResult means usage was not reported (unknown) and is
// never zero-filled. CachedTokens is nil when prompt token details were absent.
type SummaryUsage struct {
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
	CachedTokens     *int64
}

// PriceEstimate mirrors the Router's local price estimate. It is explicitly not
// a provider bill unless the Router itself marks it Settled.
type PriceEstimate struct {
	Currency       string
	Unit           string
	InputTokens    int64
	OutputTokens   int64
	InputMicroUSD  int64
	OutputMicroUSD int64
	TotalMicroUSD  int64
	Basis          string
	Settled        bool
}

// SummaryCost carries the Router's cost knowledge state verbatim (for example
// "unknown" or "pending"; unknown is never rewritten to a zero amount) and the
// optional non-settled local price estimate. A nil Estimate means the Router
// reported no estimate.
type SummaryCost struct {
	State    string
	Estimate *PriceEstimate
}

// SummaryResult is the raw model output of one summary call plus the accounting
// facts the summary component records on its derived segment.
type SummaryResult struct {
	Summary string
	Model   string
	Usage   *SummaryUsage
	Cost    SummaryCost
}

// GenerateSummary runs one managed summary call over the same configured Router
// as a normal turn: P1 admission with the exact start envelope, then one
// dispatch of that same envelope, then one projection stream. It never falls
// back to the assistant request, never returns partial text as a summary, and
// never fills absent usage or cost with zeros: a missing usage object stays
// nil (unknown), an absent estimate stays nil, and the Router's cost knowledge
// state is carried verbatim.
func (a *Adapter) GenerateSummary(ctx context.Context, req SummaryRequest) (SummaryResult, error) {
	if req.Session == "" || req.Scope == "" || req.CallID == "" || strings.TrimSpace(req.Text) == "" {
		return SummaryResult{}, modelFailure(reasonInvalidInput, nil)
	}
	chatRequest, err := buildSummaryChatRequest(a.cfg.Model, req.Text)
	if err != nil {
		return SummaryResult{}, modelFailure(reasonRequestBuild, err)
	}
	call := callIdentity{Namespace: req.Scope, Generation: devGeneration, CallID: req.CallID}
	envelope, err := buildStartEnvelope(call, chatRequest, summaryBinding(req), a.now().Add(a.cfg.Timeout))
	if err != nil {
		return SummaryResult{}, modelFailure(reasonRequestBuild, err)
	}

	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	if err := a.admit(ctx, envelope); err != nil {
		return SummaryResult{}, admissionFailure(err)
	}
	resp, err := a.dispatch(ctx, envelope)
	if err != nil {
		return SummaryResult{}, summaryFailure(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()

	projection, streamErr := readDispatchStream(resp.Body, call, nil)
	if streamErr != nil {
		return SummaryResult{}, summaryFailure(ctx, streamErr)
	}
	if err := verifySummaryCompletion(projection); err != nil {
		return SummaryResult{}, err
	}
	costState := projection.Knowledge.Cost
	if costState == "" {
		costState = "unknown"
	}
	return SummaryResult{
		Summary: projection.Text,
		Model:   a.cfg.Model,
		Usage:   summaryUsageFrom(projection),
		Cost: SummaryCost{
			State:    costState,
			Estimate: priceEstimateFrom(projection.CostEstimate),
		},
	}, nil
}

// verifySummaryCompletion enforces the summary call's completion contract: a
// summary is only usable when the provider stopped normally and produced no
// tool calls. A truncated (for example finish_reason=length) or tool-calling
// response is an explicit bounded failure, never a derived-segment success;
// the normal turn and title paths keep their existing behavior.
func verifySummaryCompletion(projection dispatchProjection) error {
	if len(projection.ToolCalls) > 0 || projection.FinishReason == "tool_calls" {
		return modelFailure("summary_tool_calls_not_allowed", nil)
	}
	if projection.FinishReason != "stop" {
		return modelFailure(summaryFinishReasonCode(projection.FinishReason), nil)
	}
	return nil
}

// summaryFinishReasonCode maps a non-stop finish_reason to a bounded reason
// code. Only a short lowercase protocol token is echoed; anything else becomes
// the generic summary_finish_reason code, so no provider text can leak.
func summaryFinishReasonCode(reason string) string {
	if reason == "" {
		return "summary_finish_reason_missing"
	}
	if len(reason) > 24 {
		return "summary_finish_reason"
	}
	for i := 0; i < len(reason); i++ {
		c := reason[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return "summary_finish_reason"
	}
	return "summary_finish_reason_" + reason
}

// buildSummaryChatRequest builds the one provider request of a summary call:
// the versioned summary instruction as the system message and the bounded
// rendered snapshot as the only user message. No tools are declared and
// streaming plus usage projection stay on, matching the managed wire the
// Router strictly decodes.
func buildSummaryChatRequest(model, text string) ([]byte, error) {
	if model == "" {
		return nil, errors.New("managedcall: model is not configured")
	}
	text = boundSummaryInput(text)
	if text == "" {
		return nil, errors.New("managedcall: summary input text is empty")
	}
	return json.Marshal(chatRequestJSON{
		Model: model,
		Messages: []chatMessageJSON{
			{Role: "system", Content: summarySystemPromptV0},
			{Role: "user", Content: text},
		},
		Stream:        true,
		StreamOptions: &streamOptionsJSON{IncludeUsage: true},
		Thinking:      &thinkingJSON{Type: "disabled"},
	})
}

// boundSummaryInput trims the text and cuts it to maxSummaryInputBytes on a
// UTF-8 rune boundary so a large snapshot never becomes a large summary prompt.
func boundSummaryInput(text string) string {
	text = strings.TrimSpace(text)
	if len(text) <= maxSummaryInputBytes {
		return text
	}
	cut := maxSummaryInputBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return strings.TrimSpace(text[:cut])
}

// summaryBinding is the opaque, non-secret managed binding of a summary call.
func summaryBinding(req SummaryRequest) bindingJSON {
	return bindingJSON{
		ResponsibilityRef:      "dev-responsibility/" + req.Scope,
		ResourceArrangementRef: "dev-resource-arrangement/" + req.Session,
		AssemblyRef:            "dev-compaction/" + req.CallID,
	}
}

// summaryUsageFrom maps the projected usage preserving unknown: if no usage
// object was reported, or any of the three required token counts is missing,
// the whole usage stays nil instead of being zero-filled.
func summaryUsageFrom(projection dispatchProjection) *SummaryUsage {
	if !projection.UsageReported {
		return nil
	}
	usage := projection.Usage
	if usage.PromptTokens == nil || usage.CompletionTokens == nil || usage.TotalTokens == nil {
		return nil
	}
	out := &SummaryUsage{
		PromptTokens:     *usage.PromptTokens,
		CompletionTokens: *usage.CompletionTokens,
		TotalTokens:      *usage.TotalTokens,
	}
	if usage.PromptTokensDetails != nil && usage.PromptTokensDetails.CachedTokens != nil {
		cached := *usage.PromptTokensDetails.CachedTokens
		out.CachedTokens = &cached
	}
	return out
}

// priceEstimateFrom maps the optional non-settled local price estimate; nil
// stays nil so an absent estimate is never replaced by zero amounts.
func priceEstimateFrom(estimate *eventEstimateJSON) *PriceEstimate {
	if estimate == nil {
		return nil
	}
	return &PriceEstimate{
		Currency:       estimate.Currency,
		Unit:           estimate.Unit,
		InputTokens:    estimate.InputTokens,
		OutputTokens:   estimate.OutputTokens,
		InputMicroUSD:  estimate.InputMicroUSD,
		OutputMicroUSD: estimate.OutputMicroUSD,
		TotalMicroUSD:  estimate.TotalMicroUSD,
		Basis:          estimate.Basis,
		Settled:        estimate.Settled,
	}
}

// summaryFailure classifies a summary dispatch/stream failure without retrying.
// A summary call has no Stop channel; the component reports the failure honestly
// and produces no derived segment.
func summaryFailure(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return modelFailure(reasonDeadlineExceeded, err)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return modelUnknown(reasonCanceled, err)
	}
	if isModelError(err) {
		return err
	}
	return modelUnknown(reasonStreamLost, err)
}
