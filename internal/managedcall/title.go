// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// titleSystemPrompt is the whole instruction of a title call. It is deliberately
// separate from the baseline assistant prompt: a title call must name the
// user's message, never answer it, and the request carries no tools.
const titleSystemPrompt = `You label chat sessions. Reply with one session title for the user's message.
Rules: 3 to 8 words, at most 60 characters, one line, no surrounding quotes, no trailing period, no explanation and no Markdown.
Use the same language as the user's message. Do not answer the message; only name it.`

// maxTitleInputBytes bounds the admitted text sent to the title model. A first
// input can be large; the title only needs its beginning, so the provider call
// stays small and the prompt cost is bounded.
const maxTitleInputBytes = 8 << 10

// TitleRequest is one LLM session-title generation call over the managed-call
// surface. Session and Scope identify the session the title belongs to, CallID
// is the caller-generated canonical UUID v4 of this attempt (the managed wire
// keys admission, dispatch and stop by it), and Text is the admitted first
// input or a compaction summary.
type TitleRequest struct {
	Session string
	Scope   string
	CallID  string
	Text    string
}

// TokenUsage is the provider usage the Router projected for one title call. It
// is recorded in the title audit line; it is never turned into a bill or a
// settled cost.
type TokenUsage struct {
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
}

// TitleResult is the raw model output of one title call plus the metadata the
// title service records. Title is not cleaned here: the caller owns the
// single-line/quote/control-character rule.
type TitleResult struct {
	Title string
	Model string
	Usage TokenUsage
}

// GenerateTitle runs one managed title call over the same configured Router as
// a normal turn: P1 admission with the exact start envelope, then one dispatch of
// that same envelope, then one projection stream. It never falls back to the
// baseline assistant request and it never returns partial text as a title: any
// failure or unconfirmed stream is an error, so the caller keeps the existing
// title.
func (a *Adapter) GenerateTitle(ctx context.Context, req TitleRequest) (TitleResult, error) {
	if req.Session == "" || req.Scope == "" || req.CallID == "" || strings.TrimSpace(req.Text) == "" {
		return TitleResult{}, modelFailure(reasonInvalidInput, nil)
	}
	chatRequest, err := buildTitleChatRequest(a.cfg.Model, req.Text)
	if err != nil {
		return TitleResult{}, modelFailure(reasonRequestBuild, err)
	}
	call := callIdentity{Namespace: req.Scope, Generation: devGeneration, CallID: req.CallID}
	envelope, err := buildStartEnvelope(call, chatRequest, titleBinding(req), a.now().Add(a.cfg.Timeout))
	if err != nil {
		return TitleResult{}, modelFailure(reasonRequestBuild, err)
	}

	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	if err := a.admit(ctx, envelope); err != nil {
		return TitleResult{}, admissionFailure(err)
	}
	resp, err := a.dispatch(ctx, envelope)
	if err != nil {
		return TitleResult{}, titleFailure(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()

	projection, streamErr := readDispatchStream(resp.Body, call, nil)
	if streamErr != nil {
		return TitleResult{}, titleFailure(ctx, streamErr)
	}
	return TitleResult{
		Title: projection.Text,
		Model: a.cfg.Model,
		Usage: TokenUsage{
			PromptTokens:     projectedUsageValue(projection.Usage.PromptTokens),
			CompletionTokens: projectedUsageValue(projection.Usage.CompletionTokens),
			TotalTokens:      projectedUsageValue(projection.Usage.TotalTokens),
		},
	}, nil
}

// buildTitleChatRequest builds the one provider request of a title call: the
// title instruction as the system message and the bounded input as the only
// user message. No tools are declared and streaming plus usage projection stay
// on, matching the managed wire the Router strictly decodes.
func buildTitleChatRequest(model, text string) ([]byte, error) {
	if model == "" {
		return nil, errors.New("managedcall: model is not configured")
	}
	text = boundTitleInput(text)
	if text == "" {
		return nil, errors.New("managedcall: title input text is empty")
	}
	return json.Marshal(chatRequestJSON{
		Model: model,
		Messages: []chatMessageJSON{
			{Role: "system", Content: titleSystemPrompt},
			{Role: "user", Content: text},
		},
		Stream:        true,
		StreamOptions: &streamOptionsJSON{IncludeUsage: true},
		Thinking:      &thinkingJSON{Type: "disabled"},
	})
}

// boundTitleInput trims the text and cuts it to maxTitleInputBytes on a UTF-8
// rune boundary, so a large first input never becomes a large title prompt and
// the truncated text is always valid UTF-8.
func boundTitleInput(text string) string {
	text = strings.TrimSpace(text)
	if len(text) <= maxTitleInputBytes {
		return text
	}
	cut := maxTitleInputBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return strings.TrimSpace(text[:cut])
}

// titleBinding is the opaque, non-secret managed binding of a title call. It
// reuses the development-only shape of a turn binding: no trusted value is
// resolved from it.
func titleBinding(req TitleRequest) bindingJSON {
	return bindingJSON{
		ResponsibilityRef:      "dev-responsibility/" + req.Scope,
		ResourceArrangementRef: "dev-resource-arrangement/" + req.Session,
		AssemblyRef:            "dev-title/" + req.CallID,
	}
}

// titleFailure classifies a title dispatch/stream failure without retrying. A
// title call has no Stop channel, so there is no stop attribution here; the
// caller only needs a bounded error to log and a reason to keep the old title.
func titleFailure(ctx context.Context, err error) error {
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
