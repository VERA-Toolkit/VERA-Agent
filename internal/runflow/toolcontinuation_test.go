// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"sync/atomic"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
)

// newContinuationHarness wires a run service with the real M2-A read-only
// executor, the range permit and host-projected tool definitions, so a test can
// inspect exactly what a later model round receives.
func newContinuationHarness(t *testing.T, model Model, definitions []ToolDefinition, executor ToolExecutor) *harness {
	t.Helper()
	store := NewMemoryStore()
	router := NewFakeRouter()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	svc, err := NewService(Config{
		Store:           store,
		Model:           model,
		Router:          router,
		Counters:        Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ToolExecutor:    executor,
		ToolPermit:      readOnlyPermit(),
		ToolDefinitions: definitions,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return &harness{svc: svc, store: store, router: router, modelCalls: modelCalls, toolCalls: toolCalls}
}

// TestContinuationRequestCarriesRoundBatchesAndDefinitions pins the request a
// run hands to a model adapter after a tool round: the round number, the paired
// proposals/results plus the round's assistant text, and the host tool
// declarations. Without those a continuing adapter can only resend the raw
// admitted text.
func TestContinuationRequestCarriesRoundBatchesAndDefinitions(t *testing.T) {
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
	if len(definitions) != 3 {
		t.Fatalf("definitions = %d; want the three read-only tools", len(definitions))
	}

	propose := scriptedStep(func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
		if err := emit("Looking up "); err != nil {
			return GenerateResult{}, err
		}
		return GenerateResult{Text: "Looking up ", ToolCalls: []ToolCall{readFileCall("call-1", "a.txt")}}, nil
	})
	model := newScriptedModel(propose, textStep("All three returned."))
	h := newContinuationHarness(t, model, definitions, executor)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}

	first := model.request(0)
	if first.Round != 0 || len(first.ToolBatches) != 0 {
		t.Fatalf("first request round/batches = %d/%d; want the M1 first round", first.Round, len(first.ToolBatches))
	}
	if len(first.ToolDefinitions) != len(definitions) {
		t.Fatalf("first request definitions = %d; want %d", len(first.ToolDefinitions), len(definitions))
	}

	second := model.request(1)
	if second.Round != 1 {
		t.Fatalf("second request round = %d; want 1", second.Round)
	}
	if len(second.ToolDefinitions) != len(definitions) || second.ToolDefinitions[1].Name != "read_file" {
		t.Fatalf("second request definitions = %+v", second.ToolDefinitions)
	}
	if len(second.ToolBatches) != 1 {
		t.Fatalf("second request batches = %+v", second.ToolBatches)
	}
	batch := second.ToolBatches[0]
	if batch.Text != "Looking up " || batch.Partial || len(batch.Calls) != 1 || len(batch.Results) != 1 {
		t.Fatalf("batch summary = %+v", batch)
	}
	if batch.Calls[0].ToolCallID != "call-1" || batch.Calls[0].Tool != "read_file" || string(batch.Calls[0].Arguments) != `{"path":"a.txt"}` {
		t.Fatalf("batch call = %+v", batch.Calls[0])
	}
	if batch.Results[0].ToolCallID != "call-1" || batch.Results[0].ToolDisposition != ToolExecuted {
		t.Fatalf("batch result = %+v", batch.Results[0])
	}

	// The completed assistant message spans both rounds: the intermediate text
	// was already streamed to the client and must not vanish from the message.
	if len(view.Messages) != 1 || view.Messages[0].Text != "Looking up All three returned." {
		t.Fatalf("message = %+v; want both rounds' text", view.Messages)
	}
	if got := h.modelCalls.Load(); got != 2 {
		t.Fatalf("model calls = %d; want 2", got)
	}
	if got := h.toolCalls.Load(); got != 1 {
		t.Fatalf("tool calls = %d; want 1", got)
	}
}

// TestM1TextTurnKeepsTheFirstRoundRequest pins the M1 path: one round, no tool
// batches and no tool declarations.
func TestM1TextTurnKeepsTheFirstRoundRequest(t *testing.T) {
	model := newScriptedModel(textStep("hello"))
	h := newHarness(t, model, 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	request := model.request(0)
	if request.Round != 0 || len(request.ToolBatches) != 0 || len(request.ToolDefinitions) != 0 {
		t.Fatalf("M1 request = round %d batches %d definitions %d; want a plain first round", request.Round, len(request.ToolBatches), len(request.ToolDefinitions))
	}
}
