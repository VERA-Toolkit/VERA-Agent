// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	testScope      = sessioninput.Scope("dev:local")
	testSession    = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
	testCredential = "test-credential"
	testModel      = "deepseek-flash"
	testRunID      = "3f0e4a7c-1c2b-4c3d-8e9f-000000000001"
)

// testLineFeed separates SSE lines produced by tests.
var testLineFeed = string(rune(10))

func testGenerateRequest(runID, text string) runflow.GenerateRequest {
	content, err := sessioninput.BodyContent(text)
	if err != nil {
		panic(err)
	}
	return runflow.GenerateRequest{
		SessionID:        testSession,
		TurnID:           runflow.TurnID("11111111-1111-4111-8111-111111111112"),
		RunID:            runflow.RunID(runID),
		InputOperationID: "input-1",
		Input: runflow.AdmittedInput{
			OperationID: "input-1",
			Scope:       testScope,
			Session:     testSession,
			Content:     content,
		},
	}
}

func newTestAdapter(t *testing.T, baseURL string, timeout time.Duration) *Adapter {
	t.Helper()
	a, err := NewAdapter(Config{BaseURL: baseURL, Credential: testCredential, Model: testModel, Timeout: timeout})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	return a
}

func newManagedEnv(t *testing.T, sc managedtest.Scenario) (*runflow.Service, *runflow.MemoryStore, *managedtest.Router) {
	t.Helper()
	return newManagedEnvWithTimeout(t, sc, 5*time.Second)
}

func newManagedEnvWithTimeout(t *testing.T, sc managedtest.Scenario, timeout time.Duration) (*runflow.Service, *runflow.MemoryStore, *managedtest.Router) {
	t.Helper()
	router := managedtest.New()
	router.Configure(sc)
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, timeout)
	store := runflow.NewMemoryStore()
	modelCalls := &atomic.Int64{}
	svc, err := runflow.NewService(runflow.Config{
		Store:    store,
		Model:    adapter,
		Counters: runflow.Counters{ModelCalls: modelCalls},
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc, store, router
}

func startManagedTurn(t *testing.T, svc *runflow.Service, requestOp, inputOp, text string) runflow.Turn {
	t.Helper()
	content, err := sessioninput.BodyContent(text)
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	input := runflow.AdmittedInput{OperationID: inputOp, Scope: testScope, Session: testSession, Content: content}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := svc.StartTurn(ctx, testScope, testSession, requestOp, input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	return result.Turn
}

func waitManagedTerminal(t *testing.T, svc *runflow.Service, runID runflow.RunID) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		view, err := svc.GetRun(context.Background(), testScope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			return view
		}
		time.Sleep(2 * time.Millisecond)
	}
	view, _ := svc.GetRun(context.Background(), testScope, runID)
	t.Fatalf("run did not reach a terminal state: %+v", view.Turn)
	return runflow.TurnView{}
}

func waitManagedState(t *testing.T, svc *runflow.Service, runID runflow.RunID, want runflow.State) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		view, err := svc.GetRun(context.Background(), testScope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State == want {
			return view
		}
		time.Sleep(2 * time.Millisecond)
	}
	view, _ := svc.GetRun(context.Background(), testScope, runID)
	t.Fatalf("run did not reach state %s: %s", want, view.Turn.State)
	return runflow.TurnView{}
}

func testCall(runID string) callIdentity {
	return callIdentity{Namespace: string(testScope), Generation: devGeneration, CallID: runID}
}

func openKnowledge() map[string]string {
	return map[string]string{"p1": "committed", "dispatch": "started", "content": "open", "cost": "unknown"}
}

func testEventData(call callIdentity, typ string, extra map[string]any) string {
	doc := map[string]any{
		"version":   1,
		"type":      typ,
		"call":      map[string]string{"namespace": call.Namespace, "generation": call.Generation, "call_id": call.CallID},
		"knowledge": openKnowledge(),
	}
	for k, v := range extra {
		doc[k] = v
	}
	data, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func testFrame(typ, data string) string {
	return "event: " + typ + testLineFeed + "data: " + data + testLineFeed + testLineFeed
}

func testStartedFrame(call callIdentity) string {
	return testFrame("call.started", testEventData(call, "call.started", nil))
}

func testDeltaFrame(call callIdentity, delta string) string {
	return testFrame("content.delta", testEventData(call, "content.delta", map[string]any{"delta": delta}))
}

func testCompletedFrame(call callIdentity) string {
	return testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": "stop"}))
}

func testFailedFrame(call callIdentity, code string) string {
	return testFrame("call.failed", testEventData(call, "call.failed", map[string]any{"error": map[string]string{"code": code, "message": "detail"}}))
}

func testInterruptedFrame(call callIdentity, reason string) string {
	return testFrame("call.interrupted", testEventData(call, "call.interrupted", map[string]any{"reason": reason}))
}

func testToolCallFrame(call callIdentity, index int, id, name, args string) string {
	toolCall := map[string]any{"index": index}
	if id != "" {
		toolCall["tool_call_id"] = id
	}
	if name != "" {
		toolCall["name"] = name
	}
	if args != "" {
		toolCall["arguments"] = args
	}
	return testFrame("tool_call.delta", testEventData(call, "tool_call.delta", map[string]any{"tool_call": toolCall}))
}

func testCompletedReasonFrame(call callIdentity, reason string) string {
	return testFrame("call.completed", testEventData(call, "call.completed", map[string]any{"finish_reason": reason}))
}
