// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// roundTestExecutor is the deterministic M2 read-only executor for the
// multi-round tests. It records what actually crossed the action admission
// point; a refused or partial proposal must never appear here.
type roundTestExecutor struct {
	mu       sync.Mutex
	executed []string
}

func (e *roundTestExecutor) Lookup(tool string) (int, bool) {
	if tool == "read_file" {
		return 1, true
	}
	return 0, false
}

func (e *roundTestExecutor) Validate(_ string, arguments json.RawMessage) bool {
	var params struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(arguments, &params); err != nil {
		return false
	}
	return params.Path != ""
}

func (e *roundTestExecutor) Execute(tool string, _ json.RawMessage) runflow.ToolExecution {
	e.mu.Lock()
	e.executed = append(e.executed, tool)
	e.mu.Unlock()
	return runflow.ToolExecution{
		Tool:        tool,
		ToolVersion: 1,
		OK:          true,
		Output:      json.RawMessage(`{"path":"a.txt","content":"alpha hello","truncated":false}`),
	}
}

// ResolveCapability supplies the explicit fixture identity for the deterministic
// fake executor so the managed-call tests exercise the real capability gate.
func (e *roundTestExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if tool != "read_file" {
		return contracts.CapabilityToolRef{}, "", false
	}
	return contracts.CapabilityToolRef{ServerID: "builtin", Version: "fixture", ToolName: "read_file", Digest: "sha256:fixture"},
		"tool:read_file", true
}

// managedTestAuthorizer is the explicit cross-package test fake of the read-side
// authority. It is used only by these tests and never by production code.
type managedTestAuthorizer struct{}

func (managedTestAuthorizer) Authorize(_ context.Context, _ contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	return contracts.AuthorizationDecision{
		Allowed: true, Reason: contracts.AuthorizationReasonAllowed,
		GrantID: "managed-fixture-grant", ReleaseID: "managed-fixture-release", ReviewID: "managed-fixture-review",
		ObservedAt: time.Now().UTC(), Ref: ref, SubKey: subKey,
	}, nil
}

var managedTestCaller = contracts.TrustedCaller{Subject: "service:managedcall-test", Roles: []string{"agent-runtime"}}

func (e *roundTestExecutor) callCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.executed)
}

// roundTestDefinitions is the provider-ready declaration of the fake executor's
// one tool.
func roundTestDefinitions() []runflow.ToolDefinition {
	return []runflow.ToolDefinition{{
		Name:        "read_file",
		Description: "Read one bounded UTF-8 text chunk.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`),
	}}
}

// newMultiRoundEnv wires the real runflow service and managed-call adapter
// against a fake Router that scripts one scenario per model round.
func newMultiRoundEnv(t *testing.T, sequence []managedtest.Scenario, executor runflow.ToolExecutor) (*runflow.Service, *managedtest.Router) {
	t.Helper()
	router := managedtest.New()
	router.ConfigureSequence(sequence)
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)
	svc, err := runflow.NewService(runflow.Config{
		Store:            runflow.NewMemoryStore(),
		Model:            adapter,
		ToolExecutor:     executor,
		ToolPermit:       &runflow.ToolPermit{Scope: testScope, Version: 1, RootRef: "test-root", Tools: []string{"read_file"}},
		ToolDefinitions:  roundTestDefinitions(),
		Capability:       managedTestAuthorizer{},
		CapabilityCaller: managedTestCaller,
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc, router
}

func chatMessagesOf(t *testing.T, chat map[string]any) []map[string]any {
	t.Helper()
	raw, ok := chat["messages"].([]any)
	if !ok {
		t.Fatalf("chat messages = %v", chat["messages"])
	}
	messages := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		message, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("chat message = %v", item)
		}
		messages = append(messages, message)
	}
	return messages
}

// TestManagedTurnContinuesToolRoundWithPairedResults is the fake-Router
// multi-round end-to-end proof: round 1 projects a tool call, the run executes
// it, and round 2 is a NEW managed call whose Chat history pairs the assistant
// tool_calls with the role=tool result before the model answers.
func TestManagedTurnContinuesToolRoundWithPairedResults(t *testing.T) {
	executor := &roundTestExecutor{}
	svc, router := newMultiRoundEnv(t, []managedtest.Scenario{
		{
			Deltas:    []string{"Looking up "},
			ToolCalls: []managedtest.ToolCallDelta{{Index: 0, ToolCallID: "call_a", Name: "read_file", Arguments: `{"path":"a.txt"}`}},
		},
		{Deltas: []string{"All done."}},
	}, executor)

	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	if len(view.Messages) != 1 || view.Messages[0].Text != "Looking up All done." {
		t.Fatalf("message = %+v; want the text of both rounds", view.Messages)
	}
	if got := executor.callCount(); got != 1 {
		t.Fatalf("executed calls = %d; want 1", got)
	}

	admit, dispatch, stopCount := router.Counts()
	if admit != 2 || dispatch != 2 || stopCount != 0 {
		t.Fatalf("router counts = %d/%d/%d; want two admissions and two dispatches (one per round)", admit, dispatch, stopCount)
	}
	// Each round admits and dispatches the exact same envelope bytes.
	admissions := router.AdmissionBodies()
	dispatches := router.DispatchBodies()
	if len(admissions) != 2 || len(dispatches) != 2 {
		t.Fatalf("bodies = %d admissions / %d dispatches", len(admissions), len(dispatches))
	}
	for index := range admissions {
		if !bytes.Equal(admissions[index], dispatches[index]) {
			t.Fatalf("round %d did not re-submit the admitted envelope bytes", index+1)
		}
	}

	firstEnvelope := decodeAdmissionBody(t, admissions[0])
	secondEnvelope := decodeAdmissionBody(t, admissions[1])
	firstID := firstEnvelope.Call["call_id"]
	secondID := secondEnvelope.Call["call_id"]
	if firstID != string(turn.RunID) {
		t.Fatalf("round 1 call id = %q; want the run id %q", firstID, turn.RunID)
	}
	if secondID == firstID {
		t.Fatalf("round 2 reused the managed call id %q; want a distinct identity", secondID)
	}
	if !isCanonicalUUIDv4(secondID) {
		t.Fatalf("round 2 call id = %q; want a canonical UUID v4", secondID)
	}

	firstMessages := chatMessagesOf(t, firstEnvelope.Chat)
	if len(firstMessages) != 2 {
		t.Fatalf("first round messages = %d; want system + user", len(firstMessages))
	}
	firstSystem := assertBaselineSystemMessage(t, firstMessages[0])
	if !strings.Contains(firstSystem, "- read_file: Read one bounded UTF-8 text chunk.") {
		t.Fatalf("first round system content = %q; want the declared tool summary", firstSystem)
	}
	if firstMessages[1]["role"] != "user" || firstMessages[1]["content"] != "the admitted input" {
		t.Fatalf("message[1] = %v; want the admitted user text after the system prompt", firstMessages[1])
	}

	messages := chatMessagesOf(t, secondEnvelope.Chat)
	if len(messages) != 4 {
		t.Fatalf("second round messages = %d; want system + user + assistant tool_calls + tool result", len(messages))
	}
	secondSystem := assertBaselineSystemMessage(t, messages[0])
	if !strings.Contains(secondSystem, "- read_file: Read one bounded UTF-8 text chunk.") {
		t.Fatalf("second round system content = %q; want the declared tool summary", secondSystem)
	}
	if messages[0]["content"] != firstMessages[0]["content"] {
		t.Fatal("the baseline system prompt changed between rounds")
	}
	if messages[1]["role"] != "user" || messages[1]["content"] != "the admitted input" {
		t.Fatalf("message[1] = %v; want the admitted user text after the system prompt", messages[1])
	}
	assistant := messages[2]
	if assistant["role"] != "assistant" || assistant["content"] != "Looking up " {
		t.Fatalf("assistant = %v; want the first round's text", assistant)
	}
	calls, ok := assistant["tool_calls"].([]any)
	if !ok || len(calls) != 1 {
		t.Fatalf("assistant tool_calls = %v; want one paired call", assistant["tool_calls"])
	}
	call, _ := calls[0].(map[string]any)
	callFunction, _ := call["function"].(map[string]any)
	if call["id"] != "call_a" || callFunction["name"] != "read_file" || callFunction["arguments"] != `{"path":"a.txt"}` {
		t.Fatalf("assistant tool call = %v", call)
	}
	toolMessage := messages[3]
	if toolMessage["role"] != "tool" || toolMessage["tool_call_id"] != "call_a" {
		t.Fatalf("tool message = %v; want a result paired to call_a", toolMessage)
	}
	content, _ := toolMessage["content"].(string)
	if !strings.Contains(content, `"tool_disposition":"executed"`) || !strings.Contains(content, "alpha hello") {
		t.Fatalf("tool result content = %q; want the executed output", content)
	}

	tools, ok := secondEnvelope.Chat["tools"].([]any)
	if !ok || len(tools) != 1 {
		t.Fatalf("second round tools = %v; want the host tool declaration", secondEnvelope.Chat["tools"])
	}
	tool, _ := tools[0].(map[string]any)
	function, _ := tool["function"].(map[string]any)
	if tool["type"] != "function" || function["name"] != "read_file" {
		t.Fatalf("second round tool declaration = %v", tool)
	}
}

// TestManagedThreeRoundHistoryKeepsEveryPair is the multi-round path: two
// sequential tool rounds followed by a final answer. Every round is a distinct
// managed call and the third request replays both assistant tool_calls
// messages with both paired tool results.
func TestManagedThreeRoundHistoryKeepsEveryPair(t *testing.T) {
	executor := &roundTestExecutor{}
	svc, router := newMultiRoundEnv(t, []managedtest.Scenario{
		{
			ToolCalls: []managedtest.ToolCallDelta{{Index: 0, ToolCallID: "call_a", Name: "read_file", Arguments: `{"path":"a.txt"}`}},
		},
		{
			ToolCalls: []managedtest.ToolCallDelta{{Index: 0, ToolCallID: "call_b", Name: "read_file", Arguments: `{"path":"b.txt"}`}},
		},
		{Deltas: []string{"Finished."}},
	}, executor)

	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	if got := executor.callCount(); got != 2 {
		t.Fatalf("executed calls = %d; want one per tool round", got)
	}
	if admit, dispatch, _ := router.Counts(); admit != 3 || dispatch != 3 {
		t.Fatalf("router counts = %d/%d; want one managed call per round", admit, dispatch)
	}
	admissions := router.AdmissionBodies()
	seen := make(map[string]struct{}, len(admissions))
	for _, body := range admissions {
		callID := decodeAdmissionBody(t, body).Call["call_id"]
		if _, duplicate := seen[callID]; duplicate {
			t.Fatalf("managed call id %q was reused across rounds", callID)
		}
		seen[callID] = struct{}{}
	}
	third := decodeAdmissionBody(t, admissions[2])
	messages := chatMessagesOf(t, third.Chat)
	if len(messages) != 6 {
		t.Fatalf("third round messages = %d; want system + user + two assistant/tool pairs", len(messages))
	}
	thirdSystem := assertBaselineSystemMessage(t, messages[0])
	if !strings.Contains(thirdSystem, "- read_file: Read one bounded UTF-8 text chunk.") {
		t.Fatalf("third round system content = %q; want the declared tool summary", thirdSystem)
	}
	wantRoles := []string{"system", "user", "assistant", "tool", "assistant", "tool"}
	for index, want := range wantRoles {
		if messages[index]["role"] != want {
			t.Fatalf("message[%d] role = %v; want %q", index, messages[index]["role"], want)
		}
	}
	if messages[3]["tool_call_id"] != "call_a" || messages[5]["tool_call_id"] != "call_b" {
		t.Fatalf("paired tool ids = %v / %v; want call_a / call_b", messages[3]["tool_call_id"], messages[5]["tool_call_id"])
	}
}

// TestManagedRoundsDoNotConflictWhileSameRoundReplayIsRefused completes two
// rounds of one turn as two managed calls, then proves the same-round replay is
// still refused locally with no Router contact.
func TestManagedRoundsDoNotConflictWhileSameRoundReplayIsRefused(t *testing.T) {
	router := managedtest.New()
	router.ConfigureSequence([]managedtest.Scenario{{Deltas: []string{"one"}}, {Deltas: []string{"two"}}})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	first := testGenerateRequest(testRunID, "the admitted input")
	first.Round = 0
	result, err := adapter.Generate(context.Background(), first, nil)
	if err != nil {
		t.Fatalf("round 0 Generate: %v", err)
	}
	if result.Text != "one" {
		t.Fatalf("round 0 text = %q", result.Text)
	}
	second := first
	second.Round = 1
	result, err = adapter.Generate(context.Background(), second, nil)
	if err != nil {
		t.Fatalf("round 1 Generate: %v", err)
	}
	if result.Text != "two" {
		t.Fatalf("round 1 text = %q", result.Text)
	}
	if admit, dispatch, _ := router.Counts(); admit != 2 || dispatch != 2 {
		t.Fatalf("router counts = %d/%d; want two calls, one per round", admit, dispatch)
	}
	admissions := router.AdmissionBodies()
	firstID := decodeAdmissionBody(t, admissions[0]).Call["call_id"]
	secondID := decodeAdmissionBody(t, admissions[1]).Call["call_id"]
	if firstID == secondID {
		t.Fatalf("both rounds used the managed call id %q", firstID)
	}

	for _, replay := range []runflow.GenerateRequest{first, second} {
		if _, err := adapter.Generate(context.Background(), replay, nil); runflow.ModelErrorReason(err) != "call_conflict" {
			t.Fatalf("replay reason = %q (err %v); want call_conflict", runflow.ModelErrorReason(err), err)
		}
	}
	if admit, dispatch, _ := router.Counts(); admit != 2 || dispatch != 2 {
		t.Fatalf("replays reached the Router: counts = %d/%d", admit, dispatch)
	}
}

// TestManagedToolRoundLostStreamStaysUnknown proves a lost second-round stream
// is never reported as a completed turn after the tool round.
func TestManagedToolRoundLostStreamStaysUnknown(t *testing.T) {
	executor := &roundTestExecutor{}
	svc, router := newMultiRoundEnv(t, []managedtest.Scenario{
		{ToolCalls: []managedtest.ToolCallDelta{{Index: 0, ToolCallID: "call_a", Name: "read_file", Arguments: `{"path":"a.txt"}`}}},
		{Deltas: []string{"partial"}, DropAfterDeltas: true},
	}, executor)
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateUnknown {
		t.Fatalf("state = %s; want unknown", view.Turn.State)
	}
	runView, err := svc.GetRun(context.Background(), testScope, turn.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if runView.Turn.State != runflow.StateUnknown {
		t.Fatalf("turn state = %s; want unknown", runView.Turn.State)
	}
	if _, dispatch, _ := router.Counts(); dispatch != 2 {
		t.Fatalf("dispatches = %d; want both rounds dispatched", dispatch)
	}
}

// TestManagedHalfToolArgumentsAreNeverExecuted proves a partial/truncated tool
// proposal round never reaches execution and never becomes a completed turn.
func TestManagedHalfToolArgumentsAreNeverExecuted(t *testing.T) {
	executor := &roundTestExecutor{}
	svc, router := newMultiRoundEnv(t, []managedtest.Scenario{{
		ToolCalls: []managedtest.ToolCallDelta{
			{Index: 0, ToolCallID: "call_a", Name: "read_file", Arguments: `{"path":"a`},
		},
	}}, executor)
	turn := startManagedTurn(t, svc, "request-1", "input-1", "the admitted input")
	view := waitManagedTerminal(t, svc, turn.RunID)
	if view.Turn.State != runflow.StateUnknown {
		t.Fatalf("state = %s; want unknown for half arguments", view.Turn.State)
	}
	if got := executor.callCount(); got != 0 {
		t.Fatalf("executed calls = %d; a half proposal must never execute", got)
	}
	if admit, dispatch, _ := router.Counts(); admit != 1 || dispatch != 1 {
		t.Fatalf("router counts = %d/%d; want one round only", admit, dispatch)
	}
}
