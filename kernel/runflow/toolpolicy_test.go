// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
)

// scriptedPolicy decides every precheck through a test function.
type scriptedPolicy struct {
	decide func(proposal ToolProposal) *ToolRefusal
	calls  int32
}

func (p *scriptedPolicy) Decide(_ context.Context, proposal ToolProposal) *ToolRefusal {
	atomic.AddInt32(&p.calls, 1)
	return p.decide(proposal)
}

// denyToolNames is a policy that refuses one tool name with the full closed
// refusal fields and admits everything else.
func denyToolNames(denied map[string]bool) *scriptedPolicy {
	return &scriptedPolicy{decide: func(proposal ToolProposal) *ToolRefusal {
		if !denied[proposal.Tool] {
			return nil
		}
		return &ToolRefusal{
			Code:         "FORBIDDEN_TOOL",
			Axis:         "policy",
			Action:       proposal.Tool,
			Target:       "workspace",
			Scope:        string(testScope),
			Message:      "the tool is not granted to this task",
			Hint:         "use_only_tools_granted_to_this_task",
			Escalation:   false,
			AuditEventID: "0f5f0a6e-1111-4222-8333-444455556666",
		}
	}}
}

// toolHarnessWithPolicy builds the run harness with an injected policy and both
// round bounds.
func toolHarnessWithPolicy(t *testing.T, model Model, executor ToolExecutor, permit *ToolPermit, policy ToolPolicy, maxToolRounds, maxRefusedRounds int) *harness {
	t.Helper()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	store := NewMemoryStore()
	svc, err := newLegacyServiceForTest(Config{
		Store:                store,
		Model:                model,
		Counters:             Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ToolExecutor:         executor,
		ToolPermit:           permit,
		ToolPolicy:           policy,
		MaxToolRounds:        maxToolRounds,
		MaxRefusedToolRounds: maxRefusedRounds,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return &harness{svc: svc, store: store, modelCalls: modelCalls, toolCalls: toolCalls}
}

// TestPolicyRefusalCarriesTheClosedFields ends the precheck through a policy
// denial and asserts the durable synthetic result carries every refusal field.
func TestPolicyRefusalCarriesTheClosedFields(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	proposal, precheck := legacyPrecheckToolCall(context.Background(),
		readFileCall("call-1", "a.txt"), executor, readOnlyPermit(), testScope, 0, 1, denyToolNames(map[string]bool{"read_file": true}))
	if precheck.Admitted {
		t.Fatalf("precheck = %+v; want the policy denial", precheck)
	}
	if precheck.Disposition != ToolDenied || precheck.Reason != "FORBIDDEN_TOOL" {
		t.Fatalf("precheck = %+v; want denied/FORBIDDEN_TOOL", precheck)
	}
	if precheck.Refusal == nil || precheck.Refusal.AuditEventID == "" {
		t.Fatalf("precheck refusal = %+v; want the full closed refusal", precheck.Refusal)
	}
	result := SettlePolicyRefusal(proposal, precheck.Disposition, *precheck.Refusal)
	if result.ToolDisposition != ToolDenied || result.Reason != "FORBIDDEN_TOOL" {
		t.Fatalf("result = %+v; want denied/FORBIDDEN_TOOL", result)
	}
	if result.Error == nil || result.Error.Code != "FORBIDDEN_TOOL" || result.Error.Axis != "policy" ||
		result.Error.Target == "" || result.Error.Scope == "" || result.Error.Hint == "" ||
		result.Error.AuditEventID == "" || result.Error.Escalation {
		t.Fatalf("synthetic error = %+v; want every closed refusal field", result.Error)
	}
	if result.Output != nil {
		t.Fatal("a refused call carries an output")
	}
}

// TestPolicyCannotMutateTheExecutedArguments is the ADR-059 Q6 structural
// constraint: the policy receives a detached copy of the canonical arguments, so
// a mutating policy cannot change the executed proposal.
func TestPolicyCannotMutateTheExecutedArguments(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	original := readFileCall("call-1", "a.txt")
	policy := &scriptedPolicy{decide: func(proposal ToolProposal) *ToolRefusal {
		proposal.Arguments[0] = 'X'
		return nil
	}}
	proposal, precheck := legacyPrecheckToolCall(context.Background(), original, executor, readOnlyPermit(), testScope, 0, 1, policy)
	if !precheck.Admitted {
		t.Fatalf("precheck = %+v; want admitted", precheck)
	}
	if string(proposal.Arguments) != string(original.Arguments) {
		t.Fatalf("executed arguments = %s; the policy mutated them (want %s)", proposal.Arguments, original.Arguments)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if !execution.OK {
		t.Fatalf("execution = %+v; want the original arguments to be valid", execution)
	}
}

// TestInvalidPolicyRefusalFailsClosed proves a malformed host refusal becomes
// the fail-closed REFUSED_UNKNOWN denial instead of an admission.
func TestInvalidPolicyRefusalFailsClosed(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	policy := &scriptedPolicy{decide: func(ToolProposal) *ToolRefusal {
		return &ToolRefusal{Code: "FORBIDDEN_TOOL"} // missing axis/action/...
	}}
	_, precheck := legacyPrecheckToolCall(context.Background(), readFileCall("call-1", "a.txt"), executor, readOnlyPermit(), testScope, 0, 1, policy)
	if precheck.Admitted || precheck.Refusal == nil {
		t.Fatalf("precheck = %+v; want a fail-closed denial", precheck)
	}
	if precheck.Refusal.Code != "REFUSED_UNKNOWN" || precheck.Disposition != ToolDenied {
		t.Fatalf("precheck = %+v; want denied/REFUSED_UNKNOWN", precheck)
	}
}

// TestInventedPolicyRefusalCodeFailsClosed proves a structurally complete
// refusal with a code outside the closed eight is still fail-closed: the kernel
// carrier never lets an invented code enter the durable record as a refusal.
func TestInventedPolicyRefusalCodeFailsClosed(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	policy := &scriptedPolicy{decide: func(proposal ToolProposal) *ToolRefusal {
		return &ToolRefusal{
			Code: "INVENTED_CODE", Axis: "policy", Action: proposal.Tool,
			Scope: string(testScope), Message: "an invented code", Hint: "do_not_retry_without_review",
			AuditEventID: "0f5f0a6e-1111-4222-8333-444455556666",
		}
	}}
	_, precheck := legacyPrecheckToolCall(context.Background(), readFileCall("call-1", "a.txt"), executor, readOnlyPermit(), testScope, 0, 1, policy)
	if precheck.Admitted || precheck.Refusal == nil || precheck.Refusal.Code != "REFUSED_UNKNOWN" {
		t.Fatalf("precheck = %+v; want the closed-set fail-closed refusal", precheck)
	}
}

// TestPolicyRefusalIsPersistedInTheCallRecord proves a policy-denied call gets
// one durable record whose payload carries the reason code, not an output.
func TestPolicyRefusalIsPersistedInTheCallRecord(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	policy := denyToolNames(map[string]bool{"read_file": true})
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("done"))
	h := toolHarnessWithPolicy(t, model, executor, readOnlyPermit(), policy, 4, 4)
	turn := h.start(t, testSession, "request-1", "input-1")
	h.waitTerminal(t, turn.RunID)
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 1 {
		t.Fatalf("records = %d; want one policy-refused call", len(records))
	}
	if records[0].ToolDisposition != ToolDenied || records[0].Reason != "FORBIDDEN_TOOL" {
		t.Fatalf("record = %+v; want denied/FORBIDDEN_TOOL", records[0])
	}
	payload, err := json.Marshal(records[0].Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	for _, want := range []string{`"axis":"policy"`, `"hint":"use_only_tools_granted_to_this_task"`, `"audit_event_id":"0f5f0a6e-1111-4222-8333-444455556666"`} {
		if !strings.Contains(string(payload), want) {
			t.Fatalf("synthetic result = %s; missing %s", payload, want)
		}
	}
	batch := model.request(1).ToolBatches[0]
	if batch.Results[0].ToolDisposition != ToolDenied {
		t.Fatalf("model saw %+v; want the denied result", batch.Results[0])
	}
}

// TestRefusedRoundDoesNotConsumeTheToolRoundBudget proves ADR-059 Q3's
// "a refusal does not consume the retry budget": a round whose only call was
// refused does not count against MaxToolRounds, while a round that executed a
// call does.
func TestRefusedRoundDoesNotConsumeTheToolRoundBudget(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	policy := denyToolNames(map[string]bool{"list_files": true})
	model := newScriptedModel(
		toolStep(ToolCall{ToolCallID: "call-1", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}),
		toolStep(readFileCall("call-2", "a.txt")),
		textStep("done"),
	)
	h := toolHarnessWithPolicy(t, model, executor, readOnlyPermit(), policy, 2, 4)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed (the refused round must not consume the tool-round budget)", view.Turn.State)
	}
	if got := h.modelCalls.Load(); got != 3 {
		t.Fatalf("model calls = %d; want 3 (refused round + executed round + final text)", got)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 2 || records[0].ToolDisposition != ToolDenied || records[1].ToolDisposition != ToolExecuted {
		t.Fatalf("records = %+v; want denied then executed", records)
	}
}

// TestRefusedRoundCapStillTerminates proves the absolute refusal-round bound:
// a model that only proposes refused calls still terminates instead of looping
// forever on an unbounded "refusals are free" rule.
func TestRefusedRoundCapStillTerminates(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	policy := denyToolNames(map[string]bool{"list_files": true})
	steps := make([]scriptedStep, 0, 8)
	for index := 0; index < 8; index++ {
		steps = append(steps, toolStep(ToolCall{ToolCallID: "call-" + string(rune('a'+index)), Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}))
	}
	model := newScriptedModel(steps...)
	h := toolHarnessWithPolicy(t, model, executor, readOnlyPermit(), policy, 4, 2)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed on the refusal-round bound", view.Turn.State)
	}
	if got := h.modelCalls.Load(); got != 2 {
		t.Fatalf("model calls = %d; want 2 (the refused-round bound)", got)
	}
	failed := lastEventOfType(t, h.events(t, turn.RunID), EventTurnFailed)
	if !strings.Contains(string(failed.Payload), ToolReasonRoundLimit) {
		t.Fatalf("failure payload = %s; want %s", failed.Payload, ToolReasonRoundLimit)
	}
}

// TestUnknownExecutionRoundConsumesTheToolRoundBudget proves the round-budget
// classification is honest: an unconfirmed execution (ToolUnknown) is not a
// refusal, so it consumes the normal tool-round budget instead of being treated
// as a free "all refused" round.
func TestUnknownExecutionRoundConsumesTheToolRoundBudget(t *testing.T) {
	inner, _ := readOnlyExecutor(t)
	executor := unknownExecutor{inner: inner}
	model := newScriptedModel(
		toolStep(readFileCall("call-1", "a.txt")),
		textStep("answer"),
	)
	h := toolHarnessWithPolicy(t, model, executor, readOnlyPermit(), nil, 1, 4)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed on the tool-round bound (an unknown round is not a refusal)", view.Turn.State)
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d; want 1", got)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 1 || records[0].ToolDisposition != ToolUnknown {
		t.Fatalf("records = %+v; want one unknown execution", records)
	}
}

// TestExpiredReplayRoundConsumesTheToolRoundBudget proves an expired replay is
// not counted as a refusal either: it consumes the normal tool-round budget, so
// a model cannot loop an already-settled proposal for free.
func TestExpiredReplayRoundConsumesTheToolRoundBudget(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	model := newScriptedModel(
		toolStep(readFileCall("call-1", "a.txt")),
		toolStep(readFileCall("call-2", "a.txt")),
		textStep("answer"),
	)
	h := toolHarnessWithPolicy(t, model, executor, readOnlyPermit(), nil, 2, 4)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed on the tool-round bound (an expired replay is not a refusal)", view.Turn.State)
	}
	if got := h.modelCalls.Load(); got != 2 {
		t.Fatalf("model calls = %d; want 2", got)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 2 || records[0].ToolDisposition != ToolExecuted || records[1].ToolDisposition != ToolExpired {
		t.Fatalf("records = %+v; want executed then expired", records)
	}
}

// TestClosedRefusalSetsDoNotDrift proves the kernel carrier's closed code/axis
// sets mirror the execpolicy vocabulary. The kernel keeps its own tiny copy so
// the package has no policy dependency; this test makes the two copies fail
// together instead of drifting silently.
func TestClosedRefusalSetsDoNotDrift(t *testing.T) {
	policyCodes := []execpolicy.Code{
		execpolicy.CodeForbiddenWriteDomain,
		execpolicy.CodeForbiddenTool,
		execpolicy.CodeNetworkDenied,
		execpolicy.CodeSandboxUnavailable,
		execpolicy.CodeApprovalRequired,
		execpolicy.CodeInvalidRequest,
		execpolicy.CodePolicyUnavailable,
		execpolicy.CodeRefusedUnknown,
	}
	if len(closedPolicyRefusalCodes) != len(policyCodes) {
		t.Fatalf("kernel closed refusal codes = %d; execpolicy codes = %d", len(closedPolicyRefusalCodes), len(policyCodes))
	}
	for _, code := range policyCodes {
		if !code.Valid() {
			t.Fatalf("execpolicy code %q is not in its own closed set", code)
		}
		if !closedPolicyRefusalCodes[string(code)] {
			t.Fatalf("kernel closed refusal codes are missing %q", code)
		}
	}
	policyAxes := []execpolicy.Axis{
		execpolicy.AxisFile, execpolicy.AxisNetwork, execpolicy.AxisProcess,
		execpolicy.AxisEnforcement, execpolicy.AxisPolicy, execpolicy.AxisInput, execpolicy.AxisCleanup,
	}
	if len(closedPolicyRefusalAxes) != len(policyAxes) {
		t.Fatalf("kernel closed refusal axes = %d; execpolicy axes = %d", len(closedPolicyRefusalAxes), len(policyAxes))
	}
	for _, axis := range policyAxes {
		if !axis.Valid() {
			t.Fatalf("execpolicy axis %q is not in its own closed set", axis)
		}
		if !closedPolicyRefusalAxes[string(axis)] {
			t.Fatalf("kernel closed refusal axes are missing %q", axis)
		}
	}
}

// TestClassifyToolFailureClosedPolicyCodes pins the closed execution-policy
// codes to the honest disposition when a tool adapter returns one as its
// backstop error code.
func TestClassifyToolFailureClosedPolicyCodes(t *testing.T) {
	denied := []string{"FORBIDDEN_WRITE_DOMAIN", "FORBIDDEN_TOOL", "NETWORK_DENIED", "APPROVAL_REQUIRED", "INVALID_REQUEST", "REFUSED_UNKNOWN"}
	for _, code := range denied {
		disposition, reason := classifyToolFailure(code)
		if disposition != ToolDenied || reason != code {
			t.Errorf("%s: classified %s/%s; want denied/%s", code, disposition, reason, code)
		}
	}
	unavailable := []string{"POLICY_UNAVAILABLE", "SANDBOX_UNAVAILABLE"}
	for _, code := range unavailable {
		disposition, reason := classifyToolFailure(code)
		if disposition != ToolUnavailable || reason != code {
			t.Errorf("%s: classified %s/%s; want unavailable/%s", code, disposition, reason, code)
		}
	}
}
