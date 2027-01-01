// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type mcpTestExecutor struct {
	tool   string
	ref    contracts.CapabilityToolRef
	subKey string
}

func (e *mcpTestExecutor) Lookup(tool string) (int, bool)               { return 1, tool == e.tool }
func (e *mcpTestExecutor) Validate(tool string, _ json.RawMessage) bool { return tool == e.tool }
func (e *mcpTestExecutor) Execute(tool string, _ json.RawMessage) ToolExecution {
	return ToolExecution{Tool: tool, ToolVersion: 1, OK: true, Output: json.RawMessage(`{"ok":true}`)}
}
func (e *mcpTestExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if tool != e.tool {
		return contracts.CapabilityToolRef{}, "", false
	}
	return e.ref, e.subKey, true
}

func TestMCPResolverIdentityBinding(t *testing.T) {
	ref := contracts.CapabilityToolRef{ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "sha256:tool-search-v1"}
	// The model-visible MCP tool name is the canonical identity's wire alias.
	if !resolverIdentityMatches(ref, "mcp:search", "mcp__searchsvc__search") {
		t.Fatalf("wire alias MCP identity should match")
	}
	if !resolverIdentityMatches(contracts.CapabilityToolRef{ServerID: "builtin", Version: "v1", ToolName: "read_file", Digest: "d"}, "tool:read_file", "read_file") {
		t.Fatalf("legacy exact identity should match")
	}
	bad := []struct {
		ref    contracts.CapabilityToolRef
		subKey string
		tool   string
	}{
		{ref, "mcp:search", "mcp__othersvc__search"},
		{ref, "mcp:search", "mcp__searchsvc__other"},
		{ref, "mcp:search", "mcp:searchsvc:search"},
		{ref, "mcp:search", "search"},
		{ref, "mcp:search", "mcp__searchsvc__search__extra"},
		{ref, "tool:search", "mcp__searchsvc__search"},
		{contracts.CapabilityToolRef{ServerID: strings.Repeat("a", 60), Version: "v1", ToolName: "search", Digest: "d"}, "mcp:search", "mcp__" + strings.Repeat("a", 60) + "__search"},
	}
	for i, tc := range bad {
		if resolverIdentityMatches(tc.ref, tc.subKey, tc.tool) {
			t.Fatalf("bad identity %d matched", i)
		}
	}
}

func TestMCPCapabilityPrecheckUsesExactRefAndSubKey(t *testing.T) {
	scope := sessioninput.Scope("scope-alpha")
	qualified := "mcp:searchsvc:search"
	alias := "mcp__searchsvc__search"
	ref := contracts.CapabilityToolRef{ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "sha256:tool-search-v1"}
	call := ToolCall{ToolCallID: "call-mcp-1", Tool: alias, Arguments: json.RawMessage(`{"q":"x"}`)}
	// Without a ModelToolResolver the model tool name reaches the resolver
	// unchanged, so the permit lists the model-visible wire alias; the gate
	// still binds it as the canonical's wire alias.
	permit := &ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: []string{alias}}
	executor := &mcpTestExecutor{tool: alias, ref: ref, subKey: "mcp:search"}
	auth := &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "mcp:search", "grant-mcp-1")}}}
	gate := CapabilityGate{Authorizer: auth, Caller: capTestCaller()}

	proposal, precheck := PrecheckToolCall(context.Background(), call, executor, permit, scope, 0, 1, nil, gate)
	if !precheck.Admitted {
		t.Fatalf("MCP precheck not admitted: %+v", precheck)
	}
	if proposal.Tool != alias || proposal.ModelTool != alias {
		t.Fatalf("proposal tool = %q model = %q, want alias %q", proposal.Tool, proposal.ModelTool, alias)
	}
	if proposal.Capability != ref || proposal.CapabilitySubKey != "mcp:search" {
		t.Fatalf("proposal capability = %+v %q", proposal.Capability, proposal.CapabilitySubKey)
	}
	// The canonical colon name, bare name and an arbitrary alias are refused by
	// the gate binding even when the executor resolves them.
	for _, badTool := range []string{qualified, "search", "mcp__searchsvc__other"} {
		badCall := ToolCall{ToolCallID: "call-bad", Tool: badTool, Arguments: json.RawMessage(`{"q":"x"}`)}
		badPermit := &ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: []string{badTool}}
		badExecutor := &mcpTestExecutor{tool: badTool, ref: ref, subKey: "mcp:search"}
		badAuth := &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "mcp:search", "g")}}}
		_, badPrecheck := PrecheckToolCall(context.Background(), badCall, badExecutor, badPermit, scope, 0, 1, nil,
			CapabilityGate{Authorizer: badAuth, Caller: capTestCaller()})
		if badPrecheck.Admitted {
			t.Fatalf("non-alias model tool name %q admitted: %+v", badTool, badPrecheck)
		}
	}
	if len(auth.calls) != 1 || auth.calls[0].ref != ref || auth.calls[0].subKey != "mcp:search" {
		t.Fatalf("authority calls = %+v", auth.calls)
	}

	// A resolver that returns a MCP sub_key with a non-qualified tool name or
	// the wrong qualified name fails closed as unavailable.
	badExecutor := &mcpTestExecutor{tool: alias, ref: ref, subKey: "mcp:other"}
	badAuth := &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "mcp:other", "g")}}}
	_, badPre := PrecheckToolCall(context.Background(), call, badExecutor, permit, scope, 0, 1, nil,
		CapabilityGate{Authorizer: badAuth, Caller: capTestCaller()})
	if badPre.Admitted {
		t.Fatalf("mismatched sub_key admitted: %+v", badPre)
	}

	// Well-formed MCP capability denials invoke the optional host audit hook with
	// the exact ref, sub_key and closed reason; legacy tool denials do not.
	denyAuth := &fakeCapAuth{responses: []capAuthResponse{{decision: capDenyDecision(ref, "mcp:search", contracts.AuthorizationReasonGrantMissing)}}}
	var deniedRef contracts.CapabilityToolRef
	var deniedSub string
	var deniedReason contracts.AuthorizationReason
	deniedCalls := 0
	denyGate := CapabilityGate{
		Authorizer: denyAuth, Caller: capTestCaller(),
		MCPDenied: func(_ context.Context, gotRef contracts.CapabilityToolRef, gotSub string, reason contracts.AuthorizationReason) {
			deniedCalls++
			deniedRef = gotRef
			deniedSub = gotSub
			deniedReason = reason
		},
	}
	_, denyPre := PrecheckToolCall(context.Background(), call, executor, permit, scope, 0, 1, nil, denyGate)
	if denyPre.Admitted || deniedCalls != 1 || deniedRef != ref || deniedSub != "mcp:search" || deniedReason != contracts.AuthorizationReasonGrantMissing {
		t.Fatalf("MCP denial hook = calls %d ref %+v sub %q reason %q pre=%+v", deniedCalls, deniedRef, deniedSub, deniedReason, denyPre)
	}

	legacyRef := contracts.CapabilityToolRef{ServerID: "builtin", Version: "v1", ToolName: "read_file", Digest: "d"}
	legacyExecutor := &mcpTestExecutor{tool: "read_file", ref: legacyRef, subKey: "tool:read_file"}
	legacyPermit := &ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: []string{"read_file"}}
	legacyAuth := &fakeCapAuth{responses: []capAuthResponse{{decision: capDenyDecision(legacyRef, "tool:read_file", contracts.AuthorizationReasonGrantMissing)}}}
	_, legacyPre := PrecheckToolCall(context.Background(), ToolCall{ToolCallID: "call-legacy", Tool: "read_file", Arguments: json.RawMessage(`{}`)}, legacyExecutor, legacyPermit, scope, 0, 1, nil,
		CapabilityGate{Authorizer: legacyAuth, Caller: capTestCaller(), MCPDenied: denyGate.MCPDenied})
	if legacyPre.Admitted || deniedCalls != 1 {
		t.Fatalf("legacy denial invoked MCP hook: pre=%+v calls=%d", legacyPre, deniedCalls)
	}
}

func TestMCPFailureClassification(t *testing.T) {
	cases := []struct {
		code        string
		disposition ToolDisposition
	}{
		{"invalid_request", ToolDenied},
		{"endpoint_not_approved", ToolDenied},
		{"cancelled", ToolCancelled},
		{"credential_missing", ToolUnavailable},
		{"tls_invalid", ToolUnavailable},
		{"auth_failed", ToolUnavailable},
		{"unsupported_protocol_version", ToolUnavailable},
		{"unsupported_capability", ToolUnavailable},
		{"response_too_large", ToolUnavailable},
		{"disconnected", ToolUnavailable},
		{"protocol_error", ToolUnavailable},
	}
	for _, tc := range cases {
		disposition, _ := classifyToolFailure(tc.code)
		if disposition != tc.disposition {
			t.Fatalf("classifyToolFailure(%q) = %q, want %q", tc.code, disposition, tc.disposition)
		}
	}
	ref := contracts.CapabilityToolRef{ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "d"}
	proposal := ToolProposal{Tool: "mcp:searchsvc:search", Capability: ref, CapabilitySubKey: "mcp:search"}
	disposition, _, result := SettleExecution(proposal, ToolExecution{Tool: proposal.Tool, ToolVersion: 1, Unknown: true, ErrorCode: "timeout"})
	if disposition != ToolUnknown || result.Output != nil || result.Error == nil {
		t.Fatalf("unknown execution settled as %q output=%v error=%v", disposition, result.Output, result.Error)
	}
	disposition, _, _ = SettleExecution(proposal, ToolExecution{Tool: proposal.Tool, ToolVersion: 1, ErrorCode: "cancelled"})
	if disposition != ToolCancelled {
		t.Fatalf("cancelled execution disposition = %q", disposition)
	}
	disposition, _, result = SettleExecution(proposal, ToolExecution{
		Tool: proposal.Tool, ToolVersion: 1, OK: true, Output: json.RawMessage(`{"content":[]}`),
		SourceTrust: ToolSourceTrustLow, ScanReason: "injection_ordinary:instruction_directive",
	})
	if disposition != ToolExecuted || result.SourceTrust != ToolSourceTrustLow || result.ScanReason != "injection_ordinary:instruction_directive" {
		t.Fatalf("annotated execution settled as %q %+v", disposition, result)
	}
}
