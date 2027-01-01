// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// wireAliasExecutor is an executor that exposes provider-safe wire aliases to
// the model while registering and executing canonical tool names. It records
// every name it receives so a test can prove precheck canonicalized the alias
// before Lookup/Validate and kept the raw model name only for the gate binding.
type wireAliasExecutor struct {
	alias     string
	canonical string
	ref       contracts.CapabilityToolRef
	subKey    string
	lookups   []string
	executed  []string
}

func (e *wireAliasExecutor) CanonicalToolName(modelTool string) (string, bool) {
	if modelTool == e.alias {
		return e.canonical, true
	}
	return "", false
}

func (e *wireAliasExecutor) Lookup(tool string) (int, bool) {
	e.lookups = append(e.lookups, tool)
	return 1, tool == e.canonical
}

func (e *wireAliasExecutor) Validate(tool string, _ json.RawMessage) bool {
	return tool == e.canonical
}

func (e *wireAliasExecutor) Execute(tool string, _ json.RawMessage) ToolExecution {
	e.executed = append(e.executed, tool)
	return ToolExecution{Tool: tool, ToolVersion: 1, OK: true, Output: json.RawMessage(`{"ok":true}`)}
}

func (e *wireAliasExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if tool != e.canonical {
		return contracts.CapabilityToolRef{}, "", false
	}
	return e.ref, e.subKey, true
}

func TestPrecheckCanonicalizesWireAliasAndKeepsCanonicalIdentity(t *testing.T) {
	scope := sessioninput.Scope("scope-alpha")
	canonical := "mcp:searchsvc:search"
	alias := "mcp__searchsvc__search"
	ref := contracts.CapabilityToolRef{ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "sha256:tool-search-v1"}
	executor := &wireAliasExecutor{alias: alias, canonical: canonical, ref: ref, subKey: "mcp:search"}
	permit := &ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: []string{canonical}}
	auth := &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "mcp:search", "grant-mcp-1")}}}
	gate := CapabilityGate{Authorizer: auth, Caller: capTestCaller()}
	call := ToolCall{ToolCallID: "call-alias", Tool: alias, Arguments: json.RawMessage(`{"q":"x"}`)}

	proposal, precheck := PrecheckToolCall(context.Background(), call, executor, permit, scope, 0, 1, nil, gate)
	if !precheck.Admitted {
		t.Fatalf("wire alias precheck not admitted: %+v", precheck)
	}
	if proposal.Tool != canonical || proposal.ModelTool != alias {
		t.Fatalf("proposal tool = %q model = %q, want canonical %q and alias %q", proposal.Tool, proposal.ModelTool, canonical, alias)
	}
	if proposal.Capability != ref || proposal.CapabilitySubKey != "mcp:search" {
		t.Fatalf("proposal capability = %+v %q", proposal.Capability, proposal.CapabilitySubKey)
	}
	if len(executor.lookups) != 1 || executor.lookups[0] != canonical {
		t.Fatalf("lookup names = %v, want [%s] (alias must be canonicalized before lookup)", executor.lookups, canonical)
	}
	if calls := auth.Calls(); len(calls) != 1 || calls[0].ref != ref || calls[0].subKey != "mcp:search" {
		t.Fatalf("authority calls = %+v", calls)
	}
	if _, _, result := SettleExecution(proposal, executor.Execute(proposal.Tool, proposal.Arguments)); result.Tool != canonical {
		t.Fatalf("settled result tool = %q, want canonical %q", result.Tool, canonical)
	}
}

func TestPrecheckGateRejectsNonAliasModelNames(t *testing.T) {
	scope := sessioninput.Scope("scope-alpha")
	canonical := "mcp:searchsvc:search"
	alias := "mcp__searchsvc__search"
	ref := contracts.CapabilityToolRef{ServerID: "searchsvc", Version: "v1", ToolName: "search", Digest: "sha256:tool-search-v1"}
	executor := &wireAliasExecutor{alias: alias, canonical: canonical, ref: ref, subKey: "mcp:search"}
	auth := &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "mcp:search", "grant-mcp-1")}}}

	// The canonical colon name is a valid compiled tool name for the executor,
	// so it passes lookup/validate/permit but the capability gate refuses it:
	// the model-visible name must equal the canonical's wire alias exactly.
	canonicalCall := ToolCall{ToolCallID: "call-colon", Tool: canonical, Arguments: json.RawMessage(`{}`)}
	permit := &ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: []string{canonical}}
	_, pre := PrecheckToolCall(context.Background(), canonicalCall, executor, permit, scope, 0, 1, nil,
		CapabilityGate{Authorizer: auth, Caller: capTestCaller()})
	if pre.Admitted || pre.Reason != ToolReasonCapabilityUnavailable {
		t.Fatalf("canonical colon model name precheck = %+v, want capability_unavailable", pre)
	}

	// An unknown wire alias and the bare tool name never resolve and are
	// refused as unregistered before authorization.
	for _, name := range []string{"mcp__searchsvc__other", "search"} {
		unknownCall := ToolCall{ToolCallID: "call-unknown", Tool: name, Arguments: json.RawMessage(`{}`)}
		unknownPermit := &ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: []string{name}}
		_, unknownPre := PrecheckToolCall(context.Background(), unknownCall, executor, unknownPermit, scope, 0, 1, nil,
			CapabilityGate{Authorizer: auth, Caller: capTestCaller()})
		if unknownPre.Admitted || unknownPre.Disposition != ToolUnavailable || unknownPre.Reason != ToolReasonToolUnregistered {
			t.Fatalf("unknown model tool name %q precheck = %+v, want tool_unregistered", name, unknownPre)
		}
	}
}
