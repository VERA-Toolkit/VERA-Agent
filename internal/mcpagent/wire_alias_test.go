// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// singleToolCatalog builds a refreshed catalog exposing exactly one approved
// tool (serverID, version, toolName) through the shared test fixtures.
func singleToolCatalog(t *testing.T, gateway *fakeGateway, appender *captureAudit, serverID, version, toolName string) *Catalog {
	t.Helper()
	desc := contracts.MCPToolDescriptor{Name: toolName}
	releases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: serverID, Version: version, ToolName: toolName, ToolDigest: testDigest(t, desc),
		ReleaseDigest: testSnapshot(t, "", desc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	catalog := newTestCatalog(t, gateway, releases, []ServerSpec{{ServerID: serverID, Version: version}}, appender)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh %q/%q: %v", serverID, version, err)
	}
	return catalog
}

func TestCatalogRejectsNonProviderSafeWireAlias(t *testing.T) {
	cases := []struct {
		name     string
		serverID string
		toolName string
	}{
		{"dot in server_id", "search.svc", "search"},
		{"dot in tool_name", "search", "search.v1"},
		// The canonical name is 63 bytes (valid) while the wire alias is 65
		// bytes: the alias bound rejects it without truncation.
		{"wire alias over 64 bytes", strings.Repeat("s", 30), strings.Repeat("t", 28)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			appender := &captureAudit{}
			gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
				tc.serverID + "/v1": discoveryOK(tc.serverID, "v1", contracts.MCPToolDescriptor{Name: tc.toolName}),
			}}
			desc := contracts.MCPToolDescriptor{Name: tc.toolName}
			releases := &fakeReleases{records: []ReleaseRecord{{
				ServerID: tc.serverID, Version: "v1", ToolName: tc.toolName, ToolDigest: testDigest(t, desc),
				ReleaseDigest: testSnapshot(t, "", desc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
			}}}
			catalog := newTestCatalog(t, gateway, releases, []ServerSpec{{ServerID: tc.serverID, Version: "v1"}}, appender)
			err := catalog.Refresh(context.Background())
			if err == nil || !strings.Contains(err.Error(), ReasonIdentityInvalid) {
				t.Fatalf("refresh error = %v, want %s", err, ReasonIdentityInvalid)
			}
			if len(catalog.Names()) != 0 || len(catalog.ToolSpecs()) != 0 {
				t.Fatalf("invalid wire alias exposed: names=%v specs=%v", catalog.Names(), catalog.ToolSpecs())
			}
			if !hasAuditEvent(auditPayloads(t, appender), mcpaudit.EventDiscoveryCompleted, "refused", ReasonIdentityInvalid) {
				t.Fatalf("invalid wire alias refusal not audited")
			}
		})
	}
}

func TestCatalogRejectsWireAliasCollision(t *testing.T) {
	// "a" + "b__c" and "a__b" + "c" both build the alias mcp__a__b__c. The
	// alias is not parsed; the explicit catalog lookup table detects the
	// collision and refuses the colliding server fail-closed.
	appender := &captureAudit{}
	descA := contracts.MCPToolDescriptor{Name: "b__c"}
	descB := contracts.MCPToolDescriptor{Name: "c"}
	gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"a/v1":    discoveryOK("a", "v1", descA),
		"a__b/v1": discoveryOK("a__b", "v1", descB),
	}}
	releases := &fakeReleases{records: []ReleaseRecord{
		{ServerID: "a", Version: "v1", ToolName: "b__c", ToolDigest: testDigest(t, descA), ReleaseDigest: testSnapshot(t, "", descA), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved},
		{ServerID: "a__b", Version: "v1", ToolName: "c", ToolDigest: testDigest(t, descB), ReleaseDigest: testSnapshot(t, "", descB), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved},
	}}
	catalog := newTestCatalog(t, gateway, releases, []ServerSpec{
		{ServerID: "a", Version: "v1"},
		{ServerID: "a__b", Version: "v1"},
	}, appender)
	err := catalog.Refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), ReasonDuplicateTool) {
		t.Fatalf("collision refresh error = %v, want %s", err, ReasonDuplicateTool)
	}
	if names := catalog.Names(); len(names) != 1 || names[0] != "mcp:a:b__c" {
		t.Fatalf("exposed names after collision = %v, want only [mcp:a:b__c]", names)
	}
	tool, ok := catalog.ToolByWire("mcp__a__b__c")
	if !ok || tool.QualifiedName != "mcp:a:b__c" || tool.ServerID != "a" || tool.ToolName != "b__c" {
		t.Fatalf("colliding alias resolved to %+v ok=%v, want the unambiguous first tool", tool, ok)
	}
	if _, ok := catalog.Tool("mcp:a__b:c"); ok {
		t.Fatalf("colliding server tool exposed")
	}
	if !hasAuditEvent(auditPayloads(t, appender), mcpaudit.EventDiscoveryCompleted, "refused", ReasonDuplicateTool) {
		t.Fatalf("collision refusal not audited")
	}
}

func TestExecutorMapsWireAliasToCanonicalIdentity(t *testing.T) {
	appender := &captureAudit{}
	gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1", contracts.MCPToolDescriptor{Name: "search"}),
	}}
	catalog := singleToolCatalog(t, gateway, appender, "search", "v1", "search")
	base := &fakeBaseExecutor{}
	executor := NewExecutor(catalog, base, mcpaudit.NewSinkWithAppender(appender), "service:vera-agent")

	canonical, ok := executor.CanonicalToolName("mcp__search__search")
	if !ok || canonical != "mcp:search:search" {
		t.Fatalf("CanonicalToolName(alias) = %q ok=%v, want canonical", canonical, ok)
	}
	if got, ok := executor.CanonicalToolName("read_file"); !ok || got != "read_file" {
		t.Fatalf("CanonicalToolName(non-MCP) = %q ok=%v, want unchanged", got, ok)
	}
	for _, rejected := range []string{"mcp:search:search", "mcp__search__other", "mcp__unknown"} {
		if got, ok := executor.CanonicalToolName(rejected); ok {
			t.Fatalf("CanonicalToolName(%q) = %q ok=true, want rejected wire name", rejected, got)
		}
	}
	// A name outside the MCP namespace is delegated unchanged so the wrapped
	// base executor keeps its own compiled table.
	if got, ok := executor.CanonicalToolName("search"); !ok || got != "search" {
		t.Fatalf("CanonicalToolName(non-MCP base name) = %q ok=%v, want unchanged", got, ok)
	}

	if _, ok := executor.Lookup("mcp__search__search"); !ok {
		t.Fatalf("lookup by wire alias failed")
	}
	if _, ok := executor.Lookup("mcp:search:search"); !ok {
		t.Fatalf("lookup by canonical name failed")
	}
	if _, ok := executor.Lookup("mcp__search__other"); ok {
		t.Fatalf("unknown wire alias registered")
	}
	if !executor.Validate("mcp__search__search", json.RawMessage(`{"q":"x"}`)) {
		t.Fatalf("valid alias arguments refused")
	}
	if executor.Validate("mcp__search__search", json.RawMessage(`[]`)) {
		t.Fatalf("invalid alias arguments accepted")
	}
	ref, subKey, ok := executor.ResolveCapability("mcp__search__search")
	if !ok || ref.ServerID != "search" || ref.Version != "v1" || ref.ToolName != "search" || subKey != "mcp:search" {
		t.Fatalf("resolve capability by alias = %+v %q ok=%v", ref, subKey, ok)
	}

	signalsBefore := len(appender.signals)
	execution := executor.ExecuteContext(context.Background(), "mcp__search__search", json.RawMessage(`{}`))
	if !execution.OK || execution.Tool != "mcp:search:search" {
		t.Fatalf("alias execution = %+v, want canonical tool identity", execution)
	}
	if len(gateway.calls) != 1 || gateway.calls[0].ServerID != "search" || gateway.calls[0].ToolName != "search" {
		t.Fatalf("gateway call request = %+v, want canonical server/tool", gateway.calls)
	}
	// The MCP audit event identity is the canonical (server_id, version,
	// tool) tuple; the wire alias never appears in an audit payload.
	for _, payload := range auditPayloads(t, appender) {
		if payload["event"] == mcpaudit.EventCallStarted {
			if payload["server_id"] != "search" || payload["server_version"] != "v1" || payload["tool"] != "search" {
				t.Fatalf("execution audit identity = %v", payload)
			}
		}
		encoded, _ := json.Marshal(payload)
		if strings.Contains(string(encoded), "mcp__search__search") {
			t.Fatalf("audit payload leaked the wire alias: %s", encoded)
		}
	}
	if len(appender.signals) <= signalsBefore {
		t.Fatalf("execution emitted no audit event")
	}

	signalsBefore = len(appender.signals)
	unknown := executor.ExecuteContext(context.Background(), "mcp__search__other", json.RawMessage(`{}`))
	if unknown.OK || unknown.ErrorCode != "unknown_tool" {
		t.Fatalf("unknown alias execution = %+v, want unknown_tool", unknown)
	}
	if len(appender.signals) != signalsBefore {
		t.Fatalf("unknown alias emitted an audit event without canonical identity")
	}
}

type wireTestAuthorizer struct {
	calls []struct {
		ref    contracts.CapabilityToolRef
		subKey string
	}
}

func (a *wireTestAuthorizer) Authorize(_ context.Context, _ contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	a.calls = append(a.calls, struct {
		ref    contracts.CapabilityToolRef
		subKey string
	}{ref, subKey})
	return contracts.AuthorizationDecision{
		Allowed: true, Reason: contracts.AuthorizationReasonAllowed,
		GrantID: "grant-1", ReleaseID: "release-1", ReviewID: "review-1",
		ObservedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		Ref:        ref, SubKey: subKey,
	}, nil
}

func TestPrecheckAdmitsWireAliasWithCanonicalCapabilityIdentity(t *testing.T) {
	appender := &captureAudit{}
	gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1", contracts.MCPToolDescriptor{Name: "search"}),
	}}
	catalog := singleToolCatalog(t, gateway, appender, "search", "v1", "search")
	executor := NewExecutor(catalog, &fakeBaseExecutor{}, mcpaudit.NewSinkWithAppender(appender), "service:vera-agent")
	scope := sessioninput.Scope("scope-alpha")
	desc := contracts.MCPToolDescriptor{Name: "search"}
	wantRef := contracts.CapabilityToolRef{
		ServerID: "search", Version: "v1", ToolName: "search", Digest: testDigest(t, desc),
	}
	// The permit keeps the canonical qualified name (catalog.Names()).
	permit := &runflow.ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: catalog.Names()}
	auth := &wireTestAuthorizer{}
	gate := runflow.CapabilityGate{
		Authorizer: auth,
		Caller:     contracts.TrustedCaller{Subject: "service:vera-agent", Roles: []string{"agent-runtime"}},
	}
	call := runflow.ToolCall{ToolCallID: "call-alias-1", Tool: "mcp__search__search", Arguments: json.RawMessage(`{"q":"x"}`)}
	proposal, precheck := runflow.PrecheckToolCall(context.Background(), call, executor, permit, scope, 0, 1, nil, gate)
	if !precheck.Admitted {
		t.Fatalf("wire alias precheck not admitted: %+v", precheck)
	}
	if proposal.Tool != "mcp:search:search" || proposal.ModelTool != "mcp__search__search" {
		t.Fatalf("proposal tool = %q model = %q", proposal.Tool, proposal.ModelTool)
	}
	if proposal.Capability != wantRef || proposal.CapabilitySubKey != "mcp:search" {
		t.Fatalf("proposal capability = %+v %q, want canonical ref and mcp:search", proposal.Capability, proposal.CapabilitySubKey)
	}
	if len(auth.calls) != 1 || auth.calls[0].ref != wantRef || auth.calls[0].subKey != "mcp:search" {
		t.Fatalf("authority calls = %+v", auth.calls)
	}
	// The durable result identity is the canonical tool name.
	_, _, result := runflow.SettleExecution(proposal, executor.ExecuteContext(context.Background(), proposal.Tool, proposal.Arguments))
	if result.Tool != "mcp:search:search" || result.ToolDisposition != runflow.ToolExecuted {
		t.Fatalf("settled result tool = %q disposition = %q", result.Tool, result.ToolDisposition)
	}

	// The canonical colon name, an arbitrary alias and the bare tool name are
	// never admitted as model tool names.
	for _, tc := range []struct {
		tool   string
		reason string
	}{
		{"mcp:search:search", runflow.ToolReasonCapabilityUnavailable},
		{"mcp__search__other", runflow.ToolReasonToolUnregistered},
		{"search", runflow.ToolReasonToolUnregistered},
	} {
		badCall := runflow.ToolCall{ToolCallID: "call-bad", Tool: tc.tool, Arguments: json.RawMessage(`{}`)}
		badPermit := &runflow.ToolPermit{Scope: scope, Version: 1, RootRef: "workspace-1", Tools: []string{tc.tool}}
		_, badPre := runflow.PrecheckToolCall(context.Background(), badCall, executor, badPermit, scope, 0, 1, nil, gate)
		if badPre.Admitted || badPre.Reason != tc.reason {
			t.Fatalf("model tool name %q precheck = %+v, want reason %s", tc.tool, badPre, tc.reason)
		}
	}
	if len(auth.calls) != 1 {
		t.Fatalf("refused model tool names reached the authority: %+v", auth.calls)
	}
}
