// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type fakeGateway struct {
	discover      map[string]contracts.MCPDiscoveryResponse
	discoverCalls int
	calls         []contracts.MCPCallRequest
	callFn        func(contracts.MCPCallRequest) (contracts.MCPCallResponse, error)
}

func (g *fakeGateway) Discover(_ context.Context, req contracts.MCPDiscoveryRequest) (contracts.MCPDiscoveryResponse, error) {
	g.discoverCalls++
	resp, ok := g.discover[req.ServerID+"/"+req.Version]
	if !ok {
		return contracts.MCPDiscoveryResponse{ServerID: req.ServerID, Version: req.Version,
			Status: contracts.MCPStatusRefused, ErrorCode: contracts.MCPErrorServerUnknown}, nil
	}
	return resp, nil
}

func (g *fakeGateway) Call(_ context.Context, req contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
	g.calls = append(g.calls, req)
	if g.callFn != nil {
		return g.callFn(req)
	}
	return contracts.MCPCallResponse{ServerID: req.ServerID, Version: req.Version, ToolName: req.ToolName,
		Status: contracts.MCPStatusOK, Result: json.RawMessage(`{"content":[]}`)}, nil
}

func (g *fakeGateway) Close() error { return nil }

type fakeReleases struct {
	records []ReleaseRecord
	err     error
}

func (r *fakeReleases) ListMCPReleases(context.Context) ([]ReleaseRecord, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.records, nil
}

type captureAudit struct{ signals []signallog.Signal }

func testDigest(t *testing.T, desc contracts.MCPToolDescriptor) string {
	t.Helper()
	digest, err := ComputeToolDigest(desc)
	if err != nil {
		t.Fatalf("ComputeToolDigest(%q): %v", desc.Name, err)
	}
	return digest
}

func testSnapshot(t *testing.T, instructions string, descs ...contracts.MCPToolDescriptor) string {
	t.Helper()
	digest, err := ComputeServerSnapshotDigest(instructions, descs)
	if err != nil {
		t.Fatalf("ComputeServerSnapshotDigest: %v", err)
	}
	return digest
}

func (a *captureAudit) Append(_ context.Context, sig signallog.Signal) (signallog.Stored, error) {
	a.signals = append(a.signals, sig)
	return signallog.Stored{SignalID: sig.SignalID, TraceID: sig.TraceID}, nil
}

func discoveryOK(serverID, version string, tools ...contracts.MCPToolDescriptor) contracts.MCPDiscoveryResponse {
	return contracts.MCPDiscoveryResponse{
		ServerID: serverID, Version: version, Status: contracts.MCPStatusOK,
		ProtocolVersion: contracts.MCPProtocolVersion, ServerName: "fixture", ServerVersion: "1.0",
		Tools: tools,
	}
}

func testOrigin(scheme, rest string) string { return scheme + ":" + "//" + rest }

func newTestCatalog(t *testing.T, gateway *fakeGateway, releases *fakeReleases, servers []ServerSpec, appender *captureAudit) *Catalog {
	t.Helper()
	var sink *mcpaudit.Sink
	if appender != nil {
		sink = mcpaudit.NewSinkWithAppender(appender, mcpaudit.WithClock(func() time.Time {
			return time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
		}))
	}
	catalog, err := NewCatalog(CatalogConfig{
		Gateway: gateway, Releases: releases, Servers: servers, Audit: sink, Caller: "service:vera-agent",
	})
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	return catalog
}

func TestCatalogRefreshIntersectsDiscoveredAndActiveReleases(t *testing.T) {
	appender := &captureAudit{}
	gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1",
			contracts.MCPToolDescriptor{Name: "search", Description: "read search", InputSchema: json.RawMessage(`{"type":"object"}`)},
			contracts.MCPToolDescriptor{Name: "ghost"},
			contracts.MCPToolDescriptor{Name: "revoked_tool"}),
	}}
	searchDesc := contracts.MCPToolDescriptor{Name: "search", Description: "read search", InputSchema: json.RawMessage(`{"type":"object"}`)}
	ghostDesc := contracts.MCPToolDescriptor{Name: "ghost"}
	revokedDesc := contracts.MCPToolDescriptor{Name: "revoked_tool"}
	snapshot := testSnapshot(t, "", searchDesc, ghostDesc, revokedDesc)
	releases := &fakeReleases{records: []ReleaseRecord{
		{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, searchDesc), ReleaseDigest: snapshot, Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved},
		{ServerID: "search", Version: "v1", ToolName: "revoked_tool", ToolDigest: testDigest(t, revokedDesc), ReleaseDigest: snapshot, Lifecycle: "revoked"},
		{ServerID: "search", Version: "v1", ToolName: "missing_from_discovery", ToolDigest: "sha256:tool-missing-v1", ReleaseDigest: snapshot, Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved},
	}}
	catalog := newTestCatalog(t, gateway, releases, []ServerSpec{{
		ServerID: "search", Version: "v1", ApprovedOrigins: []string{testOrigin("https", "198.51.100.7:8443")},
	}}, appender)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	names := catalog.Names()
	if len(names) != 1 || names[0] != "mcp:search:search" {
		t.Fatalf("names = %v, want [mcp:search:search]", names)
	}
	tool, ok := catalog.Tool("mcp:search:search")
	wantDigest := testDigest(t, contracts.MCPToolDescriptor{Name: "search", Description: "read search", InputSchema: json.RawMessage(`{"type":"object"}`)})
	if !ok || tool.ToolDigest != wantDigest || tool.ToolName != "search" || tool.Version != "v1" {
		t.Fatalf("tool = %+v ok=%v", tool, ok)
	}
	if tool.WireName != "mcp__search__search" {
		t.Fatalf("wire name = %q, want mcp__search__search", tool.WireName)
	}
	byWire, ok := catalog.ToolByWire("mcp__search__search")
	if !ok || byWire.QualifiedName != "mcp:search:search" || byWire.ToolName != "search" {
		t.Fatalf("tool by wire alias = %+v ok=%v", byWire, ok)
	}
	if _, ok := catalog.ToolByWire("mcp:search:search"); ok {
		t.Fatalf("canonical qualified name must not be a wire alias lookup key")
	}
	specs := catalog.ToolSpecs()
	if len(specs) != 1 || specs[0].Name != "mcp__search__search" || string(specs[0].Parameters) != `{"type":"object"}` || specs[0].SourceTrust != "" {
		t.Fatalf("specs = %+v", specs)
	}
	if len(appender.signals) != 2 {
		t.Fatalf("audit signals = %d, want 2 discovery events", len(appender.signals))
	}
	var payload map[string]any
	if err := json.Unmarshal(appender.signals[0].Payload, &payload); err != nil {
		t.Fatalf("audit payload: %v", err)
	}
	if payload["event"] != mcpaudit.EventDiscoveryStarted || payload["server_id"] != "search" || payload["server_version"] != "v1" {
		t.Fatalf("discovery audit payload = %v", payload)
	}

	// Revocation removes the tool on the next refresh without another gateway
	// discovery, returns a release_revoked refusal and emits mcp_revoke_effect.
	releases.records = []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: "sha256:tool-search-v1", Lifecycle: "revoked", ReviewState: ReviewStateApproved,
	}}
	if err := catalog.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "release_revoked") {
		t.Fatalf("refresh after revoke error = %v, want release_revoked", err)
	}
	if len(catalog.Names()) != 0 {
		t.Fatalf("revoked tool still exposed: %v", catalog.Names())
	}
	if gateway.discoverCalls != 1 {
		t.Fatalf("gateway discovery calls = %d, want 1 (no call for revoked-only server)", gateway.discoverCalls)
	}
	revokeSeen := false
	for _, sig := range appender.signals {
		var payload map[string]any
		if err := json.Unmarshal(sig.Payload, &payload); err != nil {
			t.Fatalf("audit payload: %v", err)
		}
		if payload["event"] == mcpaudit.EventRevokeEffect {
			revokeSeen = true
			if payload["reason"] != "release_revoked" || payload["server_id"] != "search" || payload["server_version"] != "v1" || payload["tool"] != "search" {
				t.Fatalf("revoke_effect payload = %v", payload)
			}
		}
	}
	if !revokeSeen {
		t.Fatalf("mcp_revoke_effect not emitted")
	}
}

func TestCatalogRefreshRefusalsFailClosed(t *testing.T) {
	releases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, contracts.MCPToolDescriptor{Name: "search"}),
		ReleaseDigest: testSnapshot(t, "", contracts.MCPToolDescriptor{Name: "search"}), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	refused := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": {ServerID: "search", Version: "v1", Status: contracts.MCPStatusRefused, ErrorCode: contracts.MCPErrorEndpointNotApproved},
	}}
	catalog := newTestCatalog(t, refused, releases, []ServerSpec{{ServerID: "search", Version: "v1"}}, nil)
	if err := catalog.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "endpoint_not_approved") {
		t.Fatalf("refused discovery error = %v", err)
	}
	if len(catalog.Names()) != 0 {
		t.Fatalf("refused discovery exposed tools")
	}

	badDesc := contracts.MCPToolDescriptor{Name: "search", Description: strings.Repeat("x", contracts.MCPMaxToolDescriptionBytes+1)}
	badReleases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, badDesc),
		ReleaseDigest: testSnapshot(t, "", badDesc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	badDescriptor := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1", badDesc),
	}}
	catalogBad := newTestCatalog(t, badDescriptor, badReleases, []ServerSpec{{ServerID: "search", Version: "v1"}}, nil)
	if err := catalogBad.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), ReasonDescriptorInvalid) {
		t.Fatalf("invalid active-tool descriptor error = %v, want descriptor_invalid", err)
	}

	// Extra discovered tools that are not active/approved are skipped before
	// descriptor validation and never fail the whole refresh.
	extraDesc := contracts.MCPToolDescriptor{Name: "search"}
	badNameDesc := contracts.MCPToolDescriptor{Name: "bad name"}
	extraReleases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, extraDesc),
		ReleaseDigest: testSnapshot(t, "", extraDesc, badNameDesc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	extra := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1", extraDesc, badNameDesc),
	}}
	catalogExtra := newTestCatalog(t, extra, extraReleases, []ServerSpec{{ServerID: "search", Version: "v1"}}, nil)
	if err := catalogExtra.Refresh(context.Background()); err != nil {
		t.Fatalf("extra non-eligible discovered tool failed refresh: %v", err)
	}
	if names := catalogExtra.Names(); len(names) != 1 || names[0] != "mcp:search:search" {
		t.Fatalf("extra non-eligible tools exposed: %v", names)
	}

	longServer := strings.Repeat("a", 40)
	longDesc := contracts.MCPToolDescriptor{Name: strings.Repeat("b", 30)}
	longReleases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: longServer, Version: "v1", ToolName: longDesc.Name, ToolDigest: testDigest(t, longDesc),
		ReleaseDigest: testSnapshot(t, "", longDesc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	longGateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		longServer + "/v1": discoveryOK(longServer, "v1", longDesc),
	}}
	longCatalog := newTestCatalog(t, longGateway, longReleases, []ServerSpec{{ServerID: longServer, Version: "v1"}}, nil)
	if err := longCatalog.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), ReasonIdentityInvalid) {
		t.Fatalf("over-long qualified name error = %v, want identity_invalid", err)
	}

	failingReleases := &fakeReleases{err: errors.New("authority unavailable")}
	catalogErr := newTestCatalog(t, badDescriptor, failingReleases, nil, nil)
	if err := catalogErr.Refresh(context.Background()); err == nil {
		t.Fatalf("release lister error ignored")
	}
}

func TestExecutorMapsOutcomesResolvesCapabilityAndAudits(t *testing.T) {
	appender := &captureAudit{}
	gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1", contracts.MCPToolDescriptor{Name: "search"}),
	}}
	execDesc := contracts.MCPToolDescriptor{Name: "search"}
	releases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, execDesc),
		ReleaseDigest: testSnapshot(t, "", execDesc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	catalog := newTestCatalog(t, gateway, releases, []ServerSpec{{
		ServerID: "search", Version: "v1", ApprovedOrigins: []string{testOrigin("https", "198.51.100.7:8443")},
	}}, appender)
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	base := &fakeBaseExecutor{}
	executor := NewExecutor(catalog, base, mcpaudit.NewSinkWithAppender(appender), "service:vera-agent")

	if _, ok := executor.Lookup("mcp:search:search"); !ok {
		t.Fatalf("lookup mcp tool failed")
	}
	if _, ok := executor.Lookup("read_file"); !ok {
		t.Fatalf("base lookup delegation failed")
	}
	if !executor.Validate("mcp:search:search", json.RawMessage(`{"q":"x"}`)) {
		t.Fatalf("valid mcp arguments refused")
	}
	if executor.Validate("mcp:search:search", json.RawMessage(`[]`)) {
		t.Fatalf("invalid mcp arguments accepted")
	}
	ref, subKey, ok := executor.ResolveCapability("mcp:search:search")
	if !ok || ref.ServerID != "search" || ref.Version != "v1" || ref.ToolName != "search" ||
		ref.Digest != testDigest(t, contracts.MCPToolDescriptor{Name: "search"}) || subKey != "mcp:search" {
		t.Fatalf("resolve mcp capability = %+v %q ok=%v", ref, subKey, ok)
	}
	baseRef, baseSubKey, ok := executor.ResolveCapability("read_file")
	if !ok || baseRef.ToolName != "read_file" || baseSubKey != "tool:read_file" {
		t.Fatalf("base capability delegation = %+v %q ok=%v", baseRef, baseSubKey, ok)
	}

	gateway.callFn = func(contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
		return contracts.MCPCallResponse{ServerID: "search", Version: "v1", ToolName: "search",
			Status: contracts.MCPStatusOK, Result: json.RawMessage(`{"content":"RESULT-BODY-MARKER"}`)}, nil
	}
	execution := executor.ExecuteContext(context.Background(), "mcp:search:search", json.RawMessage(`{}`))
	if !execution.OK || execution.Unknown || !strings.Contains(string(execution.Output), "RESULT-BODY-MARKER") {
		t.Fatalf("ok execution = %+v", execution)
	}
	if len(gateway.calls) != 1 || len(gateway.calls[0].Constraints.ApprovedOrigins) != 1 {
		t.Fatalf("gateway call request = %+v", gateway.calls)
	}

	gateway.callFn = func(contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
		return contracts.MCPCallResponse{ServerID: "search", Version: "v1", ToolName: "search", Status: contracts.MCPStatusOK, IsError: true,
			Result: json.RawMessage(`{"isError":true}`)}, nil
	}
	if execution = executor.ExecuteContext(context.Background(), "mcp:search:search", nil); !execution.OK || execution.Output == nil {
		t.Fatalf("isError execution = %+v", execution)
	}

	gateway.callFn = func(contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
		return contracts.MCPCallResponse{ServerID: "search", Version: "v1", ToolName: "search", Status: contracts.MCPStatusRefused, ErrorCode: contracts.MCPErrorEndpointNotApproved}, nil
	}
	if execution = executor.ExecuteContext(context.Background(), "mcp:search:search", nil); execution.OK || execution.Unknown || execution.ErrorCode != string(contracts.MCPErrorEndpointNotApproved) {
		t.Fatalf("refused execution = %+v", execution)
	}

	gateway.callFn = func(contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
		return contracts.MCPCallResponse{ServerID: "search", Version: "v1", ToolName: "search", Status: contracts.MCPStatusUnknown, ErrorCode: contracts.MCPErrorTimeout}, nil
	}
	if execution = executor.ExecuteContext(context.Background(), "mcp:search:search", nil); !execution.Unknown || execution.OK {
		t.Fatalf("timeout execution = %+v, want unknown", execution)
	}

	gateway.callFn = func(contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
		return contracts.MCPCallResponse{ServerID: "search", Version: "v1", ToolName: "search", Status: contracts.MCPStatusCancelled, ErrorCode: contracts.MCPErrorCancelled}, nil
	}
	if execution = executor.ExecuteContext(context.Background(), "mcp:search:search", nil); execution.OK || execution.Unknown || execution.ErrorCode != "cancelled" {
		t.Fatalf("cancelled execution = %+v", execution)
	}

	gateway.callFn = nil
	signalsBeforeUnknown := len(appender.signals)
	if execution = executor.ExecuteContext(context.Background(), "mcp:missing:tool", nil); execution.ErrorCode == "" || execution.OK {
		t.Fatalf("unknown mcp tool execution = %+v", execution)
	}
	if len(appender.signals) != signalsBeforeUnknown {
		t.Fatalf("unknown mcp tool emitted an audit event without server identity")
	}
	if execution = executor.ExecuteContext(context.Background(), "read_file", nil); !execution.OK {
		t.Fatalf("base execute delegation = %+v", execution)
	}

	seen := map[string]bool{}
	for _, sig := range appender.signals {
		text := string(sig.Payload)
		if strings.Contains(text, "RESULT-BODY-MARKER") || strings.Contains(text, "synthetic-secret") {
			t.Fatalf("audit payload leaked result/secret: %s", text)
		}
		var payload map[string]any
		if err := json.Unmarshal(sig.Payload, &payload); err != nil {
			t.Fatalf("audit payload invalid: %v", err)
		}
		if event, ok := payload["event"].(string); ok {
			seen[event] = true
		}
	}
	for _, event := range []string{mcpaudit.EventCallStarted, mcpaudit.EventCallResult, mcpaudit.EventCallDenied,
		mcpaudit.EventCallTimeout, mcpaudit.EventCallCancelled, mcpaudit.EventDiscoveryStarted, mcpaudit.EventDiscoveryCompleted} {
		if !seen[event] {
			t.Fatalf("missing audit event %q in %v", event, seen)
		}
	}
}

type fakeBaseExecutor struct{}

func (f *fakeBaseExecutor) Lookup(tool string) (int, bool)               { return 1, tool == "read_file" }
func (f *fakeBaseExecutor) Validate(tool string, _ json.RawMessage) bool { return tool == "read_file" }
func (f *fakeBaseExecutor) Execute(tool string, _ json.RawMessage) runflow.ToolExecution {
	return runflow.ToolExecution{Tool: tool, ToolVersion: 1, OK: true, Output: json.RawMessage(`{"ok":true}`)}
}
func (f *fakeBaseExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if tool != "read_file" {
		return contracts.CapabilityToolRef{}, "", false
	}
	return contracts.CapabilityToolRef{ServerID: "builtin", Version: "builtin.v1", ToolName: "read_file", Digest: "sha256:tool-read-v1"}, "tool:read_file", true
}

func TestCatalogRefreshExposurePrecheckRules(t *testing.T) {
	ctx := context.Background()
	assertAuditReason := func(t *testing.T, appender *captureAudit, reason string) {
		t.Helper()
		for _, sig := range appender.signals {
			var payload map[string]any
			if err := json.Unmarshal(sig.Payload, &payload); err != nil {
				t.Fatalf("audit payload: %v", err)
			}
			if payload["event"] == mcpaudit.EventDiscoveryCompleted && payload["reason"] == reason && payload["status"] == "refused" {
				return
			}
		}
		t.Fatalf("missing refused discovery audit with reason %q", reason)
	}

	cases := []struct {
		name    string
		records []ReleaseRecord
		reason  string
	}{
		{"unregistered", nil, "release_unknown"},
		{"unreviewed", []ReleaseRecord{{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: "d", Lifecycle: LifecycleActive}}, "review_missing"},
		{"rejected", []ReleaseRecord{{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: "d", Lifecycle: LifecycleActive, ReviewState: ReviewStateRejected}}, "review_rejected"},
		{"mismatched", []ReleaseRecord{{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: "d", Lifecycle: LifecycleActive, ReviewState: "mismatched"}}, "review_mismatched"},
		{"expired", []ReleaseRecord{{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: "d", Lifecycle: LifecycleActive, ReviewState: "expired"}}, "review_expired"},
		{"malformed", []ReleaseRecord{{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: "d", Lifecycle: LifecycleActive, ReviewState: "malformed"}}, "review_malformed"},
		{"revoked only", []ReleaseRecord{{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: "d", Lifecycle: "revoked", ReviewState: ReviewStateApproved}}, "release_revoked"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			appender := &captureAudit{}
			gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
				"search/v1": discoveryOK("search", "v1", contracts.MCPToolDescriptor{Name: "search"}),
			}}
			catalog := newTestCatalog(t, gateway, &fakeReleases{records: tc.records}, []ServerSpec{{ServerID: "search", Version: "v1"}}, appender)
			err := catalog.Refresh(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("refresh error = %v, want %s", err, tc.reason)
			}
			if gateway.discoverCalls != 0 {
				t.Fatalf("gateway discovery calls = %d, want zero", gateway.discoverCalls)
			}
			if len(catalog.Names()) != 0 {
				t.Fatalf("refused server exposed tools: %v", catalog.Names())
			}
			assertAuditReason(t, appender, tc.reason)
		})
	}

	t.Run("mixed exposure filters unapproved tools", func(t *testing.T) {
		appender := &captureAudit{}
		gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
			"search/v1": discoveryOK("search", "v1",
				contracts.MCPToolDescriptor{Name: "search"},
				contracts.MCPToolDescriptor{Name: "hidden"},
				contracts.MCPToolDescriptor{Name: "bad name"}),
		}}
		searchDesc := contracts.MCPToolDescriptor{Name: "search"}
		hiddenDesc := contracts.MCPToolDescriptor{Name: "hidden"}
		badNameDesc := contracts.MCPToolDescriptor{Name: "bad name"}
		snapshot := testSnapshot(t, "", searchDesc, hiddenDesc, badNameDesc)
		releases := &fakeReleases{records: []ReleaseRecord{
			{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, searchDesc), ReleaseDigest: snapshot, Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved},
			{ServerID: "search", Version: "v1", ToolName: "hidden", ToolDigest: "sha256:hidden", ReleaseDigest: snapshot, Lifecycle: LifecycleActive, ReviewState: "missing"},
		}}
		catalog := newTestCatalog(t, gateway, releases, []ServerSpec{{ServerID: "search", Version: "v1"}}, appender)
		if err := catalog.Refresh(ctx); err != nil {
			t.Fatalf("mixed refresh: %v", err)
		}
		if names := catalog.Names(); len(names) != 1 || names[0] != "mcp:search:search" {
			t.Fatalf("mixed names = %v, want only the approved tool", names)
		}
	})
}
