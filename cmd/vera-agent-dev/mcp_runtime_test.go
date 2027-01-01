// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpagent"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type runtimeMCPGateway struct {
	discover      map[string]contracts.MCPDiscoveryResponse
	discoverCalls map[string]int
}

func (g *runtimeMCPGateway) Discover(_ context.Context, req contracts.MCPDiscoveryRequest) (contracts.MCPDiscoveryResponse, error) {
	key := req.ServerID + "/" + req.Version
	g.discoverCalls[key]++
	return g.discover[key], nil
}

func (g *runtimeMCPGateway) Call(_ context.Context, req contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
	return contracts.MCPCallResponse{ServerID: req.ServerID, Version: req.Version, ToolName: req.ToolName,
		Status: contracts.MCPStatusOK, Result: json.RawMessage(`{"content":[]}`)}, nil
}

func (g *runtimeMCPGateway) Close() error { return nil }

type runtimeMCPReleases struct{ records []mcpagent.ReleaseRecord }

func (r *runtimeMCPReleases) ListMCPReleases(context.Context) ([]mcpagent.ReleaseRecord, error) {
	return r.records, nil
}

func runtimeDiscovery(serverID, version string, tools ...contracts.MCPToolDescriptor) contracts.MCPDiscoveryResponse {
	return contracts.MCPDiscoveryResponse{
		ServerID: serverID, Version: version, Status: contracts.MCPStatusOK,
		ProtocolVersion: contracts.MCPProtocolVersion, Tools: tools,
	}
}

func runtimeDigest(t *testing.T, desc contracts.MCPToolDescriptor) string {
	t.Helper()
	digest, err := mcpagent.ComputeToolDigest(desc)
	if err != nil {
		t.Fatalf("ComputeToolDigest: %v", err)
	}
	return digest
}

func TestLiveRefreshTriggerEmitsRevokeEffectAndClearsTool(t *testing.T) {
	ctx := context.Background()
	search := contracts.MCPToolDescriptor{Name: "search"}
	add := contracts.MCPToolDescriptor{Name: "add"}
	gateway := &runtimeMCPGateway{
		discover: map[string]contracts.MCPDiscoveryResponse{
			"search/v1": runtimeDiscovery("search", "v1", search),
			"calc/v1":   runtimeDiscovery("calc", "v1", add),
		},
		discoverCalls: map[string]int{},
	}
	releases := &runtimeMCPReleases{records: []mcpagent.ReleaseRecord{
		{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: runtimeDigest(t, search), Lifecycle: mcpagent.LifecycleActive, ReviewState: mcpagent.ReviewStateApproved},
		{ServerID: "calc", Version: "v1", ToolName: "add", ToolDigest: runtimeDigest(t, add), Lifecycle: mcpagent.LifecycleActive, ReviewState: mcpagent.ReviewStateApproved},
	}}
	quarantine, err := skillasset.NewQuarantineStore(filepath.Join(t.TempDir(), "quarantine"))
	if err != nil {
		t.Fatalf("quarantine store: %v", err)
	}
	capture := &mcpAuditCapture{}
	audit := mcpaudit.NewSinkWithAppender(capture, mcpaudit.WithClock(func() time.Time {
		return time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	}))
	catalog, err := mcpagent.NewCatalog(mcpagent.CatalogConfig{
		Gateway: gateway, Releases: releases, Servers: []mcpagent.ServerSpec{{ServerID: "search", Version: "v1"}, {ServerID: "calc", Version: "v1"}},
		Audit: audit, Caller: "service:vera-agent", Quarantine: quarantine,
	})
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	if len(catalog.Names()) != 2 {
		t.Fatalf("initial catalog = %v", catalog.Names())
	}
	host := &devMCPHost{catalog: catalog, audit: audit, caller: "service:vera-agent"}

	// Runtime revocation: search becomes revoked, calc stays active.
	releases.records = []mcpagent.ReleaseRecord{
		{ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: runtimeDigest(t, search), Lifecycle: mcpagent.LifecycleRevoked, ReviewState: mcpagent.ReviewStateApproved},
		{ServerID: "calc", Version: "v1", ToolName: "add", ToolDigest: runtimeDigest(t, add), Lifecycle: mcpagent.LifecycleActive, ReviewState: mcpagent.ReviewStateApproved},
	}
	capture.payloads = nil
	nextCalled := false
	handler := host.refreshBeforeHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/turns", strings.NewReader("{}")))
	if !nextCalled {
		t.Fatalf("wrapped handler did not serve the request")
	}
	names := catalog.Names()
	if len(names) != 1 || names[0] != "mcp:calc:add" {
		t.Fatalf("catalog after runtime revoke = %v", names)
	}
	if gateway.discoverCalls["search/v1"] != 1 {
		t.Fatalf("revoked server discovery calls = %d, want 1 (zero on refresh)", gateway.discoverCalls["search/v1"])
	}
	if gateway.discoverCalls["calc/v1"] != 2 {
		t.Fatalf("healthy server discovery calls = %d, want 2", gateway.discoverCalls["calc/v1"])
	}
	var revoke map[string]any
	for _, raw := range capture.payloads {
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("audit payload: %v", err)
		}
		if payload["event"] == mcpaudit.EventRevokeEffect {
			revoke = payload
		}
	}
	if revoke == nil {
		t.Fatalf("missing live mcp_revoke_effect audit")
	}
	if revoke["reason"] != mcpagent.ReasonReleaseRevoked || revoke["server_id"] != "search" ||
		revoke["server_version"] != "v1" || revoke["tool"] != "search" {
		t.Fatalf("revoke_effect payload = %v", revoke)
	}
}

func TestApplyMCPChainsExistingDenialAudit(t *testing.T) {
	capture := &mcpAuditCapture{}
	h := &devHost{mcp: &devMCPHost{
		audit:    mcpaudit.NewSinkWithAppender(capture),
		caller:   "service:vera-agent",
		executor: mcpagent.NewExecutor(nil, nil, nil, "service:vera-agent"),
	}}
	previousCalled := false
	runConfig := runflow.Config{
		MCPDenialAudit: func(context.Context, contracts.CapabilityToolRef, string, contracts.AuthorizationReason) {
			previousCalled = true
		},
	}
	if code := h.applyMCP(&runConfig); code != 0 {
		t.Fatalf("applyMCP code = %d", code)
	}
	ref := contracts.CapabilityToolRef{ServerID: "search", Version: "v1", ToolName: "search", Digest: "sha256:d"}
	runConfig.MCPDenialAudit(context.Background(), ref, "mcp:search", contracts.AuthorizationReasonReviewExpired)
	if !previousCalled {
		t.Fatalf("previous denial audit callback was overwritten")
	}
	if len(capture.payloads) != 1 {
		t.Fatalf("mcp denial audit count = %d, want 1", len(capture.payloads))
	}
}
