// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpagent"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type runtimeMCPGateway struct {
	mu            sync.Mutex
	discover      map[string]contracts.MCPDiscoveryResponse
	discoverCalls map[string]int
}

func (g *runtimeMCPGateway) Discover(_ context.Context, req contracts.MCPDiscoveryRequest) (contracts.MCPDiscoveryResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := req.ServerID + "/" + req.Version
	g.discoverCalls[key]++
	return g.discover[key], nil
}

func (g *runtimeMCPGateway) calls(key string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.discoverCalls[key]
}

func (g *runtimeMCPGateway) Call(_ context.Context, req contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
	return contracts.MCPCallResponse{ServerID: req.ServerID, Version: req.Version, ToolName: req.ToolName,
		Status: contracts.MCPStatusOK, Result: json.RawMessage(`{"content":[]}`)}, nil
}

func (g *runtimeMCPGateway) Close() error { return nil }

type runtimeMCPReleases struct {
	mu      sync.Mutex
	records []mcpagent.ReleaseRecord
	err     error
}

func (r *runtimeMCPReleases) ListMCPReleases(context.Context) ([]mcpagent.ReleaseRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return append([]mcpagent.ReleaseRecord(nil), r.records...), nil
}

func (r *runtimeMCPReleases) set(records []mcpagent.ReleaseRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = records
}

func (r *runtimeMCPReleases) setErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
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

func runtimeSnapshot(t *testing.T, instructions string, descs ...contracts.MCPToolDescriptor) string {
	t.Helper()
	digest, err := mcpagent.ComputeServerSnapshotDigest(instructions, descs)
	if err != nil {
		t.Fatalf("ComputeServerSnapshotDigest: %v", err)
	}
	return digest
}

func runtimeRelease(serverID, version, toolName string, desc contracts.MCPToolDescriptor, snapshot, lifecycle, review string) mcpagent.ReleaseRecord {
	return mcpagent.ReleaseRecord{
		ServerID: serverID, Version: version, ToolName: toolName,
		ToolDigest: runtimeDigestFor(desc), ReleaseDigest: snapshot,
		Lifecycle: lifecycle, ReviewState: review,
	}
}

func runtimeDigestFor(desc contracts.MCPToolDescriptor) string {
	digest, err := mcpagent.ComputeToolDigest(desc)
	if err != nil {
		panic(err)
	}
	return digest
}

type runtimeFixture struct {
	gateway  *runtimeMCPGateway
	releases *runtimeMCPReleases
	capture  *mcpAuditCapture
	catalog  *mcpagent.Catalog
	host     *devMCPHost
	now      time.Time
	clock    func() time.Time
}

func newRuntimeFixture(t *testing.T) *runtimeFixture {
	t.Helper()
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
		runtimeRelease("search", "v1", "search", search, runtimeSnapshot(t, "", search), mcpagent.LifecycleActive, mcpagent.ReviewStateApproved),
		runtimeRelease("calc", "v1", "add", add, runtimeSnapshot(t, "", add), mcpagent.LifecycleActive, mcpagent.ReviewStateApproved),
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
	if err := catalog.Refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	if len(catalog.Names()) != 2 {
		t.Fatalf("initial catalog = %v", catalog.Names())
	}
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	fixture := &runtimeFixture{gateway: gateway, releases: releases, capture: capture, catalog: catalog, now: now}
	fixture.clock = func() time.Time { return fixture.now }
	fixture.host = &devMCPHost{
		catalog: catalog, audit: audit, caller: "service:vera-agent",
		lastRefresh: now, now: fixture.clock, refreshTTL: time.Second,
	}
	return fixture
}

func revokeSearch(f *runtimeFixture, t *testing.T) {
	t.Helper()
	search := contracts.MCPToolDescriptor{Name: "search"}
	add := contracts.MCPToolDescriptor{Name: "add"}
	f.releases.set([]mcpagent.ReleaseRecord{
		runtimeRelease("search", "v1", "search", search, runtimeSnapshot(t, "", search), mcpagent.LifecycleRevoked, mcpagent.ReviewStateApproved),
		runtimeRelease("calc", "v1", "add", add, runtimeSnapshot(t, "", add), mcpagent.LifecycleActive, mcpagent.ReviewStateApproved),
	})
}

func revokeEffectPayloads(capture *mcpAuditCapture) []map[string]any {
	var out []map[string]any
	for _, raw := range capture.payloads {
		var payload map[string]any
		if json.Unmarshal(raw, &payload) != nil {
			continue
		}
		if payload["event"] == mcpaudit.EventRevokeEffect {
			out = append(out, payload)
		}
	}
	return out
}

func TestLiveRefreshTriggerEmitsRevokeEffectAndClearsTool(t *testing.T) {
	f := newRuntimeFixture(t)
	revokeSearch(f, t)
	f.capture.payloads = nil
	f.now = f.now.Add(2 * time.Second)

	nextCalls := 0
	handler := f.host.refreshBeforeHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalls++
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/turns", strings.NewReader("{}")))
	if nextCalls != 1 {
		t.Fatalf("wrapped handler calls = %d, want 1", nextCalls)
	}
	names := f.catalog.Names()
	if len(names) != 1 || names[0] != "mcp:calc:add" {
		t.Fatalf("catalog after runtime revoke = %v", names)
	}
	if f.gateway.calls("search/v1") != 1 {
		t.Fatalf("revoked server discovery calls = %d, want 1 (zero on refresh)", f.gateway.calls("search/v1"))
	}
	if f.gateway.calls("calc/v1") != 2 {
		t.Fatalf("healthy server discovery calls = %d, want 2", f.gateway.calls("calc/v1"))
	}
	revokes := revokeEffectPayloads(f.capture)
	if len(revokes) != 1 {
		t.Fatalf("revoke_effect count = %d, want 1", len(revokes))
	}
	if revokes[0]["reason"] != mcpagent.ReasonReleaseRevoked || revokes[0]["server_id"] != "search" ||
		revokes[0]["server_version"] != "v1" || revokes[0]["tool"] != "search" {
		t.Fatalf("revoke_effect payload = %v", revokes[0])
	}

	// A second request inside the TTL reuses the refreshed catalog and emits no
	// repeated discovery or revoke_effect.
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/turns", strings.NewReader("{}")))
	if f.gateway.calls("calc/v1") != 2 || f.gateway.calls("search/v1") != 1 {
		t.Fatalf("TTL dedupe discovery calls calc=%d search=%d", f.gateway.calls("calc/v1"), f.gateway.calls("search/v1"))
	}
	if got := len(revokeEffectPayloads(f.capture)); got != 1 {
		t.Fatalf("revoke_effect repeated within TTL: %d", got)
	}
}

func TestLiveRefreshConcurrentRequestsMerge(t *testing.T) {
	f := newRuntimeFixture(t)
	revokeSearch(f, t)
	f.capture.payloads = nil
	f.now = f.now.Add(2 * time.Second)
	var wg sync.WaitGroup
	var calls int64
	var mu sync.Mutex
	handler := f.host.refreshBeforeHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
	}))
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/turns", strings.NewReader("{}")))
		}()
	}
	wg.Wait()
	if calls != 8 {
		t.Fatalf("handler calls = %d, want 8", calls)
	}
	if f.gateway.calls("calc/v1") != 2 || f.gateway.calls("search/v1") != 1 {
		t.Fatalf("concurrent refresh discovery calls calc=%d search=%d, want 2/1", f.gateway.calls("calc/v1"), f.gateway.calls("search/v1"))
	}
	if got := len(revokeEffectPayloads(f.capture)); got != 1 {
		t.Fatalf("concurrent revoke_effect count = %d, want 1", got)
	}
}

func TestLiveRefreshAuthorityErrorClearsCatalogFailClosed(t *testing.T) {
	f := newRuntimeFixture(t)
	f.capture.payloads = nil
	f.releases.setErr(errors.New("authority down"))
	f.now = f.now.Add(2 * time.Second)
	nextCalled := false
	handler := f.host.refreshBeforeHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/turns", strings.NewReader("{}")))
	if !nextCalled {
		t.Fatalf("handler not reached")
	}
	if len(f.catalog.Names()) != 0 {
		t.Fatalf("catalog not cleared on authority error: %v", f.catalog.Names())
	}
	revokes := revokeEffectPayloads(f.capture)
	if len(revokes) != 2 {
		t.Fatalf("authority error revoke_effect count = %d, want 2", len(revokes))
	}
	for _, payload := range revokes {
		if payload["reason"] != mcpagent.ReasonAuthorityError {
			t.Fatalf("authority error revoke reason = %v", payload["reason"])
		}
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
