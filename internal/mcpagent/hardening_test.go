// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func TestComputeDigestVectors(t *testing.T) {
	v1 := contracts.MCPToolDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)}
	v2 := contracts.MCPToolDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"properties": {"q": {"type": "string"}}, "type": "object"}`)}
	v3 := contracts.MCPToolDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"number","default":1.0}}}`)}
	v4 := contracts.MCPToolDescriptor{Name: "search", Description: "Search docs", InputSchema: json.RawMessage(`{"type":"object","properties":{"limit":{"type":"number","default":1}}}`)}
	other := contracts.MCPToolDescriptor{Name: "lookup", Description: "Look up", InputSchema: json.RawMessage(`{"type":"object"}`)}
	wantTool := []string{
		"sha256:7e657a4958c540e7c242dbb827137799d585f26d38596d671e0c87fc974ceb40",
		"sha256:7e657a4958c540e7c242dbb827137799d585f26d38596d671e0c87fc974ceb40",
		"sha256:758c137a4e41150251146106699f6862e4d25e233733b9e68a271a3ecfa381b0",
		"sha256:6a599c9c91a13ec683eb32a2555408f2bcbcd1e18a428f17093def3e816aff70",
		"sha256:e3b00300bddc1c88d1b3f62ab0fb2b9aaa9ec07aad1089b0ae486351415341b1",
	}
	for index, desc := range []contracts.MCPToolDescriptor{v1, v2, v3, v4, other} {
		got, err := ComputeToolDigest(desc)
		if err != nil {
			t.Fatalf("tool vector %d: %v", index+1, err)
		}
		if got != wantTool[index] {
			t.Fatalf("tool vector %d = %s, want %s", index+1, got, wantTool[index])
		}
	}
	s1, err := ComputeServerSnapshotDigest("Be helpful.", []contracts.MCPToolDescriptor{v1, other})
	if err != nil {
		t.Fatalf("server vector: %v", err)
	}
	if s1 != "sha256:f14ca3c7aaa59fe788819cc12c7a1eeeab40f0f0177d33cd76ad12c14cb43880" {
		t.Fatalf("server vector S1 = %s", s1)
	}
	s2, err := ComputeServerSnapshotDigest("Be helpful.", []contracts.MCPToolDescriptor{other, v1})
	if err != nil || s2 != s1 {
		t.Fatalf("reordered server vector = %s err=%v, want %s", s2, err, s1)
	}
	s3, err := ComputeServerSnapshotDigest("Be careful.", []contracts.MCPToolDescriptor{v1, other})
	if err != nil || s3 != "sha256:b0742af9a980da0b9fa74e5f7acce2cd73be072442811bf25d0c1d10e84c3f34" {
		t.Fatalf("instructions vector S3 = %s err=%v", s3, err)
	}
	s4, err := ComputeServerSnapshotDigest("Be helpful.", []contracts.MCPToolDescriptor{v1})
	if err != nil || s4 != "sha256:e65972eefcfe7be4a7dbde164975c34080da7e166becdb8f65dcd26b4771da8d" {
		t.Fatalf("missing tool vector S4 = %s err=%v", s4, err)
	}
}

func TestCatalogRefreshAuthorityErrorFailsClosed(t *testing.T) {
	ctx := context.Background()
	desc := contracts.MCPToolDescriptor{Name: "search"}
	gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1", desc),
	}}
	releases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, desc),
		ReleaseDigest: testSnapshot(t, "", desc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	appender := &captureAudit{}
	catalog := newTestCatalog(t, gateway, releases, []ServerSpec{{ServerID: "search", Version: "v1"}}, appender)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	appender.signals = nil
	releases.err = errors.New("authority unavailable")
	if err := catalog.Refresh(ctx); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("authority error = %v, want ErrAuthorityUnavailable", err)
	}
	if len(catalog.Names()) != 0 {
		t.Fatalf("catalog not cleared on authority error: %v", catalog.Names())
	}
	payloads := auditPayloads(t, appender)
	if !hasAuditEvent(payloads, mcpaudit.EventRevokeEffect, "revoked", ReasonAuthorityError) {
		t.Fatalf("authority error revoke_effect missing: %v", payloads)
	}
	if err := catalog.Refresh(ctx); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("second authority error = %v", err)
	}
	if got := len(auditPayloads(t, appender)); got != 1 {
		t.Fatalf("authority error repeated revoke_effect events = %d, want 1", got)
	}
}

type slowMCPGateway struct {
	release chan struct{}
	started chan struct{}
	once    sync.Once
	calls   atomic.Int32
	resp    contracts.MCPDiscoveryResponse
}

func (g *slowMCPGateway) Discover(context.Context, contracts.MCPDiscoveryRequest) (contracts.MCPDiscoveryResponse, error) {
	g.calls.Add(1)
	g.once.Do(func() { close(g.started) })
	<-g.release
	return g.resp, nil
}

func (g *slowMCPGateway) Call(context.Context, contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
	return contracts.MCPCallResponse{}, nil
}

func (g *slowMCPGateway) Close() error { return nil }

func TestCatalogSlowRefreshDoesNotWriteBackStaleState(t *testing.T) {
	ctx := context.Background()
	desc := contracts.MCPToolDescriptor{Name: "search"}
	gateway := &slowMCPGateway{
		release: make(chan struct{}), started: make(chan struct{}),
		resp: discoveryOK("search", "v1", desc),
	}
	releases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, desc),
		ReleaseDigest: testSnapshot(t, "", desc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	appender := &captureAudit{}
	sink := mcpaudit.NewSinkWithAppender(appender, mcpaudit.WithClock(func() time.Time {
		return time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	}))
	catalog, err := NewCatalog(CatalogConfig{
		Gateway: gateway, Releases: releases, Servers: []ServerSpec{{ServerID: "search", Version: "v1"}},
		Audit: sink, Caller: "service:vera-agent",
	})
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- catalog.Refresh(ctx) }()
	select {
	case <-gateway.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first refresh did not enter discovery")
	}
	releases.records = []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, desc),
		ReleaseDigest: testSnapshot(t, "", desc), Lifecycle: LifecycleRevoked, ReviewState: ReviewStateApproved,
	}}
	secondDone := make(chan error, 1)
	go func() { secondDone <- catalog.Refresh(ctx) }()
	close(gateway.release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if err := <-secondDone; err == nil || !strings.Contains(err.Error(), ReasonReleaseRevoked) {
		t.Fatalf("second refresh error = %v, want release_revoked", err)
	}
	if len(catalog.Names()) != 0 {
		t.Fatalf("stale catalog written back after revocation: %v", catalog.Names())
	}
	if gateway.calls.Load() != 1 {
		t.Fatalf("discovery calls = %d, want 1 (revoked refresh is pre-gateway)", gateway.calls.Load())
	}
	revokes := 0
	for _, payload := range auditPayloads(t, appender) {
		if payload["event"] == mcpaudit.EventRevokeEffect {
			revokes++
		}
	}
	if revokes != 1 {
		t.Fatalf("revoke_effect transitions = %d, want 1", revokes)
	}
}
