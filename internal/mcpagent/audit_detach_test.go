// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func TestCatalogAuditSurvivesCancelledRefreshContext(t *testing.T) {
	ctx := context.Background()
	desc := contracts.MCPToolDescriptor{Name: "search"}
	gateway := &fakeGateway{discover: map[string]contracts.MCPDiscoveryResponse{
		"search/v1": discoveryOK("search", "v1", desc),
	}}
	releases := &fakeReleases{records: []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, desc),
		ReleaseDigest: testSnapshot(t, "", desc), Lifecycle: LifecycleActive, ReviewState: ReviewStateApproved,
	}}}
	appender := &ctxAwareAppender{}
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
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := catalog.Refresh(canceled); err != nil {
		t.Fatalf("refresh with cancelled ctx: %v", err)
	}
	if appender.rejected != 0 {
		t.Fatalf("audit append rejected on cancelled refresh context: %d", appender.rejected)
	}
	if !hasEventPayload(t, appender, mcpaudit.EventDiscoveryStarted, "started", "") ||
		!hasEventPayload(t, appender, mcpaudit.EventDiscoveryCompleted, "ok", "") {
		t.Fatalf("discovery audit missing under cancelled context")
	}

	appender.mu.Lock()
	appender.signals = nil
	appender.mu.Unlock()
	releases.records = []ReleaseRecord{{
		ServerID: "search", Version: "v1", ToolName: "search", ToolDigest: testDigest(t, desc),
		ReleaseDigest: testSnapshot(t, "", desc), Lifecycle: LifecycleRevoked, ReviewState: ReviewStateApproved,
	}}
	if err := catalog.Refresh(canceled); err == nil {
		t.Fatalf("revoked refresh succeeded")
	}
	if appender.rejected != 0 {
		t.Fatalf("audit append rejected on cancelled revoke context: %d", appender.rejected)
	}
	if !hasEventPayload(t, appender, mcpaudit.EventDiscoveryCompleted, "refused", ReasonReleaseRevoked) ||
		!hasEventPayload(t, appender, mcpaudit.EventRevokeEffect, "revoked", ReasonReleaseRevoked) {
		t.Fatalf("refused/revoke_effect audit missing under cancelled context")
	}
}

func hasEventPayload(t *testing.T, appender *ctxAwareAppender, event, status, reason string) bool {
	t.Helper()
	appender.mu.Lock()
	defer appender.mu.Unlock()
	for _, sig := range appender.signals {
		var payload map[string]any
		if err := json.Unmarshal(sig.Payload, &payload); err != nil {
			t.Fatalf("audit payload: %v", err)
		}
		if payload["event"] != event || payload["status"] != status {
			continue
		}
		if reason != "" && payload["reason"] != reason {
			continue
		}
		return true
	}
	return false
}
