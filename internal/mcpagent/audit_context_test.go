// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type ctxAwareAppender struct {
	mu       sync.Mutex
	signals  []signallog.Signal
	rejected int
}

func (a *ctxAwareAppender) Append(ctx context.Context, sig signallog.Signal) (signallog.Stored, error) {
	if err := ctx.Err(); err != nil {
		a.mu.Lock()
		a.rejected++
		a.mu.Unlock()
		return signallog.Stored{}, err
	}
	a.mu.Lock()
	a.signals = append(a.signals, sig)
	a.mu.Unlock()
	return signallog.Stored{SignalID: sig.SignalID, TraceID: sig.TraceID}, nil
}

func TestExecutorTimeoutAuditSurvivesCancelledCallContext(t *testing.T) {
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
	catalog := newTestCatalog(t, gateway, releases, []ServerSpec{{ServerID: "search", Version: "v1"}}, &captureAudit{})
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	executor := NewExecutor(catalog, nil, sink, "service:vera-agent")
	callCtx, cancel := context.WithCancel(ctx)
	gateway.callFn = func(contracts.MCPCallRequest) (contracts.MCPCallResponse, error) {
		cancel()
		return contracts.MCPCallResponse{
			ServerID: "search", Version: "v1", ToolName: "search",
			Status: contracts.MCPStatusUnknown, ErrorCode: contracts.MCPErrorTimeout,
		}, nil
	}
	execution := executor.ExecuteContext(callCtx, "mcp:search:search", json.RawMessage(`{"q":"x"}`))
	if !execution.Unknown || execution.OK {
		t.Fatalf("timeout execution = %+v, want unknown", execution)
	}
	if appender.rejected != 0 {
		t.Fatalf("audit append rejected due to cancelled call context: %d", appender.rejected)
	}
	found := false
	for _, sig := range appender.signals {
		var payload map[string]any
		if err := json.Unmarshal(sig.Payload, &payload); err != nil {
			t.Fatalf("audit payload: %v", err)
		}
		if payload["event"] == mcpaudit.EventCallTimeout && payload["status"] == "unknown" {
			found = true
		}
	}
	if !found {
		t.Fatalf("timeout audit event missing after cancelled call context")
	}
}
