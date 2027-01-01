// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpagent"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type ctxAwareDenyCapture struct {
	mu       sync.Mutex
	payloads [][]byte
	rejected int
}

func (c *ctxAwareDenyCapture) Append(ctx context.Context, sig signallog.Signal) (signallog.Stored, error) {
	if err := ctx.Err(); err != nil {
		c.mu.Lock()
		c.rejected++
		c.mu.Unlock()
		return signallog.Stored{}, err
	}
	c.mu.Lock()
	c.payloads = append(c.payloads, append([]byte(nil), sig.Payload...))
	c.mu.Unlock()
	return signallog.Stored{SignalID: sig.SignalID, TraceID: sig.TraceID}, nil
}

func TestMCPDenialAuditSurvivesCancelledRequestContext(t *testing.T) {
	capture := &ctxAwareDenyCapture{}
	sink := mcpaudit.NewSinkWithAppender(capture, mcpaudit.WithClock(func() time.Time {
		return time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	}))
	h := &devHost{mcp: &devMCPHost{
		audit:    sink,
		caller:   "service:vera-agent",
		executor: mcpagent.NewExecutor(nil, nil, nil, "service:vera-agent"),
	}}
	previousCalled := false
	captureCtx := context.WithValue(context.Background(), ctxKeyForTest{}, "preserved")
	runConfig := runflow.Config{
		MCPDenialAudit: func(ctx context.Context, _ contracts.CapabilityToolRef, _ string, _ contracts.AuthorizationReason) {
			previousCalled = true
			if ctx.Value(ctxKeyForTest{}) != "preserved" {
				t.Errorf("previous callback lost context values")
			}
		},
	}
	if code := h.applyMCP(&runConfig); code != 0 {
		t.Fatalf("applyMCP code = %d", code)
	}
	canceled, cancel := context.WithCancel(captureCtx)
	cancel()
	ref := contracts.CapabilityToolRef{ServerID: "search", Version: "v1", ToolName: "search", Digest: "sha256:d"}
	runConfig.MCPDenialAudit(canceled, ref, "mcp:search", contracts.AuthorizationReasonReviewExpired)
	if !previousCalled {
		t.Fatalf("previous denial audit callback was not called")
	}
	if capture.rejected != 0 {
		t.Fatalf("denial audit rejected on cancelled context: %d", capture.rejected)
	}
	found := false
	for _, raw := range capture.payloads {
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("audit payload: %v", err)
		}
		if payload["event"] == mcpaudit.EventCallDenied && payload["reason"] == string(contracts.AuthorizationReasonReviewExpired) {
			found = true
		}
	}
	if !found {
		t.Fatalf("mcp_call_denied audit missing under cancelled request context")
	}
}

type ctxKeyForTest struct{}
