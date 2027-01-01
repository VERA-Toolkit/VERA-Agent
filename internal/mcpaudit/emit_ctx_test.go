// SPDX-License-Identifier: Apache-2.0

package mcpaudit

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
)

type ctxKey string

type detachedCapture struct {
	mu       sync.Mutex
	signals  []signallog.Signal
	rejected int
	value    any
	deadline bool
}

func (c *detachedCapture) Append(ctx context.Context, sig signallog.Signal) (signallog.Stored, error) {
	if err := ctx.Err(); err != nil {
		c.mu.Lock()
		c.rejected++
		c.mu.Unlock()
		return signallog.Stored{}, err
	}
	c.mu.Lock()
	c.signals = append(c.signals, sig)
	c.value = ctx.Value(ctxKey("probe"))
	_, c.deadline = ctx.Deadline()
	c.mu.Unlock()
	return signallog.Stored{SignalID: sig.SignalID, TraceID: sig.TraceID}, nil
}

func TestSinkEmitSurvivesCancelledContext(t *testing.T) {
	capture := &detachedCapture{}
	sink := NewSinkWithAppender(capture, WithClock(func() time.Time {
		return time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	}))
	ctx := context.WithValue(context.Background(), ctxKey("probe"), "kept")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := sink.Emit(canceled, Event{
		Event: EventCallTimeout, Status: "unknown", Reason: string("timeout"),
		ServerID: "searchsvc", ServerVersion: "v1", Tool: "search", Caller: "service:vera-agent",
	}); err != nil {
		t.Fatalf("Emit with cancelled context: %v", err)
	}
	if capture.rejected != 0 || len(capture.signals) != 1 {
		t.Fatalf("append rejected=%d signals=%d", capture.rejected, len(capture.signals))
	}
	if capture.value != "kept" || !capture.deadline {
		t.Fatalf("detached context lost values or deadline: value=%v deadline=%v", capture.value, capture.deadline)
	}
}
