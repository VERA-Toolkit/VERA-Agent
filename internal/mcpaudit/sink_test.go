// SPDX-License-Identifier: Apache-2.0

package mcpaudit

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
)

func TestEventsClosedVocabulary(t *testing.T) {
	want := []string{
		"mcp_discovery_started", "mcp_discovery_completed",
		"mcp_call_started", "mcp_call_result", "mcp_call_error",
		"mcp_call_timeout", "mcp_call_cancelled", "mcp_call_denied",
		"mcp_revoke_effect",
	}
	if got := Events(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Events() = %v, want %v", got, want)
	}
	for _, event := range want {
		if !IsKnownEvent(event) {
			t.Fatalf("IsKnownEvent(%q) = false", event)
		}
	}
	if IsKnownEvent("mcp_call") || IsKnownEvent("skill_load") {
		t.Fatalf("unknown event accepted")
	}
	copyEvents := Events()
	copyEvents[0] = "tampered"
	if Events()[0] != want[0] {
		t.Fatalf("Events returned an alias of package data")
	}
}

type captureAppender struct {
	signals []signallog.Signal
}

func (a *captureAppender) Append(_ context.Context, sig signallog.Signal) (signallog.Stored, error) {
	a.signals = append(a.signals, sig)
	return signallog.Stored{SignalID: sig.SignalID, TraceID: sig.TraceID}, nil
}

func TestSinkEmitsFlatMetadataOnly(t *testing.T) {
	appender := &captureAppender{}
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	sink := NewSinkWithAppender(appender, WithClock(func() time.Time { return now }))
	event := Event{
		Event: EventCallResult, Status: "ok", Reason: "is_error", Decision: "allowed",
		ServerID: "searchsvc", ServerVersion: "v1", Tool: "search", ToolCallID: "call-1",
		Caller: "service:vera-agent", Actor: "service:vera-agent", DurationMS: 12,
	}
	if err := sink.Emit(context.Background(), event); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(appender.signals) != 1 {
		t.Fatalf("signals = %d, want 1", len(appender.signals))
	}
	sig := appender.signals[0]
	if sig.Topic != "mcp_audit" || sig.ChannelType != "agent" || sig.Source != "vera-agent" || !sig.Timestamp.Equal(now) {
		t.Fatalf("signal envelope = %+v", sig)
	}
	var payload map[string]any
	if err := json.Unmarshal(sig.Payload, &payload); err != nil {
		t.Fatalf("payload json: %v", err)
	}
	if payload["event"] != EventCallResult || payload["server_id"] != "searchsvc" || payload["server_version"] != "v1" || payload["tool"] != "search" {
		t.Fatalf("payload = %v", payload)
	}
	if _, nested := payload["result"]; nested {
		t.Fatalf("payload contains result field")
	}
	for _, forbidden := range []string{"arguments", "result", "instructions", "token", "secret", "content"} {
		if _, ok := payload[forbidden]; ok {
			t.Fatalf("payload contains forbidden key %q", forbidden)
		}
	}
	if err := signallog.CheckPayload(sig.Payload); err != nil {
		t.Fatalf("emitted payload rejected by guard: %v", err)
	}
}

func TestSinkRejectsUnknownEventAndMissingIdentity(t *testing.T) {
	appender := &captureAppender{}
	sink := NewSinkWithAppender(appender)
	if err := sink.Emit(context.Background(), Event{Event: "mcp_call", ServerID: "s", ServerVersion: "v1"}); err == nil {
		t.Fatalf("unknown event accepted")
	}
	if err := sink.Emit(context.Background(), Event{Event: EventCallStarted, ServerID: "s"}); err == nil {
		t.Fatalf("missing server_version accepted")
	}
	if err := sink.Emit(context.Background(), Event{Event: EventCallStarted, ServerVersion: "v1"}); err == nil {
		t.Fatalf("missing server_id accepted")
	}
	if len(appender.signals) != 0 {
		t.Fatalf("rejected events still appended")
	}
	if err := (*Sink)(nil).Emit(context.Background(), Event{}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("nil sink error = %v", err)
	}
}
