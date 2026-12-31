// SPDX-License-Identifier: Apache-2.0

package skillaudit

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type capturedSignal struct {
	signal signallog.Signal
}

type fakeAppender struct {
	signals []signallog.Signal
	err     error
}

func (f *fakeAppender) Append(_ context.Context, sig signallog.Signal) (signallog.Stored, error) {
	if f.err != nil {
		return signallog.Stored{}, f.err
	}
	f.signals = append(f.signals, sig)
	return signallog.Stored{SignalID: sig.SignalID, TraceID: sig.TraceID}, nil
}

func newTestSink(t *testing.T) (*Sink, *fakeAppender) {
	t.Helper()
	appender := &fakeAppender{}
	sink := &Sink{
		appender: appender,
		now:      func() time.Time { return time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC) },
		traces:   make(map[string]signallog.UUID),
	}
	return sink, appender
}

func allowedEvent() contracts.AuditEvent {
	return contracts.AuditEvent{
		OccurredAt:    time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC),
		Event:         "skill_load",
		Outcome:       "allowed",
		Reason:        "allowed",
		Kind:          "skill",
		TargetKind:    "skill_release",
		TargetID:      "rel-1",
		SkillID:       "evidence-checklist",
		Version:       "v1",
		Digest:        "sha256:" + strings.Repeat("a", 64),
		Scope:         "scope-alpha",
		Caller:        "service:agent",
		Actor:         "service:agent",
		ContentLength: 42,
		FindingRules:  []string{"banned_governance_override"},
	}
}

func TestEmitWritesClosedMetadataPayload(t *testing.T) {
	sink, appender := newTestSink(t)
	event := allowedEvent()
	if err := sink.Emit(context.Background(), event); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if len(appender.signals) != 1 {
		t.Fatalf("signals = %d, want 1", len(appender.signals))
	}
	signal := appender.signals[0]
	if signal.Topic != topicSkillAudit || signal.ChannelType != "agent" || signal.Source != "vera-agent" {
		t.Fatalf("signal envelope = %+v", signal)
	}
	if !signal.Timestamp.Equal(event.OccurredAt) {
		t.Fatalf("signal timestamp = %v, want %v", signal.Timestamp, event.OccurredAt)
	}
	if err := signallog.CheckPayload(signal.Payload); err != nil {
		t.Fatalf("payload rejected by the signal_log guard: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(signal.Payload, &payload); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	want := map[string]any{
		"event": "skill_load", "outcome": "allowed", "decision": "allow",
		"kind": "skill", "type": "skill", "id": "evidence-checklist",
		"version": "v1", "digest": event.Digest, "caller": "service:agent",
		"actor": "service:agent", "reason": "allowed", "scope": "scope-alpha",
		"target": "skill_release:rel-1", "content_length": float64(42),
	}
	for key, value := range want {
		if payload[key] != value {
			t.Fatalf("payload[%q] = %v, want %v (payload %v)", key, payload[key], value, payload)
		}
	}
	// Finding rule identifiers are not on the signal_log whitelist: the payload
	// must never carry an unlisted key or matched text.
	if _, ok := payload["finding_rules"]; ok {
		t.Fatalf("payload carries an unlisted finding_rules key: %v", payload)
	}
}

func TestEmitRefusedEventUsesDenyDecision(t *testing.T) {
	sink, appender := newTestSink(t)
	event := allowedEvent()
	event.Outcome = "refused"
	event.Reason = "review_missing"
	event.ContentLength = 0
	if err := sink.Emit(context.Background(), event); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(appender.signals[0].Payload, &payload); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if payload["decision"] != "deny" || payload["reason"] != "review_missing" || payload["outcome"] != "refused" {
		t.Fatalf("refused payload = %v", payload)
	}
}

func TestEmitValidatesEventShape(t *testing.T) {
	sink, _ := newTestSink(t)
	cases := []struct {
		name   string
		mutate func(*contracts.AuditEvent)
	}{
		{"missing event", func(e *contracts.AuditEvent) { e.Event = "" }},
		{"missing kind", func(e *contracts.AuditEvent) { e.Kind = "" }},
		{"bad outcome", func(e *contracts.AuditEvent) { e.Outcome = "maybe" }},
		{"missing reason", func(e *contracts.AuditEvent) { e.Reason = "" }},
		{"missing caller", func(e *contracts.AuditEvent) { e.Caller = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := allowedEvent()
			tc.mutate(&event)
			if err := sink.Emit(context.Background(), event); err == nil {
				t.Fatalf("Emit accepted an invalid event")
			}
		})
	}
}

func TestEmitReusesEventIDAndStableTracePerScope(t *testing.T) {
	sink, appender := newTestSink(t)
	id, err := signallog.NewUUID()
	if err != nil {
		t.Fatalf("NewUUID: %v", err)
	}
	event := allowedEvent()
	event.EventID = id.String()
	if err := sink.Emit(context.Background(), event); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if err := sink.Emit(context.Background(), event); err != nil {
		t.Fatalf("Emit retry: %v", err)
	}
	other := allowedEvent()
	other.Scope = "scope-beta"
	if err := sink.Emit(context.Background(), other); err != nil {
		t.Fatalf("Emit other scope: %v", err)
	}
	if len(appender.signals) != 3 {
		t.Fatalf("signals = %d, want 3", len(appender.signals))
	}
	if appender.signals[0].SignalID != appender.signals[1].SignalID {
		t.Fatalf("retried event changed signal id")
	}
	if appender.signals[0].TraceID != appender.signals[1].TraceID {
		t.Fatalf("retried event changed trace id")
	}
	if appender.signals[0].TraceID == appender.signals[2].TraceID {
		t.Fatalf("different scopes share one trace id")
	}
}

func TestRecordRejectionWritesMetadataOnlyRow(t *testing.T) {
	sink, appender := newTestSink(t)
	record := skillasset.Rejection{
		Operation: "get",
		Digest:    "sha256:" + strings.Repeat("b", 64),
		Path:      "references/checklist.md",
		Reason:    "sha256_mismatch",
		At:        time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC),
	}
	if err := sink.RecordRejection(record); err != nil {
		t.Fatalf("RecordRejection: %v", err)
	}
	if len(appender.signals) != 1 {
		t.Fatalf("signals = %d, want 1", len(appender.signals))
	}
	signal := appender.signals[0]
	if err := signallog.CheckPayload(signal.Payload); err != nil {
		t.Fatalf("rejection payload rejected by guard: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(signal.Payload, &payload); err != nil {
		t.Fatalf("payload: %v", err)
	}
	if payload["event"] != EventAssetRefusal || payload["reason"] != "sha256_mismatch" ||
		payload["status"] != "get" || payload["digest"] != record.Digest ||
		payload["target"] != "asset_path:references/checklist.md" || payload["decision"] != "deny" {
		t.Fatalf("rejection payload = %v", payload)
	}
	if !signal.Timestamp.Equal(record.At) {
		t.Fatalf("signal timestamp = %v", signal.Timestamp)
	}
}

func TestSinkFailuresSurface(t *testing.T) {
	sink, appender := newTestSink(t)
	appender.err = errors.New("db down")
	if err := sink.Emit(context.Background(), allowedEvent()); err == nil {
		t.Fatal("Emit swallowed an append failure")
	}
	if err := sink.RecordRejection(skillasset.Rejection{Operation: "get", Reason: "digest_mismatch"}); err == nil {
		t.Fatal("RecordRejection swallowed an append failure")
	}
	if NewSink(nil) != nil {
		t.Fatal("NewSink(nil) must return nil (no audit seam)")
	}
	var unconfigured *Sink
	if err := unconfigured.Emit(context.Background(), allowedEvent()); err == nil {
		t.Fatal("nil sink accepted an event")
	}
	if err := unconfigured.RecordRejection(skillasset.Rejection{}); err == nil {
		t.Fatal("nil sink accepted a rejection")
	}
}
