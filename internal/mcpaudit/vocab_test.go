// SPDX-License-Identifier: Apache-2.0

package mcpaudit

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func TestStatusDecisionReasonVocabulariesClosed(t *testing.T) {
	wantStatuses := []string{
		"started", "ok", "error", "refused", "quarantined",
		"unknown", "denied", "cancelled", "revoked",
	}
	if got := Statuses(); !reflect.DeepEqual(got, wantStatuses) {
		t.Fatalf("Statuses() = %v, want %v", got, wantStatuses)
	}
	for _, status := range wantStatuses {
		if !IsKnownStatus(status) {
			t.Fatalf("IsKnownStatus(%q) = false", status)
		}
	}
	wantDecisions := []string{"allowed", "denied"}
	if got := Decisions(); !reflect.DeepEqual(got, wantDecisions) {
		t.Fatalf("Decisions() = %v, want %v", got, wantDecisions)
	}
	for _, decision := range wantDecisions {
		if !IsKnownDecision(decision) {
			t.Fatalf("IsKnownDecision(%q) = false", decision)
		}
	}
	wantReasons := []string{
		"release_unknown", "release_revoked", "review_missing", "review_rejected",
		"review_expired", "review_mismatched", "review_malformed", "digest_mismatch",
		"not_discovered", "injection_quarantine", "gateway_error", "protocol_error",
		"authority_error", "descriptor_invalid", "identity_invalid", "duplicate_tool",
		"invalid_request", "is_error", "injection_ordinary", "cancelled",
		"module_disabled", "server_unknown", "server_unavailable", "credential_missing",
		"endpoint_not_approved", "tls_invalid", "auth_failed",
		"unsupported_protocol_version", "unsupported_capability", "response_too_large",
		"too_many_pages", "too_many_tools", "timeout", "disconnected",
		"capability_release_unknown", "capability_release_revoked",
		"capability_review_missing", "capability_review_rejected",
		"capability_review_expired", "capability_grant_missing",
		"capability_grant_revoked", "capability_input_invalid",
	}
	if got := Reasons(); !reflect.DeepEqual(got, wantReasons) {
		t.Fatalf("Reasons() = %v, want %v", got, wantReasons)
	}
	for _, reason := range wantReasons {
		if !IsKnownReason(reason) {
			t.Fatalf("IsKnownReason(%q) = false", reason)
		}
	}
	for _, bad := range []string{"", "bogus", "release_unknown ", "ALLOWED"} {
		if IsKnownStatus(bad) || IsKnownDecision(bad) || IsKnownReason(bad) {
			t.Fatalf("unknown vocabulary value %q accepted", bad)
		}
	}
	statusesCopy := Statuses()
	statusesCopy[0] = "tampered"
	if Statuses()[0] != wantStatuses[0] {
		t.Fatalf("Statuses returned an alias of package data")
	}
}

func TestSinkRejectsUnknownVocabularyFailClosed(t *testing.T) {
	appender := &captureAppender{}
	sink := NewSinkWithAppender(appender)
	valid := Event{Event: EventCallDenied, ServerID: "s", ServerVersion: "v1"}
	cases := []struct {
		name  string
		apply func(*Event)
	}{
		{"unknown status", func(e *Event) { e.Status = "bogus"; e.Reason = ReasonInvalidRequest }},
		{"unknown decision", func(e *Event) { e.Status = StatusRefused; e.Decision = "maybe"; e.Reason = ReasonInvalidRequest }},
		{"unknown reason", func(e *Event) { e.Status = StatusRefused; e.Decision = DecisionDenied; e.Reason = "bogus" }},
		{"reason with wrong case", func(e *Event) { e.Status = StatusOK; e.Reason = "Release_Unknown" }},
	}
	for _, tc := range cases {
		event := valid
		tc.apply(&event)
		if err := sink.Emit(context.Background(), event); err == nil {
			t.Fatalf("%s: invalid vocabulary accepted", tc.name)
		}
	}
	if len(appender.signals) != 0 {
		t.Fatalf("rejected vocabulary still appended %d signals", len(appender.signals))
	}
	event := valid
	event.Status, event.Decision, event.Reason = StatusDenied, DecisionDenied, ReasonCapabilityGrantMissing
	if err := sink.Emit(context.Background(), event); err != nil {
		t.Fatalf("valid vocabulary rejected: %v", err)
	}
	if len(appender.signals) != 1 {
		t.Fatalf("valid event signals = %d, want 1", len(appender.signals))
	}
	empty := Event{Event: EventCallStarted, Status: StatusStarted, ServerID: "s", ServerVersion: "v1"}
	if err := sink.Emit(context.Background(), empty); err != nil {
		t.Fatalf("empty optional decision/reason rejected: %v", err)
	}
}

func TestAuditPayloadStaysInsideFrozenKeysAndEvents(t *testing.T) {
	if got := len(Events()); got != 9 {
		t.Fatalf("event vocabulary size = %d, want 9", got)
	}
	allowedKeys := map[string]bool{
		"event": true, "status": true, "reason": true, "decision": true,
		"server_id": true, "server_version": true, "tool": true,
		"tool_call_id": true, "caller": true, "actor": true,
		"duration_ms": true, "type": true,
	}
	appender := &captureAppender{}
	sink := NewSinkWithAppender(appender)
	for _, eventName := range Events() {
		err := sink.Emit(context.Background(), Event{
			Event: eventName, Status: StatusOK, Reason: ReasonIsError, Decision: DecisionAllowed,
			ServerID: "searchsvc", ServerVersion: "v1", Tool: "search", ToolCallID: "call-1",
			Caller: "service:vera-agent", Actor: "service:vera-agent", DurationMS: 5,
		})
		if err != nil {
			t.Fatalf("emit %s: %v", eventName, err)
		}
	}
	if len(appender.signals) != len(Events()) {
		t.Fatalf("signals = %d, want %d", len(appender.signals), len(Events()))
	}
	for _, sig := range appender.signals {
		if err := signallog.CheckPayload(sig.Payload); err != nil {
			t.Fatalf("payload rejected by guard: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(sig.Payload, &payload); err != nil {
			t.Fatalf("payload json: %v", err)
		}
		for key := range payload {
			if !allowedKeys[key] {
				t.Fatalf("payload key %q outside the frozen audit keys", key)
			}
		}
		if event, _ := payload["event"].(string); !IsKnownEvent(event) {
			t.Fatalf("payload event %q outside the frozen event set", event)
		}
	}
}

func TestReasonVocabularyCoversContractClosedSets(t *testing.T) {
	for _, reason := range contracts.AuthorizationReasons() {
		if reason == contracts.AuthorizationReasonAllowed {
			if IsKnownReason(string(reason)) {
				t.Fatalf("permit-only reason %q must not be an audit reason", reason)
			}
			continue
		}
		if !IsKnownReason(string(reason)) {
			t.Fatalf("authorization reason %q missing from audit vocabulary", reason)
		}
	}
	codes := []contracts.MCPErrorCode{
		contracts.MCPErrorModuleDisabled, contracts.MCPErrorInvalidRequest,
		contracts.MCPErrorServerUnknown, contracts.MCPErrorServerUnavailable,
		contracts.MCPErrorCredentialMissing, contracts.MCPErrorEndpointNotApproved,
		contracts.MCPErrorTLSInvalid, contracts.MCPErrorAuthFailed,
		contracts.MCPErrorUnsupportedProtocolVersion, contracts.MCPErrorUnsupportedCapability,
		contracts.MCPErrorProtocolError, contracts.MCPErrorResponseTooLarge,
		contracts.MCPErrorTooManyPages, contracts.MCPErrorTooManyTools,
		contracts.MCPErrorTimeout, contracts.MCPErrorCancelled,
		contracts.MCPErrorDisconnected,
	}
	for _, code := range codes {
		if !code.Valid() || !IsKnownReason(string(code)) {
			t.Fatalf("gateway error code %q missing from audit vocabulary", code)
		}
	}
}
