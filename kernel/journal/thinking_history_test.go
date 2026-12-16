// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestModelHistoryFactPlaneAcceptedButNeverAudited(t *testing.T) {
	now := time.Now().UTC()
	binding := map[string]any{
		"requested_model": "deepseek-flash", "protocol": "openai-chat",
		"thinking_mode": "enabled", "reasoning_effort": "high",
		"tool_definitions_digest": "sha256:" + strings.Repeat("a", 64),
	}
	reasoning := "secret reasoning original text"
	content := "assistant content original text"
	payload := map[string]any{
		"status": "received", "attempt": 1, "duration_ms": 12,
		"content_length": len(content), "content_sha256": "sha256:" + strings.Repeat("b", 64),
		"history_schema": "vera.model-history/v1",
		"message_id":     "00000000-0000-4000-8000-000000000001",
		"round":          0,
		"content":        content,
		"finish_reason":  "tool_calls",
		"tool_calls": []map[string]any{{
			"tool_call_id": "call-1", "tool": "read_file", "arguments": `{"path":"a.txt"}`,
		}},
		"reasoning_content": reasoning, "reasoning_state": "present",
		"reasoning_provenance": "provider",
		"usage_status":         "reported",
		"usage": map[string]any{
			"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8,
			"reasoning_tokens": 2, "cached_tokens": 0,
		},
		"binding":            binding,
		"served_model":       "deepseek-flash-served",
		"system_fingerprint": "fp-1",
	}
	validated, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelReplied, At: now, Payload: payload}})
	if err != nil {
		t.Fatalf("PrepareFacts(model.replied controlled payload): %v", err)
	}
	fact := validated[0]
	if !fact.IsAudited() {
		t.Fatal("model.replied lost its bounded audit projection")
	}
	meta, auditPayload, err := fact.AuditProjection("")
	if err != nil {
		t.Fatalf("AuditProjection: %v", err)
	}
	if meta.Event != "provider_reply" {
		t.Fatalf("audit event = %q; want provider_reply", meta.Event)
	}
	var audit map[string]any
	if err := json.Unmarshal(auditPayload, &audit); err != nil {
		t.Fatal(err)
	}
	for key := range audit {
		allowedKey := false
		for _, candidate := range fact.Spec.Audit.Keys {
			if candidate == key {
				allowedKey = true
			}
		}
		if !allowedKey {
			t.Fatalf("audit payload key %q is outside AuditSpec.Keys", key)
		}
	}
	encodedAudit := string(auditPayload)
	for _, forbidden := range []string{reasoning, content, "tool_calls", "binding", "reasoning_content", "usage_status", "read_file", "a.txt"} {
		if strings.Contains(encodedAudit, forbidden) {
			t.Fatalf("audit projection leaked %q: %s", forbidden, encodedAudit)
		}
	}
	for _, key := range []string{"reasoning_content", "reasoning_state", "reasoning_provenance", "content", "tool_calls", "binding", "usage", "usage_status", "history_schema"} {
		for _, auditKey := range fact.Spec.Audit.Keys {
			if key == auditKey {
				t.Fatalf("AuditSpec.Keys includes controlled fact key %q", key)
			}
		}
	}
	spec, _ := Spec(FactModelReplied)
	if spec.WireVisible || spec.WireEvent != "" {
		t.Fatalf("model.replied is wire visible: %+v", spec)
	}

	// A random unknown key is still refused on the closed fact-plane.
	bad := map[string]any{"status": "received", "raw_provider_body": "must not persist"}
	if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelReplied, At: now, Payload: bad}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("PrepareFacts(unknown model.replied key) = %v; want ErrInvalid", err)
	}
}

func TestModelDispatchedBindingAcceptedAndNotAudited(t *testing.T) {
	now := time.Now().UTC()
	validated, err := PrepareFacts(KindRun, []FactDraft{{
		Kind: FactModelDispatched, At: now, Payload: map[string]any{
			"attempt": 1,
			"binding": map[string]any{
				"requested_model": "deepseek-flash", "protocol": "openai-chat",
				"thinking_mode": "enabled", "reasoning_effort": "low",
				"tool_definitions_digest": "sha256:" + strings.Repeat("c", 64),
			},
		},
	}})
	if err != nil {
		t.Fatalf("PrepareFacts(model.dispatched binding): %v", err)
	}
	_, auditPayload, err := validated[0].AuditProjection("")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditPayload), "binding") || strings.Contains(string(auditPayload), "deepseek") {
		t.Fatalf("router_dispatch audit projection leaked binding: %s", auditPayload)
	}
}

func TestToolBatchFactPlaneRejectsControlledReasoningFields(t *testing.T) {
	now := time.Now().UTC()
	base := map[string]any{
		"batch_id": "b1", "round": 1, "calls": 1, "executed": 1, "partial": false,
		"dispositions": map[string]int{"executed": 1},
	}
	for _, key := range []string{"reasoning_content", "text", "content", "tool_calls", "usage"} {
		payload := make(map[string]any, len(base)+1)
		for k, v := range base {
			payload[k] = v
		}
		payload[key] = "must not enter the wire tool_batch.settled fact"
		if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactToolBatchSettled, At: now, Payload: payload}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("tool_batch.settled accepted controlled key %q: %v", key, err)
		}
	}
	// The wire tool_batch.settled payload stays the bounded disposition record.
	spec, _ := Spec(FactToolBatchSettled)
	if !spec.WireVisible {
		t.Fatal("tool_batch.settled must stay the wire-visible bounded record")
	}
	for _, key := range spec.FactKeys {
		if key == "reasoning_content" || key == "text" || key == "content" {
			t.Fatalf("tool_batch.settled FactKeys gained %q", key)
		}
	}
}
