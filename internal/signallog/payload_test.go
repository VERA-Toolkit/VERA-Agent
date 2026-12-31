// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckPayloadAcceptsAuditMetadata(t *testing.T) {
	for name, payload := range map[string]string{
		"envelope":                   `{"signal_id":"x","channel_type":"agent","status":"ok"}`,
		"content metadata":           `{"content_sha256":"abc","content_length":42,"digest":"def","length":42}`,
		"token counts":               `{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}`,
		"tool metadata":              `{"tool":"read_file","tool_call_id":"c1","model":"m","attempt":1,"duration_ms":12}`,
		"event and state":            `{"event":"append","state":"done","outcome":"ok","kind":"turn","reason":"task-id risk-assessment"}`,
		"normalized keys":            `{"Content-SHA256":"abc","Tool-Call-ID":"c1","PROMPT_TOKENS":1}`,
		"null metadata":              `{"reason":null}`,
		"tier declaration":           `{"event":"execution_policy_tier_declared","tiers":"file=workspace-write network=none process=shared-host"}`,
		"tiers read-only":            `{"tiers":"file=read-only network=none process=shared-host"}`,
		"tiers with allowlist value": `{"tiers":"file=workspace-write network=allowlist process=shared-host"}`,
		"normalized tiers key":       `{"Tiers":"file=workspace-write network=none process=shared-host"}`,
	} {
		if err := CheckPayload([]byte(payload)); err != nil {
			t.Errorf("%s: CheckPayload = %v; want nil", name, err)
		}
	}
}

// The one additive whitelist key, tiers, is a flat scalar carrying the canonical
// three-axis token. A missing axis, a non-canonical order, a non-string value or
// a value outside the closed vocabulary is refused fail-closed.
func TestCheckPayloadRejectsInvalidTiersValues(t *testing.T) {
	cases := map[string]string{
		"empty string":             `{"tiers":""}`,
		"missing process axis":     `{"tiers":"file=workspace-write network=none"}`,
		"missing network axis":     `{"tiers":"file=workspace-write process=shared-host"}`,
		"extra axis":               `{"tiers":"file=workspace-write network=none process=shared-host cleanup=partial"}`,
		"wrong order":              `{"tiers":"network=none file=workspace-write process=shared-host"}`,
		"extra space":              `{"tiers":"file=workspace-write  network=none process=shared-host"}`,
		"trailing space":           `{"tiers":"file=workspace-write network=none process=shared-host "}`,
		"leading space":            `{"tiers":" file=workspace-write network=none process=shared-host"}`,
		"file outside closed":      `{"tiers":"file=admin network=none process=shared-host"}`,
		"network outside closed":   `{"tiers":"file=workspace-write network=egress process=shared-host"}`,
		"process outside closed":   `{"tiers":"file=workspace-write network=none process=container"}`,
		"empty file value":         `{"tiers":"file= network=none process=shared-host"}`,
		"key with value":           `{"tiers":"file=workspace-write network=none process=shared-host=1"}`,
		"number value":             `{"tiers":42}`,
		"bool value":               `{"tiers":true}`,
		"null value":               `{"tiers":null}`,
		"array value":              `{"tiers":["file=workspace-write network=none process=shared-host"]}`,
		"object value":             `{"tiers":{"file":"workspace-write","network":"none","process":"shared-host"}}`,
		"normalized key bad":       `{"Tiers":"file=root network=none process=shared-host"}`,
		"separator folded key bad": `{"tie-rs":"file=root network=none process=shared-host"}`,
	}
	for name, payload := range cases {
		err := CheckPayload([]byte(payload))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Errorf("%s: CheckPayload = %v; want ErrPayloadRejected", name, err)
		}
	}
	// A secret-shaped or otherwise non-canonical tiers value is refused without
	// echoing that value back in the error.
	t.Run("secret-shaped and non-canonical values are not echoed", func(t *testing.T) {
		const secret = "sk-live-Marker9f3a"
		err := CheckPayload([]byte(`{"tiers":"file=workspace-write network=none process=` + secret + `"}`))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Fatalf("secret-shaped tiers value = %v; want ErrPayloadRejected", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("rejection error echoes the secret-shaped tiers value")
		}
		const canary = "canary-value-9f3a"
		err = CheckPayload([]byte(`{"tiers":"file=workspace-write network=none process=` + canary + `"}`))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Fatalf("non-canonical tiers value = %v; want ErrPayloadRejected", err)
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatal("rejection error echoes the non-canonical tiers value")
		}
	})
}

func TestCheckPayloadRejectsKeysOutsideTheWhitelist(t *testing.T) {
	cases := map[string]string{
		"text":                   `{"text":"say hi"}`,
		"system prompt":          `{"system_prompt":"say hi"}`,
		"prompt":                 `{"prompt":"say hi"}`,
		"completion":             `{"completion":"hi"}`,
		"content":                `{"content":"hi"}`,
		"messages":               `{"messages":[{"role":"user"}]}`,
		"body":                   `{"body":"hi"}`,
		"reply":                  `{"reply":"hi"}`,
		"unknown container":      `{"meta":{"source":"router"}}`,
		"unknown beside allowed": `{"status":"ok","text":"say hi"}`,
		"case folded":            `{"Text":"say hi"}`,
		"separator folded":       `{"system-prompt":"say hi"}`,
		"key with whitespace":    `{"system prompt":"say hi"}`,
	}
	for name, payload := range cases {
		err := CheckPayload([]byte(payload))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Errorf("%s: CheckPayload(%s) = %v; want ErrPayloadRejected", name, payload, err)
		}
	}
}

// A nested object or array is not a scalar audit metadata value: it would let a
// body key sit below the root whitelist unchecked.
func TestCheckPayloadRejectsNestedValues(t *testing.T) {
	cases := map[string]string{
		"nested body key":  `{"status":{"text":"say hi"}}`,
		"nested prompt":    `{"event":{"system_prompt":"say hi"}}`,
		"array of objects": `{"event":[{"system_prompt":"say hi"}]}`,
		"array of strings": `{"status":["ok"]}`,
	}
	for name, payload := range cases {
		err := CheckPayload([]byte(payload))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Errorf("%s: CheckPayload(%s) = %v; want ErrPayloadRejected", name, payload, err)
		}
	}
}

func TestCheckPayloadRejectsSecretShapes(t *testing.T) {
	cases := map[string]string{
		"openai key":    `{"reason":"sk-abc123"}`,
		"bearer":        `{"reason":"Bearer abc"}`,
		"password":      `{"reason":"password=hunter2"}`,
		"api key":       `{"reason":"api_key=abc"}`,
		"authorization": `{"reason":"Authorization: x"}`,
		"private key":   `{"reason":"-----BEGIN PRIVATE KEY-----"}`,
		"case folded":   `{"reason":"BEARER abc"}`,
	}
	for name, payload := range cases {
		err := CheckPayload([]byte(payload))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Errorf("%s: CheckPayload(%s) = %v; want ErrPayloadRejected", name, payload, err)
		}
	}
	// The rejection never echoes the secret value back into the error.
	err := CheckPayload([]byte(`{"reason":"password=hunter2"}`))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("rejection error leaks the secret value: %v", err)
	}
}

// The "sk-" rule requires a token boundary so ordinary hyphenated metadata such
// as task-id, risk-assessment and disk-usage is not mistaken for a secret.
func TestSecretSKRuleRespectsWordBoundary(t *testing.T) {
	for name, payload := range map[string]string{
		"task id":    `{"reason":"task-id t1"}`,
		"risk":       `{"reason":"risk-assessment"}`,
		"disk usage": `{"reason":"disk-usage"}`,
		"tool value": `{"tool":"task-id"}`,
	} {
		if err := CheckPayload([]byte(payload)); err != nil {
			t.Errorf("%s: CheckPayload(%s) = %v; want nil (no secret)", name, payload, err)
		}
	}
	for name, payload := range map[string]string{
		"value start": `{"reason":"sk-abc123"}`,
		"after space": `{"reason":"key sk-abc123"}`,
	} {
		err := CheckPayload([]byte(payload))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Errorf("%s: CheckPayload(%s) = %v; want ErrPayloadRejected", name, payload, err)
		}
	}
}

func TestCheckPayloadRejectsNonObjects(t *testing.T) {
	cases := map[string]string{
		"empty":         ``,
		"plain text":    `hello`,
		"array":         `[]`,
		"string":        `"audit"`,
		"null":          `null`,
		"number":        `42`,
		"trailing data": `{"status":"ok"} extra`,
		"second value":  `{"status":"ok"}{"status":"ok"}`,
	}
	for name, payload := range cases {
		err := CheckPayload([]byte(payload))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Errorf("%s: CheckPayload(%q) = %v; want ErrPayloadRejected", name, payload, err)
		}
	}
}

// A rejected body key is named in the error, but the rejected value is never
// echoed back.
func TestCheckPayloadErrorDoesNotEchoTheBody(t *testing.T) {
	err := CheckPayload([]byte(`{"text":"say hi"}`))
	if err == nil || strings.Contains(err.Error(), "say hi") {
		t.Fatalf("rejection error leaks the payload body: %v", err)
	}
}

// The rule sets themselves are fixed package data, not a caller-provided
// configuration: a caller cannot widen the guard by passing an option.
func TestPayloadRulesAreFixed(t *testing.T) {
	wantKeys := []string{
		"event", "status", "state", "reason", "outcome", "kind",
		"content_sha256", "content_length", "digest", "length", "media_type",
		"prompt_tokens", "completion_tokens", "total_tokens",
		"tool", "tool_call_id", "model", "attempt", "duration_ms",
		// Context-compaction association metadata (ADR-081): ids only.
		"session_id", "turn_id",
		"code", "axis", "target", "scope", "decision", "audit_event_id", "escalation", "enforcement",
		"tiers",
		"type", "id", "version", "caller", "actor",
		// MCP capability audit metadata: server release identity only.
		"server_id", "server_version",
		"signal_id", "trace_id", "channel_type", "source", "destination", "topic", "priority",
	}
	if len(payloadAuditKeys) != len(wantKeys) {
		t.Fatalf("payloadAuditKeys = %v; want %v", payloadAuditKeys, wantKeys)
	}
	for i, want := range wantKeys {
		if payloadAuditKeys[i] != want {
			t.Fatalf("payloadAuditKeys = %v; want %v", payloadAuditKeys, wantKeys)
		}
	}
	if len(payloadSecretRules) == 0 {
		t.Fatal("payloadSecretRules is empty")
	}
	for _, rule := range payloadSecretRules {
		if string(rule.token) == "sk-" && !rule.boundary {
			t.Fatal("the sk- rule must require a token boundary")
		}
	}
}
