// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckPayloadAcceptsAuditRepresentation(t *testing.T) {
	for name, payload := range map[string]string{
		"envelope":         `{"signal_id":"x","channel_type":"agent","status":"ok"}`,
		"metadata":         `{"length":42,"digest":"abc","content_sha256":"def","content_length":42}`,
		"token_counts":     `{"prompt_tokens":10,"completion_tokens":4}`,
		"nested":           `{"meta":{"source":"router","destination":"agent","priority":"P1"}}`,
		"array_of_objects": `{"hops":[{"agent":"a"},{"agent":"b"}]}`,
	} {
		if err := CheckPayload([]byte(payload)); err != nil {
			t.Errorf("%s: CheckPayload(%s) = %v; want nil", name, payload, err)
		}
	}
}

func TestCheckPayloadRejectsBodyKeys(t *testing.T) {
	cases := map[string]string{
		"messages":         `{"messages":[{"role":"user"}]}`,
		"prompt":           `{"prompt":"say hi"}`,
		"completion":       `{"completion":"hi"}`,
		"content":          `{"content":"hi"}`,
		"case folded":      `{"Prompt":"say hi"}`,
		"upper case":       `{"CONTENT":"hi"}`,
		"nested":           `{"meta":{"content":"hi"}}`,
		"inside array":     `{"items":[{"completion":"hi"}]}`,
		"separator folded": `{"completion_text":"hi"}`,
		"body qualified":   `{"prompt_html":"<p>hi</p>"}`,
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
		"openai key":    `{"digest":"sk-abc123"}`,
		"bearer":        `{"note":"Bearer abc"}`,
		"password":      `{"note":"password=hunter2"}`,
		"api key":       `{"note":"api_key=abc"}`,
		"authorization": `{"header":"Authorization: x"}`,
		"private key":   `{"note":"-----BEGIN PRIVATE KEY-----"}`,
		"case folded":   `{"note":"BEARER abc"}`,
	}
	for name, payload := range cases {
		err := CheckPayload([]byte(payload))
		if !errors.Is(err, ErrPayloadRejected) {
			t.Errorf("%s: CheckPayload(%s) = %v; want ErrPayloadRejected", name, payload, err)
		}
	}
	// The rejection never echoes the secret value back into the error.
	err := CheckPayload([]byte(`{"note":"password=hunter2"}`))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("rejection error leaks the secret value: %v", err)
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

// The rule sets themselves are fixed package data, not a caller-provided
// configuration: a caller cannot widen the guard by passing an option.
func TestPayloadRulesAreFixed(t *testing.T) {
	wantKeys := []string{"messages", "prompt", "completion", "content"}
	if len(payloadKeyRules) != len(wantKeys) {
		t.Fatalf("payloadKeyRules = %v; want %v", payloadKeyRules, wantKeys)
	}
	for i, want := range wantKeys {
		if payloadKeyRules[i] != want {
			t.Fatalf("payloadKeyRules = %v; want %v", payloadKeyRules, wantKeys)
		}
	}
	if len(payloadSecretRules) == 0 {
		t.Fatal("payloadSecretRules is empty")
	}
}
