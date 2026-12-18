// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func journalDiagnostic(path string, length int64) map[string]any {
	return map[string]any{
		"path": path, "length": length, "sha256": strings.Repeat("a", 64),
	}
}

func TestModelRepliedDiagnosticsFactPlaneAuditUnchanged(t *testing.T) {
	spec, ok := Spec(FactModelReplied)
	if !ok {
		t.Fatal("model.replied is not registered")
	}
	if !contains(spec.FactKeys, "diagnostics") {
		t.Fatalf("model.replied FactKeys missing diagnostics: %v", spec.FactKeys)
	}
	if contains(spec.Audit.Keys, "diagnostics") {
		t.Fatalf("model.replied AuditSpec.Keys gained diagnostics: %v", spec.Audit.Keys)
	}
	wantAudit := []string{"event", "status", "attempt", "duration_ms", "reason", "content_length", "content_sha256"}
	if strings.Join(spec.Audit.Keys, ",") != strings.Join(wantAudit, ",") {
		t.Fatalf("model.replied AuditSpec.Keys changed: %v; want %v", spec.Audit.Keys, wantAudit)
	}
	if spec.WireVisible || spec.WireEvent != "" {
		t.Fatalf("model.replied became wire-visible: %+v", spec)
	}

	path := "$.choices[0].message.server_tool_calls"
	sha := strings.Repeat("b", 64)
	payload := map[string]any{
		"status": "failed", "reason": "unsupported_response_field", "attempt": 1,
		"diagnostics": []any{map[string]any{"path": path, "length": 12, "sha256": sha}},
	}
	validated, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelReplied, At: time.Now().UTC(), Payload: payload}})
	if err != nil {
		t.Fatalf("PrepareFacts(model.replied diagnostics): %v", err)
	}
	fact := validated[0]
	_, auditPayload, err := fact.AuditProjection("")
	if err != nil {
		t.Fatalf("AuditProjection: %v", err)
	}
	var audit map[string]any
	if err := json.Unmarshal(auditPayload, &audit); err != nil {
		t.Fatal(err)
	}
	for key := range audit {
		if !contains(spec.Audit.Keys, key) {
			t.Fatalf("audit payload key %q is outside AuditSpec.Keys", key)
		}
	}
	encoded := string(auditPayload)
	for _, forbidden := range []string{"diagnostics", path, sha, "server_tool_calls"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("audit projection leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestModelRepliedDiagnosticsRejectsOutOfContract(t *testing.T) {
	base := func() map[string]any { return journalDiagnostic("$.future_field", 12) }
	tooMany := make([]any, 0, 17)
	for i := 0; i < 17; i++ {
		tooMany = append(tooMany, base())
	}
	withUnknown := base()
	withUnknown["raw_value"] = "SECRET_SENTINEL"
	missingPath := base()
	delete(missingPath, "path")
	missingLength := base()
	delete(missingLength, "length")
	missingSHA := base()
	delete(missingSHA, "sha256")
	uppercaseSHA := base()
	uppercaseSHA["sha256"] = strings.Repeat("A", 64)
	cases := []struct {
		name string
		diag any
	}{
		{"not-array", base()},
		{"explicit-null", nil},
		{"over-bound", tooMany},
		{"non-object-item", []any{"SECRET_SENTINEL"}},
		{"unknown-nested-field", []any{withUnknown}},
		{"missing-path", []any{missingPath}},
		{"missing-length", []any{missingLength}},
		{"missing-sha", []any{missingSHA}},
		{"empty-path", []any{journalDiagnostic("", 12)}},
		{"path-too-long", []any{journalDiagnostic(strings.Repeat("$", 257), 12)}},
		{"negative-length", []any{journalDiagnostic("$.x", -1)}},
		{"fractional-length", []any{map[string]any{"path": "$.x", "length": 1.5, "sha256": strings.Repeat("a", 64)}}},
		{"string-length", []any{map[string]any{"path": "$.x", "length": "12", "sha256": strings.Repeat("a", 64)}}},
		{"short-sha", []any{map[string]any{"path": "$.x", "length": 12, "sha256": strings.Repeat("a", 63)}}},
		{"uppercase-sha", []any{uppercaseSHA}},
		{"non-hex-sha", []any{map[string]any{"path": "$.x", "length": 12, "sha256": strings.Repeat("g", 64)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{
				"status": "failed", "reason": "unsupported_response_field",
				"attempt": 1, "diagnostics": tc.diag,
			}
			_, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelReplied, At: time.Now().UTC(), Payload: payload}})
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("PrepareFacts(%s) = %v; want ErrInvalid", tc.name, err)
			}
			if !strings.Contains(err.Error(), "diagnostics") {
				t.Fatalf("PrepareFacts(%s) error = %v; want a diagnostics error", tc.name, err)
			}
			if strings.Contains(err.Error(), "SECRET_SENTINEL") {
				t.Fatalf("PrepareFacts(%s) echoed raw diagnostic value: %v", tc.name, err)
			}
		})
	}
}

func TestModelRepliedDiagnosticsAcceptsBoundsAndLegacyAbsence(t *testing.T) {
	now := time.Now().UTC()
	maxPath := strings.Repeat("$", 256)
	diags := make([]any, 0, 16)
	for i := 0; i < 16; i++ {
		diags = append(diags, journalDiagnostic(maxPath, 0))
	}
	for name, payload := range map[string]map[string]any{
		"legacy-absent": {"status": "received", "attempt": 1},
		"at-bounds": {
			"status": "failed", "reason": "stream_truncated", "attempt": 1,
			"diagnostics": diags,
		},
		"empty-array": {
			"status": "failed", "reason": "stream_truncated", "attempt": 1,
			"diagnostics": []any{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelReplied, At: now, Payload: payload}}); err != nil {
				t.Fatalf("PrepareFacts(%s): %v", name, err)
			}
		})
	}
}
