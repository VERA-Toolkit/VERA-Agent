// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"errors"
	"testing"
)

// TestPayloadAcceptsCompactionAssociationMetadata pins the ADR-081 audit
// association guard: session_id and turn_id are on the closed whitelist as flat
// scalar metadata, while summary/body keys remain refused.
func TestPayloadAcceptsCompactionAssociationMetadata(t *testing.T) {
	applied := []byte(`{"event":"context_compacted","status":"completed","session_id":"11111111-1111-4111-8111-111111111111","turn_id":"22222222-2222-4222-8222-222222222222","kind":"llm-summary-v0","model":"deepseek-flash","content_sha256":"sha256:abc","content_length":42,"prompt_tokens":3,"completion_tokens":5,"total_tokens":8,"duration_ms":12}`)
	if err := CheckPayload(applied); err != nil {
		t.Fatalf("CheckPayload(context_compacted metadata) = %v; want nil", err)
	}
	failed := []byte(`{"event":"context_compaction_failed","status":"failed","reason":"provider_error","session_id":"11111111-1111-4111-8111-111111111111","turn_id":"22222222-2222-4222-8222-222222222222","duration_ms":12}`)
	if err := CheckPayload(failed); err != nil {
		t.Fatalf("CheckPayload(context_compaction_failed metadata) = %v; want nil", err)
	}
	for _, bodyKey := range []string{"text", "summary", "messages", "content"} {
		payload := []byte(`{"event":"context_compacted","session_id":"11111111-1111-4111-8111-111111111111","turn_id":"22222222-2222-4222-8222-222222222222","` + bodyKey + `":"body must never enter the audit log"}`)
		if err := CheckPayload(payload); !errors.Is(err, ErrPayloadRejected) {
			t.Fatalf("CheckPayload with %q key = %v; want ErrPayloadRejected", bodyKey, err)
		}
	}
}
