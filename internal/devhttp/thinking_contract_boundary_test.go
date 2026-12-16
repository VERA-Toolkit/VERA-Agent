// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// TestPublicRunEventVocabularyStaysClosedWithoutReasoning pins the public
// Client-facing event set: SL2-a adds no reasoning event, field or payload to
// contracts/client; reasoning lives only in the internal controlled history.
func TestPublicRunEventVocabularyStaysClosedWithoutReasoning(t *testing.T) {
	types := contracts.EventTypes()
	if len(types) != 13 {
		t.Fatalf("public event type count = %d; want the closed 13-value vocabulary", len(types))
	}
	seen := make(map[contracts.EventType]bool, len(types))
	for _, typ := range types {
		if seen[typ] {
			t.Fatalf("duplicate public event type %q", typ)
		}
		seen[typ] = true
		if strings.Contains(strings.ToLower(string(typ)), "reasoning") ||
			strings.Contains(strings.ToLower(string(typ)), "thinking") {
			t.Fatalf("public event vocabulary gained reasoning event %q", typ)
		}
	}
	// TurnView / Message public history carriers must not expose reasoning:
	// the public message shape has no such field and is used for turn views.
	if !seen[contracts.EventMessageDelta] || !seen[contracts.EventTurnCompleted] {
		t.Fatal("expected public lifecycle events are missing")
	}
	// Public history carriers exposed to clients must not gain a reasoning
	// field. (The client module itself is a separate module with its own pin.)
	for _, typ := range []reflect.Type{
		reflect.TypeOf(runflow.TurnView{}), reflect.TypeOf(runflow.Message{}),
		reflect.TypeOf(runflow.Event{}), reflect.TypeOf(contracts.EventEnvelope{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "reasoning") || strings.Contains(name, "thinking") {
				t.Fatalf("public carrier %s gained field %q", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}
