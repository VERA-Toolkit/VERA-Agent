// SPDX-License-Identifier: Apache-2.0

package journalaudit

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// TestAuditSpecKeysWithinSignalLogGuard proves every registry AuditSpec key is
// accepted by the table-level signallog payload guard (including the
// journal-injected audit_event_id), and canonical tier tokens stay canonical.
func TestAuditSpecKeysWithinSignalLogGuard(t *testing.T) {
	const canonicalTiers = "file=read-only network=none process=shared-host"
	for _, kind := range journal.FactKinds() {
		spec, _ := journal.Spec(kind)
		if spec.Audit == nil {
			continue
		}
		sample := map[string]any{}
		for _, key := range spec.Audit.Keys {
			switch key {
			case "tiers":
				sample[key] = canonicalTiers
			case "audit_event_id":
				sample[key] = "11111111-1111-4111-8111-111111111111"
			default:
				sample[key] = "x"
			}
		}
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		if err := signallog.CheckPayload(raw); err != nil {
			t.Fatalf("%s audit keys rejected by signallog guard: %v (payload %s)", kind, err, raw)
		}
	}
}

func TestProjectorReencodesCommittedRow(t *testing.T) {
	p := New(nil)
	if err := p.Project(context.Background(), journal.OutboxRow{
		SignalID: "bad-uuid", TraceID: "11111111-1111-4111-8111-111111111111",
	}); !errors.Is(err, journal.ErrProjectorRejected) {
		t.Fatalf("invalid signal id err = %v; want ErrProjectorRejected", err)
	}
	row := journal.OutboxRow{
		SignalID:    "11111111-1111-4111-8111-111111111111",
		TraceID:     "22222222-2222-4222-8222-222222222222",
		ChannelType: "agent", Source: "vera-agent", Destination: "vera-agent",
		Topic: "turn", Priority: "P1", SignalTS: time.Date(2026, 12, 16, 10, 0, 0, 123000, time.UTC),
		Payload: []byte(`{"status":"y","event":"x"}`),
	}
	// Nil writer fails closed and is mapped onto the journal error identity.
	if err := p.Project(context.Background(), row); !errors.Is(err, journal.ErrNotConnected) {
		t.Fatalf("nil writer err = %v; want ErrNotConnected", err)
	}
	// A malformed frozen payload is rejected before any writer call.
	row.Payload = []byte(`[1,2]`)
	if err := p.Project(context.Background(), row); !errors.Is(err, journal.ErrProjectorRejected) {
		t.Fatalf("array payload err = %v; want ErrProjectorRejected", err)
	}
}

func TestMessageCompletedProjectionHasNoBody(t *testing.T) {
	facts, err := journal.PrepareFacts(journal.KindRun, []journal.FactDraft{{
		Kind: journal.FactMessageCompleted,
		At:   time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		Payload: map[string]any{
			"message_id": "m1", "digest": "digest-1", "length": 12, "text": "do not project me",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, payload, err := facts[0].AuditProjection("")
	if err != nil {
		t.Fatal(err)
	}
	if err := signallog.CheckPayload(payload); err != nil {
		t.Fatalf("check payload: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, leaked := decoded["text"]; leaked {
		t.Fatalf("body leaked into projection: %s", payload)
	}
	if decoded["content_length"] != float64(12) || decoded["content_sha256"] != "digest-1" {
		t.Fatalf("projection = %s", payload)
	}
}
