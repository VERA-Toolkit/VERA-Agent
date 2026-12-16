// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"errors"
	"testing"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func TestContractsVocabularyCoveredByRegistry(t *testing.T) {
	// Run states: every contracts state is a valid journal State and every
	// journal state constant is a contracts state.
	contractStates := contracts.RunStates()
	if len(contractStates) != 7 {
		t.Fatalf("contracts.RunStates() = %d; want 7", len(contractStates))
	}
	journalStates := []State{
		StateTurnStarted, StateStreaming, StateStopping, StateCompleted,
		StateStopped, StateFailed, StateUnknown,
	}
	if len(journalStates) != len(contractStates) {
		t.Fatalf("journal state count = %d; contracts = %d", len(journalStates), len(contractStates))
	}
	for i, cs := range contractStates {
		if journalStates[i] != cs {
			t.Fatalf("journal state[%d] = %q; contracts = %q", i, journalStates[i], cs)
		}
		if !State(cs).Valid() {
			t.Fatalf("contracts state %q is not a valid journal state", cs)
		}
	}
	for _, cs := range contractStates {
		kind, err := TerminalFactKind(string(cs))
		if cs.Terminal() {
			if err != nil {
				t.Fatalf("terminal contracts state %q has no terminal fact: %v", cs, err)
			}
			state, ok := TerminalStateOf(kind)
			if !ok || state != cs {
				t.Fatalf("terminal fact %s maps to %q; contracts state %q", kind, state, cs)
			}
		} else if err == nil {
			t.Fatalf("non-terminal contracts state %q mapped to terminal fact %s", cs, kind)
		}
	}
	// Stop outcomes are the contracts vocabulary itself.
	for _, outcome := range []StopOutcome{
		StopRequested, StopAlreadyFinished, StopStopped, StopUnknown,
	} {
		if !outcome.Valid() {
			t.Fatalf("contracts StopOutcome %q is not valid", outcome)
		}
	}
	if StopRequested != contracts.StopOutcomeRequested ||
		StopAlreadyFinished != contracts.StopOutcomeAlreadyFinished ||
		StopStopped != contracts.StopOutcomeStopped ||
		StopUnknown != contracts.StopOutcomeUnknown {
		t.Fatal("journal StopOutcome constants diverged from contracts")
	}
	// Every contracts evidence kind is accepted as an EvidenceRef.Kind; an
	// unknown kind is refused.
	for _, kind := range contracts.EvidenceKinds() {
		_, err := PrepareFacts(KindRun, []FactDraft{{
			Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1},
			Evidence: []EvidenceRef{{Kind: kind, Ref: "r"}},
		}})
		if err != nil {
			t.Fatalf("contracts evidence kind %q rejected: %v", kind, err)
		}
	}
	if _, err := PrepareFacts(KindRun, []FactDraft{{
		Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1},
		Evidence: []EvidenceRef{{Kind: contracts.EvidenceKind("not_a_contract_kind"), Ref: "r"}},
	}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown evidence kind err = %v; want ErrInvalid", err)
	}
	// Every contracts run event type is represented by a WireVisible registry
	// fact; every registry wire event is a valid contracts event.
	events := contracts.EventTypes()
	for _, ev := range events {
		found := false
		for _, kind := range FactKinds() {
			spec, _ := Spec(kind)
			if spec.WireEvent == ev {
				found = true
				if !spec.WireVisible || spec.CountsAs != KindRun {
					t.Fatalf("event %s mapped to non-wire-visible/case fact %s", ev, kind)
				}
			}
		}
		if !found {
			t.Fatalf("contracts event %q has no registry fact", ev)
		}
	}
	for _, kind := range FactKinds() {
		spec, _ := Spec(kind)
		if spec.WireEvent == "" {
			if spec.WireVisible && spec.CountsAs == KindRun {
				t.Fatalf("run fact %s is WireVisible without a contracts WireEvent", kind)
			}
			continue
		}
		if !spec.WireEvent.Valid() {
			t.Fatalf("fact %s has invalid contracts wire event %q", kind, spec.WireEvent)
		}
	}
}

func TestCapabilityRefUsesContractsValidation(t *testing.T) {
	valid := contracts.CapabilityToolRef{ServerID: "builtin", Version: "1", ToolName: "read_file", Digest: "cap-digest"}
	payload := func() map[string]any {
		return map[string]any{
			"decision_id": "d1",
			"capability_ref": map[string]any{
				"server_id": "builtin", "version": "1", "tool_name": "read_file", "digest": "cap-digest",
			},
			"capability_digest": "cap-digest",
			"tool":              "read_file", "decision": "allow",
		}
	}
	if _, err := PrepareFacts(KindCase, []FactDraft{{Kind: FactPolicyDecision, At: testAt, Payload: payload()}}); err != nil {
		t.Fatalf("valid capability_ref map rejected: %v", err)
	}
	withStruct := payload()
	withStruct["capability_ref"] = valid
	if _, err := PrepareFacts(KindCase, []FactDraft{{Kind: FactPolicyDecision, At: testAt, Payload: withStruct}}); err != nil {
		t.Fatalf("valid contracts.CapabilityToolRef rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing server_id", func(p map[string]any) {
			p["capability_ref"].(map[string]any)["server_id"] = ""
		}},
		{"missing capability_ref", func(p map[string]any) { delete(p, "capability_ref") }},
		{"digest mismatch", func(p map[string]any) { p["capability_digest"] = "other" }},
		{"tool mismatch", func(p map[string]any) { p["tool"] = "write_file" }},
		{"empty decision", func(p map[string]any) { p["decision"] = "" }},
		{"unknown capability_ref field", func(p map[string]any) {
			p["capability_ref"].(map[string]any)["unexpected"] = "x"
		}},
	}
	for _, tc := range cases {
		p := payload()
		tc.mutate(p)
		if _, err := PrepareFacts(KindCase, []FactDraft{{Kind: FactPolicyDecision, At: testAt, Payload: p}}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v; want ErrInvalid", tc.name, err)
		}
	}
}
