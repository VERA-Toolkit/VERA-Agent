// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

var testAt = time.Date(2026, 12, 16, 10, 0, 0, 123456000, time.UTC)

func TestRegistryConsistency(t *testing.T) {
	for _, kind := range FactKinds() {
		spec, ok := Spec(kind)
		if !ok || !spec.CountsAs.Valid() {
			t.Fatalf("%s: missing or invalid spec", kind)
		}
		if spec.InjectAuditEventID && (spec.Audit == nil || !contains(spec.Audit.Keys, "audit_event_id")) {
			t.Fatalf("%s: injection kind must have an audit projection with audit_event_id", kind)
		}
		if spec.Audit != nil {
			if spec.Audit.Event == "" || spec.Audit.Topic == "" || spec.Audit.Source == "" || !contains(spec.Audit.Keys, "event") || !contains(spec.Audit.Keys, "status") {
				t.Fatalf("%s: audit spec incomplete: %+v", kind, spec.Audit)
			}
			if spec.Audit.Status == "" && !contains(spec.Audit.Keys, "status") {
				t.Fatalf("%s: variable status requires status in Audit.Keys", kind)
			}
		}
		if contains(spec.FactKeys, "audit_event_id") {
			t.Fatalf("%s: truth-plane keys must not include audit_event_id", kind)
		}
		if spec.StartOnly && (spec.CountsAs != KindRun || spec.ToState != "") {
			t.Fatalf("%s: StartOnly facts must be non-transition run facts", kind)
		}
		if IsTerminalFact(kind) != (spec.ToState != "" && spec.ToState.Terminal()) {
			t.Fatalf("%s: terminal fact mapping and ToState disagree", kind)
		}
		if spec.ToState != "" {
			if !spec.ToState.Valid() || len(spec.FromStates) == 0 {
				t.Fatalf("%s: invalid transition declaration", kind)
			}
			for _, from := range spec.FromStates {
				if from == spec.ToState || !transitionAllowed(from, spec.ToState) {
					t.Fatalf("%s: illegal transition %s -> %s", kind, from, spec.ToState)
				}
			}
		}
	}
	for from, nexts := range runTransitions {
		for _, to := range nexts {
			if from == to || !to.Valid() || !from.Active() {
				t.Fatalf("invalid transition table edge %s -> %s", from, to)
			}
		}
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func mustPrepare(t *testing.T, kind StreamKind, facts ...FactDraft) []ValidatedFact {
	t.Helper()
	out, err := PrepareFacts(kind, facts)
	if err != nil {
		t.Fatalf("PrepareFacts: %v", err)
	}
	return out
}

func TestPayloadValidationClosedSet(t *testing.T) {
	if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1, "nope": true}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown key err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1, "audit_event_id": "caller-id"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("caller audit_event_id err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1, "password": "x"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("credential key err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelDispatched, At: time.Time{}, Payload: map[string]any{"attempt": 1}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero at err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactRunCompleted, At: testAt, Payload: map[string]any{"reason": "x"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("terminal via Record err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareFacts(KindCase, []FactDraft{{Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong stream kind err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareFacts(KindCase, []FactDraft{
		{Kind: FactPolicyTierDeclared, At: testAt, Payload: map[string]any{"scope": "s", "tiers": "t"}},
		{Kind: FactPolicyTierDeclared, At: testAt, Payload: map[string]any{"scope": "s", "tiers": "t"}},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("two injected facts err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: FactModelDispatched, At: testAt, Evidence: []EvidenceRef{{Kind: "", Ref: "r"}}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty evidence kind err = %v; want ErrInvalid", err)
	}
	// Empty caller audit_event_id is dropped, not echoed into the fact payload.
	validated := mustPrepare(t, KindCase, FactDraft{Kind: FactPolicyTierDeclared, At: testAt, Payload: map[string]any{"scope": "s", "tiers": "file=read-only network=none process=shared-host", "audit_event_id": ""}})
	if _, exists := validated[0].Payload["audit_event_id"]; exists {
		t.Fatal("empty caller audit_event_id was retained")
	}
}

func TestStateMachineTransitions(t *testing.T) {
	step := func(state State, kind FactKind, payload any) (State, error) {
		validated := mustPrepare(t, KindRun, FactDraft{Kind: kind, At: testAt, Payload: payload})
		return ApplyFactState(KindRun, state, validated[0])
	}
	if next, err := step(StateTurnStarted, FactMessageStarted, map[string]any{"message_id": "m"}); err != nil || next != StateStreaming {
		t.Fatalf("message.started = %s,%v; want streaming", next, err)
	}
	if _, err := step(StateStreaming, FactMessageStarted, map[string]any{"message_id": "m"}); err == nil {
		t.Fatal("self-loop streaming -> streaming was allowed")
	}
	if next, err := step(StateStreaming, FactMessageDelta, map[string]any{"text": "hi"}); err != nil || next != StateStreaming {
		t.Fatalf("delta non-transition = %s,%v", next, err)
	}
	if next, err := step(StateStreaming, FactRunStopping, nil); err != nil || next != StateStopping {
		t.Fatalf("stopping = %s,%v", next, err)
	}
	if _, err := step(StateStopping, FactRunStopping, nil); err == nil {
		t.Fatal("stopping -> stopping was allowed")
	}
	if _, err := step(StateCompleted, FactMessageDelta, map[string]any{"text": "x"}); !errors.Is(err, ErrAlreadyTerminal) {
		t.Fatalf("terminal record err = %v; want ErrAlreadyTerminal", err)
	}
	unknown, err := PrepareUnknown(testAt)
	if err != nil {
		t.Fatalf("PrepareUnknown: %v", err)
	}
	if _, err := ApplyFactState(KindRun, StateStreaming, unknown); !errors.Is(err, ErrInvalid) {
		t.Fatalf("terminal fact via state helper err = %v; want ErrInvalid", err)
	}
	for _, state := range []State{StateTurnStarted, StateStreaming, StateStopping} {
		if err := ValidateFinishState(state, unknown.Kind); err != nil {
			t.Fatalf("unknown from %s: %v", state, err)
		}
	}
}

func TestFinishStateValidation(t *testing.T) {
	unknown, _ := PrepareUnknown(testAt)
	cases := []struct {
		name  string
		state State
		kind  FactKind
		ok    bool
	}{
		{"completed from streaming", StateStreaming, FactRunCompleted, true},
		{"completed from stopping", StateStopping, FactRunCompleted, true},
		{"completed from turn-started", StateTurnStarted, FactRunCompleted, false},
		{"stopped from stopping", StateStopping, FactRunStopped, true},
		{"stopped from streaming", StateStreaming, FactRunStopped, false},
		{"failed from turn-started", StateTurnStarted, FactRunFailed, true},
		{"failed from streaming", StateStreaming, FactRunFailed, true},
		{"unknown from streaming", StateStreaming, FactRunUnknown, true},
		{"unknown from terminal", StateCompleted, FactRunUnknown, false},
	}
	for _, tc := range cases {
		err := ValidateFinishState(tc.state, tc.kind)
		if tc.ok && err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: expected rejection", tc.name)
		}
	}
	if _, err := PrepareOutcome(Outcome{Terminal: TerminalUnknown, Reason: "interrupted"}, testAt, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("public unknown outcome err = %v; want ErrInvalid", err)
	}
	if _, err := PrepareOutcome(Outcome{Terminal: TerminalFailed, Reason: "boom", Summary: "s"}, testAt, false); err != nil {
		t.Fatalf("failed outcome: %v", err)
	}
	if unknown.Kind != FactRunUnknown || unknown.Payload["reason"] != "interrupted" {
		t.Fatalf("unknown fact payload = %+v", unknown)
	}
}

func TestPrepareStartRequiresOpeningFacts(t *testing.T) {
	if _, err := PrepareStart([]FactDraft{{Kind: FactInputAccepted, At: testAt}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing run.started err = %v", err)
	}
	ok, err := PrepareStart([]FactDraft{
		{Kind: FactInputAccepted, At: testAt, Payload: map[string]any{"kind": "body", "content_length": 3}},
		{Kind: FactRunStarted, At: testAt},
	})
	if err != nil || len(ok) != 2 {
		t.Fatalf("PrepareStart = %d,%v", len(ok), err)
	}
	if _, err := PrepareStart([]FactDraft{
		{Kind: FactInputAccepted, At: testAt},
		{Kind: FactRunStarted, At: testAt},
		{Kind: FactMessageStarted, At: testAt, Payload: map[string]any{"message_id": "m"}},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("state-changing Start fact err = %v", err)
	}
	// Both opening facts appear exactly once and in causal order.
	for _, tc := range []struct {
		name  string
		facts []FactDraft
	}{
		{"duplicate run.started", []FactDraft{
			{Kind: FactInputAccepted, At: testAt}, {Kind: FactRunStarted, At: testAt}, {Kind: FactRunStarted, At: testAt},
		}},
		{"duplicate input.accepted", []FactDraft{
			{Kind: FactInputAccepted, At: testAt}, {Kind: FactRunStarted, At: testAt}, {Kind: FactInputAccepted, At: testAt},
		}},
		{"run.started before input.accepted", []FactDraft{
			{Kind: FactRunStarted, At: testAt}, {Kind: FactInputAccepted, At: testAt},
		}},
		{"missing run.started", []FactDraft{{Kind: FactInputAccepted, At: testAt}}},
		{"missing input.accepted", []FactDraft{{Kind: FactRunStarted, At: testAt}}},
	} {
		if _, err := PrepareStart(tc.facts); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v; want ErrInvalid", tc.name, err)
		}
	}
	// Record/OpenCase/AppendCaseTx can never append either opener.
	for _, kind := range []FactKind{FactInputAccepted, FactRunStarted} {
		if _, err := PrepareFacts(KindRun, []FactDraft{{Kind: kind, At: testAt}}); !errors.Is(err, ErrInvalid) {
			t.Errorf("Record %s err = %v; want ErrInvalid", kind, err)
		}
	}
	if _, err := PrepareFacts(KindRun, []FactDraft{
		{Kind: FactInputAccepted, At: testAt}, {Kind: FactRunStarted, At: testAt},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Record opener pair err = %v; want ErrInvalid", err)
	}
}

func TestNestedForbiddenFactKeys(t *testing.T) {
	decision := policyDecisionPayloadForTest()
	ref, _ := decision["capability_ref"].(map[string]any)
	ref["password"] = "nested"
	if _, err := PrepareFacts(KindCase, []FactDraft{{Kind: FactPolicyDecision, At: testAt, Payload: decision}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nested password key err = %v; want ErrInvalid", err)
	}
	decision = policyDecisionPayloadForTest()
	ref, _ = decision["capability_ref"].(map[string]any)
	ref["nested"] = []any{map[string]any{"api_secret": "x"}}
	if _, err := PrepareFacts(KindCase, []FactDraft{{Kind: FactPolicyDecision, At: testAt, Payload: decision}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("deep nested secret key err = %v; want ErrInvalid", err)
	}
}

func policyDecisionPayloadForTest() map[string]any {
	return map[string]any{
		"decision_id": "d1",
		"capability_ref": map[string]any{
			"server_id": "s", "version": "1", "tool_name": "read", "digest": "dig",
		},
		"capability_digest": "dig", "tool": "read", "decision": "deny", "code": "policy_denied",
		"axis": "file", "target": "x", "scope": "sc", "escalation": false, "enforcement": "full",
		"tiers": "file=read-only network=none process=shared-host",
	}
}

func TestAuditProjectionShapes(t *testing.T) {
	validated := mustPrepare(t, KindRun, FactDraft{
		Kind: FactMessageCompleted, At: testAt,
		Payload: map[string]any{"message_id": "m", "digest": "abc123", "length": 11, "text": "secret body"},
	})
	meta, payload, err := validated[0].AuditProjection("")
	if err != nil {
		t.Fatalf("message.completed projection: %v", err)
	}
	if meta.Event != "message_completed" || meta.Status != "completed" {
		t.Fatalf("meta = %+v", meta)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"text", "message_id", "digest", "length"} {
		if _, ok := decoded[key]; ok {
			t.Fatalf("message.completed audit leaked %q: %s", key, payload)
		}
	}
	if decoded["content_length"] != float64(11) || decoded["content_sha256"] != "abc123" {
		t.Fatalf("message.completed audit payload = %s", payload)
	}
	delta := mustPrepare(t, KindRun, FactDraft{Kind: FactMessageDelta, At: testAt, Payload: map[string]any{"text": "x"}})
	if delta[0].IsAudited() {
		t.Fatal("message.delta must not be audited")
	}

	decision := mustPrepare(t, KindCase, FactDraft{
		Kind: FactPolicyDecision, At: testAt,
		Payload: map[string]any{
			"decision_id": "d1", "capability_ref": map[string]any{"server_id": "s", "version": "1", "tool_name": "read", "digest": "dig"},
			"capability_digest": "dig", "tool": "read", "decision": "deny", "code": "policy_denied",
			"axis": "file", "target": "x", "scope": "sc", "escalation": false, "enforcement": "full",
			"tiers": "file=read-only network=none process=shared-host",
		},
	})
	meta, payload, err = decision[0].AuditProjection("sig-uuid")
	if err != nil {
		t.Fatalf("policy.decision projection: %v", err)
	}
	if meta.Event != "execution_policy_decision" || meta.Status != "deny" || meta.Topic != "execution-policy" {
		t.Fatalf("policy meta = %+v", meta)
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["audit_event_id"] != "sig-uuid" || decoded["tool"] != "read" || decoded["status"] != "deny" {
		t.Fatalf("policy audit payload = %s", payload)
	}
	for _, forbidden := range []string{"capability_ref", "capability_digest", "decision_id"} {
		if _, ok := decoded[forbidden]; ok {
			t.Fatalf("policy audit leaked fact-plane key %q: %s", forbidden, payload)
		}
	}
	finalPayload, err := decision[0].FinalFactPayload("sig-uuid")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(finalPayload, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["audit_event_id"] != "sig-uuid" {
		t.Fatalf("fact payload lacks injected audit_event_id: %s", finalPayload)
	}
	if _, ok := decision[0].Payload["audit_event_id"]; ok {
		t.Fatal("injection mutated the validated caller payload")
	}

	tier := mustPrepare(t, KindCase, FactDraft{
		Kind: FactPolicyTierDeclared, At: testAt,
		Payload: map[string]any{"scope": "vera-agent-host", "tiers": "file=read-only network=none process=shared-host"},
	})
	meta, payload, err = tier[0].AuditProjection("tier-uuid")
	if err != nil {
		t.Fatal(err)
	}
	if meta.Event != "execution_policy_tier_declared" || meta.Status != "declared" {
		t.Fatalf("tier meta = %+v", meta)
	}
	if string(payload) != `{"audit_event_id":"tier-uuid","event":"execution_policy_tier_declared","scope":"vera-agent-host","status":"declared","tiers":"file=read-only network=none process=shared-host"}` {
		t.Fatalf("tier payload = %s", payload)
	}
}

func TestCanonicalDigestsAreStable(t *testing.T) {
	f1 := mustPrepare(t, KindRun, FactDraft{Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1}})
	f2 := mustPrepare(t, KindRun, FactDraft{Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 1}})
	f3 := mustPrepare(t, KindRun, FactDraft{Kind: FactModelDispatched, At: testAt, Payload: map[string]any{"attempt": 2}})
	if DigestRecord(f1) != DigestRecord(f2) {
		t.Fatal("equal requests produced different digests")
	}
	if DigestRecord(f1) == DigestRecord(f3) {
		t.Fatal("different payload produced the same digest")
	}
	out := Outcome{Terminal: TerminalCompleted, Reason: "done", Summary: "s", OpKey: "op", Evidence: []EvidenceRef{{Kind: contracts.EvidencePrecheck, Ref: "r"}}}
	if DigestFinish(out) != DigestFinish(out) {
		t.Fatal("Finish digest is not stable")
	}
	other := out
	other.Summary = "other"
	if DigestFinish(out) == DigestFinish(other) {
		t.Fatal("Finish digest ignored summary")
	}
	a := map[string]any{"b": 2, "a": 1}
	b := map[string]any{"a": 1, "b": 2}
	ca, err := canonicalJSON(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := canonicalJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca) != string(cb) || string(ca) != `{"a":1,"b":2}` {
		t.Fatalf("canonical JSON = %s vs %s", ca, cb)
	}
	if reflect.DeepEqual(DigestStop("a"), DigestStop("b")) {
		t.Fatal("stop digest ignored operation id")
	}
}

func runResumedBasePayload() map[string]any {
	digest := "sha256:" + strings.Repeat("a", 64)
	return map[string]any{
		"from_run_id":       "11111111-1111-4111-8111-111111111111",
		"from_stream_id":    "22222222-2222-4222-8222-222222222222",
		"from_terminal_seq": 4,
		"from_rounds":       1,
		"checkpoint_digest": digest,
		"binding_digest":    digest,
		"root_run_id":       "11111111-1111-4111-8111-111111111111",
	}
}

// TestRunResumedLineageKeys pins the closed optional lineage keys: legacy
// payloads without either key stay valid; resume_reason accepts only the
// interrupt or transport-retry values; lineage_attempt is a bounded integer.
func TestRunResumedLineageKeys(t *testing.T) {
	legacy := runResumedBasePayload()
	if err := ValidateStoredFact(FactRunResumed, testAt, legacy, nil); err != nil {
		t.Fatalf("legacy run.resumed without optional keys: %v", err)
	}
	for _, reason := range []string{"interrupted", "provider_transport_error"} {
		payload := runResumedBasePayload()
		payload["resume_reason"] = reason
		payload["lineage_attempt"] = 2
		if err := ValidateStoredFact(FactRunResumed, testAt, payload, nil); err != nil {
			t.Fatalf("run.resumed resume_reason=%q: %v", reason, err)
		}
	}
	for _, bad := range []any{float64(1), json.Number("2"), "provider_error", "", nil} {
		payload := runResumedBasePayload()
		payload["resume_reason"] = bad
		if err := ValidateStoredFact(FactRunResumed, testAt, payload, nil); err == nil {
			t.Fatalf("run.resumed resume_reason=%#v accepted; want rejection", bad)
		}
	}
	for _, bad := range []any{0, -1, 17, 1.5, "2", nil} {
		payload := runResumedBasePayload()
		payload["lineage_attempt"] = bad
		if err := ValidateStoredFact(FactRunResumed, testAt, payload, nil); err == nil {
			t.Fatalf("run.resumed lineage_attempt=%#v accepted; want rejection", bad)
		}
	}
	payload := runResumedBasePayload()
	payload["unknown_key"] = "x"
	if err := ValidateStoredFact(FactRunResumed, testAt, payload, nil); err == nil {
		t.Fatal("run.resumed unknown key accepted; want rejection")
	}
	spec, ok := Spec(FactRunResumed)
	if !ok || !contains(spec.FactKeys, "resume_reason") || !contains(spec.FactKeys, "lineage_attempt") {
		t.Fatalf("FactRunResumed.FactKeys missing new keys: %+v", spec.FactKeys)
	}
	if spec.Audit != nil {
		t.Fatal("run.resumed must stay fact-plane only with no audit projection")
	}
}
