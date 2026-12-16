// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

var capTestNow = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

func capTestRef() contracts.CapabilityToolRef {
	return contracts.CapabilityToolRef{ServerID: "builtin", Version: "builtin.v1", ToolName: "read_file", Digest: "sha256:test-digest"}
}

func capTestCaller() contracts.TrustedCaller {
	return contracts.TrustedCaller{Subject: "service:test-agent", Roles: []string{"agent-runtime"}}
}

func capAllowDecision(ref contracts.CapabilityToolRef, subKey, grant string) contracts.AuthorizationDecision {
	return contracts.AuthorizationDecision{
		Allowed: true, Reason: contracts.AuthorizationReasonAllowed,
		GrantID: contracts.GrantID(grant), ReleaseID: "release-1", ReviewID: "review-1",
		ObservedAt: capTestNow, Ref: ref, SubKey: subKey,
	}
}

func capDenyDecision(ref contracts.CapabilityToolRef, subKey string, reason contracts.AuthorizationReason) contracts.AuthorizationDecision {
	return contracts.AuthorizationDecision{
		Allowed: false, Reason: reason, ObservedAt: capTestNow, Ref: ref, SubKey: subKey,
	}
}

type capAuthCall struct {
	caller contracts.TrustedCaller
	ref    contracts.CapabilityToolRef
	subKey string
}

type capAuthResponse struct {
	decision contracts.AuthorizationDecision
	err      error
}

type fakeCapAuth struct {
	mu        sync.Mutex
	responses []capAuthResponse
	calls     []capAuthCall
}

func (f *fakeCapAuth) Authorize(_ context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	f.mu.Lock()
	index := len(f.calls)
	f.calls = append(f.calls, capAuthCall{caller: caller, ref: ref, subKey: subKey})
	f.mu.Unlock()
	if len(f.responses) == 0 {
		return contracts.AuthorizationDecision{}, errors.New("fake: no scripted response")
	}
	if index >= len(f.responses) {
		index = len(f.responses) - 1
	}
	return f.responses[index].decision, f.responses[index].err
}

func (f *fakeCapAuth) Calls() []capAuthCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capAuthCall(nil), f.calls...)
}

type countingExecutor struct {
	mu       sync.Mutex
	calls    int
	validate bool
}

func (e *countingExecutor) Lookup(tool string) (int, bool) {
	return 1, tool == "read_file"
}

func (e *countingExecutor) Validate(tool string, arguments json.RawMessage) bool {
	if tool != "read_file" {
		return false
	}
	return e.validate
}

func (e *countingExecutor) Execute(tool string, arguments json.RawMessage) ToolExecution {
	e.mu.Lock()
	e.calls++
	e.mu.Unlock()
	return ToolExecution{Tool: tool, ToolVersion: 1, OK: true, Output: json.RawMessage(`{"content":"alpha"}`)}
}

func (e *countingExecutor) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

type resolvingExecutor struct {
	*countingExecutor
	ref       contracts.CapabilityToolRef
	subKey    string
	resolveOK bool
}

func (e *resolvingExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if tool != "read_file" || !e.resolveOK {
		return contracts.CapabilityToolRef{}, "", false
	}
	return e.ref, e.subKey, true
}

func newResolvingExecutor() *resolvingExecutor {
	ref := capTestRef()
	return &resolvingExecutor{
		countingExecutor: &countingExecutor{validate: true},
		ref:              ref, subKey: "tool:read_file", resolveOK: true,
	}
}

type countingPolicy struct {
	mu     sync.Mutex
	calls  int
	refuse *ToolRefusal
}

func (p *countingPolicy) Decide(_ context.Context, proposal ToolProposal) *ToolRefusal {
	p.mu.Lock()
	p.calls++
	refusal := p.refuse
	p.mu.Unlock()
	return refusal
}

func (p *countingPolicy) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func capTestPermit() *ToolPermit {
	return &ToolPermit{Scope: testScope, Version: 1, RootRef: "workspace-1", Tools: []string{"list_files", "read_file", "search_text"}}
}

func newCapabilityHarness(t *testing.T, model Model, executor ToolExecutor, gate CapabilityGate, policies ...ToolPolicy) *harness {
	t.Helper()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	store := NewMemoryStore()
	cfg := Config{
		Store:            store,
		Model:            model,
		Counters:         Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ToolExecutor:     executor,
		ToolPermit:       capTestPermit(),
		Capability:       gate.Authorizer,
		CapabilityCaller: gate.Caller,
	}
	if len(policies) > 0 {
		cfg.ToolPolicy = policies[0]
	}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return &harness{svc: svc, store: store, modelCalls: modelCalls, toolCalls: toolCalls}
}

func TestNewServiceRequiresCapabilityGate(t *testing.T) {
	executor := &countingExecutor{validate: true}
	base := Config{Store: NewMemoryStore(), Model: NewFakeModel(), ToolExecutor: executor, ToolPermit: capTestPermit()}
	if _, err := NewService(base); !errors.Is(err, ErrCapabilityRequired) {
		t.Fatalf("NewService(tools without gate) = %v; want ErrCapabilityRequired", err)
	}
	withAuth := base
	withAuth.Capability = &fakeCapAuth{}
	if _, err := NewService(withAuth); !errors.Is(err, ErrCapabilityRequired) {
		t.Fatalf("NewService(tools without caller) = %v; want ErrCapabilityRequired", err)
	}
	withSubject := withAuth
	withSubject.CapabilityCaller = contracts.TrustedCaller{Subject: "service:test-agent"}
	if _, err := NewService(withSubject); !errors.Is(err, ErrCapabilityRequired) {
		t.Fatalf("NewService(tools without caller roles) = %v; want ErrCapabilityRequired", err)
	}
	withBadRole := withAuth
	withBadRole.CapabilityCaller = contracts.TrustedCaller{Subject: "service:test-agent", Roles: []string{" "}}
	if _, err := NewService(withBadRole); !errors.Is(err, ErrCapabilityRequired) {
		t.Fatalf("NewService(tools with blank caller role) = %v; want ErrCapabilityRequired", err)
	}
	valid := withAuth
	valid.CapabilityCaller = capTestCaller()
	svc, err := NewService(valid)
	if err != nil {
		t.Fatalf("NewService(valid gate) = %v", err)
	}
	svc.Close()
}

func TestCapabilityPrecheckOrderAndRefusals(t *testing.T) {
	ref := capTestRef()
	call := readFileCall("call-1", "a.txt")
	policyRefusal := &ToolRefusal{Code: "FORBIDDEN_TOOL", Axis: "policy", Action: "read_file", Scope: string(testScope),
		Message: "policy says no", Hint: "do_not_retry", AuditEventID: "audit-1"}
	cases := []struct {
		name          string
		executor      func() (ToolExecutor, *countingExecutor)
		gate          func() CapabilityGate
		permit        *ToolPermit
		validate      bool
		policy        *countingPolicy
		wantAdmitted  bool
		wantDisp      ToolDisposition
		wantReason    string
		wantAuthCalls int
		wantPolicy    int
		wantExec      int
		wantEvidence  func(t *testing.T, ev *CapabilityEvidence)
		wantCapRef    bool
	}{
		{
			name: "missing resolver fails closed before policy",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := &countingExecutor{validate: true}
				return e, e
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "g1")}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), wantDisp: ToolUnavailable, wantReason: ToolReasonCapabilityUnavailable,
			wantPolicy: 0, wantExec: 0, wantCapRef: false,
		},
		{
			name: "resolver not ok is unavailable",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				e.resolveOK = false
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "g1")}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), wantDisp: ToolUnavailable, wantReason: ToolReasonCapabilityUnavailable,
			wantPolicy: 0, wantExec: 0, wantAuthCalls: 0, wantCapRef: false,
		},
		{
			name: "malformed resolver ref is unavailable",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				e.ref.Digest = ""
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "g1")}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), wantDisp: ToolUnavailable, wantReason: ToolReasonCapabilityUnavailable,
			wantPolicy: 0, wantExec: 0, wantAuthCalls: 0, wantCapRef: false,
		},
		{
			name: "authorizer error is unavailable and never allows",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "g1"), err: errors.New("db down")}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), wantDisp: ToolUnavailable, wantReason: ToolReasonCapabilityUnavailable,
			wantPolicy: 0, wantExec: 0, wantAuthCalls: 1, wantCapRef: true,
			wantEvidence: func(t *testing.T, ev *CapabilityEvidence) {
				if ev == nil || ev.Allowed || ev.Reason != ToolReasonCapabilityUnavailable || ev.GrantID != "" || ev.ReleaseID != "" || ev.ReviewID != "" {
					t.Fatalf("error evidence = %+v; want closed unavailable evidence without decision fields", ev)
				}
			},
		},
		{
			name: "malformed allow missing review id is unavailable",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				decision := capAllowDecision(ref, "tool:read_file", "g1")
				decision.ReviewID = ""
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: decision}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), wantDisp: ToolUnavailable, wantReason: ToolReasonCapabilityUnavailable,
			wantPolicy: 0, wantExec: 0, wantAuthCalls: 1, wantCapRef: true,
			wantEvidence: func(t *testing.T, ev *CapabilityEvidence) {
				if ev == nil || ev.Allowed || ev.Reason != ToolReasonCapabilityUnavailable || ev.GrantID != "" {
					t.Fatalf("malformed allow evidence = %+v", ev)
				}
			},
		},
		{
			name: "well-formed denial is capability_denied without policy",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capDenyDecision(ref, "tool:read_file", contracts.AuthorizationReasonGrantMissing)}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), wantDisp: ToolDenied, wantReason: ToolReasonCapabilityDenied,
			wantPolicy: 0, wantExec: 0, wantAuthCalls: 1, wantCapRef: true,
			wantEvidence: func(t *testing.T, ev *CapabilityEvidence) {
				if ev == nil || ev.Allowed || ev.Reason != "capability_grant_missing" || ev.GrantID != "" || ev.ReleaseID != "" || ev.ReviewID != "" {
					t.Fatalf("deny evidence = %+v; want closed reason and no fabricated matched IDs", ev)
				}
				if ev.ObservedAt.IsZero() {
					t.Fatal("deny evidence lost observed_at")
				}
			},
		},
		{
			name: "allow runs policy and admits",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "grant-allow")}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), policy: &countingPolicy{}, wantAdmitted: true,
			wantPolicy: 1, wantExec: 0, wantAuthCalls: 1, wantCapRef: true,
			wantEvidence: func(t *testing.T, ev *CapabilityEvidence) {
				if ev == nil || !ev.Allowed || ev.Reason != "allowed" || ev.GrantID != "grant-allow" || ev.ReleaseID != "release-1" || ev.ReviewID != "review-1" {
					t.Fatalf("allow evidence = %+v", ev)
				}
			},
		},
		{
			name: "policy refusal after allow keeps policy refusal and capability evidence",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "grant-allow")}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), policy: &countingPolicy{refuse: policyRefusal},
			wantDisp: ToolDenied, wantReason: "FORBIDDEN_TOOL", wantPolicy: 1, wantExec: 0, wantAuthCalls: 1, wantCapRef: true,
			wantEvidence: func(t *testing.T, ev *CapabilityEvidence) {
				if ev == nil || !ev.Allowed || ev.GrantID != "grant-allow" {
					t.Fatalf("policy refusal lost capability allow evidence: %+v", ev)
				}
			},
		},
		{
			name: "permit upper bound refuses before authorizer",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "g1")}}}, Caller: capTestCaller()}
			},
			permit:   &ToolPermit{Scope: testScope, Version: 1, RootRef: "workspace-1", Tools: []string{"list_files"}},
			wantDisp: ToolDenied, wantReason: ToolReasonToolNotPermitted, wantPolicy: 0, wantExec: 0, wantAuthCalls: 0, wantCapRef: false,
		},
		{
			name: "invalid arguments refuse before authorizer",
			executor: func() (ToolExecutor, *countingExecutor) {
				e := newResolvingExecutor()
				e.validate = false
				return e, e.countingExecutor
			},
			gate: func() CapabilityGate {
				return CapabilityGate{Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "g1")}}}, Caller: capTestCaller()}
			},
			permit: capTestPermit(), wantDisp: ToolDenied, wantReason: ToolReasonInvalidArguments, wantPolicy: 0, wantExec: 0, wantAuthCalls: 0, wantCapRef: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			executor, counting := tc.executor()
			gate := tc.gate()
			var policy ToolPolicy
			pc := tc.policy
			if pc != nil {
				policy = pc
			}
			proposal, precheck := PrecheckToolCall(context.Background(), call, executor, tc.permit, testScope, 0, 1, policy, gate)
			if precheck.Admitted != tc.wantAdmitted {
				t.Fatalf("Admitted = %t; want %t (precheck %+v)", precheck.Admitted, tc.wantAdmitted, precheck)
			}
			if !tc.wantAdmitted {
				if precheck.Disposition != tc.wantDisp || precheck.Reason != tc.wantReason {
					t.Fatalf("precheck = %s/%s; want %s/%s (evidence %+v)", precheck.Disposition, precheck.Reason, tc.wantDisp, tc.wantReason, precheck.Capability)
				}
			}
			if tc.wantCapRef != (proposal.Capability != (contracts.CapabilityToolRef{})) {
				t.Fatalf("proposal has capability ref = %t; want %t (%+v)", proposal.Capability != (contracts.CapabilityToolRef{}), tc.wantCapRef, proposal.Capability)
			}
			if tc.wantCapRef {
				if proposal.Capability != ref || proposal.CapabilitySubKey != "tool:read_file" {
					t.Fatalf("proposal capability = %+v/%q; want exact ref and sub_key", proposal.Capability, proposal.CapabilitySubKey)
				}
			}
			// The authority is only consulted through the gate; verify call count.
			if auth, ok := gate.Authorizer.(*fakeCapAuth); ok {
				calls := auth.Calls()
				if len(calls) != tc.wantAuthCalls {
					t.Fatalf("authorizer calls = %d; want %d", len(calls), tc.wantAuthCalls)
				}
				for _, ac := range calls {
					if ac.caller.Scope != string(testScope) || ac.caller.Subject != "service:test-agent" {
						t.Fatalf("authorizer caller = %+v; want trusted subject with turn scope", ac.caller)
					}
					if ac.ref != ref || ac.subKey != "tool:read_file" {
						t.Fatalf("authorizer request = %+v/%q; want exact ref/sub_key", ac.ref, ac.subKey)
					}
				}
			}
			wantPolicyCalls := tc.wantPolicy
			if pc != nil {
				if got := pc.Calls(); got != wantPolicyCalls {
					t.Fatalf("policy calls = %d; want %d", got, wantPolicyCalls)
				}
			}
			if got := counting.Calls(); got != tc.wantExec {
				t.Fatalf("executor calls = %d; want %d", got, tc.wantExec)
			}
			if tc.wantEvidence != nil {
				tc.wantEvidence(t, precheck.Capability)
			}
			if tc.wantReason == ToolReasonCapabilityDenied || tc.wantReason == ToolReasonCapabilityUnavailable {
				if precheck.Refusal != nil {
					t.Fatal("capability refusal must never be a policy refusal")
				}
			}
		})
	}
}

func TestCapabilityFingerprintBinding(t *testing.T) {
	ref := capTestRef()
	executor := newResolvingExecutor()
	gate := CapabilityGate{
		Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "grant-allow")}}},
		Caller:     capTestCaller(),
	}
	call := readFileCall("call-1", "a.txt")
	permit := capTestPermit()
	withGate, precheck := PrecheckToolCall(context.Background(), call, executor, permit, testScope, 0, 1, nil, gate)
	if !precheck.Admitted {
		t.Fatalf("precheck with gate = %+v", precheck)
	}
	legacyProposal, legacyPrecheck := legacyPrecheckToolCall(context.Background(), call, executor, permit, testScope, 0, 1, nil)
	if !legacyPrecheck.Admitted {
		t.Fatalf("legacy precheck = %+v", legacyPrecheck)
	}
	// The legacy fingerprint must be byte-for-byte the historical algorithm.
	legacy := legacyFingerprintString("read_file", 1, []byte(`{"path":"a.txt"}`), 1, "workspace-1", 0, nil)
	if legacyProposal.Fingerprint != legacy {
		t.Fatalf("legacy fingerprint = %s; want historical %s", legacyProposal.Fingerprint, legacy)
	}
	if withGate.Fingerprint == legacy {
		t.Fatal("a proposal that entered capability evaluation used the legacy fingerprint")
	}
	// The capability fingerprint binds the exact canonical capability block.
	wantCap := legacyFingerprintString("read_file", 1, []byte(`{"path":"a.txt"}`), 1, "workspace-1", 0,
		&capabilityFingerprint{ServerID: ref.ServerID, Version: ref.Version, ToolName: ref.ToolName, Digest: ref.Digest, SubKey: "tool:read_file"})
	if withGate.Fingerprint != wantCap {
		t.Fatalf("capability fingerprint = %s; want %s", withGate.Fingerprint, wantCap)
	}
	// Same proposal again is reproducible.
	againExecutor := newResolvingExecutor()
	againGate := CapabilityGate{
		Authorizer: &fakeCapAuth{responses: []capAuthResponse{{decision: capAllowDecision(ref, "tool:read_file", "grant-allow")}}},
		Caller:     capTestCaller(),
	}
	again, againPre := PrecheckToolCall(context.Background(), call, againExecutor, permit, testScope, 0, 1, nil, againGate)
	if !againPre.Admitted || again.Fingerprint != withGate.Fingerprint {
		t.Fatalf("capability fingerprint is not reproducible: %s vs %s", again.Fingerprint, withGate.Fingerprint)
	}
	// Changing the digest or sub_key changes the fingerprint.
	for name, mutate := range map[string]func(*ToolProposal){
		"digest":  func(p *ToolProposal) { p.Capability.Digest = "sha256:other" },
		"sub_key": func(p *ToolProposal) { p.CapabilitySubKey = "tool:other" },
		"version": func(p *ToolProposal) { p.Capability.Version = "builtin.v2" },
		"server":  func(p *ToolProposal) { p.Capability.ServerID = "other" },
	} {
		mutated := withGate
		mutate(&mutated)
		if got := toolFingerprint(mutated, permit); got == withGate.Fingerprint {
			t.Fatalf("mutating %s did not change the capability fingerprint", name)
		}
	}
	// A proposal refused before capability evaluation keeps the legacy bytes.
	badScopePermit := capTestPermit()
	badScopePermit.Scope = "other:scope"
	earlyWithGate, earlyGatePre := PrecheckToolCall(context.Background(), call, executor, badScopePermit, testScope, 0, 2, nil, gate)
	earlyLegacy, earlyLegacyPre := legacyPrecheckToolCall(context.Background(), call, executor, badScopePermit, testScope, 0, 2, nil)
	if earlyGatePre.Admitted || earlyLegacyPre.Admitted {
		t.Fatal("mismatched scope permit was admitted")
	}
	if earlyWithGate.Capability != (contracts.CapabilityToolRef{}) {
		t.Fatal("early refusal resolved a capability ref")
	}
	if earlyWithGate.Fingerprint != earlyLegacy.Fingerprint {
		t.Fatalf("early refusal fingerprint = %s; want legacy %s", earlyWithGate.Fingerprint, earlyLegacy.Fingerprint)
	}
}

// legacyFingerprintString reproduces the historical toolFingerprint payload
// literally (field order and JSON shape), independent of the production code.
func legacyFingerprintString(tool string, version int, arguments []byte, permitVersion int, rootRef string, inputEpoch int64, capability *capabilityFingerprint) string {
	type legacy struct {
		Tool        string                 `json:"tool"`
		ToolVersion int                    `json:"tool_version"`
		Arguments   json.RawMessage        `json:"arguments"`
		Permit      int                    `json:"permit_version"`
		Root        string                 `json:"root_ref"`
		InputEpoch  int64                  `json:"input_epoch"`
		Capability  *capabilityFingerprint `json:"capability,omitempty"`
	}
	encoded, err := json.Marshal(legacy{
		Tool: tool, ToolVersion: version, Arguments: json.RawMessage(arguments),
		Permit: permitVersion, Root: rootRef, InputEpoch: inputEpoch, Capability: capability,
	})
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestCapabilityServiceSettleReauthorizes(t *testing.T) {
	ref := capTestRef()
	t.Run("allow executes once and records the action-admission decision", func(t *testing.T) {
		executor := newResolvingExecutor()
		auth := &fakeCapAuth{responses: []capAuthResponse{
			{decision: capAllowDecision(ref, "tool:read_file", "grant-precheck")},
			{decision: capAllowDecision(ref, "tool:read_file", "grant-settle")},
		}}
		gate := CapabilityGate{Authorizer: auth, Caller: capTestCaller()}
		model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
		h := newCapabilityHarness(t, model, executor, gate)
		turn := h.start(t, testSession, "request-1", "input-1")
		view := h.waitTerminal(t, turn.RunID)
		if view.Turn.State != StateCompleted {
			t.Fatalf("turn state = %s; want completed", view.Turn.State)
		}
		if got := executor.Calls(); got != 1 {
			t.Fatalf("executor calls = %d; want 1", got)
		}
		if got := h.toolCalls.Load(); got != 1 {
			t.Fatalf("tool counter = %d; want 1", got)
		}
		calls := auth.Calls()
		if len(calls) != 2 {
			t.Fatalf("authorize calls = %d; want precheck + action admission", len(calls))
		}
		if calls[0].ref != ref || calls[0].subKey != "tool:read_file" || calls[1].ref != ref || calls[1].subKey != "tool:read_file" {
			t.Fatalf("authorize calls = %+v", calls)
		}
		records := h.toolCallRecords(t, turn.RunID)
		record := toolRecordByCallID(t, records, "call-1")
		if record.ToolDisposition != ToolExecuted {
			t.Fatalf("record disposition = %s; want executed", record.ToolDisposition)
		}
		if record.Capability == nil || !record.Capability.Allowed || record.Capability.GrantID != "grant-settle" ||
			record.Capability.ReleaseID != "release-1" || record.Capability.ReviewID != "review-1" ||
			record.Capability.Reason != "allowed" || record.Capability.ObservedAt != capTestNow {
			t.Fatalf("record capability = %+v; want the fresh action-admission decision", record.Capability)
		}
		if record.Capability.Ref != ref || record.Capability.SubKey != "tool:read_file" {
			t.Fatalf("record capability identity = %+v/%q", record.Capability.Ref, record.Capability.SubKey)
		}
		// The model-visible result must not leak grant/release/review ids.
		batch := model.request(1).ToolBatches[0]
		resultJSON, _ := json.Marshal(batch.Results[0])
		for _, secret := range []string{"grant-settle", "grant-precheck", "release-1", "review-1"} {
			if strings.Contains(string(resultJSON), secret) {
				t.Fatalf("model-visible result leaked %q: %s", secret, resultJSON)
			}
		}
	})

	t.Run("revoke committed before action admission denies without execution or counter", func(t *testing.T) {
		executor := newResolvingExecutor()
		auth := &fakeCapAuth{responses: []capAuthResponse{
			{decision: capAllowDecision(ref, "tool:read_file", "grant-precheck")},
			{decision: capDenyDecision(ref, "tool:read_file", contracts.AuthorizationReasonGrantRevoked)},
		}}
		gate := CapabilityGate{Authorizer: auth, Caller: capTestCaller()}
		model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
		h := newCapabilityHarness(t, model, executor, gate)
		turn := h.start(t, testSession, "request-2", "input-2")
		view := h.waitTerminal(t, turn.RunID)
		if view.Turn.State != StateCompleted {
			t.Fatalf("turn state = %s; want completed", view.Turn.State)
		}
		if got := executor.Calls(); got != 0 {
			t.Fatalf("executor calls = %d; want 0 after settle refusal", got)
		}
		if got := h.toolCalls.Load(); got != 0 {
			t.Fatalf("tool counter = %d; want 0 after settle refusal", got)
		}
		if got := len(auth.Calls()); got != 2 {
			t.Fatalf("authorize calls = %d; want precheck + settle", got)
		}
		records := h.toolCallRecords(t, turn.RunID)
		record := toolRecordByCallID(t, records, "call-1")
		if record.ToolDisposition != ToolDenied || record.Reason != ToolReasonCapabilityDenied {
			t.Fatalf("record = %s/%s; want denied/capability_denied", record.ToolDisposition, record.Reason)
		}
		if record.Result.Output != nil || record.Result.Error == nil || record.Result.Error.Code != ToolReasonCapabilityDenied {
			t.Fatalf("synthetic result = %+v; want capability_denied error and no output", record.Result)
		}
		for _, field := range []string{record.Result.Error.Axis, record.Result.Error.Target, record.Result.Error.Scope,
			record.Result.Error.Hint, record.Result.Error.Enforcement, record.Result.Error.AuditEventID} {
			if field != "" {
				t.Fatalf("capability refusal leaked a policy field: %+v", record.Result.Error)
			}
		}
		if strings.Contains(record.Result.Error.Message, "grant-precheck") || strings.Contains(record.Result.Error.Message, "release-1") {
			t.Fatalf("capability refusal message leaked authority internals: %q", record.Result.Error.Message)
		}
		if record.Capability == nil || record.Capability.Allowed || record.Capability.Reason != "capability_grant_revoked" ||
			record.Capability.GrantID != "" || record.Capability.ReleaseID != "" || record.Capability.ReviewID != "" {
			t.Fatalf("deny capability evidence = %+v; want closed reason and no fabricated IDs", record.Capability)
		}
		// The model sees only the generic capability reason, never authority IDs.
		batch := model.request(1).ToolBatches[0]
		if len(batch.Results) != 1 || batch.Results[0].Reason != ToolReasonCapabilityDenied {
			t.Fatalf("model results = %+v; want capability_denied", batch.Results)
		}
		resultJSON, _ := json.Marshal(batch.Results[0])
		for _, secret := range []string{"grant-precheck", "release-1", "review-1"} {
			if strings.Contains(string(resultJSON), secret) {
				t.Fatalf("model-visible refusal leaked %q: %s", secret, resultJSON)
			}
		}
	})

	t.Run("authority error at action admission is unavailable and does not execute", func(t *testing.T) {
		executor := newResolvingExecutor()
		auth := &fakeCapAuth{responses: []capAuthResponse{
			{decision: capAllowDecision(ref, "tool:read_file", "grant-precheck")},
			{decision: capAllowDecision(ref, "tool:read_file", "ignored-grant"), err: errors.New("connection reset")},
		}}
		gate := CapabilityGate{Authorizer: auth, Caller: capTestCaller()}
		model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
		h := newCapabilityHarness(t, model, executor, gate)
		turn := h.start(t, testSession, "request-3", "input-3")
		view := h.waitTerminal(t, turn.RunID)
		if view.Turn.State != StateCompleted {
			t.Fatalf("turn state = %s; want completed", view.Turn.State)
		}
		if got := executor.Calls(); got != 0 {
			t.Fatalf("executor calls = %d; want 0", got)
		}
		if got := h.toolCalls.Load(); got != 0 {
			t.Fatalf("tool counter = %d; want 0", got)
		}
		records := h.toolCallRecords(t, turn.RunID)
		record := toolRecordByCallID(t, records, "call-1")
		if record.ToolDisposition != ToolUnavailable || record.Reason != ToolReasonCapabilityUnavailable {
			t.Fatalf("record = %s/%s; want unavailable/capability_unavailable", record.ToolDisposition, record.Reason)
		}
		if record.Capability == nil || record.Capability.Allowed || record.Capability.Reason != ToolReasonCapabilityUnavailable ||
			record.Capability.GrantID != "" || record.Capability.ReleaseID != "" || record.Capability.ReviewID != "" {
			t.Fatalf("unavailable evidence = %+v; want no ignored allow fields", record.Capability)
		}
		if record.Result.Error == nil || record.Result.Error.Code != ToolReasonCapabilityUnavailable || record.Result.Output != nil {
			t.Fatalf("synthetic result = %+v; want capability_unavailable error", record.Result)
		}
	})
}

func TestCapabilityPrecheckDenyEndToEndAndRecordJSON(t *testing.T) {
	ref := capTestRef()
	executor := newResolvingExecutor()
	auth := &fakeCapAuth{responses: []capAuthResponse{{decision: capDenyDecision(ref, "tool:read_file", contracts.AuthorizationReasonReviewRejected)}}}
	gate := CapabilityGate{Authorizer: auth, Caller: capTestCaller()}
	policy := &countingPolicy{}
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
	h := newCapabilityHarness(t, model, executor, gate, policy)
	turn := h.start(t, testSession, "request-deny", "input-deny")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("turn state = %s; want completed", view.Turn.State)
	}
	if executor.Calls() != 0 || h.toolCalls.Load() != 0 || policy.Calls() != 0 {
		t.Fatalf("denied call side effects: exec=%d tools=%d policy=%d; want all 0", executor.Calls(), h.toolCalls.Load(), policy.Calls())
	}
	if got := len(auth.Calls()); got != 1 {
		t.Fatalf("authorize calls = %d; want 1 (no settle authorization for a precheck denial)", got)
	}
	record := toolRecordByCallID(t, h.toolCallRecords(t, turn.RunID), "call-1")
	if record.ToolDisposition != ToolDenied || record.Reason != ToolReasonCapabilityDenied {
		t.Fatalf("record = %s/%s", record.ToolDisposition, record.Reason)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal record: %v", err)
	}
	capBlock, ok := decoded["capability"].(map[string]any)
	if !ok {
		t.Fatalf("record JSON has no capability block: %s", raw)
	}
	if capBlock["reason"] != "capability_review_rejected" || capBlock["allowed"] != false {
		t.Fatalf("capability block = %v", capBlock)
	}
	for _, absent := range []string{"grant_id", "release_id", "review_id"} {
		if _, present := capBlock[absent]; present {
			t.Fatalf("deny evidence fabricated matched %s: %v", absent, capBlock)
		}
	}
	capRef, ok := capBlock["ref"].(map[string]any)
	if !ok || capRef["digest"] != ref.Digest || capRef["tool_name"] != "read_file" || capBlock["sub_key"] != "tool:read_file" {
		t.Fatalf("capability block identity = %v", capBlock)
	}
	// Old records without capability serialize without the optional block and
	// keep the historical keys unchanged.
	legacyRaw, err := json.Marshal(toolCallRecord{ToolCallID: "c", Tool: "read_file", ToolDisposition: ToolDenied, Reason: ToolReasonToolNotPermitted})
	if err != nil {
		t.Fatalf("marshal legacy record: %v", err)
	}
	if strings.Contains(string(legacyRaw), `"capability"`) {
		t.Fatalf("legacy record JSON gained a capability block: %s", legacyRaw)
	}
}

func TestSettleCapabilityRefusalShape(t *testing.T) {
	proposal := ToolProposal{ToolCallID: "call-1", Tool: "read_file", ToolVersion: 1, Capability: capTestRef(), CapabilitySubKey: "tool:read_file"}
	for _, tc := range []struct {
		in       ToolDisposition
		reason   string
		wantDisp ToolDisposition
		wantCode string
	}{
		{ToolDenied, ToolReasonCapabilityDenied, ToolDenied, ToolReasonCapabilityDenied},
		{ToolUnavailable, ToolReasonCapabilityUnavailable, ToolUnavailable, ToolReasonCapabilityUnavailable},
		{ToolDenied, ToolReasonCapabilityUnavailable, ToolUnavailable, ToolReasonCapabilityUnavailable},
	} {
		result := SettleCapabilityRefusal(proposal, tc.in, tc.reason)
		if result.ToolDisposition != tc.wantDisp || result.Reason != tc.wantCode || result.Error == nil || result.Error.Code != tc.wantCode {
			t.Fatalf("SettleCapabilityRefusal(%s,%s) = %+v", tc.in, tc.reason, result)
		}
		if result.Output != nil || result.Error.Axis != "" || result.Error.Target != "" || result.Error.Scope != "" ||
			result.Error.Hint != "" || result.Error.Escalation || result.Error.AuditEventID != "" || result.Error.Enforcement != "" {
			t.Fatalf("SettleCapabilityRefusal carried policy/success fields: %+v", result)
		}
	}
}

// Compile-time assertions that the shared read-only executor can be built with
// a static resolver and implements the resolver seam.
func TestToolsExecutorResolverWiring(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha"), 0o600); err != nil {
		t.Fatalf("write test file: %v", err)
	}
	rootHandle, err := tools.NewRoot(root)
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	table, err := tools.New(rootHandle)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	executor := NewToolsExecutor(table)
	if resolver, ok := executor.(ToolCapabilityResolver); !ok {
		t.Fatal("read-only executor does not expose the optional resolver shape")
	} else if _, _, ok := resolver.ResolveCapability("read_file"); ok {
		t.Fatal("NewToolsExecutor without a resolver resolved a capability identity")
	}
	resolver := &fakeCatalogResolver{}
	resolving := NewToolsExecutorWithResolver(table, resolver)
	catalog, ok := resolving.(ToolCapabilityResolver)
	if !ok {
		t.Fatal("NewToolsExecutorWithResolver does not implement ToolCapabilityResolver")
	}
	ref, subKey, ok := catalog.ResolveCapability("read_file")
	if !ok || ref.ToolName != "read_file" || subKey != "tool:read_file" {
		t.Fatalf("resolved = %+v,%q,%t", ref, subKey, ok)
	}
	if _, _, ok := catalog.ResolveCapability("unknown"); ok {
		t.Fatal("resolver resolved an unknown tool")
	}
}

type fakeCatalogResolver struct{}

func (fakeCatalogResolver) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if tool != "read_file" {
		return contracts.CapabilityToolRef{}, "", false
	}
	return contracts.CapabilityToolRef{ServerID: "builtin", Version: "test", ToolName: "read_file", Digest: "sha256:test"},
		"tool:read_file", true
}
