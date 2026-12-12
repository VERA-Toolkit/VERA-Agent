// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeContract is the task write contract seam of the decision tests. The real
// owner (m3workspace.WriteSet) has its own tests; here only the answers matter.
type fakeContract struct {
	allowed map[string]bool
	covered map[string]bool
}

func (c fakeContract) WriteAllowed(rel string) (bool, string) {
	if c.allowed[rel] {
		return true, ""
	}
	return false, "path is not inside the task write set"
}

func (c fakeContract) DomainCovered(rel string) (bool, string) {
	if c.covered[rel] {
		return true, ""
	}
	return false, "the write domain is not covered by the task write set"
}

// fakeSandbox is the availability fact seam.
type fakeSandbox struct {
	available bool
	reason    string
	calls     int
}

func (s *fakeSandbox) Available(context.Context) (bool, string) {
	s.calls++
	return s.available, s.reason
}

// recordingSink records the audit events and can fail the next write.
type recordingSink struct {
	events []AuditEvent
	fail   error
}

func (s *recordingSink) Record(_ context.Context, event AuditEvent) error {
	if s.fail != nil {
		return s.fail
	}
	s.events = append(s.events, event)
	return nil
}

// decisionFixture returns a workspace-write decider with a covered write domain
// and an available sandbox over a recording sink.
func decisionFixture(t *testing.T) (*Decider, *fakeSandbox, *recordingSink) {
	t.Helper()
	sandbox := &fakeSandbox{available: true}
	sink := &recordingSink{}
	decider := &Decider{
		Tiers:    TaskContractTiers(),
		Contract: fakeContract{allowed: map[string]bool{"src/a.go": true}, covered: map[string]bool{"src": true}},
		Sandbox:  sandbox,
		Audit:    sink,
		Scope:    "m3-task/t1",
	}
	return decider, sandbox, sink
}

// requireRefusal asserts one denial carries the expected closed fields and was
// audited with the matching deny/suspend decision.
func requireRefusal(t *testing.T, decision Decision, code Code, sink *recordingSink) Refusal {
	t.Helper()
	if decision.Refusal == nil {
		t.Fatalf("decision = %+v; want a %s refusal", decision, code)
	}
	if decision.Refusal.Code != code {
		t.Fatalf("refusal code = %q; want %q (%+v)", decision.Refusal.Code, code, decision.Refusal)
	}
	if err := decision.Refusal.Validate(); err != nil {
		t.Fatalf("refusal does not validate: %v", err)
	}
	if decision.Refusal.AuditEventID == "" {
		t.Fatal("refusal carries no audit event id")
	}
	if decision.Refusal.Escalation != EscalationOf(code) {
		t.Fatalf("escalation = %v; want the code's %v", decision.Refusal.Escalation, EscalationOf(code))
	}
	if decision.Refusal.Axis != DefaultAxis(code) {
		t.Fatalf("axis = %q; want the code's default axis %q", decision.Refusal.Axis, DefaultAxis(code))
	}
	if !strings.Contains(decision.Refusal.Enforcement, "process=partial") {
		t.Fatalf("refusal enforcement = %q; want the per-axis statement (partial must stay visible)", decision.Refusal.Enforcement)
	}
	if sink != nil {
		if len(sink.events) == 0 {
			t.Fatalf("%s refusal was not audited", code)
		}
		event := sink.events[len(sink.events)-1]
		if event.Code != code || event.Decision != decision.Refusal.Decision() || event.EventID != decision.Refusal.AuditEventID {
			t.Fatalf("audit event = %+v; want code %s decision %s id %s", event, code, decision.Refusal.Decision(), decision.Refusal.AuditEventID)
		}
		if event.Enforcement != decision.Refusal.Enforcement {
			t.Fatalf("audit enforcement = %q; refusal enforcement = %q; want the same fact", event.Enforcement, decision.Refusal.Enforcement)
		}
		if !strings.Contains(event.Enforcement, "process=partial") {
			t.Fatalf("audit event enforcement = %q; want the partial process fact", event.Enforcement)
		}
	}
	return *decision.Refusal
}

// TestDecideReadIsAllowed proves a read effect is admitted under read-only and
// workspace-write grants and writes one allow audit event.
func TestDecideReadIsAllowed(t *testing.T) {
	for _, tiers := range []Tiers{DefaultTiers(), TaskContractTiers()} {
		sink := &recordingSink{}
		decider := &Decider{Tiers: tiers, Audit: sink, Scope: "scope"}
		decision := decider.Decide(context.Background(), Request{Tool: "read_file", Effect: EffectRead})
		if !decision.Allowed() {
			t.Fatalf("tiers %+v: read decision = %+v; want allow", tiers, decision)
		}
		if len(sink.events) != 1 || sink.events[0].Decision != DecisionAllow || sink.events[0].Action != "read_file" {
			t.Fatalf("tiers %+v: allow audit = %+v", tiers, sink.events)
		}
	}
}

// TestDecideWriteTierMatrix proves the file tier matrix: workspace-write admits
// a write inside the contract, read-only refuses it as an approval requirement on
// the policy axis (never the file axis), so a tier crossing names the correct
// axis and stays a suspend decision.
func TestDecideWriteTierMatrix(t *testing.T) {
	decider, _, sink := decisionFixture(t)
	allowed := decider.Decide(context.Background(), Request{Tool: "create_file", Effect: EffectWrite, Target: "src/a.go"})
	if !allowed.Allowed() {
		t.Fatalf("in-contract write = %+v; want allow", allowed)
	}

	readOnly := &Decider{Tiers: DefaultTiers(), Contract: fakeContract{}, Audit: sink, Scope: "scope"}
	refusal := requireRefusal(t, readOnly.Decide(context.Background(), Request{Tool: "create_file", Effect: EffectWrite, Target: "src/a.go"}),
		CodeApprovalRequired, sink)
	if refusal.Axis != AxisPolicy {
		t.Fatalf("tier-crossing axis = %q; want policy (design §4)", refusal.Axis)
	}
	if refusal.Decision() != DecisionSuspend {
		t.Fatalf("a tier-elevation refusal decision = %q; want suspend", refusal.Decision())
	}
}

// TestRefusalsCarryPartialFileEnforcement proves an exposed directory-mount
// shell makes the file axis partial in refusals and audit events, so a consumer
// cannot read the refusal path as a full file boundary (ADR-068 §二).
func TestRefusalsCarryPartialFileEnforcement(t *testing.T) {
	sink := &recordingSink{}
	decider := &Decider{
		Tiers:       TaskContractTiers(),
		Contract:    fakeContract{},
		Sandbox:     &fakeSandbox{available: true},
		Audit:       sink,
		Scope:       "scope",
		FilePartial: true,
	}
	refusal := requireRefusal(t, decider.Decide(context.Background(), Request{Tool: "create_file", Effect: EffectWrite, Target: "docs/x.md"}),
		CodeForbiddenWriteDomain, sink)
	if !strings.Contains(refusal.Enforcement, "file=partial") {
		t.Fatalf("refusal enforcement = %q; want file=partial when a directory mount is exposed", refusal.Enforcement)
	}
}

// TestDecideWriteDomainMatrix proves an escaping/malformed target and a path
// outside the contract are FORBIDDEN_WRITE_DOMAIN, and an empty target is
// INVALID_REQUEST.
func TestDecideWriteDomainMatrix(t *testing.T) {
	decider, _, sink := decisionFixture(t)
	for _, target := range []string{"../escape.go", "/etc/passwd", `C:\Windows\x`, "src/../../escape.go", "a/../.."} {
		requireRefusal(t, decider.Decide(context.Background(), Request{Tool: "patch_file", Effect: EffectWrite, Target: target}),
			CodeForbiddenWriteDomain, sink)
	}
	requireRefusal(t, decider.Decide(context.Background(), Request{Tool: "patch_file", Effect: EffectWrite, Target: "docs/readme.md"}),
		CodeForbiddenWriteDomain, sink)
	requireRefusal(t, decider.Decide(context.Background(), Request{Tool: "create_file", Effect: EffectWrite, Target: "   "}),
		CodeInvalidRequest, sink)
	if _, ok := normalizeRelativePath("src/./a.go"); !ok {
		t.Fatal("a normalized relative path was refused")
	}
	if got, ok := normalizeRelativePath("src/./a.go"); !ok || got != "src/a.go" {
		t.Fatalf("normalizeRelativePath = %q, %v; want src/a.go", got, ok)
	}
}

// TestDecideExecuteMatrix proves the shell decision matrix: tier, network,
// write-domain intersection, sandbox availability, and the allow path.
func TestDecideExecuteMatrix(t *testing.T) {
	request := Request{Tool: "shell", Effect: EffectExecute, Target: "ls", WriteDomain: "src"}

	t.Run("allowed", func(t *testing.T) {
		decider, sandbox, sink := decisionFixture(t)
		if decision := decider.Decide(context.Background(), request); !decision.Allowed() {
			t.Fatalf("execute = %+v; want allow", decision)
		}
		if sandbox.calls == 0 {
			t.Fatal("the decision never consulted the sandbox availability fact")
		}
		if len(sink.events) != 1 || sink.events[0].Decision != DecisionAllow {
			t.Fatalf("allow audit = %+v", sink.events)
		}
	})
	t.Run("read-only tier is a forbidden tool", func(t *testing.T) {
		sink := &recordingSink{}
		decider := &Decider{Tiers: DefaultTiers(), Contract: fakeContract{}, Audit: sink, Scope: "scope"}
		requireRefusal(t, decider.Decide(context.Background(), request), CodeForbiddenTool, sink)
	})
	t.Run("network allowlist is denied", func(t *testing.T) {
		decider, _, sink := decisionFixture(t)
		decider.Tiers.Network = NetworkAllowlist
		requireRefusal(t, decider.Decide(context.Background(), request), CodeNetworkDenied, sink)
	})
	t.Run("network full is denied", func(t *testing.T) {
		decider, _, sink := decisionFixture(t)
		decider.Tiers.Network = NetworkFull
		requireRefusal(t, decider.Decide(context.Background(), request), CodeNetworkDenied, sink)
	})
	t.Run("write domain outside the contract is forbidden", func(t *testing.T) {
		decider, _, sink := decisionFixture(t)
		badRequest := request
		badRequest.WriteDomain = "docs"
		requireRefusal(t, decider.Decide(context.Background(), badRequest), CodeForbiddenWriteDomain, sink)
	})
	t.Run("unsafe write domain is forbidden", func(t *testing.T) {
		decider, _, sink := decisionFixture(t)
		for _, domain := range []string{"../escape", "/abs", `C:\x`, ""} {
			badRequest := request
			badRequest.WriteDomain = domain
			requireRefusal(t, decider.Decide(context.Background(), badRequest), CodeForbiddenWriteDomain, sink)
		}
	})
	t.Run("unavailable sandbox is refused fail-closed", func(t *testing.T) {
		decider, sandbox, sink := decisionFixture(t)
		sandbox.available = false
		sandbox.reason = "the sandbox backend probe failed"
		refusal := requireRefusal(t, decider.Decide(context.Background(), request), CodeSandboxUnavailable, sink)
		if !refusal.Escalation || refusal.Message != "the sandbox backend probe failed" {
			t.Fatalf("sandbox refusal = %+v; want the probe reason and escalation", refusal)
		}
	})
	t.Run("no sandbox backend is unavailable", func(t *testing.T) {
		decider, _, sink := decisionFixture(t)
		decider.Sandbox = nil
		requireRefusal(t, decider.Decide(context.Background(), request), CodeSandboxUnavailable, sink)
	})
}

// TestDecideNetworkEffectIsDeniedInThisPhase proves a future network-capable
// tool cannot ride a declared tier: every non-none tier is refused explicitly.
func TestDecideNetworkEffectIsDeniedInThisPhase(t *testing.T) {
	for _, network := range []NetworkTier{NetworkNone, NetworkAllowlist, NetworkFull} {
		sink := &recordingSink{}
		decider := &Decider{
			Tiers:    Tiers{File: FileWorkspaceWrite, Network: network, Process: ProcessSharedHost},
			Contract: fakeContract{}, Audit: sink, Scope: "scope",
		}
		requireRefusal(t, decider.Decide(context.Background(), Request{Tool: "fetch", Effect: EffectNetwork, Target: "api.example.com"}),
			CodeNetworkDenied, sink)
	}
}

// TestDecideUnknownInputFailsClosed proves unknown input or an unreadable
// policy is refused, never admitted.
func TestDecideUnknownInputFailsClosed(t *testing.T) {
	sink := &recordingSink{}
	cases := []struct {
		decider *Decider
		request Request
		code    Code
	}{
		{&Decider{Tiers: DefaultTiers(), Audit: sink, Scope: "scope"}, Request{Tool: "read_file", Effect: Effect("teleport")}, CodeRefusedUnknown},
		{&Decider{Tiers: Tiers{File: FileTier("x"), Network: NetworkNone, Process: ProcessSharedHost}, Audit: sink, Scope: "scope"}, Request{Tool: "read_file", Effect: EffectRead}, CodePolicyUnavailable},
		{&Decider{Tiers: Tiers{File: FileDangerFullAccess, Network: NetworkNone, Process: ProcessSharedHost}, Audit: sink, Scope: "scope"}, Request{Tool: "read_file", Effect: EffectRead}, CodePolicyUnavailable},
		{&Decider{Tiers: TaskContractTiers(), Audit: sink, Scope: "scope"}, Request{Tool: "create_file", Effect: EffectWrite, Target: "src/a.go"}, CodePolicyUnavailable},
	}
	for index, tc := range cases {
		requireRefusal(t, tc.decider.Decide(context.Background(), tc.request), tc.code, sink)
		if sink.events[len(sink.events)-1].Decision != DecisionDeny {
			t.Fatalf("case %d: audit decision = %q; want deny", index, sink.events[len(sink.events)-1].Decision)
		}
	}
}

// TestAllowWithoutAuditFailsClosed proves a decision that cannot be audited is
// never an allow: a failing sink and a missing sink both become
// POLICY_UNAVAILABLE with an explicit AuditErr.
func TestAllowWithoutAuditFailsClosed(t *testing.T) {
	failing := &recordingSink{fail: errors.New("signal_log is unavailable")}
	decider := &Decider{Tiers: DefaultTiers(), Audit: failing, Scope: "scope"}
	decision := decider.Decide(context.Background(), Request{Tool: "read_file", Effect: EffectRead})
	if decision.Allowed() || decision.AuditErr == nil {
		t.Fatalf("allow with a failing audit sink = %+v; want a fail-closed refusal with AuditErr", decision)
	}
	requireRefusal(t, decision, CodePolicyUnavailable, nil)

	noSink := &Decider{Tiers: DefaultTiers(), Scope: "scope"}
	decision = noSink.Decide(context.Background(), Request{Tool: "read_file", Effect: EffectRead})
	if decision.Allowed() || !errors.Is(decision.AuditErr, ErrAuditUnavailable) {
		t.Fatalf("allow with no audit sink = %+v; want ErrAuditUnavailable", decision)
	}
	if !decision.Refusal.Escalation {
		t.Fatal("the POLICY_UNAVAILABLE refusal must carry escalation")
	}
}

// TestDenyKeepsRefusalWhenAuditFails proves a deny is still a deny when its
// audit row is missing, and the gap is reported instead of hidden.
func TestDenyKeepsRefusalWhenAuditFails(t *testing.T) {
	failing := &recordingSink{fail: errors.New("signal_log is unavailable")}
	decider := &Decider{
		Tiers:    TaskContractTiers(),
		Contract: fakeContract{},
		Sandbox:  &fakeSandbox{available: true},
		Audit:    failing,
		Scope:    "scope",
	}
	decision := decider.Decide(context.Background(), Request{Tool: "create_file", Effect: EffectWrite, Target: "docs/x.md"})
	if decision.Refusal == nil || decision.Refusal.Code != CodeForbiddenWriteDomain {
		t.Fatalf("deny = %+v; want FORBIDDEN_WRITE_DOMAIN", decision)
	}
	if decision.AuditErr == nil {
		t.Fatal("the failed deny audit is not reported")
	}
}

// TestRefuseThreadsAToolSpecificHint proves the host adapter's structural
// refusal keeps its own machine hint and is audited through the same path.
func TestRefuseThreadsAToolSpecificHint(t *testing.T) {
	decider, _, sink := decisionFixture(t)
	decision := decider.Refuse(context.Background(), Request{Tool: "shell", Effect: EffectExecute, Target: "sh"},
		CodeForbiddenTool, "sh", "command \"sh\" is denied by the shell tool policy", "command_is_denied_by_the_shell_tool_policy")
	refusal := requireRefusal(t, decision, CodeForbiddenTool, sink)
	if refusal.Hint != "command_is_denied_by_the_shell_tool_policy" {
		t.Fatalf("hint = %q; want the tool-specific machine hint", refusal.Hint)
	}
	if refusal.Target != "sh" || refusal.Axis != AxisPolicy {
		t.Fatalf("refusal = %+v; want target sh on the policy axis", refusal)
	}
}
