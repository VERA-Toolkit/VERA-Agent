// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestDefaultTiersAreTheFailClosedGrant pins the no-contract default of design
// §3.1: read-only, no network, one shared host.
func TestDefaultTiersAreTheFailClosedGrant(t *testing.T) {
	tiers := DefaultTiers()
	if tiers.File != FileReadOnly || tiers.Network != NetworkNone || tiers.Process != ProcessSharedHost {
		t.Fatalf("DefaultTiers = %+v; want read-only/none/shared-host", tiers)
	}
	if tiers.SupportsWrites() || tiers.SupportsExecution() {
		t.Fatal("the default grant admits a write or execute effect")
	}
	contract := TaskContractTiers()
	if !contract.SupportsWrites() || !contract.SupportsExecution() {
		t.Fatalf("TaskContractTiers = %+v; a task contract must grant workspace-write", contract)
	}
}

// TestTiersClosedSet proves every axis refuses a value outside its closed set
// and that an unknown axis value is never defaulted.
func TestTiersClosedSet(t *testing.T) {
	cases := map[string]Tiers{
		"file":      {File: FileTier("write-everything"), Network: NetworkNone, Process: ProcessSharedHost},
		"network":   {File: FileReadOnly, Network: NetworkTier("egress"), Process: ProcessSharedHost},
		"process":   {File: FileReadOnly, Network: NetworkNone, Process: ProcessTier("vm")},
		"empty all": {},
	}
	for name, tiers := range cases {
		if err := tiers.Validate(); !errors.Is(err, ErrTierInvalid) {
			t.Errorf("%s: Validate = %v; want ErrTierInvalid", name, err)
		}
	}
	for _, tiers := range []Tiers{DefaultTiers(), TaskContractTiers(),
		{File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost}} {
		if err := tiers.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v; want nil", tiers, err)
		}
	}
}

// TestTiersValidateForHostRefusesWhatThisPhaseCannotEnforce proves the explicit
// fail-closed startup refusal: danger-full-access is never dispatched, the full
// network tier is not enabled and isolated process is not available.
func TestTiersValidateForHostRefusesWhatThisPhaseCannotEnforce(t *testing.T) {
	cases := map[string]Tiers{
		"danger-full-access": {File: FileDangerFullAccess, Network: NetworkNone, Process: ProcessSharedHost},
		"network full":       {File: FileWorkspaceWrite, Network: NetworkFull, Process: ProcessSharedHost},
		"process isolated":   {File: FileWorkspaceWrite, Network: NetworkNone, Process: ProcessIsolated},
		"unknown":            {File: FileTier("x"), Network: NetworkNone, Process: ProcessSharedHost},
	}
	for name, tiers := range cases {
		if err := tiers.ValidateForHost(); err == nil {
			t.Errorf("%s: ValidateForHost = nil; want an explicit refusal", name)
		}
	}
	accepted := []Tiers{
		DefaultTiers(),
		TaskContractTiers(),
		{File: FileReadOnly, Network: NetworkAllowlist, Process: ProcessSharedHost},
		{File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost},
	}
	for _, tiers := range accepted {
		if err := tiers.ValidateForHost(); err != nil {
			t.Errorf("ValidateForHost(%+v) = %v; want nil", tiers, err)
		}
	}
}

// TestParseTiers proves the flag parser defaults only omitted axes and rejects
// an unknown value instead of mapping it.
func TestParseTiers(t *testing.T) {
	tiers, err := ParseTiers("", "", "")
	if err != nil || tiers != DefaultTiers() {
		t.Fatalf("ParseTiers(empty) = %+v, %v; want the default grant", tiers, err)
	}
	tiers, err = ParseTiers("workspace-write", "allowlist", "")
	if err != nil || tiers.File != FileWorkspaceWrite || tiers.Network != NetworkAllowlist || tiers.Process != ProcessSharedHost {
		t.Fatalf("ParseTiers(declared) = %+v, %v", tiers, err)
	}
	// danger-full-access is a closed-set value, so the parser accepts it; the
	// host-startup validation is what refuses to dispatch it.
	danger, err := ParseTiers("danger-full-access", "", "")
	if err != nil {
		t.Fatalf("ParseTiers(danger-full-access) = %v; want the closed-set value", err)
	}
	if err := danger.ValidateForHost(); err == nil {
		t.Fatal("ValidateForHost accepted danger-full-access")
	}
	if _, err := ParseTiers("read-write", "", ""); !errors.Is(err, ErrTierInvalid) {
		t.Fatalf("ParseTiers(unknown) = %v; want ErrTierInvalid", err)
	}
}

// TestRefusalClosedSetPinsTheDesignTable proves every one of the eight design §4
// codes exists with a deterministic hint, a closed axis, the design escalation
// flag and the deny/suspend decision.
func TestRefusalClosedSetPinsTheDesignTable(t *testing.T) {
	cases := []struct {
		code       Code
		axis       Axis
		escalation bool
		decision   AuditDecision
	}{
		{CodeForbiddenWriteDomain, AxisFile, false, DecisionDeny},
		{CodeForbiddenTool, AxisPolicy, false, DecisionDeny},
		{CodeNetworkDenied, AxisNetwork, false, DecisionDeny},
		{CodeSandboxUnavailable, AxisEnforcement, true, DecisionDeny},
		{CodeApprovalRequired, AxisPolicy, true, DecisionSuspend},
		{CodeInvalidRequest, AxisInput, false, DecisionDeny},
		{CodePolicyUnavailable, AxisPolicy, true, DecisionDeny},
		{CodeRefusedUnknown, AxisPolicy, true, DecisionDeny},
	}
	if len(cases) != 8 {
		t.Fatalf("closed refusal set has %d cases; want the eight design codes", len(cases))
	}
	for _, tc := range cases {
		if !tc.code.Valid() {
			t.Errorf("%s: code is not in the closed set", tc.code)
		}
		if DefaultAxis(tc.code) != tc.axis {
			t.Errorf("%s: default axis = %q; want %q", tc.code, DefaultAxis(tc.code), tc.axis)
		}
		if EscalationOf(tc.code) != tc.escalation {
			t.Errorf("%s: escalation = %v; want %v", tc.code, EscalationOf(tc.code), tc.escalation)
		}
		if hint := HintFor(tc.code); strings.TrimSpace(hint) == "" || strings.ContainsAny(hint, " \t\n") {
			t.Errorf("%s: hint %q is not one deterministic machine token", tc.code, hint)
		}
		refusal := Refusal{
			Code: tc.code, Axis: tc.axis, Action: "tool", Scope: "scope",
			Message: "message", Hint: HintFor(tc.code), Escalation: tc.escalation, AuditEventID: "event-1",
		}
		if err := refusal.Validate(); err != nil {
			t.Errorf("%s: refusal does not validate: %v", tc.code, err)
		}
		if got := refusal.Decision(); got != tc.decision {
			t.Errorf("%s: decision = %q; want %q", tc.code, got, tc.decision)
		}
	}
	if Code("SOMETHING_NEW").Valid() {
		t.Fatal("an invented refusal code validated: the set is not closed")
	}
}

// TestRefusalValidationRequiresEveryField proves a denial missing one of the
// nine fields is rejected instead of being carried as a half refusal.
func TestRefusalValidationRequiresEveryField(t *testing.T) {
	good := Refusal{
		Code: CodeForbiddenWriteDomain, Axis: AxisFile, Action: "create_file",
		Target: "src/a.go", Scope: "m3-task/t1", Message: "outside the write set",
		Hint: HintFor(CodeForbiddenWriteDomain), AuditEventID: "0f5f0a6e-1111-4222-8333-444455556666",
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("the full refusal does not validate: %v", err)
	}
	cases := map[string]Refusal{
		"code":     func() Refusal { r := good; r.Code = ""; return r }(),
		"axis":     func() Refusal { r := good; r.Axis = ""; return r }(),
		"action":   func() Refusal { r := good; r.Action = ""; return r }(),
		"scope":    func() Refusal { r := good; r.Scope = ""; return r }(),
		"message":  func() Refusal { r := good; r.Message = ""; return r }(),
		"hint":     func() Refusal { r := good; r.Hint = ""; return r }(),
		"event id": func() Refusal { r := good; r.AuditEventID = ""; return r }(),
	}
	for name, refusal := range cases {
		if err := refusal.Validate(); err == nil {
			t.Errorf("%s: a refusal without it validated", name)
		}
	}
}

// TestGuaranteesAreCodeNotProse proves the four-axis guarantee statement is a
// closed vocabulary and that partial is never silently upgraded to full.
func TestGuaranteesAreCodeNotProse(t *testing.T) {
	tiers := TaskContractTiers()
	guarantees := Guarantees(tiers)
	if len(guarantees) != 4 {
		t.Fatalf("guarantees = %d axes; want the four design axes", len(guarantees))
	}
	axes := map[Axis]Enforcement{}
	for _, guarantee := range guarantees {
		if !guarantee.Axis.Valid() || !guarantee.Enforcement.Valid() {
			t.Fatalf("guarantee is not a closed statement: %+v", guarantee)
		}
		if strings.TrimSpace(guarantee.Promise) == "" || strings.TrimSpace(guarantee.NotPromise) == "" {
			t.Fatalf("guarantee %q does not state both promise and non-promise", guarantee.Axis)
		}
		axes[guarantee.Axis] = guarantee.Enforcement
	}
	if axes[AxisFile] != EnforcementFull {
		t.Fatalf("workspace-write file enforcement = %q; want full", axes[AxisFile])
	}
	if axes[AxisNetwork] != EnforcementFull {
		t.Fatalf("network none enforcement = %q; want full", axes[AxisNetwork])
	}
	if axes[AxisProcess] != EnforcementPartial {
		t.Fatalf("process enforcement = %q; Phase 2 is shared-host and must be partial", axes[AxisProcess])
	}
	if axes[AxisCleanup] != EnforcementPartial {
		t.Fatalf("cleanup enforcement = %q; best-effort cleanup must be partial", axes[AxisCleanup])
	}
	if err := RequiresFull(tiers, AxisProcess); err == nil {
		t.Fatal("RequiresFull(process) = nil; a partial axis was consumed as full")
	}
	if err := RequiresFull(tiers, AxisFile); err != nil {
		t.Fatalf("RequiresFull(file) = %v; want nil", err)
	}
	if declaration := EnforcementStatement(tiers); !strings.Contains(declaration, "process=partial") {
		t.Fatalf("enforcement statement %q does not expose the partial process axis", declaration)
	}
	allowlist := Tiers{File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost}
	guarantee, ok := GuaranteeFor(allowlist, AxisNetwork)
	if !ok || guarantee.Enforcement != EnforcementPartial {
		t.Fatalf("allowlist network enforcement = %+v; want partial", guarantee)
	}
}

// TestMemoryAuditIsBoundedAndValidated proves the in-memory fallback is bounded,
// validated and detached, so it can never be mistaken for a durable chain.
func TestMemoryAuditIsBoundedAndValidated(t *testing.T) {
	sink := NewMemoryAudit(2)
	event := AuditEvent{
		EventID: "e-1", Action: "read_file", Scope: "scope", Decision: DecisionAllow,
		Tiers: DefaultTiers(), Enforcement: EnforcementStatement(DefaultTiers()), At: time.Now(),
	}
	if err := sink.Record(nil, event); err != nil {
		t.Fatalf("Record = %v", err)
	}
	bad := event
	bad.EventID = ""
	if err := sink.Record(nil, bad); err == nil {
		t.Fatal("the memory sink accepted an invalid event")
	}
	for index := 0; index < 5; index++ {
		event.EventID = "e-" + string(rune('a'+index))
		if err := sink.Record(nil, event); err != nil {
			t.Fatalf("Record = %v", err)
		}
	}
	if got := len(sink.Events()); got != 2 {
		t.Fatalf("bounded sink kept %d events; want 2", got)
	}
	if sink.Dropped() != 4 {
		t.Fatalf("dropped = %d; want 4", sink.Dropped())
	}
	id, err := NewEventID()
	if err != nil || len(id) != 36 {
		t.Fatalf("NewEventID = %q, %v; want a UUID", id, err)
	}
}
