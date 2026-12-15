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
// fail-closed startup refusal: danger-full-access is never dispatched, allowlist
// and full network tiers are not enabled and isolated process is not available.
func TestTiersValidateForHostRefusesWhatThisPhaseCannotEnforce(t *testing.T) {
	cases := map[string]Tiers{
		"danger-full-access":          {File: FileDangerFullAccess, Network: NetworkNone, Process: ProcessSharedHost},
		"network allowlist read-only": {File: FileReadOnly, Network: NetworkAllowlist, Process: ProcessSharedHost},
		"network allowlist writable":  {File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost},
		"network full":                {File: FileWorkspaceWrite, Network: NetworkFull, Process: ProcessSharedHost},
		"process isolated":            {File: FileWorkspaceWrite, Network: NetworkNone, Process: ProcessIsolated},
		"unknown":                     {File: FileTier("x"), Network: NetworkNone, Process: ProcessSharedHost},
	}
	for name, tiers := range cases {
		err := tiers.ValidateForHost()
		if err == nil {
			t.Errorf("%s: ValidateForHost = nil; want an explicit refusal", name)
			continue
		}
		if name == "unknown" {
			if !errors.Is(err, ErrTierInvalid) {
				t.Errorf("%s: ValidateForHost = %v; want ErrTierInvalid", name, err)
			}
			continue
		}
		if !errors.Is(err, ErrTierNotSupported) {
			t.Errorf("%s: ValidateForHost = %v; want ErrTierNotSupported", name, err)
		}
	}
	accepted := []Tiers{
		DefaultTiers(),
		TaskContractTiers(),
	}
	for _, tiers := range accepted {
		if err := tiers.ValidateForHost(); err != nil {
			t.Errorf("ValidateForHost(%+v) = %v; want nil", tiers, err)
		}
	}
}

// TestOverrideTiersKeepsUndeclaredAxes proves a single declared axis never
// silently resets another axis: the task-contract baseline stays for the axes
// that were not declared.
func TestOverrideTiersKeepsUndeclaredAxes(t *testing.T) {
	baseline := TaskContractTiers()
	cases := []struct {
		name    string
		file    string
		network string
		want    Tiers
	}{
		{name: "all empty keeps baseline", want: baseline},
		{name: "only file", file: "read-only", want: Tiers{File: FileReadOnly, Network: NetworkNone, Process: ProcessSharedHost}},
		{name: "only network keeps workspace-write", network: "allowlist", want: Tiers{File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost}},
		{name: "both declared", file: "workspace-write", network: "none", want: baseline},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tiers, err := OverrideTiers(baseline, tc.file, tc.network, "")
			if err != nil {
				t.Fatalf("OverrideTiers = %v", err)
			}
			if tiers != tc.want {
				t.Fatalf("OverrideTiers = %+v; want %+v", tiers, tc.want)
			}
		})
	}
	// danger-full-access is a closed-set value, so the override accepts it; the
	// host-startup validation is what refuses to dispatch it.
	danger, err := OverrideTiers(baseline, "danger-full-access", "", "")
	if err != nil {
		t.Fatalf("OverrideTiers(danger-full-access) = %v; want the closed-set value", err)
	}
	if err := danger.ValidateForHost(); err == nil {
		t.Fatal("ValidateForHost accepted danger-full-access")
	}
	if _, err := OverrideTiers(baseline, "read-write", "", ""); !errors.Is(err, ErrTierInvalid) {
		t.Fatalf("OverrideTiers(unknown) = %v; want ErrTierInvalid", err)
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
// closed vocabulary and that partial is never silently upgraded to full. An
// exposed directory-granularity shell mount turns the file axis partial.
func TestGuaranteesAreCodeNotProse(t *testing.T) {
	tiers := TaskContractTiers()
	assertGuarantees(t, Guarantees(tiers, false), EnforcementFull, EnforcementFull)
	// A shell mount cannot filter individual files, so the file axis is partial.
	assertGuarantees(t, Guarantees(tiers, true), EnforcementPartial, EnforcementFull)

	if declaration := EnforcementStatement(tiers, false); !strings.Contains(declaration, "process=partial") || !strings.Contains(declaration, "file=full") {
		t.Fatalf("enforcement statement %q does not expose the full file/partial process axes", declaration)
	}
	if declaration := EnforcementStatement(tiers, true); !strings.Contains(declaration, "file=partial") {
		t.Fatalf("shell-mount enforcement statement %q does not expose the partial file axis", declaration)
	}
	allowlist := Tiers{File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost}
	for _, guarantee := range Guarantees(allowlist, false) {
		if guarantee.Axis == AxisNetwork && guarantee.Enforcement != EnforcementPartial {
			t.Fatalf("allowlist network enforcement = %q; want partial", guarantee.Enforcement)
		}
	}
}

// assertGuarantees checks the four closed axes and the expected file/network
// enforcement facts.
func assertGuarantees(t *testing.T, guarantees []Guarantee, wantFile, wantNetwork Enforcement) {
	t.Helper()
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
	if axes[AxisFile] != wantFile {
		t.Fatalf("file enforcement = %q; want %q", axes[AxisFile], wantFile)
	}
	if axes[AxisNetwork] != wantNetwork {
		t.Fatalf("network enforcement = %q; want %q", axes[AxisNetwork], wantNetwork)
	}
	if axes[AxisProcess] != EnforcementPartial {
		t.Fatalf("process enforcement = %q; Phase 2 is shared-host and must be partial", axes[AxisProcess])
	}
	if axes[AxisCleanup] != EnforcementPartial {
		t.Fatalf("cleanup enforcement = %q; best-effort cleanup must be partial", axes[AxisCleanup])
	}
}

// TestFileMountPartialIsOnlyLiveWhenTheShellCanExecute proves the file axis is
// partial only when the exposed shell mount is a live write boundary: a
// read-only grant or a non-none network tier refuses every shell call before it
// can write, so the file axis must stay full.
func TestFileMountPartialIsOnlyLiveWhenTheShellCanExecute(t *testing.T) {
	cases := []struct {
		name         string
		tiers        Tiers
		shellExposed bool
		want         bool
	}{
		{name: "no shell grant", tiers: TaskContractTiers(), want: false},
		{name: "workspace-write + shell", tiers: TaskContractTiers(), shellExposed: true, want: true},
		{name: "read-only + shell cannot execute", tiers: DefaultTiers(), shellExposed: true, want: false},
		{name: "network allowlist + shell denied", tiers: Tiers{File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost}, shellExposed: true, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FileMountPartial(tc.tiers, tc.shellExposed); got != tc.want {
				t.Fatalf("FileMountPartial(%+v, %v) = %v; want %v", tc.tiers, tc.shellExposed, got, tc.want)
			}
		})
	}
}

// TestMemoryAuditIsBoundedAndValidated proves the in-memory fallback is bounded,
// validated and publishes its process-wide retention/drop counters, so it can
// never be mistaken for a durable chain and a dropped event is visible through
// Stats.
func TestMemoryAuditIsBoundedAndValidated(t *testing.T) {
	sink := NewMemoryAudit(2)
	event := AuditEvent{
		EventID: "e-1", Action: "read_file", Scope: "scope", Decision: DecisionAllow,
		Tiers: DefaultTiers(), Enforcement: EnforcementStatement(DefaultTiers(), false), At: time.Now(),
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
	retained, dropped := sink.Stats()
	if retained != 2 {
		t.Fatalf("bounded sink retained %d events; want 2", retained)
	}
	if dropped != 4 {
		t.Fatalf("dropped = %d; want 4", dropped)
	}
	id, err := NewEventID()
	if err != nil || len(id) != 36 {
		t.Fatalf("NewEventID = %q, %v; want a UUID", id, err)
	}
}
