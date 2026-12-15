// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"errors"
	"strings"
	"testing"
)

// syntheticGuarantees builds typed guarantee statements from an explicit
// per-axis enforcement map. It exists only to exercise the absolute-boundary
// check's pass and failure arms; the production Guarantees function never emits
// full process enforcement in this phase.
func syntheticGuarantees(enforcement map[Axis]Enforcement) []Guarantee {
	guarantees := make([]Guarantee, 0, len(enforcement))
	for _, axis := range []Axis{AxisFile, AxisNetwork, AxisProcess, AxisCleanup} {
		if fact, ok := enforcement[axis]; ok {
			guarantees = append(guarantees, Guarantee{
				Axis: axis, Promise: "promise", NotPromise: "not-promise", Enforcement: fact,
			})
		}
	}
	return guarantees
}

func allFull() map[Axis]Enforcement {
	return map[Axis]Enforcement{
		AxisFile:    EnforcementFull,
		AxisNetwork: EnforcementFull,
		AxisProcess: EnforcementFull,
		AxisCleanup: EnforcementFull,
	}
}

// boundaryCase is one row of the absolute-boundary contract table.
type boundaryCase struct {
	name            string
	guarantees      []Guarantee
	required        []Axis
	wantPass        bool
	wantAxis        Axis
	wantEnforcement Enforcement
	wantEmpty       bool
}

// syntheticPartial builds the full-fact statements with the named axes marked
// partial.
func syntheticPartial(axes ...Axis) []Guarantee {
	enforcement := allFull()
	for _, axis := range axes {
		enforcement[axis] = EnforcementPartial
	}
	return syntheticGuarantees(enforcement)
}

// boundaryPartialAxisCases covers the accept and refusal arms driven by
// synthetic typed facts: any required partial axis is refused with an
// errors.Is/As-readable typed error naming the axis, non-required partial axes
// do not fail the call, and the call passes only when every required axis is
// full.
func boundaryPartialAxisCases() []boundaryCase {
	return []boundaryCase{
		{
			name:       "all required axes full passes",
			guarantees: syntheticGuarantees(allFull()),
			required:   []Axis{AxisFile, AxisNetwork, AxisProcess, AxisCleanup},
			wantPass:   true,
		},
		{
			name:       "only required axes are consulted",
			guarantees: syntheticPartial(AxisProcess),
			required:   []Axis{AxisFile, AxisNetwork},
			wantPass:   true,
		},
		{
			name:            "process partial is refused and named",
			guarantees:      syntheticPartial(AxisProcess),
			required:        []Axis{AxisProcess},
			wantAxis:        AxisProcess,
			wantEnforcement: EnforcementPartial,
		},
		{
			name:            "process partial is refused even with other full axes required",
			guarantees:      syntheticPartial(AxisProcess),
			required:        []Axis{AxisFile, AxisNetwork, AxisProcess},
			wantAxis:        AxisProcess,
			wantEnforcement: EnforcementPartial,
		},
		{
			name:            "file partial is refused and named",
			guarantees:      syntheticPartial(AxisFile, AxisNetwork),
			required:        []Axis{AxisFile},
			wantAxis:        AxisFile,
			wantEnforcement: EnforcementPartial,
		},
		{
			name:            "network partial is refused and named",
			guarantees:      syntheticPartial(AxisFile, AxisNetwork),
			required:        []Axis{AxisNetwork},
			wantAxis:        AxisNetwork,
			wantEnforcement: EnforcementPartial,
		},
		{
			name:            "first partial axis in required order is reported",
			guarantees:      syntheticPartial(AxisFile, AxisNetwork),
			required:        []Axis{AxisNetwork, AxisFile},
			wantAxis:        AxisNetwork,
			wantEnforcement: EnforcementPartial,
		},
		{
			name:       "repeated full requirement passes",
			guarantees: syntheticGuarantees(allFull()),
			required:   []Axis{AxisProcess, AxisProcess},
			wantPass:   true,
		},
		{
			name:            "repeated partial requirement is refused",
			guarantees:      syntheticPartial(AxisProcess),
			required:        []Axis{AxisFile, AxisProcess, AxisProcess},
			wantAxis:        AxisProcess,
			wantEnforcement: EnforcementPartial,
		},
	}
}

// boundaryMissingOrInvalidCases covers absent, malformed and repeated
// guarantee facts.
func boundaryMissingOrInvalidCases() []boundaryCase {
	return []boundaryCase{
		{
			name:            "missing required axis is refused fail-closed",
			guarantees:      syntheticGuarantees(map[Axis]Enforcement{AxisFile: EnforcementFull}),
			required:        []Axis{AxisFile, AxisNetwork},
			wantAxis:        AxisNetwork,
			wantEnforcement: "",
		},
		{
			name:            "nil guarantees with a requirement is refused",
			guarantees:      nil,
			required:        []Axis{AxisFile},
			wantAxis:        AxisFile,
			wantEnforcement: "",
		},
		{
			name: "empty enforcement fact for a required axis is refused",
			guarantees: []Guarantee{
				{Axis: AxisProcess, Promise: "p", NotPromise: "n", Enforcement: ""},
			},
			required:        []Axis{AxisProcess},
			wantAxis:        AxisProcess,
			wantEnforcement: "",
		},
		{
			name: "unknown enforcement spelling is refused",
			guarantees: []Guarantee{
				{Axis: AxisProcess, Promise: "p", NotPromise: "n", Enforcement: Enforcement("FULL")},
			},
			required:        []Axis{AxisProcess},
			wantAxis:        AxisProcess,
			wantEnforcement: Enforcement("FULL"),
		},
		{
			name:            "invalid required axis is refused fail-closed",
			guarantees:      syntheticGuarantees(allFull()),
			required:        []Axis{AxisPolicy},
			wantAxis:        AxisPolicy,
			wantEnforcement: "",
		},
		{
			name:            "empty required axis is refused fail-closed",
			guarantees:      syntheticGuarantees(allFull()),
			required:        []Axis{Axis("")},
			wantAxis:        Axis(""),
			wantEnforcement: "",
		},
		{
			name: "duplicate statements for one axis are conservative",
			guarantees: []Guarantee{
				{Axis: AxisProcess, Promise: "p", NotPromise: "n", Enforcement: EnforcementFull},
				{Axis: AxisProcess, Promise: "p", NotPromise: "n", Enforcement: EnforcementPartial},
			},
			required:        []Axis{AxisProcess},
			wantAxis:        AxisProcess,
			wantEnforcement: EnforcementPartial,
		},
	}
}

// TestRequireAbsoluteBoundaryRejectsPartialAxes is the contract table: any
// required axis that is partial is refused with an errors.Is/As-readable typed
// error naming the axis, non-required partial axes do not fail the call, and the
// call passes only when every required axis is full.
func TestRequireAbsoluteBoundaryRejectsPartialAxes(t *testing.T) {
	cases := append(boundaryPartialAxisCases(), boundaryMissingOrInvalidCases()...)
	cases = append(cases, boundaryCase{
		name:       "empty required set is refused fail-closed",
		guarantees: syntheticGuarantees(allFull()),
		required:   nil,
		wantEmpty:  true,
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertBoundaryCase(t, tc)
		})
	}
}

func assertBoundaryCase(t *testing.T, tc boundaryCase) {
	t.Helper()
	err := RequireAbsoluteBoundary(tc.guarantees, tc.required...)
	if tc.wantPass {
		if err != nil {
			t.Fatalf("RequireAbsoluteBoundary = %v; want nil", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("RequireAbsoluteBoundary = nil; want a refusal (axis %q)", tc.wantAxis)
	}
	if !errors.Is(err, ErrBoundaryNotAbsolute) {
		t.Fatalf("RequireAbsoluteBoundary = %v; want errors.Is ErrBoundaryNotAbsolute", err)
	}
	if tc.wantEmpty {
		if !errors.Is(err, ErrBoundaryRequirementEmpty) {
			t.Fatalf("RequireAbsoluteBoundary(empty) = %v; want errors.Is ErrBoundaryRequirementEmpty", err)
		}
		return
	}
	if errors.Is(err, ErrBoundaryRequirementEmpty) {
		t.Fatalf("RequireAbsoluteBoundary = %v; ErrBoundaryRequirementEmpty only applies to an empty required set", err)
	}
	var boundaryErr *BoundaryError
	if !errors.As(err, &boundaryErr) {
		t.Fatalf("RequireAbsoluteBoundary = %v; want errors.As *BoundaryError", err)
	}
	if boundaryErr.Axis != tc.wantAxis {
		t.Fatalf("BoundaryError.Axis = %q; want %q", boundaryErr.Axis, tc.wantAxis)
	}
	if boundaryErr.Enforcement != tc.wantEnforcement {
		t.Fatalf("BoundaryError.Enforcement = %q; want %q", boundaryErr.Enforcement, tc.wantEnforcement)
	}
	if tc.wantAxis != "" && !strings.Contains(err.Error(), string(tc.wantAxis)) {
		t.Fatalf("error %q does not name the axis %q", err.Error(), tc.wantAxis)
	}
}

// TestRequireAbsoluteBoundaryIgnoresDisplayText proves the check reads only the
// typed Enforcement fact, never the human-readable promise text: a partial fact
// with "full" prose is still refused, and a full fact with "partial" prose passes.
func TestRequireAbsoluteBoundaryIgnoresDisplayText(t *testing.T) {
	partialWithFullProse := []Guarantee{{
		Axis: AxisProcess, Promise: "full kernel isolation everywhere",
		NotPromise: "nothing", Enforcement: EnforcementPartial,
	}}
	err := RequireAbsoluteBoundary(partialWithFullProse, AxisProcess)
	if err == nil || !errors.Is(err, ErrBoundaryNotAbsolute) {
		t.Fatalf("RequireAbsoluteBoundary(partial with full prose) = %v; want ErrBoundaryNotAbsolute", err)
	}
	var boundaryErr *BoundaryError
	if !errors.As(err, &boundaryErr) || boundaryErr.Enforcement != EnforcementPartial {
		t.Fatalf("RequireAbsoluteBoundary(partial with full prose) = %v; want coercion to EnforcementPartial", err)
	}

	fullWithPartialProse := []Guarantee{{
		Axis: AxisProcess, Promise: "partial only", NotPromise: "full isolation",
		Enforcement: EnforcementFull,
	}}
	if err := RequireAbsoluteBoundary(fullWithPartialProse, AxisProcess); err != nil {
		t.Fatalf("RequireAbsoluteBoundary(full with partial prose) = %v; want nil", err)
	}
}

// productionBoundaryCase is one row of the real Guarantees matrix.
type productionBoundaryCase struct {
	name        string
	tiers       Tiers
	filePartial bool
	required    []Axis
	wantAxis    Axis
}

// productionBoundaryCases drives the real Guarantees matrix: process is partial
// for every grant, so requiring process always fails; file/network pass only
// where their own typed fact is full; cleanup is always partial; and requiring
// every axis never passes.
func productionBoundaryCases() []productionBoundaryCase {
	allowlist := Tiers{File: FileWorkspaceWrite, Network: NetworkAllowlist, Process: ProcessSharedHost}
	return []productionBoundaryCase{
		{
			name:     "default grant process",
			tiers:    DefaultTiers(),
			required: []Axis{AxisProcess},
			wantAxis: AxisProcess,
		},
		{
			name:     "task contract process",
			tiers:    TaskContractTiers(),
			required: []Axis{AxisProcess},
			wantAxis: AxisProcess,
		},
		{
			name:        "task contract with shell mount process",
			tiers:       TaskContractTiers(),
			filePartial: true,
			required:    []Axis{AxisProcess},
			wantAxis:    AxisProcess,
		},
		{
			name:     "task contract network full",
			tiers:    TaskContractTiers(),
			required: []Axis{AxisNetwork},
		},
		{
			name:        "task contract with shell mount file partial",
			tiers:       TaskContractTiers(),
			filePartial: true,
			required:    []Axis{AxisFile},
			wantAxis:    AxisFile,
		},
		{
			name:     "task contract file full without shell mount",
			tiers:    TaskContractTiers(),
			required: []Axis{AxisFile},
		},
		{
			name:     "allowlist network partial",
			tiers:    allowlist,
			required: []Axis{AxisNetwork},
			wantAxis: AxisNetwork,
		},
		{
			name:     "allowlist file stays full",
			tiers:    allowlist,
			required: []Axis{AxisFile},
		},
		{
			name:     "cleanup is always partial",
			tiers:    TaskContractTiers(),
			required: []Axis{AxisCleanup},
			wantAxis: AxisCleanup,
		},
		{
			name:     "all axes never pass while process is partial",
			tiers:    TaskContractTiers(),
			required: []Axis{AxisFile, AxisNetwork, AxisProcess, AxisCleanup},
			wantAxis: AxisProcess,
		},
	}
}

func TestRequireAbsoluteBoundaryOnProductionGuarantees(t *testing.T) {
	for _, tc := range productionBoundaryCases() {
		t.Run(tc.name, func(t *testing.T) {
			assertProductionBoundaryCase(t, tc)
		})
	}
}

func assertProductionBoundaryCase(t *testing.T, tc productionBoundaryCase) {
	t.Helper()
	guarantees := Guarantees(tc.tiers, tc.filePartial)
	processPartial := false
	for _, guarantee := range guarantees {
		if guarantee.Axis == AxisProcess && guarantee.Enforcement == EnforcementPartial {
			processPartial = true
		}
	}
	if !processPartial {
		t.Fatalf("Guarantees(%+v, %v) has no partial process statement", tc.tiers, tc.filePartial)
	}
	err := RequireAbsoluteBoundary(guarantees, tc.required...)
	if tc.wantAxis == "" {
		if err != nil {
			t.Fatalf("RequireAbsoluteBoundary(%v) = %v; want nil", tc.required, err)
		}
		return
	}
	var boundaryErr *BoundaryError
	if !errors.As(err, &boundaryErr) || boundaryErr.Axis != tc.wantAxis {
		t.Fatalf("RequireAbsoluteBoundary(%v) = %v; want *BoundaryError naming %q", tc.required, err, tc.wantAxis)
	}
	if !errors.Is(err, ErrBoundaryNotAbsolute) {
		t.Fatalf("RequireAbsoluteBoundary(%v) = %v; want errors.Is ErrBoundaryNotAbsolute", tc.required, err)
	}
}
