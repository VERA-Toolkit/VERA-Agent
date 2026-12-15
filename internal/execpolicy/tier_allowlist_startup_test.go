// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"errors"
	"strings"
	"testing"
)

// TestTiersValidateForHostRejectsNetworkAllowlistAtStartup proves the closed
// vocabulary keeps allowlist while the host-startup gate refuses it explicitly:
// no host can start with a network tier this phase cannot enforce and the value
// is never mapped onto none.
func TestTiersValidateForHostRejectsNetworkAllowlistAtStartup(t *testing.T) {
	for _, file := range []FileTier{FileReadOnly, FileWorkspaceWrite} {
		tiers := Tiers{File: file, Network: NetworkAllowlist, Process: ProcessSharedHost}
		if err := tiers.Validate(); err != nil {
			t.Fatalf("Validate(%+v) = %v; allowlist must stay in the closed vocabulary", tiers, err)
		}
		err := tiers.ValidateForHost()
		if !errors.Is(err, ErrTierNotSupported) {
			t.Fatalf("ValidateForHost(%+v) = %v; want ErrTierNotSupported", tiers, err)
		}
		if !strings.Contains(err.Error(), "allowlist") || !strings.Contains(err.Error(), "not enabled") {
			t.Fatalf("ValidateForHost(%+v) error = %q; want the allowlist value and the not-enabled reason", tiers, err)
		}
	}
	for _, process := range []ProcessTier{ProcessSharedHost, ProcessIsolated} {
		tiers := Tiers{File: FileReadOnly, Network: NetworkAllowlist, Process: process}
		if err := tiers.ValidateForHost(); !errors.Is(err, ErrTierNotSupported) {
			t.Fatalf("ValidateForHost(%+v) = %v; want ErrTierNotSupported", tiers, err)
		}
	}
	for _, tiers := range []Tiers{
		{File: FileDangerFullAccess, Network: NetworkNone, Process: ProcessSharedHost},
		{File: FileWorkspaceWrite, Network: NetworkFull, Process: ProcessSharedHost},
		{File: FileWorkspaceWrite, Network: NetworkNone, Process: ProcessIsolated},
	} {
		if err := tiers.ValidateForHost(); !errors.Is(err, ErrTierNotSupported) {
			t.Fatalf("ValidateForHost(%+v) = %v; want ErrTierNotSupported", tiers, err)
		}
	}
	if err := (Tiers{File: FileReadOnly, Network: NetworkAllowlist, Process: ProcessSharedHost}).Validate(); err != nil {
		t.Fatalf("Validate rejected allowlist: %v", err)
	}
	for _, tiers := range []Tiers{DefaultTiers(), TaskContractTiers()} {
		if err := tiers.ValidateForHost(); err != nil {
			t.Fatalf("ValidateForHost(%+v) = %v; want nil", tiers, err)
		}
	}
	invalid := Tiers{File: FileReadOnly, Network: NetworkTier("egress"), Process: ProcessSharedHost}
	if err := invalid.ValidateForHost(); !errors.Is(err, ErrTierInvalid) {
		t.Fatalf("ValidateForHost(invalid) = %v; want ErrTierInvalid before host support checks", err)
	}
}

// TestOverrideTiersAllowlistStaysClosedSetButHostGateRefuses proves a declared
// allowlist override is parsed as the closed-set value (never rewritten to
// none) and then refused by the host-startup gate.
func TestOverrideTiersAllowlistStaysClosedSetButHostGateRefuses(t *testing.T) {
	tiers, err := OverrideTiers(TaskContractTiers(), "", "allowlist", "")
	if err != nil {
		t.Fatalf("OverrideTiers(allowlist) = %v; want the closed-set value", err)
	}
	if tiers.Network != NetworkAllowlist || tiers.File != FileWorkspaceWrite || tiers.Process != ProcessSharedHost {
		t.Fatalf("OverrideTiers(allowlist) = %+v; want allowlist with the untouched other axes", tiers)
	}
	if err := tiers.ValidateForHost(); !errors.Is(err, ErrTierNotSupported) {
		t.Fatalf("ValidateForHost(overridden allowlist) = %v; want ErrTierNotSupported", err)
	}
}
