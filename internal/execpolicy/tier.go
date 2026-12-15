// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"errors"
	"fmt"
	"strings"
)

// ErrTierInvalid means a tier value is outside its closed set. An unreadable
// tier is a policy error, never a silent default.
var ErrTierInvalid = errors.New("execpolicy: tier value is outside the closed set")

// ErrTierNotSupported means the value exists in the closed vocabulary but this
// phase cannot enforce or dispatch it. It is an explicit refusal, never a
// mapping onto a weaker tier.
var ErrTierNotSupported = errors.New("execpolicy: tier is not supported by this phase")

// FileTier is the closed file-effect tier. danger-full-access exists in the
// vocabulary only so it can be refused: it is never dispatched to a provider.
type FileTier string

const (
	// FileReadOnly may read but never write.
	FileReadOnly FileTier = "read-only"
	// FileWorkspaceWrite may write only inside the task contract's write domain.
	FileWorkspaceWrite FileTier = "workspace-write"
	// FileDangerFullAccess is never granted or dispatched in Phase 2.
	FileDangerFullAccess FileTier = "danger-full-access"
)

// NetworkTier is the independent network-effect tier.
type NetworkTier string

const (
	// NetworkNone forbids every network effect.
	NetworkNone NetworkTier = "none"
	// NetworkAllowlist would admit declared destinations only. The value stays
	// in the closed vocabulary for explicit reporting, but this phase has no
	// allowlist egress enforcement: host startup refuses it with
	// ErrTierNotSupported and never downgrades it to none.
	NetworkAllowlist NetworkTier = "allowlist"
	// NetworkFull is not enabled in this phase.
	NetworkFull NetworkTier = "full"
)

// ProcessTier is the process/host-visibility tier. Phase 2 is always
// shared-host and reports process enforcement as partial.
type ProcessTier string

const (
	// ProcessSharedHost is the Phase 2 reality: one host, no kernel isolation.
	ProcessSharedHost ProcessTier = "shared-host"
	// ProcessIsolated is not implemented in Phase 2.
	ProcessIsolated ProcessTier = "isolated"
)

// Tiers is one closed three-axis permission grant. It is a decision input, not
// a free-text policy: every value is a closed constant.
type Tiers struct {
	File    FileTier    `json:"file"`
	Network NetworkTier `json:"network"`
	Process ProcessTier `json:"process"`
}

// DefaultTiers is the grant when no task contract exists: read-only, no
// network, one shared host (design §3.1).
func DefaultTiers() Tiers {
	return Tiers{File: FileReadOnly, Network: NetworkNone, Process: ProcessSharedHost}
}

// TaskContractTiers is the grant an explicit task contract carries: it grants
// workspace-write with its write domain; network and process stay at the
// Phase 2 defaults. It is the M3 host's derived default, not a mode a request
// or a model can select.
func TaskContractTiers() Tiers {
	return Tiers{File: FileWorkspaceWrite, Network: NetworkNone, Process: ProcessSharedHost}
}

// Validate checks closed-set membership only. It never defaults a value.
func (t Tiers) Validate() error {
	switch t.File {
	case FileReadOnly, FileWorkspaceWrite, FileDangerFullAccess:
	default:
		return fmt.Errorf("%w: file %q", ErrTierInvalid, t.File)
	}
	switch t.Network {
	case NetworkNone, NetworkAllowlist, NetworkFull:
	default:
		return fmt.Errorf("%w: network %q", ErrTierInvalid, t.Network)
	}
	switch t.Process {
	case ProcessSharedHost, ProcessIsolated:
	default:
		return fmt.Errorf("%w: process %q", ErrTierInvalid, t.Process)
	}
	return nil
}

// ValidateForHost checks a host-declared grant at startup: the closed set, the
// never-dispatchable file tier, and the tiers this phase cannot enforce.
// Allowlist remains a closed-set value but has no egress enforcement in this
// phase, so it is refused here instead of starting a host that cannot honour
// it. An unusable declaration fails startup instead of silently narrowing.
func (t Tiers) ValidateForHost() error {
	if err := t.Validate(); err != nil {
		return err
	}
	if t.File == FileDangerFullAccess {
		return fmt.Errorf("%w: file %q is never dispatched to a provider", ErrTierNotSupported, t.File)
	}
	if t.Network == NetworkAllowlist {
		return fmt.Errorf("%w: network %q is not enabled in this phase (no allowlist egress enforcement exists)", ErrTierNotSupported, t.Network)
	}
	if t.Network == NetworkFull {
		return fmt.Errorf("%w: network %q is not enabled in this phase", ErrTierNotSupported, t.Network)
	}
	if t.Process == ProcessIsolated {
		return fmt.Errorf("%w: process %q is not available in Phase 2 (shared-host is the honest tier)", ErrTierNotSupported, t.Process)
	}
	return nil
}

// SupportsWrites reports whether the grant admits a write effect.
func (t Tiers) SupportsWrites() bool { return t.File == FileWorkspaceWrite }

// SupportsExecution reports whether the grant admits an execute effect (the
// shell tool): it needs workspace-write and a usable sandbox, both checked at
// decision time.
func (t Tiers) SupportsExecution() bool { return t.File == FileWorkspaceWrite }

// String renders the grant as bounded key=value tokens for logs and audits.
func (t Tiers) String() string {
	return "file=" + string(t.File) + " network=" + string(t.Network) + " process=" + string(t.Process)
}

// OverrideTiers applies the non-empty declared axis values on top of base and
// validates the closed set. An empty value keeps the base axis, so a single
// declared axis can never silently reset another axis to its generic default
// (for example declaring only --m3-network-tier must not downgrade the file axis
// from the task-contract workspace-write grant to read-only).
func OverrideTiers(base Tiers, file, network, process string) (Tiers, error) {
	overridden := base
	if value := strings.TrimSpace(file); value != "" {
		overridden.File = FileTier(value)
	}
	if value := strings.TrimSpace(network); value != "" {
		overridden.Network = NetworkTier(value)
	}
	if value := strings.TrimSpace(process); value != "" {
		overridden.Process = ProcessTier(value)
	}
	if err := overridden.Validate(); err != nil {
		return Tiers{}, err
	}
	return overridden, nil
}
