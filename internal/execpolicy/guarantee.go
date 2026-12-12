// SPDX-License-Identifier: Apache-2.0

package execpolicy

// Enforcement is the honesty vocabulary of one promise axis: full means the
// host enforces the promise at the stated boundary, partial means it only does
// best-effort and a consumer that requires an absolute boundary must refuse.
type Enforcement string

const (
	// EnforcementFull means the promise is enforced at the stated boundary.
	EnforcementFull Enforcement = "full"
	// EnforcementPartial means the promise is best-effort and is reported as
	// such; it must never be consumed as full (ADR-068 §二).
	EnforcementPartial Enforcement = "partial"
)

// Valid reports whether e is one of the two enforcement facts.
func (e Enforcement) Valid() bool {
	return e == EnforcementFull || e == EnforcementPartial
}

// Guarantee is the per-axis promise / non-promise / enforcement statement of
// design §5. It is code, not a document paragraph, so the startup declaration
// and the README table cannot drift apart.
type Guarantee struct {
	Axis        Axis
	Promise     string
	NotPromise  string
	Enforcement Enforcement
}

// Guarantees returns the four-axis guarantee statement for one tier grant. The
// values mirror design §5; the file axis is full only for a workspace-write
// grant with a write domain, the network axis is full for `none` and partial
// otherwise (no allowlist egress enforcement exists in this phase), process is
// always partial (one shared host) and cleanup is always partial (best-effort
// crash sweep).
func Guarantees(t Tiers) []Guarantee {
	return []Guarantee{
		{
			Axis:        AxisFile,
			Promise:     "reads and writes stay inside the task write contract; a write outside it is refused; danger-full-access is never dispatched",
			NotPromise:  "no cross-user or cross-process isolation, and a deleted file is not promised recoverable",
			Enforcement: fileEnforcement(t),
		},
		{
			Axis:        AxisNetwork,
			Promise:     "network effects are off by default; the sandbox runs with no network",
			NotPromise:  "no DNS-level interception, no data-exfiltration guard for an allowed destination",
			Enforcement: networkEnforcement(t),
		},
		{
			Axis:        AxisProcess,
			Promise:     "a child process is killed and its container removed on timeout or cancellation; output is bounded",
			NotPromise:  "no kernel-level isolation, no escape prevention (Phase 2 always runs on the shared host)",
			Enforcement: EnforcementPartial,
		},
		{
			Axis:        AxisCleanup,
			Promise:     "the task worktree and its containers are cleaned when the task ends or fails",
			NotPromise:  "cleanup after a host crash is best-effort on the next startup",
			Enforcement: EnforcementPartial,
		},
	}
}

func fileEnforcement(t Tiers) Enforcement {
	if t.File == FileReadOnly || t.File == FileWorkspaceWrite {
		return EnforcementFull
	}
	return EnforcementPartial
}

func networkEnforcement(t Tiers) Enforcement {
	if t.Network == NetworkNone {
		return EnforcementFull
	}
	return EnforcementPartial
}

// EnforcementStatement renders the per-axis enforcement facts as one bounded
// token string for a startup log line, a refusal audit event and an output that
// must expose partial.
func EnforcementStatement(t Tiers) string {
	guarantees := Guarantees(t)
	return "file=" + string(guarantees[0].Enforcement) +
		" network=" + string(guarantees[1].Enforcement) +
		" process=" + string(guarantees[2].Enforcement) +
		" cleanup=" + string(guarantees[3].Enforcement)
}

// RequiresFull reports whether a consumer that asks for axis == full can accept
// the grant. It is the "partial is never consumed as full" check: a caller with
// an absolute-boundary requirement must refuse a partial axis.
func RequiresFull(t Tiers, axis Axis) error {
	for _, guarantee := range Guarantees(t) {
		if guarantee.Axis != axis {
			continue
		}
		if guarantee.Enforcement != EnforcementFull {
			return &GuaranteeError{Axis: axis, Enforcement: guarantee.Enforcement}
		}
		return nil
	}
	return &GuaranteeError{Axis: axis, Enforcement: Enforcement("unspecified")}
}

// GuaranteeError reports that a required full boundary is only partial.
type GuaranteeError struct {
	Axis        Axis
	Enforcement Enforcement
}

// Error implements error.
func (e *GuaranteeError) Error() string {
	return "execpolicy: the " + string(e.Axis) + " axis is " + string(e.Enforcement) + ", not full"
}

// GuaranteeFor returns the guarantee of one axis, if the grant states it.
func GuaranteeFor(t Tiers, axis Axis) (Guarantee, bool) {
	for _, guarantee := range Guarantees(t) {
		if guarantee.Axis == axis {
			return guarantee, true
		}
	}
	return Guarantee{}, false
}
