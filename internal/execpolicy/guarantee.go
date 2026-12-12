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

// Guarantees returns the four-axis guarantee statement for one tier grant.
// filePartial reports whether an execution tool with a directory-granularity
// mount is exposed: a mounted shell write domain cannot filter individual paths
// against the write-set exclusions/hard-deny rules, so the file axis is then
// honestly partial rather than full. The process axis is always partial (one
// shared host) and cleanup is always partial (best-effort crash sweep).
func Guarantees(t Tiers, filePartial bool) []Guarantee {
	return []Guarantee{
		{
			Axis:        AxisFile,
			Promise:     "reads and writes stay inside the task write contract; a write outside it is refused; danger-full-access is never dispatched",
			NotPromise:  "no cross-user or cross-process isolation, no per-file filtering inside a mounted shell write domain, and a deleted file is not promised recoverable",
			Enforcement: fileEnforcement(t, filePartial),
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

// fileEnforcement is full only when no directory-granularity write mount is
// exposed; an exposed shell write domain makes the per-file filter partial.
func fileEnforcement(t Tiers, filePartial bool) Enforcement {
	if filePartial {
		return EnforcementPartial
	}
	if t.File == FileReadOnly || t.File == FileWorkspaceWrite {
		return EnforcementFull
	}
	return EnforcementPartial
}

// networkEnforcement is full only for the enforced `none` tier.
func networkEnforcement(t Tiers) Enforcement {
	if t.Network == NetworkNone {
		return EnforcementFull
	}
	return EnforcementPartial
}

// FileMountPartial reports whether an exposed shell mount is a live
// directory-granularity write boundary under the grant. It is only live when the
// grant admits execution (workspace-write) and the network tier is enforceable
// (`none`): a read-only grant or a non-none network tier refuses every shell call
// before it can write, so the file axis stays full and no mount-based partial is
// claimed.
func FileMountPartial(t Tiers, shellExposed bool) bool {
	return shellExposed && t.SupportsExecution() && t.Network == NetworkNone
}

// EnforcementStatement renders the per-axis enforcement facts as one bounded
// token string for a startup log line, a refusal, an audit event and an output
// that must expose partial.
func EnforcementStatement(t Tiers, filePartial bool) string {
	guarantees := Guarantees(t, filePartial)
	return "file=" + string(guarantees[0].Enforcement) +
		" network=" + string(guarantees[1].Enforcement) +
		" process=" + string(guarantees[2].Enforcement) +
		" cleanup=" + string(guarantees[3].Enforcement)
}
