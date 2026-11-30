// SPDX-License-Identifier: Apache-2.0

package sessioninput

// RefusalReason is a programmatically recognizable domain refusal reason.
// Callers must switch on this value, never on error text.
type RefusalReason uint8

const (
	// RefusalInvalid means the request or query is structurally or
	// combinatorially illegal.
	RefusalInvalid RefusalReason = iota + 1
	// RefusalUnsupported means the contract version, operation kind or premise
	// shape is not supported by this package.
	RefusalUnsupported
	// RefusalDenied means the current access basis does not cover the requested
	// scope, or the target is not attributable to that scope. It never reveals
	// whether the target exists.
	RefusalDenied
	// RefusalUnavailable means a content reference could not be resolved or
	// recovered at the applicable time. It is used only for reference
	// availability, never for permission or structure problems.
	RefusalUnavailable
	// RefusalConflict means the same identity was admitted before with
	// different content, target or premise. The old binding is never updated.
	RefusalConflict
)

func (r RefusalReason) String() string {
	switch r {
	case RefusalInvalid:
		return "invalid"
	case RefusalUnsupported:
		return "unsupported"
	case RefusalDenied:
		return "denied"
	case RefusalUnavailable:
		return "unavailable"
	case RefusalConflict:
		return "conflict"
	default:
		return "unknown-refusal"
	}
}

// AdmitResult is the result of Admit. Exactly one branch is valid: Accepted
// or Refused. A non-nil error alongside a result is never a domain refusal.
type AdmitResult interface{ isAdmitResult() }

// Accepted is the successful admission branch. It carries the dedicated
// receipt; it does not imply a task exists or that the input was applied,
// answered or started.
type Accepted struct {
	Receipt Receipt
}

// Refused is the deterministic domain refusal branch, shared by Admit and
// Lookup. It is a normal result, never an error.
type Refused struct {
	Reason RefusalReason
}

func (Accepted) isAdmitResult() {}
func (Refused) isAdmitResult()  {}

// LookupResult is the result of Lookup. Exactly one branch is valid: Found,
// Gap or Refused.
type LookupResult interface{ isLookupResult() }

// Found is the lookup branch that returns the original receipt and current
// visible facts.
type Found struct {
	Receipt Receipt
}

// GapReason is a programmatically recognizable reason why a lookup could not
// return the original receipt.
type GapReason uint8

const (
	// GapReasonUnknown means no admission fact was found for the identity in
	// the requested scope. It does not prove the input was never admitted and
	// does not authorize re-dispatch under a new identity.
	GapReasonUnknown GapReason = iota + 1
	// GapReasonUnavailable means the admission fact exists but a referenced
	// content is currently unrecoverable. The acceptance fact is preserved.
	GapReasonUnavailable
)

func (g GapReason) String() string {
	switch g {
	case GapReasonUnknown:
		return "unknown"
	case GapReasonUnavailable:
		return "unavailable"
	default:
		return "unknown-gap"
	}
}

// GapScope names the part of the receipt a Gap affects.
type GapScope uint8

const (
	// GapScopeRecord means the whole receipt is affected (for example, no
	// admission fact was found).
	GapScopeRecord GapScope = iota + 1
	// GapScopeContent means only the referenced content is affected while the
	// rest of the admission fact is preserved.
	GapScopeContent
)

func (s GapScope) String() string {
	switch s {
	case GapScopeRecord:
		return "record"
	case GapScopeContent:
		return "content"
	default:
		return "unknown-scope"
	}
}

// Gap is the lookup branch that reports why the receipt cannot be fully
// returned and the affected scope. It is a normal result, not an error.
type Gap struct {
	Reason GapReason
	Scope  GapScope
}

func (Found) isLookupResult()   {}
func (Refused) isLookupResult() {}
func (Gap) isLookupResult()     {}
