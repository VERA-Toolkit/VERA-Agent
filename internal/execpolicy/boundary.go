// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"errors"
	"fmt"
)

// ErrBoundaryNotAbsolute means a consumer that requires an absolute boundary
// named an axis whose enforcement fact is not full (or was not established at
// all). The consumer must refuse or propagate the error; it must never downgrade
// the requirement to the observed enforcement.
var ErrBoundaryNotAbsolute = errors.New("execpolicy: required absolute boundary is not enforced")

// ErrBoundaryRequirementEmpty means RequireAbsoluteBoundary was called without
// naming any required axis. An empty requirement is refused fail-closed instead
// of passing vacuously: asking for an absolute boundary without saying which
// axes must hold establishes nothing.
var ErrBoundaryRequirementEmpty = errors.New("execpolicy: absolute boundary requirement names no axis")

// BoundaryError names the first required axis that is not enforced as full
// (in the order the caller listed the required axes). Axis is the requested
// axis; Enforcement is the typed fact observed for it, or "" when that axis has
// no statement or is not a guarantee axis. It unwraps to ErrBoundaryNotAbsolute,
// so consumers can match either errors.Is or errors.As.
type BoundaryError struct {
	Axis        Axis
	Enforcement Enforcement
}

// Error renders the bounded machine vocabulary: the sentinel, the axis name and
// the observed enforcement fact. It never includes human promise prose.
func (e *BoundaryError) Error() string {
	return fmt.Sprintf("%s: axis %q (enforcement %q)", ErrBoundaryNotAbsolute.Error(), e.Axis, e.Enforcement)
}

// Unwrap makes every BoundaryError match errors.Is(err, ErrBoundaryNotAbsolute).
func (e *BoundaryError) Unwrap() error { return ErrBoundaryNotAbsolute }

// RequireAbsoluteBoundary is the consumer-side guard for an absolute boundary.
// It takes the effective typed guarantees (for example Guarantees(tiers,
// FileMountPartial(tiers, shellExposed))) and the axes the consumer requires.
//
// The rule is fail-closed and reads only the typed Enforcement facts, never the
// display string:
//   - an empty required set returns an error matching both
//     ErrBoundaryNotAbsolute and ErrBoundaryRequirementEmpty;
//   - a required axis outside the four guarantee axes (file, network, process,
//     cleanup) is refused with a BoundaryError naming it;
//   - every required axis must have at least one Guarantee statement and every
//     statement for it must be exactly EnforcementFull; otherwise the first
//     non-full required axis in caller order is returned as *BoundaryError;
//   - non-required axes are not consulted, and duplicate statements for one axis
//     are conservative (any non-full statement for a required axis refuses).
//
// In this phase process enforcement is always partial, so a consumer that
// requires AxisProcess is always refused. Only a caller that supplies typed
// facts with every required axis full receives nil; a partial fact is never
// treated as full.
func RequireAbsoluteBoundary(guarantees []Guarantee, required ...Axis) error {
	if len(required) == 0 {
		return fmt.Errorf("%w: %w", ErrBoundaryNotAbsolute, ErrBoundaryRequirementEmpty)
	}
	for _, axis := range required {
		if !isGuaranteeAxis(axis) {
			return &BoundaryError{Axis: axis}
		}
		stated := false
		for _, guarantee := range guarantees {
			if guarantee.Axis != axis {
				continue
			}
			stated = true
			if guarantee.Enforcement != EnforcementFull {
				return &BoundaryError{Axis: axis, Enforcement: guarantee.Enforcement}
			}
		}
		if !stated {
			return &BoundaryError{Axis: axis}
		}
	}
	return nil
}

// isGuaranteeAxis reports whether axis is one of the four axes a Guarantee can
// state. Refusal-only axes (policy, input, enforcement) have no guarantee fact
// and can never satisfy an absolute-boundary requirement.
func isGuaranteeAxis(axis Axis) bool {
	switch axis {
	case AxisFile, AxisNetwork, AxisProcess, AxisCleanup:
		return true
	default:
		return false
	}
}
