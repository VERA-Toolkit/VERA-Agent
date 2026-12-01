// SPDX-License-Identifier: Apache-2.0

package assembly

import (
	"context"
	"errors"
	"fmt"
)

// Source identifies the trusted origin of an assembly. It is bound by the
// host composition root and is never taken from caller self-reporting.
type Source string

// Principal is the acting principal resolved by the host. It is never
// self-reported by the caller and is never derived from request-body content.
type Principal string

// Object identifies the target object (work) the assembly is for.
type Object string

// Version is the applicable content version.
type Version string

// Reference is a referenced basis that must match the current criterion.
type Reference string

// BoundSource is the host-injected trusted binding: which source this
// operation may consume and which principal is acting on its behalf. The zero
// value binds nothing; Judge refuses an incomplete binding (fail-closed)
// without reading the criterion.
type BoundSource struct {
	Source    Source
	Principal Principal
}

// Material is the assembly material under judgment. Source and principal are
// deliberately not part of it: they come from the injected BoundSource, never
// from the material itself.
type Material struct {
	Object    Object
	Version   Version
	Reference Reference
}

// Criterion is the current governing criterion read at judgment time. It
// authorizes exactly one source/object/version/reference binding.
type Criterion struct {
	Source    Source
	Object    Object
	Version   Version
	Reference Reference
}

// CriterionReader reads the current criterion for source. A non-nil error is a
// technical read failure; it must stay distinguishable from a Refused result
// and it never authorizes the operation.
type CriterionReader interface {
	Read(ctx context.Context, source Source) (Criterion, error)
}

// Sentinel errors identify infrastructure failures. Callers classify them with
// errors.Is, never by matching error text.
var (
	// ErrCriterionReaderMissing means no criterion reader is configured.
	ErrCriterionReaderMissing = errors.New("assembly: criterion reader is required")
	// ErrCriterionReadFailed means the reader returned an error while reading
	// the current criterion.
	ErrCriterionReadFailed = errors.New("assembly: criterion read failed")
)

// Result is the outcome of Judge: exactly one of Allowed or Refused.
type Result interface{ isResult() }

// Allowed is the local assembly result when the current criterion covers the
// bound source and the material. It carries the consumed criterion for the
// caller's record; it grants no production execution permission.
type Allowed struct {
	Criterion Criterion
}

// Refused is a deterministic domain refusal. It is a normal result, never an
// error.
type Refused struct {
	Reason Reason
}

func (Allowed) isResult() {}
func (Refused) isResult() {}

// Reason is a programmatically recognizable refusal reason. Callers switch on
// this value, never on error text.
type Reason uint8

const (
	// ReasonBindingMissing means the host did not inject a complete trusted
	// source binding (source or principal is empty): fail-closed.
	ReasonBindingMissing Reason = iota + 1
	// ReasonMaterialMissing means the assembly material is incomplete
	// (object, version or reference is empty).
	ReasonMaterialMissing
	// ReasonCriterionMissing means the current criterion is absent or empty. A
	// criterion read error is not this reason; it is a technical error.
	ReasonCriterionMissing
	// ReasonSourceMismatch means the criterion's source is not the bound
	// trusted source.
	ReasonSourceMismatch
	// ReasonObjectMismatch means the criterion's object does not match the
	// material.
	ReasonObjectMismatch
	// ReasonVersionMismatch means the criterion's version does not match the
	// material.
	ReasonVersionMismatch
	// ReasonReferenceMismatch means the criterion's reference does not match
	// the material.
	ReasonReferenceMismatch
)

func (r Reason) String() string {
	switch r {
	case ReasonBindingMissing:
		return "binding-missing"
	case ReasonMaterialMissing:
		return "material-missing"
	case ReasonCriterionMissing:
		return "criterion-missing"
	case ReasonSourceMismatch:
		return "source-mismatch"
	case ReasonObjectMismatch:
		return "object-mismatch"
	case ReasonVersionMismatch:
		return "version-mismatch"
	case ReasonReferenceMismatch:
		return "reference-mismatch"
	default:
		return "unknown-reason"
	}
}

// Judge consumes the current criterion and the host-bound source and returns
// exactly one branch: Allowed or Refused. A technical error is returned only
// when the domain cannot give a definite answer (the criterion reader is
// missing or its read failed); such an error never authorizes the protected
// action.
//
// The check order is deliberate: the host binding is checked first (fail-closed
// when incomplete), then the material, then the criterion is read, then each
// part of the binding is checked against the current criterion.
func Judge(ctx context.Context, bound BoundSource, material Material, reader CriterionReader) (Result, error) {
	if bound.Source == "" || bound.Principal == "" {
		return Refused{Reason: ReasonBindingMissing}, nil
	}
	if material.Object == "" || material.Version == "" || material.Reference == "" {
		return Refused{Reason: ReasonMaterialMissing}, nil
	}
	if reader == nil {
		return nil, ErrCriterionReaderMissing
	}

	criterion, err := reader.Read(ctx, bound.Source)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCriterionReadFailed, err)
	}

	switch {
	case criterion == (Criterion{}):
		return Refused{Reason: ReasonCriterionMissing}, nil
	case criterion.Source != bound.Source:
		return Refused{Reason: ReasonSourceMismatch}, nil
	case criterion.Object != material.Object:
		return Refused{Reason: ReasonObjectMismatch}, nil
	case criterion.Version != material.Version:
		return Refused{Reason: ReasonVersionMismatch}, nil
	case criterion.Reference != material.Reference:
		return Refused{Reason: ReasonReferenceMismatch}, nil
	default:
		return Allowed{Criterion: criterion}, nil
	}
}
