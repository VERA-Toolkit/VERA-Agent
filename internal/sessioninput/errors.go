// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"errors"
	"fmt"
)

// Stage identifies the point at which an operation's outcome became
// indeterminate. It describes the caller's knowledge boundary, not a database
// state.
type Stage uint8

const (
	// StageCommit means the outcome of the admission transaction's commit is
	// unknown: the write may or may not have become durable.
	StageCommit Stage = iota + 1
)

func (s Stage) String() string {
	switch s {
	case StageCommit:
		return "commit"
	default:
		return "unknown-stage"
	}
}

// ErrIndeterminate is wrapped by a Store when a transaction's outcome cannot
// be determined (for example, the connection was lost during commit). Callers
// detect it with errors.Is and must treat the operation as "outcome unknown",
// never as accepted or refused.
var ErrIndeterminate = errors.New("sessioninput: indeterminate outcome")

// ErrIdentityExists is returned by a Store when a create or bind is attempted
// for an identity that already has an admission record. The domain avoids
// this by reading first inside the same transaction; the error is a defensive
// store invariant for concurrent implementations.
var ErrIdentityExists = errors.New("sessioninput: identity already admitted")

// IndeterminateError reports that an admission's outcome could not be
// determined. It preserves the original identity and the stage at which the
// outcome became ambiguous, wrapping the underlying cause. Callers recognize
// it with errors.As(err, *IndeterminateError); it never proves the input was
// not admitted.
type IndeterminateError struct {
	Identity Identity
	Stage    Stage
	Cause    error
}

func (e *IndeterminateError) Error() string {
	if e.Cause == nil {
		return fmt.Sprintf("sessioninput: indeterminate outcome at %s for identity %s", e.Stage, e.Identity)
	}
	return fmt.Sprintf("sessioninput: indeterminate outcome at %s for identity %s: %v", e.Stage, e.Identity, e.Cause)
}

// Unwrap returns the underlying cause.
func (e *IndeterminateError) Unwrap() error { return e.Cause }
