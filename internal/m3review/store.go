// SPDX-License-Identifier: Apache-2.0

package m3review

import (
	"context"
	"errors"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// List limits for a task's decision history.
const (
	// DefaultDecisionListLimit is the page size used when the caller does not
	// ask for one.
	DefaultDecisionListLimit = 50
	// MaxDecisionListLimit bounds one task decision page.
	MaxDecisionListLimit = 100
)

// Store error identities. Callers classify them with errors.Is.
var (
	// ErrStoreInvalid reports a store request that is structurally invalid
	// (missing scope or task, out-of-range limit, malformed record).
	ErrStoreInvalid = errors.New("m3review: store request is invalid")
	// ErrConflict reports an operation id already used for a different decision.
	ErrConflict = errors.New("m3review: operation id was reused for a different review decision")
)

// Store is the dialect-neutral persistence seam of review decisions.
//
// PostgreSQL is the authority for any acceptance claim; the single-user SQLite
// bootstrap backend exists only so one device can run with no external service.
// Every method is scoped by the trusted access scope: a decision written in one
// scope is never returned to another.
type Store interface {
	// CreateDecision persists record and reports whether it replayed an
	// existing decision with the same operation id and request fingerprint.
	// Reusing an operation id for different facts is ErrConflict.
	CreateDecision(ctx context.Context, scope sessioninput.Scope, record Record) (Record, bool, error)

	// LatestDecisionByCandidate returns the newest decision bound to exactly
	// the candidate identified by taskID and the candidate manifest digest. It
	// returns found=false when no decision exists for that exact candidate; an
	// older candidate's decision is never returned.
	LatestDecisionByCandidate(ctx context.Context, scope sessioninput.Scope, taskID, manifestSHA256 string) (Record, bool, error)

	// ListDecisionsByTask returns the decision history of one task (the M3
	// task/run identity carried in the candidate manifest), newest first.
	ListDecisionsByTask(ctx context.Context, scope sessioninput.Scope, taskID string, limit int) ([]Record, error)
}

// ValidateCreateScopeAndRecord is the shared store-side precondition for
// CreateDecision.
func ValidateCreateScopeAndRecord(scope sessioninput.Scope, record Record) error {
	if scope == "" {
		return ErrStoreInvalid
	}
	if err := record.Validate(); err != nil {
		return err
	}
	return nil
}

// NormalizeListLimit maps a caller limit onto the bounded page size. Zero keeps
// the default; anything else outside [1, MaxDecisionListLimit] is
// ErrStoreInvalid.
func NormalizeListLimit(limit int) (int, error) {
	if limit == 0 {
		return DefaultDecisionListLimit, nil
	}
	if limit < 1 || limit > MaxDecisionListLimit {
		return 0, ErrStoreInvalid
	}
	return limit, nil
}
