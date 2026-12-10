// SPDX-License-Identifier: Apache-2.0

// Package execstore is the dialect-neutral seam for the bootstrap exec layer
// (doc19 §六/§七): task plans and their append-only task steps.
//
// The exec layer is where the agent group's runtime state lives (ADR-053 §六:
// the group must not keep progress in memory). PostgreSQL is the authority: the
// exec tables are created by the vera-agent maintenance migration (v8) and
// written by the supervisor (plan status) and workers (step append). The
// single-user SQLite bootstrap backend has NO exec layer; every call on such a
// backend returns ErrUnsupported instead of silently succeeding (Unsupported).
//
// Bootstrap boundary: doc19 §六 approved this physical carry for phases 2/3 and
// it is not the final contract. doc19 §七 declares foreign keys from task_plans
// to the middle-platform tables (projects/project_tasks/subjects); the agent
// bootstrap library has none of those tables, so the migrated columns keep the
// §七 shapes but the cross-schema references are intentionally unenforced. The
// only enforced reference is task_steps.plan_id -> task_plans.plan_id. The
// stage-4 中台 takeover review decides the final referential integrity.
//
// Append-only: the interface exposes no update or delete operation for a step.
// AppendStep assigns a contiguous per-plan seq and ListSteps returns steps
// ordered by seq. Plan status has exactly one writable path, UpdatePlanStatus,
// and the supervisor is its only caller.
package execstore

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// PlanStatus is the frozen task_plans.status vocabulary of doc19 §六/§七.
type PlanStatus string

// Frozen plan status values (doc19 §六 首版冻结清单).
const (
	PlanDraft      PlanStatus = "draft"
	PlanApproved   PlanStatus = "approved"
	PlanInProgress PlanStatus = "in_progress"
	PlanCompleted  PlanStatus = "completed"
	PlanFailed     PlanStatus = "failed"
	PlanCancelled  PlanStatus = "cancelled"
)

// Valid reports whether s is one of the frozen plan status values.
func (s PlanStatus) Valid() bool {
	switch s {
	case PlanDraft, PlanApproved, PlanInProgress, PlanCompleted, PlanFailed, PlanCancelled:
		return true
	default:
		return false
	}
}

// StepStatus is the frozen task_steps.status vocabulary of doc19 §六/§七.
type StepStatus string

// Frozen step status values (doc19 §六 首版冻结清单).
const (
	StepPending    StepStatus = "pending"
	StepInProgress StepStatus = "in_progress"
	StepDone       StepStatus = "done"
	StepFailed     StepStatus = "failed"
	StepSkipped    StepStatus = "skipped"
)

// Valid reports whether s is one of the frozen step status values.
func (s StepStatus) Valid() bool {
	switch s {
	case StepPending, StepInProgress, StepDone, StepFailed, StepSkipped:
		return true
	default:
		return false
	}
}

// Plan is one durable exec.task_plans row. PlanID, CreatedAt and UpdatedAt are
// assigned by the store; the caller supplies the identities and the goal.
type Plan struct {
	PlanID         string
	ProjectID      string
	ProjectTaskID  string
	OwnerSubjectID string
	AssigneeID     string
	Goal           string
	Status         PlanStatus
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Step is one durable exec.task_steps row. StepID, Seq and UpdatedAt are
// assigned by the store on append; the caller supplies the plan, description,
// status and optional JSON result.
type Step struct {
	StepID      string
	PlanID      string
	Seq         int
	Description string
	Status      StepStatus
	Result      []byte
	UpdatedAt   time.Time
}

// Store is the dialect-neutral exec-layer persistence seam.
//
// PostgreSQL is the authority for any acceptance claim. The single-user SQLite
// bootstrap backend does not implement this seam at all (Unsupported).
//
// UpdatePlanStatus is the only plan mutation path and the supervisor is its only
// caller. AppendStep is the only step write path: there is deliberately no
// UpdateStep or DeleteStep, so a committed step row is never rewritten.
type Store interface {
	// CreatePlan persists one new plan in the draft status and returns the
	// stored row with its server-assigned id and timestamps.
	CreatePlan(ctx context.Context, params CreatePlanParams) (Plan, error)

	// UpdatePlanStatus sets the plan status and refreshes its updated_at. It is
	// the single writable plan path and only the supervisor calls it.
	UpdatePlanStatus(ctx context.Context, planID string, status PlanStatus) (Plan, error)

	// AppendStep appends one new step row to the plan, assigning the next
	// contiguous seq (starting at 1). It never updates or deletes an existing
	// step.
	AppendStep(ctx context.Context, params AppendStepParams) (Step, error)

	// ListSteps returns every step of one plan ordered by seq ascending.
	ListSteps(ctx context.Context, planID string) ([]Step, error)
}

// CreatePlanParams is the input of Store.CreatePlan. A new plan always starts in
// the draft status: status transitions go through UpdatePlanStatus only.
type CreatePlanParams struct {
	// ProjectID is the doc19 §七 project identity. During bootstrap it is a
	// caller-supplied placeholder (the middleware projects table does not exist
	// in this library yet) but it is still required and must be a UUID.
	ProjectID string
	// ProjectTaskID is the optional shared-layer task identity.
	ProjectTaskID string
	// OwnerSubjectID is the plan owner (the supervisor in a group run).
	OwnerSubjectID string
	// AssigneeID is the optional executing agent instance identity (UUID).
	AssigneeID string
	// Goal is the human-readable plan goal.
	Goal string
}

// AppendStepParams is the input of Store.AppendStep.
type AppendStepParams struct {
	// PlanID is the parent plan (UUID, must already exist).
	PlanID string
	// Description is the step description.
	Description string
	// Status is the initial step status; empty means pending.
	Status StepStatus
	// Result is the optional JSON result; nil stores SQL NULL.
	Result []byte
}

// EffectiveStatus is the status AppendStep stores: an empty Status means
// pending.
func (p AppendStepParams) EffectiveStatus() StepStatus {
	if p.Status == "" {
		return StepPending
	}
	return p.Status
}

// Error identities returned by this package. Callers classify failures with
// errors.Is rather than by matching error text.
var (
	// ErrInvalid reports a structurally invalid request (missing or malformed
	// identity, empty goal/description, unknown status, malformed JSON result).
	ErrInvalid = errors.New("execstore: request is invalid")
	// ErrNotFound reports a plan that does not exist.
	ErrNotFound = errors.New("execstore: plan not found")
	// ErrConflict reports an already-used plan or step identity.
	ErrConflict = errors.New("execstore: identity already exists")
	// ErrUnsupported reports a backend that has no exec layer at all. It is
	// never a silent success: the bootstrap SQLite path returns it from every
	// operation.
	ErrUnsupported = errors.New("execstore: backend does not support the exec layer")
	// ErrStore reports a failed store statement whose class is not one of the
	// identities above.
	ErrStore = errors.New("execstore: store statement failed")
)

// Unsupported is an explicit "this backend has no exec layer" Store. Every
// operation fails with ErrUnsupported and names the refused operation; nothing
// is silently accepted, buffered or forgotten.
type Unsupported struct {
	// Backend names the refusing backend so a mis-wired caller can see which
	// one refused. Empty defaults to "this backend".
	Backend string
}

var _ Store = Unsupported{}

// CreatePlan implements Store by refusing explicitly.
func (u Unsupported) CreatePlan(_ context.Context, _ CreatePlanParams) (Plan, error) {
	return Plan{}, u.refuse("CreatePlan")
}

// UpdatePlanStatus implements Store by refusing explicitly.
func (u Unsupported) UpdatePlanStatus(_ context.Context, _ string, _ PlanStatus) (Plan, error) {
	return Plan{}, u.refuse("UpdatePlanStatus")
}

// AppendStep implements Store by refusing explicitly.
func (u Unsupported) AppendStep(_ context.Context, _ AppendStepParams) (Step, error) {
	return Step{}, u.refuse("AppendStep")
}

// ListSteps implements Store by refusing explicitly.
func (u Unsupported) ListSteps(_ context.Context, _ string) ([]Step, error) {
	return nil, u.refuse("ListSteps")
}

// refuse builds the ErrUnsupported error for one operation.
func (u Unsupported) refuse(op string) error {
	backend := u.Backend
	if backend == "" {
		backend = "this backend"
	}
	return fmt.Errorf("%w: %s has no exec layer (%s)", ErrUnsupported, backend, op)
}
