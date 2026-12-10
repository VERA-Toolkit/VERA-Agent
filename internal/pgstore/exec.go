// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

var _ execstore.Store = (*Store)(nil)

// execPlanColumns is the explicit plan column list shared by every read-back, so
// a scan can never silently drift from the write shape.
const execPlanColumns = `plan_id, project_id, project_task_id, owner_subject_id,
	assignee_id, goal, status, created_at, updated_at`

// execStepColumns is the explicit step column list shared by the insert and the
// read. There is deliberately no update or delete statement in this package.
const execStepColumns = `step_id, plan_id, seq, description, status, result, updated_at`

const (
	// insertExecPlanSQL always creates a draft plan; status transitions go
	// through updateExecPlanStatusSQL only.
	insertExecPlanSQL = `INSERT INTO exec.task_plans
		(plan_id, project_id, project_task_id, owner_subject_id, assignee_id, goal, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING ` + execPlanColumns

	// updateExecPlanStatusSQL is the single writable plan path (the supervisor
	// is its only caller). It refreshes updated_at in the same statement.
	updateExecPlanStatusSQL = `UPDATE exec.task_plans SET status = $2, updated_at = now()
		WHERE plan_id = $1
		RETURNING ` + execPlanColumns

	// execPlanLockSQL serializes AppendStep's seq assignment per plan. The lock
	// key hashes the canonical (lowercase hyphenated) plan id text, so the
	// accepted 32-hex and hyphenated spellings of one plan take the same lock
	// while appends to different plans do not block each other.
	execPlanLockSQL = `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`

	// nextExecStepSeqSQL assigns the next contiguous per-plan seq. It is safe
	// under execPlanLockSQL and starts at 1 for a plan with no steps.
	nextExecStepSeqSQL = `SELECT COALESCE(MAX(seq), 0) + 1 FROM exec.task_steps WHERE plan_id = $1`

	// insertExecStepSQL appends exactly one step row. There is no UPDATE or
	// DELETE statement for exec.task_steps anywhere in this package.
	insertExecStepSQL = `INSERT INTO exec.task_steps (` + execStepColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, now())
		RETURNING ` + execStepColumns

	// listExecStepsSQL returns one plan's steps in seq order.
	listExecStepsSQL = `SELECT ` + execStepColumns + `
		FROM exec.task_steps WHERE plan_id = $1 ORDER BY seq ASC`
)

// CreatePlan implements execstore.Store. It inserts one draft plan and returns
// the stored row with its server-assigned id and timestamps.
func (s *Store) CreatePlan(ctx context.Context, params execstore.CreatePlanParams) (execstore.Plan, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return execstore.Plan{}, ErrNotConnected
	}
	if err := params.Validate(); err != nil {
		return execstore.Plan{}, err
	}
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return execstore.Plan{}, fmt.Errorf("pgstore: generate plan id: %w", err)
	}
	projectUUID, err := execUUID(params.ProjectID)
	if err != nil {
		return execstore.Plan{}, err
	}
	projectTaskUUID, err := execOptionalUUID(params.ProjectTaskID)
	if err != nil {
		return execstore.Plan{}, err
	}
	assigneeUUID, err := execOptionalUUID(params.AssigneeID)
	if err != nil {
		return execstore.Plan{}, err
	}
	row := s.pool.pool.QueryRow(ctx, insertExecPlanSQL,
		pgtype.UUID{Bytes: raw, Valid: true},
		projectUUID,
		projectTaskUUID,
		params.OwnerSubjectID,
		assigneeUUID,
		params.Goal,
		string(execstore.PlanDraft),
	)
	return scanExecPlan(row)
}

// UpdatePlanStatus implements execstore.Store. The supervisor is the only
// caller; a missing plan is ErrNotFound, never a silent no-op.
func (s *Store) UpdatePlanStatus(ctx context.Context, planID string, status execstore.PlanStatus) (execstore.Plan, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return execstore.Plan{}, ErrNotConnected
	}
	if err := execstore.ValidateUpdatePlanStatus(planID, status); err != nil {
		return execstore.Plan{}, err
	}
	planUUID, err := execUUID(planID)
	if err != nil {
		return execstore.Plan{}, err
	}
	row := s.pool.pool.QueryRow(ctx, updateExecPlanStatusSQL, planUUID, string(status))
	return scanExecPlan(row)
}

// AppendStep implements execstore.Store by appending exactly one step row. A
// per-plan advisory lock keyed by the canonical plan id assigns the next
// contiguous seq; the intra-schema foreign key refuses a step whose plan does
// not exist.
func (s *Store) AppendStep(ctx context.Context, params execstore.AppendStepParams) (execstore.Step, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return execstore.Step{}, ErrNotConnected
	}
	if err := params.Validate(); err != nil {
		return execstore.Step{}, err
	}
	stepID, err := storeid.NewUUIDv4()
	if err != nil {
		return execstore.Step{}, fmt.Errorf("pgstore: generate step id: %w", err)
	}
	planUUID, err := execUUID(params.PlanID)
	if err != nil {
		return execstore.Step{}, err
	}

	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return execstore.Step{}, fmt.Errorf("%w: begin: %v", ErrConnect, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()

	// The lock parameter is the canonical text form, so two textual spellings
	// of the same plan serialize instead of both computing MAX(seq)+1.
	if _, err := tx.Exec(ctx, execPlanLockSQL, formatUUID(planUUID.Bytes)); err != nil {
		return execstore.Step{}, classifyExecErr(err)
	}
	var seq int
	if err := tx.QueryRow(ctx, nextExecStepSeqSQL, planUUID).Scan(&seq); err != nil {
		return execstore.Step{}, classifyExecErr(err)
	}
	step, err := scanExecStep(tx.QueryRow(ctx, insertExecStepSQL,
		pgtype.UUID{Bytes: stepID, Valid: true},
		planUUID,
		seq,
		params.Description,
		string(params.EffectiveStatus()),
		execResult(params.Result),
	))
	if err != nil {
		return execstore.Step{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return execstore.Step{}, fmt.Errorf("%w: commit: %v", execstore.ErrStore, err)
	}
	committed = true
	return step, nil
}

// ListSteps implements execstore.Store. It returns one plan's steps ordered by
// seq ascending.
func (s *Store) ListSteps(ctx context.Context, planID string) ([]execstore.Step, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return nil, ErrNotConnected
	}
	if err := execstore.ValidateListStepsPlanID(planID); err != nil {
		return nil, err
	}
	planUUID, err := execUUID(planID)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.pool.Query(ctx, listExecStepsSQL, planUUID)
	if err != nil {
		return nil, classifyExecErr(err)
	}
	defer rows.Close()

	steps := make([]execstore.Step, 0)
	for rows.Next() {
		step, err := scanExecStep(rows)
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	if err := rows.Err(); err != nil {
		return nil, classifyExecErr(err)
	}
	return steps, nil
}

// scanExecPlan reads one plan row in execPlanColumns order. A missing row is
// ErrNotFound.
func scanExecPlan(row pgx.Row) (execstore.Plan, error) {
	var (
		planID        pgtype.UUID
		projectID     pgtype.UUID
		projectTaskID pgtype.UUID
		ownerSubject  string
		assigneeID    pgtype.UUID
		goal          string
		status        string
		createdAt     time.Time
		updatedAt     time.Time
	)
	err := row.Scan(&planID, &projectID, &projectTaskID, &ownerSubject, &assigneeID,
		&goal, &status, &createdAt, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return execstore.Plan{}, execstore.ErrNotFound
	}
	if err != nil {
		return execstore.Plan{}, classifyExecErr(err)
	}
	return execstore.Plan{
		PlanID:         formatUUID(planID.Bytes),
		ProjectID:      formatUUID(projectID.Bytes),
		ProjectTaskID:  formatOptionalUUID(projectTaskID),
		OwnerSubjectID: ownerSubject,
		AssigneeID:     formatOptionalUUID(assigneeID),
		Goal:           goal,
		Status:         execstore.PlanStatus(status),
		CreatedAt:      createdAt,
		UpdatedAt:      updatedAt,
	}, nil
}

// scanExecStep reads one step row in execStepColumns order.
func scanExecStep(row pgx.Row) (execstore.Step, error) {
	var (
		stepID      pgtype.UUID
		planID      pgtype.UUID
		seq         int
		description string
		status      string
		result      []byte
		updatedAt   time.Time
	)
	err := row.Scan(&stepID, &planID, &seq, &description, &status, &result, &updatedAt)
	if err != nil {
		return execstore.Step{}, classifyExecErr(err)
	}
	return execstore.Step{
		StepID:      formatUUID(stepID.Bytes),
		PlanID:      formatUUID(planID.Bytes),
		Seq:         seq,
		Description: description,
		Status:      execstore.StepStatus(status),
		Result:      result,
		UpdatedAt:   updatedAt,
	}, nil
}

// classifyExecErr maps driver failures to the execstore identities without
// leaking driver text into the caller's classification.
func classifyExecErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %v", execstore.ErrConflict, err)
		case "23503": // foreign_key_violation: the plan does not exist
			return fmt.Errorf("%w: %v", execstore.ErrNotFound, err)
		case "23514": // check_violation
			return fmt.Errorf("%w: %v", execstore.ErrInvalid, err)
		case "42501": // insufficient_privilege
			return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		case "42P01", "3F000": // undefined_table, invalid_schema_name
			return fmt.Errorf("%w: %v", ErrNotMigrated, err)
		}
	}
	return fmt.Errorf("%w: %v", execstore.ErrStore, err)
}

// execUUID converts a validated canonical UUID string to the uuid column type.
// The request validation rejects malformed ids first; a parse failure is still
// returned explicitly instead of becoming a zero UUID with a swallowed error.
func execUUID(value string) (pgtype.UUID, error) {
	raw, err := parseUUID(value)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("%w: %v", execstore.ErrInvalid, err)
	}
	return pgtype.UUID{Bytes: raw, Valid: true}, nil
}

// execOptionalUUID converts an optional validated UUID string; empty is NULL.
func execOptionalUUID(value string) (pgtype.UUID, error) {
	if value == "" {
		return pgtype.UUID{}, nil
	}
	return execUUID(value)
}

// formatOptionalUUID renders an absent uuid column as the empty string.
func formatOptionalUUID(u pgtype.UUID) string {
	if !u.Valid {
		return ""
	}
	return formatUUID(u.Bytes)
}

// execResult passes a nil JSON result as SQL NULL and raw JSON bytes otherwise.
func execResult(result []byte) any {
	if result == nil {
		return nil
	}
	return result
}
