// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
)

// These tests exercise the real PostgreSQL exec store. They are skipped with a
// prominent message unless VERA_TEST_PG_DSN is set; a green run without that
// variable proves nothing about PostgreSQL behavior.

const (
	execTestProjectID      = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	execTestOwnerSubjectID = "bootstrap-supervisor"
)

func execStore(t *testing.T) *Store {
	t.Helper()
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	return connectPool(t, dsn).NewStore()
}

func execCreatePlan(t *testing.T, store *Store) execstore.Plan {
	t.Helper()
	plan, err := store.CreatePlan(context.Background(), execstore.CreatePlanParams{
		ProjectID:      execTestProjectID,
		OwnerSubjectID: execTestOwnerSubjectID,
		Goal:           "read two workspace files and aggregate the results",
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	return plan
}

// TestExecSchemaCoexistsWithSignalSchema asserts the migrated v8 shape: the exec
// schema and its two doc19 §七 tables coexist with the stage-2 signal schema,
// and every doc19 column is present in order.
func TestExecSchemaCoexistsWithSignalSchema(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)

	ctx := context.Background()
	for _, table := range []struct {
		schema string
		name   string
		cols   []string
	}{
		{"exec", "task_plans", []string{
			"plan_id", "project_id", "project_task_id", "owner_subject_id", "assignee_id",
			"goal", "status", "created_at", "updated_at",
		}},
		{"exec", "task_steps", []string{
			"step_id", "plan_id", "seq", "description", "status", "result", "updated_at",
		}},
	} {
		rows, err := p.pool.Query(ctx, `SELECT column_name FROM information_schema.columns
			WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position`, table.schema, table.name)
		if err != nil {
			t.Fatalf("read %s.%s columns: %v", table.schema, table.name, err)
		}
		var got []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				t.Fatalf("scan %s.%s column: %v", table.schema, table.name, err)
			}
			got = append(got, name)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("iterate %s.%s columns: %v", table.schema, table.name, err)
		}
		if len(got) != len(table.cols) {
			t.Fatalf("%s.%s columns = %v; want %v", table.schema, table.name, got, table.cols)
		}
		for i := range table.cols {
			if got[i] != table.cols[i] {
				t.Fatalf("%s.%s columns = %v; want %v", table.schema, table.name, got, table.cols)
			}
		}
	}

	// The stage-2 signal schema is still there: v8 appended a second shared
	// schema and touched nothing that existed before it.
	var signalSchema bool
	if err := p.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM information_schema.tables WHERE table_schema = 'signal' AND table_name = 'signal_log'
	)`).Scan(&signalSchema); err != nil {
		t.Fatalf("read signal.signal_log existence: %v", err)
	}
	if !signalSchema {
		t.Fatal("signal.signal_log disappeared from the v8 migration")
	}
}

// TestExecCreatePlanAndUpdateStatus is AC2's plan half: a plan is created in
// draft and its status is updatable through the single writable plan path.
func TestExecCreatePlanAndUpdateStatus(t *testing.T) {
	store := execStore(t)
	ctx := context.Background()

	plan := execCreatePlan(t, store)
	if plan.PlanID == "" {
		t.Fatal("CreatePlan returned an empty plan id")
	}
	if plan.Status != execstore.PlanDraft {
		t.Fatalf("new plan status = %q; want %q", plan.Status, execstore.PlanDraft)
	}
	if plan.ProjectID != execTestProjectID {
		t.Fatalf("plan project id = %q; want %q", plan.ProjectID, execTestProjectID)
	}
	if plan.CreatedAt.IsZero() || plan.UpdatedAt.IsZero() {
		t.Fatalf("plan timestamps = (%v,%v); want non-zero", plan.CreatedAt, plan.UpdatedAt)
	}
	if plan.UpdatedAt.Before(plan.CreatedAt) {
		t.Fatalf("plan updated_at %v is before created_at %v", plan.UpdatedAt, plan.CreatedAt)
	}

	updated, err := store.UpdatePlanStatus(ctx, plan.PlanID, execstore.PlanInProgress)
	if err != nil {
		t.Fatalf("UpdatePlanStatus: %v", err)
	}
	if updated.Status != execstore.PlanInProgress {
		t.Fatalf("updated status = %q; want %q", updated.Status, execstore.PlanInProgress)
	}
	if updated.UpdatedAt.Before(plan.UpdatedAt) {
		t.Fatalf("updated_at went backwards: %v -> %v", plan.UpdatedAt, updated.UpdatedAt)
	}

	// The update is durable: read it back through a fresh statement.
	planUUID := pgtype.UUID{Bytes: mustParseExecUUID(t, plan.PlanID), Valid: true}
	var storedStatus string
	var storedUpdatedAt time.Time
	if err := store.pool.pool.QueryRow(ctx,
		`SELECT status, updated_at FROM exec.task_plans WHERE plan_id = $1`, planUUID,
	).Scan(&storedStatus, &storedUpdatedAt); err != nil {
		t.Fatalf("read stored plan: %v", err)
	}
	if storedStatus != string(execstore.PlanInProgress) {
		t.Fatalf("stored plan status = %q; want %q", storedStatus, execstore.PlanInProgress)
	}
	if !storedUpdatedAt.Equal(updated.UpdatedAt) {
		t.Fatalf("stored updated_at = %v; returned %v", storedUpdatedAt, updated.UpdatedAt)
	}

	// A missing plan is an explicit not-found, not a silent no-op update.
	missing := "00000000-0000-0000-0000-000000000001"
	if _, err := store.UpdatePlanStatus(ctx, missing, execstore.PlanCompleted); !errors.Is(err, execstore.ErrNotFound) {
		t.Fatalf("UpdatePlanStatus(missing) = %v; want ErrNotFound", err)
	}
}

// TestExecAppendStepIsAppendOnlyAndContiguous is AC2's step half: steps are only
// appended, each append gets the next contiguous seq, and ListSteps returns them
// ordered. A step row is never rewritten because no update/delete path exists.
func TestExecAppendStepIsAppendOnlyAndContiguous(t *testing.T) {
	store := execStore(t)
	ctx := context.Background()
	plan := execCreatePlan(t, store)

	descriptions := []string{"read workspace/A.md", "read workspace/B.md", "aggregate both results"}
	for i, description := range descriptions {
		step, err := store.AppendStep(ctx, execstore.AppendStepParams{
			PlanID:      plan.PlanID,
			Description: description,
			Result:      []byte(`{"index":` + strconv.Itoa(i) + `}`),
		})
		if err != nil {
			t.Fatalf("AppendStep %d: %v", i, err)
		}
		if want := i + 1; step.Seq != want {
			t.Fatalf("AppendStep %d seq = %d; want %d", i, step.Seq, want)
		}
		if step.StepID == "" || step.PlanID != plan.PlanID {
			t.Fatalf("AppendStep %d identities = (%q,%q); want a step id and plan %q", i, step.StepID, step.PlanID, plan.PlanID)
		}
		if step.Status != execstore.StepPending {
			t.Fatalf("AppendStep %d status = %q; want %q (empty status defaults to pending)", i, step.Status, execstore.StepPending)
		}
		// PostgreSQL jsonb returns normalized text, so assert the decoded value.
		var result struct {
			Index int `json:"index"`
		}
		if err := json.Unmarshal(step.Result, &result); err != nil {
			t.Fatalf("AppendStep %d result %s is not JSON: %v", i, step.Result, err)
		}
		if result.Index != i {
			t.Fatalf("AppendStep %d result index = %d; want %d", i, result.Index, i)
		}
	}

	steps, err := store.ListSteps(ctx, plan.PlanID)
	if err != nil {
		t.Fatalf("ListSteps: %v", err)
	}
	if len(steps) != len(descriptions) {
		t.Fatalf("ListSteps returned %d steps; want %d", len(steps), len(descriptions))
	}
	for i, step := range steps {
		if step.Seq != i+1 {
			t.Fatalf("ListSteps[%d].Seq = %d; want %d", i, step.Seq, i+1)
		}
		if step.Description != descriptions[i] {
			t.Fatalf("ListSteps[%d].Description = %q; want %q", i, step.Description, descriptions[i])
		}
	}

	// Appending to a missing plan is an explicit not-found (the intra-schema
	// foreign key refuses the row), not an orphan step.
	missing := "00000000-0000-0000-0000-000000000002"
	if _, err := store.AppendStep(ctx, execstore.AppendStepParams{
		PlanID: missing, Description: "orphan",
	}); !errors.Is(err, execstore.ErrNotFound) {
		t.Fatalf("AppendStep(missing plan) = %v; want ErrNotFound", err)
	}
}

// TestExecStepSeqStartsAtOnePerPlan proves seq is per plan, not global.
func TestExecStepSeqStartsAtOnePerPlan(t *testing.T) {
	store := execStore(t)
	ctx := context.Background()
	first := execCreatePlan(t, store)
	second := execCreatePlan(t, store)

	firstStep, err := store.AppendStep(ctx, execstore.AppendStepParams{PlanID: first.PlanID, Description: "first plan step"})
	if err != nil {
		t.Fatalf("AppendStep(first): %v", err)
	}
	secondStep, err := store.AppendStep(ctx, execstore.AppendStepParams{PlanID: second.PlanID, Description: "second plan step"})
	if err != nil {
		t.Fatalf("AppendStep(second): %v", err)
	}
	if firstStep.Seq != 1 || secondStep.Seq != 1 {
		t.Fatalf("first append seqs = (%d,%d); want (1,1) (seq is per plan)", firstStep.Seq, secondStep.Seq)
	}
}

// TestExecInvalidRequestsAreRejectedBeforeWrite pins the ErrInvalid classes the
// store validates before touching the database.
func TestExecInvalidRequestsAreRejectedBeforeWrite(t *testing.T) {
	store := execStore(t)
	ctx := context.Background()

	if _, err := store.CreatePlan(ctx, execstore.CreatePlanParams{OwnerSubjectID: "s", Goal: "g"}); !errors.Is(err, execstore.ErrInvalid) {
		t.Fatalf("CreatePlan without project = %v; want ErrInvalid", err)
	}
	if _, err := store.AppendStep(ctx, execstore.AppendStepParams{PlanID: execTestProjectID, Description: ""}); !errors.Is(err, execstore.ErrInvalid) {
		t.Fatalf("AppendStep without description = %v; want ErrInvalid", err)
	}
	if _, err := store.UpdatePlanStatus(ctx, execTestProjectID, execstore.PlanStatus("bogus")); !errors.Is(err, execstore.ErrInvalid) {
		t.Fatalf("UpdatePlanStatus with bogus status = %v; want ErrInvalid", err)
	}
	if _, err := store.ListSteps(ctx, "not-a-uuid"); !errors.Is(err, execstore.ErrInvalid) {
		t.Fatalf("ListSteps with bad plan id = %v; want ErrInvalid", err)
	}
}

// TestExecStepStatementsHaveNoMutationPath is the structural half of "step is
// append-only": it scans exactly the three package-level step SQL constants
// below (insertExecStepSQL, listExecStepsSQL, nextExecStepSeqSQL) and refuses
// any UPDATE/DELETE/DROP/TRUNCATE/ALTER text in them. The bounded scope is
// those three constants only — the package's exported exec interface declares
// no step update/delete operation, and the behavioral half is the
// PostgreSQL-gated append-only test above; this scan does not prove that no
// future inline SQL string could bypass it.
func TestExecStepStatementsHaveNoMutationPath(t *testing.T) {
	for name, stmt := range map[string]string{
		"insertExecStepSQL":  insertExecStepSQL,
		"listExecStepsSQL":   listExecStepsSQL,
		"nextExecStepSeqSQL": nextExecStepSeqSQL,
	} {
		upper := strings.ToUpper(stmt)
		for _, forbidden := range []string{"UPDATE ", "DELETE ", "DROP ", "TRUNCATE", "ALTER "} {
			if strings.Contains(upper, forbidden) {
				t.Fatalf("%s contains %q: %s", name, forbidden, stmt)
			}
		}
	}
	if !strings.Contains(strings.ToUpper(insertExecStepSQL), "INSERT INTO EXEC.TASK_STEPS") {
		t.Fatalf("insertExecStepSQL does not insert into exec.task_steps: %s", insertExecStepSQL)
	}
	if !strings.Contains(strings.ToUpper(listExecStepsSQL), "ORDER BY SEQ ASC") {
		t.Fatalf("listExecStepsSQL does not order by seq: %s", listExecStepsSQL)
	}
}

// mustParseExecUUID parses a canonical UUID for a direct read-back assertion.
func mustParseExecUUID(t *testing.T, value string) [16]byte {
	t.Helper()
	var u pgtype.UUID
	if err := u.Scan(value); err != nil {
		t.Fatalf("parse %q as uuid: %v", value, err)
	}
	return u.Bytes
}
