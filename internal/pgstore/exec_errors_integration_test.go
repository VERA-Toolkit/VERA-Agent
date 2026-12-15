// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
)

func createEmptyTestDatabase(t *testing.T, baseDSN string) string {
	t.Helper()
	admin := connectPool(t, baseDSN)
	name := fmt.Sprintf("vera_agent_test_%d", time.Now().UnixNano())
	if _, err := admin.pool.Exec(context.Background(), "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatalf("CREATE DATABASE %s: %v", name, err)
	}
	t.Cleanup(func() {
		if _, err := admin.pool.Exec(context.Background(),
			"DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Errorf("DROP DATABASE %s: %v", name, err)
		}
	})
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	u.Path = "/" + name
	return u.String()
}

// TestExecMissingTableAgainstPostgres pins the undefined_table branch (42P01)
// through a real, unmigrated database rather than a synthetic PG error.
func TestExecMissingTableAgainstPostgres(t *testing.T) {
	dsn := createEmptyTestDatabase(t, testDSN(t))
	store := connectPool(t, dsn).NewStore()
	if _, err := store.ListSteps(context.Background(), execTestProjectID); !errors.Is(err, ErrNotMigrated) {
		t.Fatalf("ListSteps on unmigrated database = %v; want ErrNotMigrated", err)
	}
}

// TestExecPermissionDeniedAgainstPostgres exercises the 42501 branch through
// a restrained role that has no USAGE/SELECT privilege on the exec schema.
func TestExecPermissionDeniedAgainstPostgres(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	admin := connectPool(t, dsn)
	ctx := context.Background()
	dropRestrictedRole(t, admin, ctx, dsn)
	password := createRestrictedRole(t, admin, ctx, dsn)
	t.Cleanup(func() { dropRestrictedRole(t, admin, context.Background(), dsn) })
	restricted := connectPool(t, restrictedDSN(t, dsn, restrictedRole, password))
	if _, err := restricted.NewStore().ListSteps(ctx, execTestProjectID); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("ListSteps as restricted role = %v; want ErrPermissionDenied", err)
	}
}

// TestExecUniqueAndCheckViolationsAgainstPostgres reaches the remaining two
// SQLSTATE branches through real constraints on a migrated, isolated database.
func TestExecUniqueAndCheckViolationsAgainstPostgres(t *testing.T) {
	dsn := createEmptyTestDatabase(t, testDSN(t))
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	ctx := context.Background()
	if _, err := p.pool.Exec(ctx, "CREATE UNIQUE INDEX test_exec_goal_uq ON exec.task_plans (goal)"); err != nil {
		t.Fatalf("create unique index: %v", err)
	}
	store := p.NewStore()
	plan := execstore.CreatePlanParams{
		ProjectID:      execTestProjectID,
		OwnerSubjectID: execTestOwnerSubjectID,
		Goal:           "duplicate-goal",
	}
	if _, err := store.CreatePlan(ctx, plan); err != nil {
		t.Fatalf("first CreatePlan: %v", err)
	}
	if _, err := store.CreatePlan(ctx, plan); !errors.Is(err, execstore.ErrConflict) {
		t.Fatalf("duplicate CreatePlan = %v; want ErrConflict", err)
	}
	if _, err := p.pool.Exec(ctx,
		"ALTER TABLE exec.task_plans ADD CONSTRAINT test_exec_goal_chk CHECK (goal <> 'forbidden-goal')"); err != nil {
		t.Fatalf("add check constraint: %v", err)
	}
	plan.Goal = "forbidden-goal"
	if _, err := store.CreatePlan(ctx, plan); !errors.Is(err, execstore.ErrInvalid) {
		t.Fatalf("CreatePlan violating check = %v; want ErrInvalid", err)
	}
}
