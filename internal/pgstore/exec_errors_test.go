// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
)

func TestClassifyExecErrMapsEverySQLStateBranch(t *testing.T) {
	cases := []struct {
		name string
		code string
		want error
	}{
		{name: "unique_violation", code: "23505", want: execstore.ErrConflict},
		{name: "foreign_key_violation", code: "23503", want: execstore.ErrNotFound},
		{name: "check_violation", code: "23514", want: execstore.ErrInvalid},
		{name: "insufficient_privilege", code: "42501", want: ErrPermissionDenied},
		{name: "undefined_table", code: "42P01", want: ErrNotMigrated},
		{name: "invalid_schema_name", code: "3F000", want: ErrNotMigrated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyExecErr(&pgconn.PgError{Code: tc.code})
			if !errors.Is(got, tc.want) {
				t.Fatalf("classifyExecErr(%s) = %v; want errors.Is %v", tc.code, got, tc.want)
			}
		})
	}
	if got := classifyExecErr(errors.New("unclassified")); !errors.Is(got, execstore.ErrStore) {
		t.Fatalf("classifyExecErr(non-PG error) = %v; want ErrStore", got)
	}
	wrapped := fmt.Errorf("driver: %w", &pgconn.PgError{Code: "23505"})
	if got := classifyExecErr(wrapped); !errors.Is(got, execstore.ErrConflict) {
		t.Fatalf("classifyExecErr(wrapped 23505) = %v; want ErrConflict", got)
	}
}

func TestExecStoreNotConnectedReturnsSentinel(t *testing.T) {
	var nilStore *Store
	stores := []struct {
		name  string
		store *Store
	}{
		{name: "nil_store", store: nilStore},
		{name: "zero_store", store: &Store{}},
	}
	ctx := context.Background()
	for _, tc := range stores {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.store.CreatePlan(ctx, execstore.CreatePlanParams{}); !errors.Is(err, ErrNotConnected) {
				t.Fatalf("CreatePlan on %s = %v; want ErrNotConnected", tc.name, err)
			}
			if _, err := tc.store.UpdatePlanStatus(ctx, "", ""); !errors.Is(err, ErrNotConnected) {
				t.Fatalf("UpdatePlanStatus on %s = %v; want ErrNotConnected", tc.name, err)
			}
			if _, err := tc.store.AppendStep(ctx, execstore.AppendStepParams{}); !errors.Is(err, ErrNotConnected) {
				t.Fatalf("AppendStep on %s = %v; want ErrNotConnected", tc.name, err)
			}
			if _, err := tc.store.ListSteps(ctx, ""); !errors.Is(err, ErrNotConnected) {
				t.Fatalf("ListSteps on %s = %v; want ErrNotConnected", tc.name, err)
			}
		})
	}
}
