// SPDX-License-Identifier: Apache-2.0

package sqlitestore_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

const testExecPlanUUID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"

// TestExecLayerIsExplicitlyUnsupported is the bootstrap boundary assertion: the
// SQLite backend has no exec layer, so every exec-store operation fails loudly
// with execstore.ErrUnsupported and names the backend. A silent success here
// would let the agent group believe progress was persisted when it was not.
func TestExecLayerIsExplicitlyUnsupported(t *testing.T) {
	store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "exec.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()

	calls := []struct {
		name string
		run  func() error
	}{
		{"CreatePlan", func() error {
			_, err := store.CreatePlan(ctx, execstore.CreatePlanParams{
				ProjectID:      testExecPlanUUID,
				OwnerSubjectID: "bootstrap-supervisor",
				Goal:           "goal",
			})
			return err
		}},
		{"UpdatePlanStatus", func() error {
			_, err := store.UpdatePlanStatus(ctx, testExecPlanUUID, execstore.PlanInProgress)
			return err
		}},
		{"AppendStep", func() error {
			_, err := store.AppendStep(ctx, execstore.AppendStepParams{
				PlanID:      testExecPlanUUID,
				Description: "step",
			})
			return err
		}},
		{"ListSteps", func() error {
			_, err := store.ListSteps(ctx, testExecPlanUUID)
			return err
		}},
	}
	for _, call := range calls {
		err := call.run()
		if !errors.Is(err, execstore.ErrUnsupported) {
			t.Fatalf("%s on the SQLite bootstrap backend = %v; want ErrUnsupported", call.name, err)
		}
		if !strings.Contains(err.Error(), sqlitestore.SourceLabel) {
			t.Fatalf("%s refusal %q does not name the backend %q", call.name, err, sqlitestore.SourceLabel)
		}
	}
}
