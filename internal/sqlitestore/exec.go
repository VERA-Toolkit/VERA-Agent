// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import (
	"context"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
)

var _ execstore.Store = (*Store)(nil)

// The single-user bootstrap backend has no exec layer. ADR-053 §六 forbids
// keeping agent-group progress in memory, and this backend must not pretend to
// persist it: every exec-store operation refuses explicitly with
// execstore.ErrUnsupported. The agent group therefore runs on PostgreSQL only.

// CreatePlan implements execstore.Store by refusing explicitly.
func (s *Store) CreatePlan(ctx context.Context, params execstore.CreatePlanParams) (execstore.Plan, error) {
	return s.execUnsupported().CreatePlan(ctx, params)
}

// UpdatePlanStatus implements execstore.Store by refusing explicitly.
func (s *Store) UpdatePlanStatus(ctx context.Context, planID string, status execstore.PlanStatus) (execstore.Plan, error) {
	return s.execUnsupported().UpdatePlanStatus(ctx, planID, status)
}

// AppendStep implements execstore.Store by refusing explicitly.
func (s *Store) AppendStep(ctx context.Context, params execstore.AppendStepParams) (execstore.Step, error) {
	return s.execUnsupported().AppendStep(ctx, params)
}

// ListSteps implements execstore.Store by refusing explicitly.
func (s *Store) ListSteps(ctx context.Context, planID string) ([]execstore.Step, error) {
	return s.execUnsupported().ListSteps(ctx, planID)
}

// execUnsupported is the explicit refusal implementation named with this
// backend's source label, so a refusal names the backend that lacks the layer.
func (s *Store) execUnsupported() execstore.Unsupported {
	return execstore.Unsupported{Backend: SourceLabel}
}
