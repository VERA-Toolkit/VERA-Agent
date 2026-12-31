// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// TestFixtureReviewBindingForDecision reads the same-commit ControlledChange
// review binding projection for one already-persisted decision under a fixture
// access scope. It exists only for local, non-authoritative release test
// fixtures; it is not a production trusted-source entry. The read is read-only
// against existing fixture tables: it never writes, repairs or widens any
// review or binding row. A missing row is found=false.
func (s *Store) TestFixtureReviewBindingForDecision(ctx context.Context, scope sessioninput.Scope, decisionID string) (controlledchange.ReviewBinding, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return controlledchange.ReviewBinding{}, false, ErrNotConnected
	}
	if scope == "" || decisionID == "" {
		return controlledchange.ReviewBinding{}, false, m3review.ErrStoreInvalid
	}
	var raw string
	err := s.pool.pool.QueryRow(ctx, `SELECT binding::text FROM agent.cc_review_bindings
		WHERE decision_id = $1::uuid AND scope = $2`, decisionID, string(scope)).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return controlledchange.ReviewBinding{}, false, nil
	}
	if err != nil {
		return controlledchange.ReviewBinding{}, false, fmt.Errorf("pgstore: read cc_review_bindings: %w", err)
	}
	var binding controlledchange.ReviewBinding
	if err := json.Unmarshal([]byte(raw), &binding); err != nil {
		return controlledchange.ReviewBinding{}, false, fmt.Errorf("%w: decode review binding: %v", controlledchange.ErrStoreCorrupt, err)
	}
	return binding, true, nil
}

// TestFixtureLatestFixedVerification reads the newest persisted
// fixed-verification evidence for a task's newest ControlledChange generation.
// It exists only for local, non-authoritative release test fixtures; it is not
// a production trusted-source entry. The result is decoded from the exact
// committed cc_evidence record; no in-memory cache, caller boolean or older
// passing record is consulted. A task with no generation, or a newest
// generation with no verification record, is found=false. The caller
// re-applies the existing m3verify Passed and binding checks; this method only
// establishes "the latest recorded verification".
func (s *Store) TestFixtureLatestFixedVerification(ctx context.Context, scope sessioninput.Scope, taskID string) (m3verify.Result, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return m3verify.Result{}, false, ErrNotConnected
	}
	if scope == "" || taskID == "" {
		return m3verify.Result{}, false, m3review.ErrStoreInvalid
	}
	var generation int64
	err := s.pool.pool.QueryRow(ctx, `SELECT generation FROM agent.cc_tasks
		WHERE scope = $1 AND task_id = $2 ORDER BY generation DESC LIMIT 1`,
		string(scope), taskID).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return m3verify.Result{}, false, nil
	}
	if err != nil {
		return m3verify.Result{}, false, fmt.Errorf("pgstore: read latest controlled-change task generation: %w", err)
	}
	var raw, columnSHA string
	err = s.pool.pool.QueryRow(ctx, `SELECT record, record_sha256 FROM agent.cc_evidence
		WHERE scope = $1 AND task_id = $2 AND generation = $3 AND kind = $4
		ORDER BY sequence DESC LIMIT 1`,
		string(scope), taskID, generation, string(controlledchange.EvidenceVerification)).Scan(&raw, &columnSHA)
	if errors.Is(err, pgx.ErrNoRows) {
		return m3verify.Result{}, false, nil
	}
	if err != nil {
		return m3verify.Result{}, false, fmt.Errorf("pgstore: read latest fixed verification evidence: %w", err)
	}
	var record controlledchange.EvidenceRecord
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		return m3verify.Result{}, false, fmt.Errorf("%w: decode verification evidence record: %v", controlledchange.ErrStoreCorrupt, err)
	}
	if columnSHA == "" || record.RecordSHA256 != columnSHA ||
		record.TaskID != taskID || record.Generation != generation ||
		record.Kind != controlledchange.EvidenceVerification || record.Digest == "" {
		return m3verify.Result{}, false, fmt.Errorf("%w: verification evidence record does not match its durable identity", controlledchange.ErrStoreCorrupt)
	}
	var result m3verify.Result
	if err := json.Unmarshal(record.Document, &result); err != nil {
		return m3verify.Result{}, false, fmt.Errorf("%w: decode verification result document: %v", controlledchange.ErrStoreCorrupt, err)
	}
	if result.ResultSHA256 == "" || result.ResultSHA256 != record.Digest {
		return m3verify.Result{}, false, fmt.Errorf("%w: verification result digest differs from its evidence record", controlledchange.ErrStoreCorrupt)
	}
	canonical, err := result.JSON()
	if err != nil {
		return m3verify.Result{}, false, fmt.Errorf("%w: re-encode verification result: %v", controlledchange.ErrStoreCorrupt, err)
	}
	var checked m3verify.Result
	if err := json.Unmarshal(canonical, &checked); err != nil {
		return m3verify.Result{}, false, fmt.Errorf("%w: decode canonical verification result: %v", controlledchange.ErrStoreCorrupt, err)
	}
	if checked.ResultSHA256 != result.ResultSHA256 {
		return m3verify.Result{}, false, fmt.Errorf("%w: verification result digest is not the canonical document digest", controlledchange.ErrStoreCorrupt)
	}
	return result, true, nil
}
