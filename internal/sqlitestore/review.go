// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

var _ m3review.Store = (*Store)(nil)

// reviewDecisionColumns is the explicit column list shared by the insert and
// the read statements.
const reviewDecisionColumns = `decision_id, operation_id, scope, request_sha256, task_id, baseline_commit,
	repo_ref, write_set_digest, diff_sha256, manifest_sha256, candidate_manifest, evidence,
	decision, reason, actor, decided_at, record_sha256`

const (
	insertReviewDecisionSQL = `INSERT INTO review_decisions (` + reviewDecisionColumns + `)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (scope, operation_id) DO NOTHING`

	findReviewDecisionByOperationSQL = `SELECT ` + reviewDecisionColumns + `
		FROM review_decisions WHERE scope = ? AND operation_id = ?`

	latestReviewDecisionByCandidateSQL = `SELECT ` + reviewDecisionColumns + `
		FROM review_decisions
		WHERE scope = ? AND task_id = ? AND manifest_sha256 = ?
		ORDER BY decided_at DESC, decision_id DESC
		LIMIT 1`

	listReviewDecisionsByTaskSQL = `SELECT ` + reviewDecisionColumns + `
		FROM review_decisions
		WHERE scope = ? AND task_id = ?
		ORDER BY decided_at DESC, decision_id DESC
		LIMIT ?`
)

// CreateDecision implements m3review.Store on the bootstrap backend with the
// same idempotent (scope, operation_id) semantics as PostgreSQL.
func (s *Store) CreateDecision(ctx context.Context, scope sessioninput.Scope, record m3review.Record) (m3review.Record, bool, error) {
	if s == nil || s.db == nil {
		return m3review.Record{}, false, ErrNotConnected
	}
	if err := m3review.ValidateCreateScopeAndRecord(scope, record); err != nil {
		return m3review.Record{}, false, err
	}
	evidence, err := json.Marshal(record.Evidence)
	if err != nil {
		return m3review.Record{}, false, fmt.Errorf("%w: evidence cannot be encoded", m3review.ErrStoreInvalid)
	}
	decidedAt, err := time.Parse(time.RFC3339Nano, record.DecidedAt)
	if err != nil {
		return m3review.Record{}, false, fmt.Errorf("%w: decision time is not RFC 3339", m3review.ErrStoreInvalid)
	}

	result, execErr := s.db.ExecContext(ctx, insertReviewDecisionSQL,
		record.DecisionID,
		record.OperationID,
		string(scope),
		record.RequestSHA256,
		record.Candidate.TaskID,
		record.Candidate.BaselineCommit,
		record.Candidate.RepoRef,
		record.Candidate.WriteSetDigest,
		record.Candidate.DiffSHA256,
		record.Candidate.ManifestSHA256,
		string(record.CandidateManifest),
		string(evidence),
		string(record.Decision),
		record.Reason,
		record.Actor,
		toMicro(decidedAt),
		record.RecordSHA256,
	)
	if execErr != nil {
		return m3review.Record{}, false, fmt.Errorf("sqlitestore: create review decision: %w", execErr)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return m3review.Record{}, false, fmt.Errorf("sqlitestore: review decision row count: %w", err)
	}
	if affected == 1 {
		return record, false, nil
	}

	existing, found, err := s.findReviewDecisionByOperation(ctx, scope, record.OperationID)
	if err != nil {
		return m3review.Record{}, false, err
	}
	if !found {
		return m3review.Record{}, false, errors.New("sqlitestore: review decision insert was ignored but the row cannot be read back")
	}
	if existing.RequestSHA256 != record.RequestSHA256 {
		return m3review.Record{}, false, m3review.ErrConflict
	}
	return existing, true, nil
}

// LatestDecisionByCandidate implements m3review.Store. It never falls back to a
// decision bound to a different candidate.
func (s *Store) LatestDecisionByCandidate(ctx context.Context, scope sessioninput.Scope, taskID, manifestSHA256 string) (m3review.Record, bool, error) {
	if s == nil || s.db == nil {
		return m3review.Record{}, false, ErrNotConnected
	}
	if scope == "" || taskID == "" || manifestSHA256 == "" {
		return m3review.Record{}, false, m3review.ErrStoreInvalid
	}
	row := s.db.QueryRowContext(ctx, latestReviewDecisionByCandidateSQL, string(scope), taskID, manifestSHA256)
	return scanReviewDecisionRow(row)
}

// ListDecisionsByTask implements m3review.Store. The page is bounded and
// ordered newest first.
func (s *Store) ListDecisionsByTask(ctx context.Context, scope sessioninput.Scope, taskID string, limit int) ([]m3review.Record, error) {
	if s == nil || s.db == nil {
		return nil, ErrNotConnected
	}
	if scope == "" || taskID == "" {
		return nil, m3review.ErrStoreInvalid
	}
	boundedLimit, err := m3review.NormalizeListLimit(limit)
	if err != nil {
		return nil, err
	}
	rows, queryErr := s.db.QueryContext(ctx, listReviewDecisionsByTaskSQL, string(scope), taskID, boundedLimit)
	if queryErr != nil {
		return nil, fmt.Errorf("sqlitestore: list review decisions: %w", queryErr)
	}
	defer rows.Close()
	records := make([]m3review.Record, 0, boundedLimit)
	for rows.Next() {
		record, _, scanErr := scanReviewDecisionRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlitestore: list review decisions: %w", err)
	}
	return records, nil
}

// findReviewDecisionByOperation reads the durable decision named by
// (scope, operation id).
func (s *Store) findReviewDecisionByOperation(ctx context.Context, scope sessioninput.Scope, operationID string) (m3review.Record, bool, error) {
	row := s.db.QueryRowContext(ctx, findReviewDecisionByOperationSQL, string(scope), operationID)
	return scanReviewDecisionRow(row)
}

// scanner is the common Scan surface of *sql.Row and *sql.Rows.
type scanner interface {
	Scan(dest ...any) error
}

// scanReviewDecisionRow reads one row in reviewDecisionColumns order.
func scanReviewDecisionRow(row scanner) (m3review.Record, bool, error) {
	var (
		decisionID        string
		operationID       string
		scope             string
		requestSHA256     string
		taskID            string
		baselineCommit    string
		repoRef           string
		writeSetDigest    string
		diffSHA256        string
		manifestSHA256    string
		candidateManifest string
		evidenceJSON      string
		decision          string
		reason            string
		actor             string
		decidedAt         int64
		recordSHA256      string
	)
	err := row.Scan(
		&decisionID, &operationID, &scope, &requestSHA256, &taskID, &baselineCommit,
		&repoRef, &writeSetDigest, &diffSHA256, &manifestSHA256, &candidateManifest,
		&evidenceJSON, &decision, &reason, &actor, &decidedAt, &recordSHA256,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return m3review.Record{}, false, nil
	}
	if err != nil {
		return m3review.Record{}, false, fmt.Errorf("sqlitestore: read review decision: %w", err)
	}
	var evidence []m3review.EvidenceRef
	if evidenceJSON != "" && evidenceJSON != "null" {
		if err := json.Unmarshal([]byte(evidenceJSON), &evidence); err != nil {
			return m3review.Record{}, false, errors.New("sqlitestore: stored review evidence cannot be decoded")
		}
	}
	return m3review.Record{
		SchemaVersion: m3review.SchemaVersion,
		DecisionID:    decisionID,
		OperationID:   operationID,
		RequestSHA256: requestSHA256,
		Candidate: m3workspace.CandidateKey{
			TaskID:         taskID,
			BaselineCommit: baselineCommit,
			RepoRef:        repoRef,
			WriteSetDigest: writeSetDigest,
			DiffSHA256:     diffSHA256,
			ManifestSHA256: manifestSHA256,
		},
		CandidateManifest: json.RawMessage(candidateManifest),
		Evidence:          evidence,
		Decision:          m3review.Decision(decision),
		Reason:            reason,
		Actor:             actor,
		DecidedAt:         fromMicro(decidedAt).Format(time.RFC3339Nano),
		RecordSHA256:      recordSHA256,
	}, true, nil
}
