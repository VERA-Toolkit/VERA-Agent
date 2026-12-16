// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

var _ m3review.Store = (*Store)(nil)

// reviewDecisionColumns is the explicit column list shared by the insert and
// the read statements, so a scan can never silently drift from the write shape.
const reviewDecisionColumns = `decision_id, operation_id, scope, request_sha256, task_id, baseline_commit,
	repo_ref, write_set_digest, diff_sha256, manifest_sha256, candidate_manifest, evidence,
	decision, reason, actor, decided_at, record_sha256`

const (
	// insertReviewDecisionSQL writes one decision and lets the unique
	// (scope, operation_id) constraint decide replay: DO NOTHING keeps the first
	// durable decision and never rewrites it.
	insertReviewDecisionSQL = `INSERT INTO agent.review_decisions (` + reviewDecisionColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		ON CONFLICT (scope, operation_id) DO NOTHING`

	findReviewDecisionByOperationSQL = `SELECT ` + reviewDecisionColumns + `
		FROM agent.review_decisions WHERE scope = $1 AND operation_id = $2`

	latestReviewDecisionByCandidateSQL = `SELECT ` + reviewDecisionColumns + `
		FROM agent.review_decisions
		WHERE scope = $1 AND task_id = $2 AND manifest_sha256 = $3
		ORDER BY decided_at DESC, decision_id DESC
		LIMIT 1`

	listReviewDecisionsByTaskSQL = `SELECT ` + reviewDecisionColumns + `
		FROM agent.review_decisions
		WHERE scope = $1 AND task_id = $2
		ORDER BY decided_at DESC, decision_id DESC
		LIMIT $3`
)

// CreateDecision implements m3review.Store. The insert is idempotent by
// (scope, operation_id): a retry with the same request fingerprint returns the
// original decision, and a different fingerprint is ErrConflict.
func (s *Store) CreateDecision(ctx context.Context, scope sessioninput.Scope, record m3review.Record) (m3review.Record, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return m3review.Record{}, false, ErrNotConnected
	}
	if err := m3review.ValidateCreateScopeAndRecord(scope, record); err != nil {
		return m3review.Record{}, false, err
	}
	args, err := reviewDecisionInsertArgs(scope, record)
	if err != nil {
		return m3review.Record{}, false, err
	}
	tag, execErr := s.pool.pool.Exec(ctx, insertReviewDecisionSQL, args...)
	if execErr != nil {
		return m3review.Record{}, false, classifyReviewStoreErr(execErr)
	}
	if tag.RowsAffected() == 1 {
		return record, false, nil
	}

	// The operation id already exists. It is a replay only when the request
	// fingerprint is identical; otherwise the same id names different facts.
	existing, found, err := s.findReviewDecisionByOperation(ctx, scope, record.OperationID)
	if err != nil {
		return m3review.Record{}, false, err
	}
	if !found {
		return m3review.Record{}, false, fmt.Errorf("pgstore: review decision insert reported a conflict but the row cannot be read back")
	}
	if existing.RequestSHA256 != record.RequestSHA256 {
		return m3review.Record{}, false, m3review.ErrConflict
	}
	return existing, true, nil
}

// reviewDecisionInsertArgs encodes the 17 bind parameters of
// insertReviewDecisionSQL. It is shared by the standalone review store and the
// same-transaction ControlledChange adapter so both write the identical row.
func reviewDecisionInsertArgs(scope sessioninput.Scope, record m3review.Record) ([]any, error) {
	if err := m3review.ValidateCreateScopeAndRecord(scope, record); err != nil {
		return nil, err
	}
	decisionID, err := reviewUUID(record.DecisionID)
	if err != nil {
		return nil, err
	}
	evidence, err := json.Marshal(record.Evidence)
	if err != nil {
		return nil, fmt.Errorf("%w: evidence cannot be encoded", m3review.ErrStoreInvalid)
	}
	decidedAt, err := time.Parse(time.RFC3339Nano, record.DecidedAt)
	if err != nil {
		return nil, fmt.Errorf("%w: decision time is not RFC 3339", m3review.ErrStoreInvalid)
	}
	return []any{
		decisionID,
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
		evidence,
		string(record.Decision),
		record.Reason,
		record.Actor,
		decidedAt,
		record.RecordSHA256,
	}, nil
}

// LatestDecisionByCandidate implements m3review.Store. It never falls back to a
// decision bound to a different candidate.
func (s *Store) LatestDecisionByCandidate(ctx context.Context, scope sessioninput.Scope, taskID, manifestSHA256 string) (m3review.Record, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return m3review.Record{}, false, ErrNotConnected
	}
	if scope == "" || taskID == "" || manifestSHA256 == "" {
		return m3review.Record{}, false, m3review.ErrStoreInvalid
	}
	row := s.pool.pool.QueryRow(ctx, latestReviewDecisionByCandidateSQL, string(scope), taskID, manifestSHA256)
	return scanReviewDecision(row)
}

// ListDecisionsByTask implements m3review.Store. The page is bounded and
// ordered newest first.
func (s *Store) ListDecisionsByTask(ctx context.Context, scope sessioninput.Scope, taskID string, limit int) ([]m3review.Record, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return nil, ErrNotConnected
	}
	if scope == "" || taskID == "" {
		return nil, m3review.ErrStoreInvalid
	}
	boundedLimit, err := m3review.NormalizeListLimit(limit)
	if err != nil {
		return nil, err
	}
	rows, queryErr := s.pool.pool.Query(ctx, listReviewDecisionsByTaskSQL, string(scope), taskID, boundedLimit)
	if queryErr != nil {
		return nil, classifyReviewStoreErr(queryErr)
	}
	defer rows.Close()
	records := make([]m3review.Record, 0, boundedLimit)
	for rows.Next() {
		record, _, scanErr := scanReviewDecision(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, classifyReviewStoreErr(err)
	}
	return records, nil
}

// findReviewDecisionByOperation reads the durable decision named by
// (scope, operation id).
func (s *Store) findReviewDecisionByOperation(ctx context.Context, scope sessioninput.Scope, operationID string) (m3review.Record, bool, error) {
	row := s.pool.pool.QueryRow(ctx, findReviewDecisionByOperationSQL, string(scope), operationID)
	return scanReviewDecision(row)
}

// scanReviewDecision reads one row in reviewDecisionColumns order. It returns
// found=false only for pgx.ErrNoRows.
func scanReviewDecision(row pgx.Row) (m3review.Record, bool, error) {
	var (
		decisionID        pgtype.UUID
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
		evidenceJSON      []byte
		decision          string
		reason            string
		actor             string
		decidedAt         time.Time
		recordSHA256      string
	)
	err := row.Scan(
		&decisionID, &operationID, &scope, &requestSHA256, &taskID, &baselineCommit,
		&repoRef, &writeSetDigest, &diffSHA256, &manifestSHA256, &candidateManifest,
		&evidenceJSON, &decision, &reason, &actor, &decidedAt, &recordSHA256,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return m3review.Record{}, false, nil
	}
	if err != nil {
		return m3review.Record{}, false, classifyReviewStoreErr(err)
	}
	var evidence []m3review.EvidenceRef
	if len(evidenceJSON) > 0 {
		if err := json.Unmarshal(evidenceJSON, &evidence); err != nil {
			return m3review.Record{}, false, fmt.Errorf("pgstore: stored review evidence cannot be decoded")
		}
	}
	return m3review.Record{
		SchemaVersion: m3review.SchemaVersion,
		DecisionID:    formatUUID(decisionID.Bytes),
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
		DecidedAt:         decidedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		RecordSHA256:      recordSHA256,
	}, true, nil
}

// reviewUUID parses one canonical decision id into the uuid column type.
func reviewUUID(text string) (pgtype.UUID, error) {
	var u pgtype.UUID
	if err := u.Scan(text); err != nil {
		return pgtype.UUID{}, fmt.Errorf("%w: decision id is not a uuid", m3review.ErrStoreInvalid)
	}
	return u, nil
}

// classifyReviewStoreErr maps database errors to the package's error identities
// without leaking driver text into the caller's classification.
func classifyReviewStoreErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501": // insufficient_privilege
			return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		case "42P01", "3F000": // undefined_table, invalid_schema_name
			return fmt.Errorf("%w: %v", ErrNotMigrated, err)
		case "23505": // unique_violation (defensive; ON CONFLICT handles it)
			return fmt.Errorf("%w: %v", m3review.ErrConflict, err)
		}
	}
	return fmt.Errorf("pgstore: review decision statement failed: %w", err)
}
