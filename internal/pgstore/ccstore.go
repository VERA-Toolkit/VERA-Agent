// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// ChangeStore is the ExecutionJournal-backed durable store of the
// ControlledChange M3 deep module (EJ-3). Every Append maps one ControlledChange
// lifecycle event onto ONE PostgreSQL transaction that writes the domain row
// (agent.cc_tasks / cc_evidence / cc_review_bindings) and appends the matching
// task case-stream fact through TxJournal.AppendCaseTx, so the domain row and the
// journal fact/outbox commit or roll back together. ExecutionJournal is the only
// durable authority; the cc_* tables are the same-transaction domain read model,
// never a second journal or a second terminal writer (D2).
//
// Replay rebuilds the ControlledChange event chain from the committed case
// facts (plus the evidence record documents stored in cc_evidence), so the
// service state after a restart is rebuilt from durable facts.
type ChangeStore struct {
	pool    *Pool
	journal *JournalStore
	fence   journal.OwnerFence
	clock   func() time.Time
}

var (
	_ controlledchange.Store           = (*ChangeStore)(nil)
	_ controlledchange.ReviewCommitter = (*ChangeStore)(nil)
)

// NewChangeStore builds the ControlledChange PostgreSQL adapter over the
// ExecutionJournal store and the access-scope owner fence. The fence is the
// single owner epoch of the task case streams; a stale fence makes every
// AppendCaseTx fail with journal.ErrFenced and rolls the domain rows back.
func NewChangeStore(pool *Pool, js *JournalStore, fence journal.OwnerFence) (*ChangeStore, error) {
	if pool == nil || pool.pool == nil {
		return nil, ErrNotConnected
	}
	if js == nil {
		return nil, fmt.Errorf("%w: journal store is required", journal.ErrInvalid)
	}
	if fence.Scope == "" || fence.Epoch <= 0 {
		return nil, fmt.Errorf("%w: owner fence with scope and positive epoch is required", journal.ErrInvalid)
	}
	return &ChangeStore{pool: pool, journal: js, fence: fence, clock: time.Now}, nil
}

// WithClock overrides the adapter clock used for fact timestamps that are not
// carried by the event payload.
func (s *ChangeStore) WithClock(now func() time.Time) *ChangeStore {
	if now != nil {
		s.clock = now
	}
	return s
}

func (s *ChangeStore) now() time.Time { return s.clock().UTC() }

// EnsureRunSession registers the synthetic session row of one task-bound M3
// run. The journal-backed run host mirrors its run facts into the legacy
// agent.turns compatibility read model in the same transaction, and that table
// keeps its foreign key to agent.sessions. The row is a derived compatibility
// row of the synthetic M3 run session (never a P00-01 session).
func (s *ChangeStore) EnsureRunSession(ctx context.Context, scope, sessionID string) error {
	if err := s.requireConnected(); err != nil {
		return err
	}
	if scope == "" || sessionID == "" {
		return fmt.Errorf("%w: scope and session id are required", controlledchange.ErrStoreInvalid)
	}
	_, err := s.pool.pool.Exec(ctx, `INSERT INTO agent.sessions
		(session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at)
		VALUES ($1::uuid, $2, $3, 'M3 task run', 'server', 0, now())
		ON CONFLICT (session_id) DO NOTHING`, sessionID, "m3-run-session:"+sessionID, scope)
	if err != nil {
		return fmt.Errorf("%w: register M3 run session: %v", journal.ErrStore, err)
	}
	return nil
}

// TaskCaseExternalKey is the (scope, external_key) identity of the initial task
// case stream of one task generation.
func TaskCaseExternalKey(taskID string, generation int64) string {
	return journal.TaskCaseExternalKey(taskID, generation)
}

// CommittedTaskOpened implements controlledchange.TaskOpenedReader: it returns
// the committed task.opened fact payload of the task id's currently OPEN row
// (the unique open generation, whatever its server-assigned generation number
// is). The service uses it to adopt the canonical Task (OpenedAt/TraceID and
// original generation) after an ambiguous commit error on task open, even when
// other task events advanced the in-memory sequence before the retry.
func (s *ChangeStore) CommittedTaskOpened(ctx context.Context, taskID string) (json.RawMessage, bool, error) {
	if err := s.requireConnected(); err != nil {
		return nil, false, err
	}
	if taskID == "" {
		return nil, false, fmt.Errorf("%w: task id is required", controlledchange.ErrStoreInvalid)
	}
	if err := s.validateActiveOwner(ctx); err != nil {
		return nil, false, err
	}
	var generation int64
	err := s.pool.pool.QueryRow(ctx, `SELECT generation FROM agent.cc_tasks
		WHERE task_id = $1 AND scope = $2 AND state = 'open'`, taskID, s.fence.Scope).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: read committed open task: %v", journal.ErrStore, err)
	}
	var payload string
	err = s.pool.pool.QueryRow(ctx, `SELECT f.payload::text
		FROM agent.journal_streams s
		JOIN agent.journal_facts f ON f.stream_id = s.stream_id
		WHERE s.kind='case' AND s.scope=$1 AND s.external_key=$2
		  AND f.kind='task.opened'
		ORDER BY f.seq ASC LIMIT 1`,
		s.fence.Scope, TaskCaseExternalKey(taskID, generation)).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: read committed task.opened: %v", journal.ErrStore, err)
	}
	return json.RawMessage(payload), true, nil
}

// CommittedEvidence implements controlledchange.EvidenceReader: all committed
// append-only evidence records of one task generation in sequence order, decoded
// from the exact canonical record text stored by appendEvidence.
func (s *ChangeStore) CommittedEvidence(ctx context.Context, taskID string, generation int64) ([]controlledchange.EvidenceRecord, bool, error) {
	if err := s.requireConnected(); err != nil {
		return nil, false, err
	}
	if taskID == "" || generation <= 0 {
		return nil, false, fmt.Errorf("%w: task id and generation are required", controlledchange.ErrStoreInvalid)
	}
	if err := s.validateActiveOwner(ctx); err != nil {
		return nil, false, err
	}
	rows, err := s.pool.pool.Query(ctx, `SELECT record, record_sha256 FROM agent.cc_evidence
		WHERE scope = $1 AND task_id = $2 AND generation = $3 ORDER BY sequence ASC`,
		s.fence.Scope, taskID, generation)
	if err != nil {
		return nil, false, fmt.Errorf("%w: read committed evidence: %v", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make([]controlledchange.EvidenceRecord, 0)
	for rows.Next() {
		var raw, columnSHA string
		if err := rows.Scan(&raw, &columnSHA); err != nil {
			return nil, false, fmt.Errorf("%w: scan committed evidence: %v", journal.ErrStore, err)
		}
		var rec controlledchange.EvidenceRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			return nil, false, fmt.Errorf("%w: decode committed evidence: %v", controlledchange.ErrStoreCorrupt, err)
		}
		if columnSHA == "" || rec.RecordSHA256 != columnSHA {
			return nil, false, fmt.Errorf("%w: committed evidence record digest column does not match the record at sequence %d", controlledchange.ErrStoreCorrupt, rec.Sequence)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("%w: iterate committed evidence: %v", journal.ErrStore, err)
	}
	return out, len(out) > 0, nil
}

// EnsureTaskCaseStream returns the task case stream that the current fence
// epoch may write. If the newest stream of the task generation is owned by an
// older epoch (or none exists yet for this epoch), it lazily opens the
// new-epoch continuation stream (task:<id>:gen:<g>:epoch:<epoch>) on a fresh
// trace parented to the previous trace's last committed signal, inside one
// transaction that locks the open cc_tasks row. Repeated calls in the same
// epoch return the existing stream. This is the ensure-side companion used by
// the M3 policy face so even the FIRST post-restart write being a
// policy.decision (no prior gate/cc domain write) lands on a writable current-
// epoch stream instead of failing with ErrFenced on the old-epoch stream.
func (s *ChangeStore) EnsureTaskCaseStream(ctx context.Context, taskID string, generation int64) (journal.StreamView, error) {
	if err := s.requireConnected(); err != nil {
		return journal.StreamView{}, err
	}
	if taskID == "" || generation <= 0 {
		return journal.StreamView{}, fmt.Errorf("%w: task id and generation are required", controlledchange.ErrStoreInvalid)
	}
	if err := s.validateActiveOwner(ctx); err != nil {
		return journal.StreamView{}, err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return journal.StreamView{}, fmt.Errorf("%w: begin ensure task case stream: %v", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockOpenTaskTx(ctx, tx, taskID, generation); err != nil {
		return journal.StreamView{}, err
	}
	view, err := s.activeCaseStreamTx(ctx, tx, taskID, generation, s.now())
	if err != nil {
		return journal.StreamView{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.StreamView{}, fmt.Errorf("%w: commit ensure task case stream: %v", journal.ErrStore, err)
	}
	return view, nil
}

// taskContinuationExternalKey is the identity of a case stream opened by a NEW
// owner epoch after a restart. D8 fences every write to an old-epoch stream, so
// the new owner continues the task on a fresh stream/trace of its own epoch
// (causally parented to the old trace's last committed signal).
func taskContinuationExternalKey(taskID string, generation, epoch int64) string {
	return fmt.Sprintf("task:%s:gen:%d:epoch:%d", taskID, generation, epoch)
}

// Append implements controlledchange.Store: one lifecycle event commits its
// domain row and its case fact/outbox atomically.
func (s *ChangeStore) Append(ctx context.Context, record controlledchange.JournalRecord) error {
	if err := s.requireConnected(); err != nil {
		return err
	}
	switch record.Kind {
	case controlledchange.EventTaskOpened:
		return s.appendTaskOpened(ctx, record)
	case controlledchange.EventTaskClosed:
		return s.appendTaskClosed(ctx, record)
	case controlledchange.EventGateChanged:
		return s.appendGateChanged(ctx, record)
	case controlledchange.EventEvidenceAppended:
		return s.appendEvidence(ctx, record)
	case controlledchange.EventReviewPrepared:
		// The atomic PostgreSQL review path has no separate intent row: the
		// review decision, its binding and the review.decided fact commit in one
		// transaction through CommitReviewDecision. A review.prepared event must
		// never be silently dropped as if it were durable.
		return fmt.Errorf("%w: review.prepared is not a standalone event on the atomic PostgreSQL store; commit the decision through CommitReviewDecision", controlledchange.ErrStoreInvalid)
	case controlledchange.EventReviewBound:
		return s.appendReviewBinding(ctx, record)
	default:
		return fmt.Errorf("%w: unknown controlled-change event kind %q", controlledchange.ErrStoreInvalid, record.Kind)
	}
}

func (s *ChangeStore) requireConnected() error {
	if s == nil || s.pool == nil || s.pool.pool == nil || s.journal == nil {
		return ErrNotConnected
	}
	return nil
}

// validateActiveOwner confirms that the ChangeStore fence is still the active
// owner of its scope: the dedicated owner lock is alive on this process and the
// journal_owners row still carries the same epoch. Read/ensure operations that
// do not enter a journal write transaction (CommittedTaskOpened,
// EnsureTaskCaseStream) must call it, so a stale ChangeStore can never return
// or create state claimed under an old epoch.
func (s *ChangeStore) validateActiveOwner(ctx context.Context) error {
	if err := s.journal.requireOwnerFence(ctx, s.fence); err != nil {
		return err
	}
	var epoch int64
	err := s.pool.pool.QueryRow(ctx, `SELECT epoch FROM agent.journal_owners WHERE scope = $1`, s.fence.Scope).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && epoch != s.fence.Epoch) {
		return journal.ErrFenced
	}
	if err != nil {
		return fmt.Errorf("%w: read current owner epoch: %v", journal.ErrStore, err)
	}
	return nil
}

// appendTaskOpened writes the open task row and opens the task case stream with
// its first two facts in ONE transaction: the task-level policy.tier_declared
// (first, so its trace ordinal precedes every policy.decision of the task) and
// task.opened carrying the full Task snapshot.
func (s *ChangeStore) appendTaskOpened(ctx context.Context, record controlledchange.JournalRecord) error {
	var task controlledchange.Task
	if err := json.Unmarshal(record.Payload, &task); err != nil {
		return fmt.Errorf("%w: task.opened payload: %v", controlledchange.ErrStoreInvalid, err)
	}
	if task.TaskID == "" || task.Generation <= 0 || task.TraceID == "" || task.Tiers == "" {
		return fmt.Errorf("%w: task.opened payload is incomplete", controlledchange.ErrStoreInvalid)
	}
	if string(task.Scope) != s.fence.Scope {
		return fmt.Errorf("%w: task scope %q does not match the owner fence scope %q", controlledchange.ErrStoreInvalid, task.Scope, s.fence.Scope)
	}
	openedAt, err := parseCCEventTime(task.OpenedAt, s.now())
	if err != nil {
		return err
	}
	gate, err := json.Marshal(task.Gate)
	if err != nil {
		return fmt.Errorf("%w: task gate: %v", controlledchange.ErrStoreInvalid, err)
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin task.opened: %v", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Make the trace row exist before the cc_tasks FK check; OpenCaseTx inside
	// the same transaction re-resolves the same trace id idempotently and locks
	// it only after the new stream row is inserted (owners -> stream -> trace).
	if resolved, err := resolveTrace(ctx, tx, journal.TraceSpec{ID: task.TraceID}, s.now()); err != nil {
		return err
	} else if resolved != task.TraceID {
		return fmt.Errorf("%w: task trace id does not resolve to itself", controlledchange.ErrStoreInvalid)
	}
	tag, err := tx.Exec(ctx, `INSERT INTO agent.cc_tasks
		(task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest,
		 tiers, trace_id, opened_at, gate, state)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::uuid, $10, $11::jsonb, 'open')
		ON CONFLICT (scope, task_id, generation) DO NOTHING`,
		task.TaskID, task.Generation, string(task.Scope), task.TargetRepo, task.RepoRef,
		task.BaselineCommit, task.WriteSetDigest, task.Tiers, task.TraceID, openedAt,
		string(gate))
	if err != nil {
		return fmt.Errorf("%w: insert cc_tasks: %v", journal.ErrStore, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: task generation already exists", controlledchange.ErrConflict)
	}
	tierPayload := map[string]any{"scope": "m3-task/" + task.TaskID, "tiers": task.Tiers}
	spec := journal.CaseSpec{
		Fence:       s.fence,
		Scope:       s.fence.Scope,
		ExternalKey: TaskCaseExternalKey(task.TaskID, task.Generation),
		Trace:       journal.TraceSpec{ID: task.TraceID},
		First: []journal.FactDraft{
			{Kind: journal.FactPolicyTierDeclared, At: openedAt, Payload: tierPayload},
			{Kind: journal.FactTaskOpened, At: openedAt, Payload: json.RawMessage(record.Payload)},
		},
	}
	if _, err := s.journal.OpenCaseTx(ctx, tx, spec); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit task.opened: %v", journal.ErrStore, err)
	}
	return nil
}

// ccTaskClosed mirrors controlledchange.taskClosedEvent.
type ccTaskClosed struct {
	TaskID     string `json:"task_id"`
	Generation int64  `json:"generation"`
	ClosedAt   string `json:"closed_at"`
	Reason     string `json:"reason,omitempty"`
}

func (s *ChangeStore) appendTaskClosed(ctx context.Context, record controlledchange.JournalRecord) error {
	var event ccTaskClosed
	if err := json.Unmarshal(record.Payload, &event); err != nil {
		return fmt.Errorf("%w: task.closed payload: %v", controlledchange.ErrStoreInvalid, err)
	}
	at, err := parseCCEventTime(event.ClosedAt, s.now())
	if err != nil {
		return err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin task.closed: %v", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	opKey := "closed:" + event.TaskID + ":" + fmt.Sprint(event.Generation)
	var taskState string
	err = tx.QueryRow(ctx, `SELECT state FROM agent.cc_tasks
		WHERE scope = $1 AND task_id = $2 AND generation = $3 FOR UPDATE`,
		s.fence.Scope, event.TaskID, event.Generation).Scan(&taskState)
	if errors.Is(err, pgx.ErrNoRows) {
		return controlledchange.ErrTaskNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: lock cc_tasks: %v", journal.ErrStore, err)
	}
	if taskState == "closed" {
		// Ambiguous-commit replay: the close transaction committed (domain row +
		// task.closed fact + op receipt) but the caller saw an error. The retry
		// carries a fresh ClosedAt/payload digest, so the journal op receipt is
		// matched by its stable semantic key instead of the request digest.
		committed, cerr := s.ccEventAlreadyCommittedTx(ctx, tx, event.TaskID, event.Generation, opKey)
		if cerr != nil {
			return cerr
		}
		if committed {
			return nil
		}
		return fmt.Errorf("%w: task generation is closed without a committed close receipt", controlledchange.ErrStoreCorrupt)
	}
	tag, err := tx.Exec(ctx, `UPDATE agent.cc_tasks
		SET state = 'closed', closed_at = $4, close_reason = $5
		WHERE scope = $1 AND task_id = $2 AND generation = $3 AND state = 'open'`,
		s.fence.Scope, event.TaskID, event.Generation, at, event.Reason)
	if err != nil {
		return fmt.Errorf("%w: close cc_tasks: %v", journal.ErrStore, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: task generation is not open", controlledchange.ErrTaskNotFound)
	}
	if _, err := s.appendEventFactTx(ctx, tx, event.TaskID, event.Generation, at,
		opKey,
		journal.FactDraft{Kind: journal.FactTaskClosed, At: at, Payload: json.RawMessage(record.Payload)}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit task.closed: %v", journal.ErrStore, err)
	}
	return nil
}

// ccGateChanged mirrors controlledchange.gateChangedEvent.
type ccGateChanged struct {
	TaskID      string `json:"task_id"`
	Generation  int64  `json:"generation"`
	RunID       string `json:"run_id"`
	OperationID string `json:"operation_id,omitempty"`
	Gate        struct {
		Status       string `json:"status"`
		Reason       string `json:"reason,omitempty"`
		Verification string `json:"verification,omitempty"`
	} `json:"gate"`
	At string `json:"at"`
}

func (s *ChangeStore) appendGateChanged(ctx context.Context, record controlledchange.JournalRecord) error {
	var event ccGateChanged
	if err := json.Unmarshal(record.Payload, &event); err != nil {
		return fmt.Errorf("%w: gate.changed payload: %v", controlledchange.ErrStoreInvalid, err)
	}
	at, err := parseCCEventTime(event.At, s.now())
	if err != nil {
		return err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin gate.changed: %v", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockOpenTaskTx(ctx, tx, event.TaskID, event.Generation); err != nil {
		return err
	}
	opKey := fmt.Sprintf("gate:%s:%d:%s:%s", event.TaskID, event.Generation, event.RunID, event.Gate.Status)
	committed, err := s.ccEventAlreadyCommittedTx(ctx, tx, event.TaskID, event.Generation, opKey)
	if err != nil {
		return err
	}
	if committed {
		// Ambiguous-commit replay (D8-safe): the previous attempt committed the
		// gate row update + gate.transitioned fact + op receipt, but the caller
		// received an error. A retry recomputes a fresh event At (so a different
		// request digest); the stable semantic op key identifies the committed
		// transition, so this is a replay and the domain row already carries the
		// committed gate. Return success without a second fact/ordinal.
		return nil
	}
	gateJSON, err := json.Marshal(event.Gate)
	if err != nil {
		return fmt.Errorf("%w: gate: %v", controlledchange.ErrStoreInvalid, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE agent.cc_tasks
		SET gate = $4::jsonb, latest_run_id = $5,
			latest_operation_id = CASE WHEN $6 = '' THEN latest_operation_id ELSE $6 END
		WHERE scope = $1 AND task_id = $2 AND generation = $3 AND state = 'open'`,
		s.fence.Scope, event.TaskID, event.Generation, string(gateJSON), event.RunID, event.OperationID)
	if err != nil {
		return fmt.Errorf("%w: update cc_tasks gate: %v", journal.ErrStore, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: task generation is not open", controlledchange.ErrTaskNotFound)
	}
	if _, err := s.appendEventFactTx(ctx, tx, event.TaskID, event.Generation, at, opKey,
		journal.FactDraft{Kind: journal.FactGateTransitioned, At: at, Payload: json.RawMessage(record.Payload)}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit gate.changed: %v", journal.ErrStore, err)
	}
	return nil
}

// ccEventAlreadyCommittedTx reports whether the stable semantic op key of one
// ControlledChange case event already has a committed journal_ops receipt on
// any task case stream (initial or new-epoch continuation) of this task
// generation. It is the idempotency check for retries after an ambiguous commit
// (the event payload timestamp is regenerated per attempt, so the journal's
// store-digest comparison would otherwise report ErrConflict).
func (s *ChangeStore) ccEventAlreadyCommittedTx(ctx context.Context, tx pgx.Tx, taskID string, generation int64, opKey string) (bool, error) {
	prefix := TaskCaseExternalKey(taskID, generation)
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM agent.journal_ops o
		JOIN agent.journal_streams s ON s.stream_id = o.stream_id
		WHERE s.kind = 'case' AND s.scope = $1
		  AND left(s.external_key, length($2)) = $2
		  AND o.op_kind = 'record' AND o.op_key = $3)`,
		s.fence.Scope, prefix, opKey).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("%w: check committed case event: %v", journal.ErrStore, err)
	}
	return exists, nil
}

// ccEvidenceRecord mirrors controlledchange.EvidenceRecord (JSON shape shared
// with the domain record).
type ccEvidenceSummary struct {
	TaskID       string `json:"task_id"`
	Generation   int64  `json:"generation"`
	Sequence     int64  `json:"sequence"`
	Kind         string `json:"kind"`
	Digest       string `json:"digest"`
	RecordSHA256 string `json:"record_sha256"`
	RecordedAt   string `json:"recorded_at"`
}

func (s *ChangeStore) appendEvidence(ctx context.Context, record controlledchange.JournalRecord) error {
	var ev controlledchange.EvidenceRecord
	if err := json.Unmarshal(record.Payload, &ev); err != nil {
		return fmt.Errorf("%w: evidence.appended payload: %v", controlledchange.ErrStoreInvalid, err)
	}
	at, err := parseCCEventTime(ev.RecordedAt, s.now())
	if err != nil {
		return err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin evidence.appended: %v", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockOpenTaskTx(ctx, tx, ev.TaskID, ev.Generation); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO agent.cc_evidence
		(scope, task_id, generation, sequence, kind, record_sha256, record, recorded_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (scope, task_id, generation, sequence) DO NOTHING`,
		s.fence.Scope, ev.TaskID, ev.Generation, ev.Sequence, string(ev.Kind), ev.RecordSHA256,
		string(record.Payload), at)
	if err != nil {
		return fmt.Errorf("%w: insert cc_evidence: %v", journal.ErrStore, err)
	}
	if tag.RowsAffected() == 0 {
		// Ambiguous-commit replay: the evidence record of this sequence was
		// already committed (its record digest is deterministic, derived from the
		// result document timestamp). A retry with the identical record lets
		// AppendCaseTx replay the committed fact/op; a retry with different
		// content for an already committed sequence is a genuine conflict.
		var existingSHA string
		if err := tx.QueryRow(ctx, `SELECT record_sha256 FROM agent.cc_evidence
			WHERE scope=$1 AND task_id=$2 AND generation=$3 AND sequence=$4`,
			s.fence.Scope, ev.TaskID, ev.Generation, ev.Sequence).Scan(&existingSHA); err != nil {
			return fmt.Errorf("%w: read existing evidence record: %v", journal.ErrStore, err)
		}
		if existingSHA != ev.RecordSHA256 {
			return fmt.Errorf("%w: evidence sequence %d is already committed with a different record", controlledchange.ErrConflict, ev.Sequence)
		}
	}
	refKind, ok := evidenceKindForRecord(ev.Kind)
	if !ok {
		return fmt.Errorf("%w: unknown evidence kind %q", controlledchange.ErrStoreInvalid, ev.Kind)
	}
	summary := ccEvidenceSummary{
		TaskID: ev.TaskID, Generation: ev.Generation, Sequence: ev.Sequence, Kind: string(ev.Kind),
		Digest: ev.Digest, RecordSHA256: ev.RecordSHA256, RecordedAt: ev.RecordedAt,
	}
	draft := journal.FactDraft{
		Kind: journal.FactEvidenceRecorded, At: at, Payload: summary,
		Evidence: []journal.EvidenceRef{{
			Kind:   refKind,
			Ref:    fmt.Sprintf("controlledchange/evidence/%s/%d/%d", ev.TaskID, ev.Generation, ev.Sequence),
			SHA256: ev.RecordSHA256,
		}},
	}
	opKey := fmt.Sprintf("evidence:%s:%d:%d", ev.TaskID, ev.Generation, ev.Sequence)
	if _, err := s.appendEventFactTx(ctx, tx, ev.TaskID, ev.Generation, at, opKey, draft); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit evidence.appended: %v", journal.ErrStore, err)
	}
	return nil
}

// evidenceKindForRecord maps a ControlledChange evidence kind onto the contracts
// EvidenceKind vocabulary.
func evidenceKindForRecord(kind controlledchange.EvidenceRecordKind) (contracts.EvidenceKind, bool) {
	switch kind {
	case controlledchange.EvidencePrecheck:
		return contracts.EvidencePrecheck, true
	case controlledchange.EvidenceVerification:
		return contracts.EvidenceVerification, true
	default:
		return "", false
	}
}

// appendReviewBinding persists a review.bound event that was produced outside
// the atomic CommitReviewDecision path (it is idempotent by decision id). The
// normal PG review path is CommitReviewDecision.
func (s *ChangeStore) appendReviewBinding(ctx context.Context, record controlledchange.JournalRecord) error {
	var binding controlledchange.ReviewBinding
	if err := json.Unmarshal(record.Payload, &binding); err != nil {
		return fmt.Errorf("%w: review.bound payload: %v", controlledchange.ErrStoreInvalid, err)
	}
	at, err := parseCCEventTime(binding.RecordedAt, s.now())
	if err != nil {
		return err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin review.bound: %v", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockOpenTaskTx(ctx, tx, binding.TaskID, binding.Generation); err != nil {
		return err
	}
	if err := insertCCReviewBindingTx(ctx, tx, s.fence.Scope, binding, at); err != nil {
		return err
	}
	if _, err := s.appendEventFactTx(ctx, tx, binding.TaskID, binding.Generation, at,
		"review:"+binding.DecisionID,
		journal.FactDraft{Kind: journal.FactReviewDecided, At: at, Payload: binding, Evidence: binding.EvidenceRefs}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit review.bound: %v", journal.ErrStore, err)
	}
	return nil
}

func insertCCReviewBindingTx(ctx context.Context, tx pgx.Tx, scope string, binding controlledchange.ReviewBinding, at time.Time) error {
	raw, err := json.Marshal(binding)
	if err != nil {
		return fmt.Errorf("%w: review binding: %v", controlledchange.ErrStoreInvalid, err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO agent.cc_review_bindings
		(decision_id, scope, task_id, generation, operation_id, record_sha256, binding, recorded_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::jsonb, $8)`,
		binding.DecisionID, scope, binding.TaskID, binding.Generation, binding.OperationID,
		binding.RecordSHA256, string(raw), at)
	if err != nil {
		return fmt.Errorf("%w: insert cc_review_bindings: %v", journal.ErrStore, err)
	}
	return nil
}

// CommitReviewDecision implements controlledchange.ReviewCommitter. In ONE
// transaction it inserts the agent.review_decisions row, inserts the review
// binding row, and appends the review.decided case fact (with evidence refs) to
// the task case stream via AppendCaseTx. A retry with the same operation id
// returns the already committed record and its stored binding (replayed=true)
// without writing a second row or fact.
func (s *ChangeStore) CommitReviewDecision(ctx context.Context, scope sessioninput.Scope, record m3review.Record,
	binding controlledchange.ReviewBinding,
) (m3review.Record, controlledchange.ReviewBinding, bool, error) {
	if err := s.requireConnected(); err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, err
	}
	if err := m3review.ValidateCreateScopeAndRecord(scope, record); err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, err
	}
	if binding.TaskID != record.Candidate.TaskID || binding.DecisionID != record.DecisionID ||
		binding.RecordSHA256 != record.RecordSHA256 || binding.OperationID != record.OperationID ||
		binding.Candidate != record.Candidate || !binding.Bound {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false,
			fmt.Errorf("%w: review binding does not match the review record", controlledchange.ErrStoreInvalid)
	}
	if len(binding.EvidenceRefs) == 0 {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false,
			fmt.Errorf("%w: review.decided requires evidence refs (accept packet classes or the candidate manifest ref of a task-bound rejection)", controlledchange.ErrStoreInvalid)
	}
	at, err := parseCCEventTime(binding.RecordedAt, s.now())
	if err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, fmt.Errorf("%w: begin review decision: %v", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := s.lockOpenTaskTx(ctx, tx, record.Candidate.TaskID, binding.Generation); err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, err
	}
	args, err := reviewDecisionInsertArgs(scope, record)
	if err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, err
	}
	tag, err := tx.Exec(ctx, insertReviewDecisionSQL, args...)
	if err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, classifyReviewStoreErr(err)
	}
	if tag.RowsAffected() == 0 {
		existing, found, rerr := s.findReviewDecisionByOperationTx(ctx, tx, scope, record.OperationID)
		if rerr != nil {
			return m3review.Record{}, controlledchange.ReviewBinding{}, false, rerr
		}
		if !found {
			return m3review.Record{}, controlledchange.ReviewBinding{}, false,
				fmt.Errorf("pgstore: review decision conflict but the row cannot be read back")
		}
		if existing.RequestSHA256 != record.RequestSHA256 {
			return m3review.Record{}, controlledchange.ReviewBinding{}, false, m3review.ErrConflict
		}
		storedBinding, bfound, berr := readCCReviewBindingTx(ctx, tx, s.fence.Scope, existing.Candidate.TaskID, binding.Generation, existing.DecisionID)
		if berr != nil {
			return m3review.Record{}, controlledchange.ReviewBinding{}, false, berr
		}
		if !bfound {
			return m3review.Record{}, controlledchange.ReviewBinding{}, false,
				controlledchange.ErrReviewOriginUnproven
		}
		return existing, storedBinding, true, nil
	}
	if err := insertCCReviewBindingTx(ctx, tx, s.fence.Scope, binding, at); err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, err
	}
	if _, err := s.appendEventFactTx(ctx, tx, binding.TaskID, binding.Generation, at,
		"review:"+binding.DecisionID,
		journal.FactDraft{Kind: journal.FactReviewDecided, At: at, Payload: binding, Evidence: binding.EvidenceRefs}); err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return m3review.Record{}, controlledchange.ReviewBinding{}, false, fmt.Errorf("%w: commit review decision: %v", journal.ErrStore, err)
	}
	return record, binding, false, nil
}

func (s *ChangeStore) findReviewDecisionByOperationTx(ctx context.Context, tx pgx.Tx, scope sessioninput.Scope, operationID string) (m3review.Record, bool, error) {
	row := tx.QueryRow(ctx, findReviewDecisionByOperationSQL, string(scope), operationID)
	return scanReviewDecision(row)
}

func readCCReviewBindingTx(ctx context.Context, tx pgx.Tx, scope, taskID string, generation int64, decisionID string) (controlledchange.ReviewBinding, bool, error) {
	var raw string
	err := tx.QueryRow(ctx, `SELECT binding::text FROM agent.cc_review_bindings
		WHERE decision_id = $1::uuid AND scope = $2 AND task_id = $3 AND generation = $4`,
		decisionID, scope, taskID, generation).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return controlledchange.ReviewBinding{}, false, nil
	}
	if err != nil {
		return controlledchange.ReviewBinding{}, false, fmt.Errorf("%w: read cc_review_bindings: %v", journal.ErrStore, err)
	}
	var binding controlledchange.ReviewBinding
	if err := json.Unmarshal([]byte(raw), &binding); err != nil {
		return controlledchange.ReviewBinding{}, false, fmt.Errorf("%w: decode review binding: %v", controlledchange.ErrStoreCorrupt, err)
	}
	return binding, true, nil
}

// lockOpenTaskTx locks the open task generation row. It must be called before
// the journal locks (the journal transaction lock order is owners -> streams ->
// traces; a domain row lock taken first is allowed by the design and never
// crosses the journal lock order).
func (s *ChangeStore) lockOpenTaskTx(ctx context.Context, tx pgx.Tx, taskID string, generation int64) error {
	var state string
	err := tx.QueryRow(ctx, `SELECT state FROM agent.cc_tasks
		WHERE scope = $1 AND task_id = $2 AND generation = $3 FOR UPDATE`,
		s.fence.Scope, taskID, generation).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != "open") {
		return controlledchange.ErrTaskNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: lock cc_tasks: %v", journal.ErrStore, err)
	}
	return nil
}

// appendEventFactTx resolves (or, for a NEW owner epoch, opens) the task case
// stream owned by the current fence and appends one fact via AppendCaseTx inside
// the caller's transaction.
func (s *ChangeStore) appendEventFactTx(ctx context.Context, tx pgx.Tx, taskID string, generation int64,
	at time.Time, opKey string, draft journal.FactDraft,
) (journal.CommitResult, error) {
	view, err := s.activeCaseStreamTx(ctx, tx, taskID, generation, at)
	if err != nil {
		return journal.CommitResult{}, err
	}
	ref := journal.StreamRef{Kind: journal.KindCase, ID: view.ID}
	return s.journal.AppendCaseTx(ctx, tx, s.fence, ref, journal.OpKey(opKey), draft)
}

// activeCaseStreamTx returns the task case stream the current fence may write.
// The initial stream (task:<id>:gen:<gen>) belongs to the epoch that opened the
// task. If the current fence is a newer epoch, D8 forbids writing the old
// stream; this method then opens a continuation stream of the current epoch
// (task:<id>:gen:<gen>:epoch:<epoch>) on a fresh trace causally parented to the
// previous trace's last committed outbox signal, and all later writes of this
// epoch resolve to it.
func (s *ChangeStore) activeCaseStreamTx(ctx context.Context, tx pgx.Tx, taskID string, generation int64, at time.Time) (journal.StreamView, error) {
	prefix := TaskCaseExternalKey(taskID, generation)
	row := tx.QueryRow(ctx, `SELECT `+streamColumns+` FROM agent.journal_streams
		WHERE kind = 'case' AND scope = $1 AND left(external_key, length($2)) = $2
		ORDER BY COALESCE((regexp_match(external_key, ':epoch:([0-9]+)$'))[1]::bigint, 0) DESC,
		  created_at DESC, stream_id DESC LIMIT 1`, s.fence.Scope, prefix)
	view, found, err := scanStreamRow(row)
	if err != nil {
		return journal.StreamView{}, fmt.Errorf("%w: resolve task case stream: %v", journal.ErrStore, err)
	}
	if !found {
		return journal.StreamView{}, fmt.Errorf("%w: task case stream does not exist", controlledchange.ErrTaskNotFound)
	}
	if view.OwnerEpoch == s.fence.Epoch {
		return view, nil
	}
	parent, err := lastTraceSignalTx(ctx, tx, view.TraceID)
	if err != nil {
		return journal.StreamView{}, err
	}
	spec := journal.CaseSpec{
		Fence:       s.fence,
		Scope:       s.fence.Scope,
		ExternalKey: taskContinuationExternalKey(taskID, generation, s.fence.Epoch),
		Trace:       journal.TraceSpec{ParentSignalID: parent},
	}
	opened, err := s.journal.OpenCaseTx(ctx, tx, spec)
	if err != nil {
		return journal.StreamView{}, err
	}
	return opened.Stream, nil
}

func lastTraceSignalTx(ctx context.Context, tx pgx.Tx, traceID string) (string, error) {
	var id string
	if err := tx.QueryRow(ctx, `SELECT COALESCE((
		SELECT signal_id::text FROM agent.journal_outbox
		WHERE trace_id = $1::uuid ORDER BY ordinal DESC LIMIT 1
	), '')`, traceID).Scan(&id); err != nil {
		return "", fmt.Errorf("%w: read previous trace signal: %v", journal.ErrStore, err)
	}
	return id, nil
}

// Replay rebuilds the ControlledChange event chain from committed journal facts
// of the scope: per task-case stream in commit order, facts in stream seq order.
// Works for the initial stream and for any new-epoch continuation stream. The
// chain digests are recomputed over the synthesized records; the evidence record
// document is loaded from cc_evidence because the evidence.recorded fact carries
// only its digest summary and refs.
func (s *ChangeStore) Replay(ctx context.Context) ([]controlledchange.JournalRecord, error) {
	if err := s.requireConnected(); err != nil {
		return nil, err
	}
	rows, err := s.pool.pool.Query(ctx, `SELECT f.kind, f.payload::text, f.at
		FROM agent.journal_streams s
		JOIN agent.journal_facts f ON f.stream_id = s.stream_id
		WHERE s.kind = 'case' AND s.scope = $1
		  AND f.kind IN ('task.opened','task.closed','gate.transitioned','evidence.recorded','review.decided')
		ORDER BY COALESCE((regexp_match(s.external_key, ':gen:([0-9]+)(?::epoch:[0-9]+)?$'))[1]::bigint, 0) ASC,
		  COALESCE((regexp_match(s.external_key, ':epoch:([0-9]+)$'))[1]::bigint, 0) ASC,
		  s.created_at ASC, s.stream_id ASC, f.seq ASC`, s.fence.Scope)
	if err != nil {
		return nil, fmt.Errorf("%w: replay case facts: %v", journal.ErrStore, err)
	}
	type rawFact struct {
		kind    string
		payload string
		at      time.Time
	}
	var facts []rawFact
	for rows.Next() {
		var f rawFact
		if err := rows.Scan(&f.kind, &f.payload, &f.at); err != nil {
			rows.Close()
			return nil, fmt.Errorf("%w: scan replay fact: %v", journal.ErrStore, err)
		}
		facts = append(facts, f)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("%w: replay case facts: %v", journal.ErrStore, err)
	}
	rows.Close()
	records := make([]controlledchange.JournalRecord, 0, len(facts))
	var lastSeq int64
	var prevSHA string
	for _, f := range facts {
		kind, payload, err := s.replayEventPayload(ctx, f.kind, f.payload)
		if err != nil {
			return nil, err
		}
		record, err := controlledchange.NewJournalRecord(lastSeq+1, prevSHA, kind, json.RawMessage(payload))
		if err != nil {
			return nil, err
		}
		records = append(records, record)
		lastSeq = record.Sequence
		prevSHA = record.RecordSHA256
	}
	return records, nil
}

func (s *ChangeStore) replayEventPayload(ctx context.Context, factKind, payload string) (controlledchange.EventKind, string, error) {
	switch journal.FactKind(factKind) {
	case journal.FactTaskOpened:
		return controlledchange.EventTaskOpened, payload, nil
	case journal.FactTaskClosed:
		return controlledchange.EventTaskClosed, payload, nil
	case journal.FactGateTransitioned:
		return controlledchange.EventGateChanged, payload, nil
	case journal.FactReviewDecided:
		return controlledchange.EventReviewBound, payload, nil
	case journal.FactEvidenceRecorded:
		var summary ccEvidenceSummary
		if err := json.Unmarshal([]byte(payload), &summary); err != nil {
			return "", "", fmt.Errorf("%w: decode evidence.recorded summary: %v", controlledchange.ErrStoreCorrupt, err)
		}
		var recordJSON string
		err := s.pool.pool.QueryRow(ctx, `SELECT record FROM agent.cc_evidence
			WHERE scope = $1 AND task_id = $2 AND generation = $3 AND sequence = $4
			  AND record_sha256 = $5`,
			s.fence.Scope, summary.TaskID, summary.Generation, summary.Sequence, summary.RecordSHA256).Scan(&recordJSON)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", fmt.Errorf("%w: evidence record %s/%d/%d is missing", controlledchange.ErrStoreCorrupt,
				summary.TaskID, summary.Generation, summary.Sequence)
		}
		if err != nil {
			return "", "", fmt.Errorf("%w: read evidence record: %v", journal.ErrStore, err)
		}
		return controlledchange.EventEvidenceAppended, recordJSON, nil
	default:
		return "", "", fmt.Errorf("%w: unexpected case fact kind %q in replay", controlledchange.ErrStoreCorrupt, factKind)
	}
}

func parseCCEventTime(text string, fallback time.Time) (time.Time, error) {
	if text == "" {
		return fallback.UTC(), nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: event timestamp %q is not RFC 3339", controlledchange.ErrStoreInvalid, text)
	}
	return parsed.UTC(), nil
}
