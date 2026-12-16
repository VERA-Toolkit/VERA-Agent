// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// Start opens one run stream together with its first facts, trace and outbox
// rows in one transaction. The unique run identities make it idempotent;
// replay with a different request digest is ErrConflict.
func (s *JournalStore) Start(ctx context.Context, spec journal.StartSpec) (journal.StartResult, error) {
	if err := s.requireConnected(); err != nil {
		return journal.StartResult{}, err
	}
	if err := validateStartSpec(spec); err != nil {
		return journal.StartResult{}, err
	}
	validated, err := journal.PrepareStart(spec.First)
	if err != nil {
		return journal.StartResult{}, err
	}
	digest := journal.DigestStart(spec, validated)
	if err := s.requireOwnerFence(ctx, spec.Fence); err != nil {
		return journal.StartResult{}, err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return journal.StartResult{}, fmt.Errorf("%w: begin start: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOwnerFence(ctx, tx, spec.Fence); err != nil {
		return journal.StartResult{}, err
	}
	now := s.clock().UTC()
	traceID, err := resolveTrace(ctx, tx, spec.Trace, now)
	if err != nil {
		return journal.StartResult{}, err
	}
	streamID, err := newJournalUUID()
	if err != nil {
		return journal.StartResult{}, err
	}
	var inserted string
	err = tx.QueryRow(ctx, insertRunStreamSQL, streamID, spec.Scope, spec.SessionID, spec.TurnID,
		spec.RunID, spec.MessageID, spec.RequestOperationID, spec.InputOperationID, traceID,
		string(journal.StateTurnStarted), spec.Fence.Epoch, now, digest).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.replayStart(ctx, tx, spec, digest)
	}
	if err != nil {
		return journal.StartResult{}, fmt.Errorf("%w: insert run stream: %w", journal.ErrStore, err)
	}
	if err := checkSuccessorUniquenessTx(ctx, tx, spec.Scope, validated); err != nil {
		return journal.StartResult{}, err
	}
	plan, err := s.planAfterStream(ctx, tx, streamID, traceID, 1, spec.Trace.ParentSignalID, validated)
	if err != nil {
		return journal.StartResult{}, err
	}
	if err := insertWritePlan(ctx, tx, streamID, plan, now); err != nil {
		return journal.StartResult{}, err
	}
	if err := updateTraceOrdinal(ctx, tx, traceID, plan.NextOrdinal); err != nil {
		return journal.StartResult{}, err
	}
	if _, err := tx.Exec(ctx, updateStreamSeqSQL, streamID, plan.NextSeq-1, string(journal.StateTurnStarted)); err != nil {
		return journal.StartResult{}, fmt.Errorf("%w: update run stream: %w", journal.ErrStore, err)
	}
	if s.legacyMirror {
		if err := mirrorRunStartTx(ctx, tx, streamID, spec, plan); err != nil {
			return journal.StartResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.StartResult{}, fmt.Errorf("%w: commit start: %w", journal.ErrStore, err)
	}
	return journal.StartResult{Stream: journal.StreamView{
		ID: streamID, Kind: journal.KindRun, Scope: spec.Scope, SessionID: spec.SessionID,
		TurnID: spec.TurnID, RunID: spec.RunID, MessageID: spec.MessageID,
		RequestOperationID: spec.RequestOperationID, InputOperationID: spec.InputOperationID,
		TraceID: traceID, State: journal.StateTurnStarted, LastSeq: plan.NextSeq - 1,
		OwnerEpoch: spec.Fence.Epoch, CreatedAt: now, StartedAt: now,
	}}, nil
}

// checkSuccessorUniquenessTx enforces at most one successor run per predecessor
// stream inside the Start transaction. The advisory transaction lock serializes
// concurrent Starts from the same predecessor; the committed run.resumed fact
// makes the check durable across restarts and processes. A caller retrying the
// exact same Start is resolved earlier by the stream-identity replay path.
func checkSuccessorUniquenessTx(ctx context.Context, tx pgx.Tx, scope string, facts []journal.ValidatedFact) error {
	fromStream := ""
	for _, fact := range facts {
		if fact.Kind == journal.FactRunResumed {
			fromStream, _ = fact.Payload["from_stream_id"].(string)
		}
	}
	if fromStream == "" {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"vera-run-successor:"+fromStream); err != nil {
		return fmt.Errorf("%w: lock predecessor successor: %w", journal.ErrStore, err)
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE f.kind = $1 AND f.payload->>'from_stream_id' = $2
		  AND s.kind = 'run' AND s.scope = $3)`,
		string(journal.FactRunResumed), fromStream, scope).Scan(&exists); err != nil {
		return fmt.Errorf("%w: check predecessor successor: %w", journal.ErrStore, err)
	}
	if exists {
		return journal.ErrAlreadyContinued
	}
	return nil
}

// planAfterStream locks the trace (after the stream lock) and plans the fact
// writes starting after the previous outbox signal (or an explicit parent).
func (s *JournalStore) planAfterStream(ctx context.Context, tx pgx.Tx, streamID, traceID string,
	seqStart int64, explicitParent string, facts []journal.ValidatedFact,
) (writePlan, error) {
	nextOrdinal, err := lockTraceForUpdate(ctx, tx, traceID)
	if err != nil {
		return writePlan{}, err
	}
	parent := explicitParent
	if parent == "" {
		parent, err = traceParentOrLastSignal(ctx, tx, traceID)
		if err != nil {
			return writePlan{}, err
		}
	}
	return planFactWrites(ctx, tx, streamID, traceID, seqStart, nextOrdinal, parent, facts)
}

func (s *JournalStore) replayStart(ctx context.Context, tx pgx.Tx, spec journal.StartSpec,
	digest string,
) (journal.StartResult, error) {
	rows, err := tx.Query(ctx, `SELECT stream_id::text, scope, request_sha256
		FROM agent.journal_streams
		WHERE kind = 'run'
		  AND ((session_id = $1::uuid AND input_operation_id = $2)
		    OR (scope = $3 AND request_operation_id = $4))`,
		spec.SessionID, spec.InputOperationID, spec.Scope, spec.RequestOperationID)
	if err != nil {
		return journal.StartResult{}, fmt.Errorf("%w: read conflicting run: %w", journal.ErrStore, err)
	}
	type candidate struct {
		id, scope, sha string
	}
	var found []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.scope, &c.sha); err != nil {
			rows.Close()
			return journal.StartResult{}, fmt.Errorf("%w: scan run candidate: %w", journal.ErrStore, err)
		}
		found = append(found, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return journal.StartResult{}, fmt.Errorf("%w: read conflicting run: %w", journal.ErrStore, err)
	}
	rows.Close()
	if len(found) != 1 || found[0].scope != spec.Scope || found[0].sha != digest {
		return journal.StartResult{}, journal.ErrConflict
	}
	view, ok, err := scanStreamRow(tx.QueryRow(ctx,
		`SELECT `+streamColumns+` FROM agent.journal_streams WHERE stream_id = $1::uuid`, found[0].id))
	if err != nil {
		return journal.StartResult{}, err
	}
	if !ok || view.Kind != journal.KindRun {
		return journal.StartResult{}, journal.ErrConflict
	}
	if view.OwnerEpoch != spec.Fence.Epoch {
		return journal.StartResult{}, journal.ErrFenced
	}
	return journal.StartResult{Stream: view, Replayed: true}, nil
}

// OpenCase opens an append-only case stream identified by (scope, external
// key). It has no session/input/request identity and no state transitions.
func (s *JournalStore) OpenCase(ctx context.Context, spec journal.CaseSpec) (journal.OpenResult, error) {
	if err := s.requireConnected(); err != nil {
		return journal.OpenResult{}, err
	}
	if err := validateCaseSpec(spec); err != nil {
		return journal.OpenResult{}, err
	}
	validated, err := journal.PrepareCase(spec.First)
	if err != nil {
		return journal.OpenResult{}, err
	}
	digest := journal.DigestOpenCase(spec, validated)
	if err := s.requireOwnerFence(ctx, spec.Fence); err != nil {
		return journal.OpenResult{}, err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return journal.OpenResult{}, fmt.Errorf("%w: begin open case: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	result, err := s.openCaseInTx(ctx, tx, spec, validated, digest)
	if err != nil {
		return journal.OpenResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.OpenResult{}, fmt.Errorf("%w: commit open case: %w", journal.ErrStore, err)
	}
	return result, nil
}

// openCaseInTx is the shared body of OpenCase and OpenCaseTx: it locks the
// owner fence row, resolves the trace, inserts the case stream and its first
// facts/outbox inside the caller-owned transaction. It never commits.
func (s *JournalStore) openCaseInTx(ctx context.Context, tx pgx.Tx, spec journal.CaseSpec,
	validated []journal.ValidatedFact, digest string,
) (journal.OpenResult, error) {
	if err := lockOwnerFence(ctx, tx, spec.Fence); err != nil {
		return journal.OpenResult{}, err
	}
	now := s.clock().UTC()
	traceID, err := resolveTrace(ctx, tx, spec.Trace, now)
	if err != nil {
		return journal.OpenResult{}, err
	}
	streamID, err := newJournalUUID()
	if err != nil {
		return journal.OpenResult{}, err
	}
	var inserted string
	err = tx.QueryRow(ctx, insertCaseStreamSQL, streamID, spec.Scope, spec.ExternalKey,
		traceID, spec.Fence.Epoch, now, digest).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.replayOpenCase(ctx, tx, spec, digest)
	}
	if err != nil {
		return journal.OpenResult{}, fmt.Errorf("%w: insert case stream: %w", journal.ErrStore, err)
	}
	lastSeq := int64(0)
	if len(validated) > 0 {
		plan, err := s.planAfterStream(ctx, tx, streamID, traceID, 1, spec.Trace.ParentSignalID, validated)
		if err != nil {
			return journal.OpenResult{}, err
		}
		if err := insertWritePlan(ctx, tx, streamID, plan, now); err != nil {
			return journal.OpenResult{}, err
		}
		if err := updateTraceOrdinal(ctx, tx, traceID, plan.NextOrdinal); err != nil {
			return journal.OpenResult{}, err
		}
		lastSeq = plan.NextSeq - 1
		if _, err := tx.Exec(ctx, updateStreamSeqSQL, streamID, lastSeq, ""); err != nil {
			return journal.OpenResult{}, fmt.Errorf("%w: update case stream seq: %w", journal.ErrStore, err)
		}
	}
	return journal.OpenResult{Stream: journal.StreamView{
		ID: streamID, Kind: journal.KindCase, Scope: spec.Scope, ExternalKey: spec.ExternalKey,
		TraceID: traceID, LastSeq: lastSeq, OwnerEpoch: spec.Fence.Epoch,
		CreatedAt: now, StartedAt: now,
	}}, nil
}

func (s *JournalStore) replayOpenCase(ctx context.Context, tx pgx.Tx, spec journal.CaseSpec,
	digest string,
) (journal.OpenResult, error) {
	var id, sha string
	err := tx.QueryRow(ctx, `SELECT stream_id::text, request_sha256 FROM agent.journal_streams
		WHERE kind = 'case' AND scope = $1 AND external_key = $2`, spec.Scope, spec.ExternalKey).Scan(&id, &sha)
	if errors.Is(err, pgx.ErrNoRows) {
		return journal.OpenResult{}, journal.ErrConflict
	}
	if err != nil {
		return journal.OpenResult{}, fmt.Errorf("%w: read existing case: %w", journal.ErrStore, err)
	}
	if sha != digest {
		return journal.OpenResult{}, journal.ErrConflict
	}
	view, ok, err := scanStreamRow(tx.QueryRow(ctx,
		`SELECT `+streamColumns+` FROM agent.journal_streams WHERE stream_id = $1::uuid`, id))
	if err != nil {
		return journal.OpenResult{}, err
	}
	if !ok || view.Kind != journal.KindCase {
		return journal.OpenResult{}, journal.ErrConflict
	}
	if view.OwnerEpoch != spec.Fence.Epoch {
		return journal.OpenResult{}, journal.ErrFenced
	}
	return journal.OpenResult{Stream: view, Replayed: true}, nil
}

// OpenCaseTx opens an append-only case stream (and its first facts, trace row
// and outbox) inside the caller's PostgreSQL transaction. It is the
// same-transaction companion of AppendCaseTx used by the ControlledChange
// PostgreSQL adapter: the task domain row and the task.opened / tier-declared
// facts commit together or not at all. It never commits or rolls back the
// caller's transaction and takes the journal locks in owners -> trace order
// (the new stream row is inserted unlocked by this transaction itself).
func (s *JournalStore) OpenCaseTx(ctx context.Context, rawTx journal.Tx, spec journal.CaseSpec) (journal.OpenResult, error) {
	if err := s.requireConnected(); err != nil {
		return journal.OpenResult{}, err
	}
	if err := validateCaseSpec(spec); err != nil {
		return journal.OpenResult{}, err
	}
	validated, err := journal.PrepareCase(spec.First)
	if err != nil {
		return journal.OpenResult{}, err
	}
	digest := journal.DigestOpenCase(spec, validated)
	tx, ok := rawTx.(pgx.Tx)
	if !ok || tx == nil {
		return journal.OpenResult{}, fmt.Errorf("%w: OpenCaseTx requires a pgx.Tx", journal.ErrInvalid)
	}
	if err := s.requireOwnerFence(ctx, spec.Fence); err != nil {
		return journal.OpenResult{}, err
	}
	return s.openCaseInTx(ctx, tx, spec, validated, digest)
}

// Record appends non-terminal facts to a run or case stream in one
// transaction. With a non-empty op key the canonical request digest makes the
// call idempotent and rejects a different request with ErrConflict.
func (s *JournalStore) Record(ctx context.Context, fence journal.OwnerFence, stream journal.StreamRef,
	op journal.OpKey, facts ...journal.FactDraft,
) (journal.CommitResult, error) {
	if err := s.requireConnected(); err != nil {
		return journal.CommitResult{}, err
	}
	if !stream.Kind.Valid() {
		return journal.CommitResult{}, fmt.Errorf("%w: stream kind is invalid", journal.ErrInvalid)
	}
	validated, err := journal.PrepareFacts(stream.Kind, facts)
	if err != nil {
		return journal.CommitResult{}, err
	}
	digest := journal.DigestRecord(validated)
	if err := s.requireOwnerFence(ctx, fence); err != nil {
		return journal.CommitResult{}, err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return journal.CommitResult{}, fmt.Errorf("%w: begin record: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	result, err := s.recordInTx(ctx, tx, fence, stream, string(op), digest, validated)
	if err != nil {
		return journal.CommitResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.CommitResult{}, fmt.Errorf("%w: commit record: %w", journal.ErrStore, err)
	}
	return result, nil
}

func (s *JournalStore) recordInTx(ctx context.Context, tx pgx.Tx, fence journal.OwnerFence,
	stream journal.StreamRef, op, digest string, validated []journal.ValidatedFact,
) (journal.CommitResult, error) {
	if err := lockOwnerFence(ctx, tx, fence); err != nil {
		return journal.CommitResult{}, err
	}
	locked, err := lockStreamForWrite(ctx, tx, fence, stream)
	if err != nil {
		return journal.CommitResult{}, err
	}
	if op != "" {
		rec, found, err := lookupOp(ctx, tx, stream.ID, "record", op)
		if err != nil {
			return journal.CommitResult{}, err
		}
		if found {
			if rec.SHA != digest {
				return journal.CommitResult{}, journal.ErrConflict
			}
			var stored recordOpResult
			if err := json.Unmarshal(rec.Result, &stored); err != nil {
				return journal.CommitResult{}, fmt.Errorf("%w: decode record receipt: %w", journal.ErrStore, err)
			}
			return journal.CommitResult{Seq: stored.Seq, FactID: stored.FactID,
				AuditEventID: stored.AuditEventID, Replayed: true}, nil
		}
	}
	if locked.TerminalSeq != 0 {
		return journal.CommitResult{}, journal.ErrAlreadyTerminal
	}
	state := locked.State
	for _, fact := range validated {
		next, err := journal.ApplyFactState(stream.Kind, state, fact)
		if err != nil {
			return journal.CommitResult{}, err
		}
		state = next
	}
	nextOrdinal, err := lockTraceForUpdate(ctx, tx, locked.TraceID)
	if err != nil {
		return journal.CommitResult{}, err
	}
	parent, err := traceParentOrLastSignal(ctx, tx, locked.TraceID)
	if err != nil {
		return journal.CommitResult{}, err
	}
	plan, err := planFactWrites(ctx, tx, stream.ID, locked.TraceID, locked.LastSeq+1,
		nextOrdinal, parent, validated)
	if err != nil {
		return journal.CommitResult{}, err
	}
	now := s.clock().UTC()
	if err := insertWritePlan(ctx, tx, stream.ID, plan, now); err != nil {
		return journal.CommitResult{}, err
	}
	if err := updateTraceOrdinal(ctx, tx, locked.TraceID, plan.NextOrdinal); err != nil {
		return journal.CommitResult{}, err
	}
	last := plan.Facts[len(plan.Facts)-1]
	lastSeq := last.Seq
	if _, err := tx.Exec(ctx, updateStreamSeqSQL, stream.ID, lastSeq, string(state)); err != nil {
		return journal.CommitResult{}, fmt.Errorf("%w: update stream seq: %w", journal.ErrStore, err)
	}
	if s.legacyMirror {
		if err := mirrorRunFactsTx(ctx, tx, stream.ID, plan.Facts, state); err != nil {
			return journal.CommitResult{}, err
		}
	}
	result := recordOpResult{Seq: lastSeq, FactID: last.FactID, AuditEventID: plan.AuditEventID}
	if op != "" {
		if err := insertOp(ctx, tx, stream.ID, "record", op, digest, result, lastSeq, now); err != nil {
			return journal.CommitResult{}, err
		}
	}
	return journal.CommitResult{Seq: lastSeq, FactID: last.FactID, AuditEventID: plan.AuditEventID}, nil
}

// AppendCaseTx appends case facts inside the caller's PostgreSQL transaction.
// It takes the journal locks in owners -> stream -> trace order and never
// commits or rolls back the caller's transaction. On ErrFenced or any other
// error the caller must roll back the whole transaction, including its domain
// rows. Only case streams are accepted.
func (s *JournalStore) AppendCaseTx(ctx context.Context, rawTx journal.Tx, fence journal.OwnerFence,
	stream journal.StreamRef, op journal.OpKey, facts ...journal.FactDraft,
) (journal.CommitResult, error) {
	if err := s.requireConnected(); err != nil {
		return journal.CommitResult{}, err
	}
	if stream.Kind != journal.KindCase {
		return journal.CommitResult{}, fmt.Errorf("%w: AppendCaseTx only accepts case streams", journal.ErrInvalid)
	}
	tx, ok := rawTx.(pgx.Tx)
	if !ok || tx == nil {
		return journal.CommitResult{}, fmt.Errorf("%w: AppendCaseTx requires a pgx.Tx", journal.ErrInvalid)
	}
	validated, err := journal.PrepareFacts(journal.KindCase, facts)
	if err != nil {
		return journal.CommitResult{}, err
	}
	digest := journal.DigestRecord(validated)
	if err := s.requireOwnerFence(ctx, fence); err != nil {
		return journal.CommitResult{}, err
	}
	return s.recordInTx(ctx, tx, fence, stream, string(op), digest, validated)
}

// Finish commits the single terminal fact of a run stream with its state,
// terminal_seq, evidence and outbox row in one transaction.
func (s *JournalStore) Finish(ctx context.Context, fence journal.OwnerFence, stream journal.StreamRef,
	out journal.Outcome,
) (journal.FinishResult, error) {
	return s.finish(ctx, fence, stream, out, false)
}

// FinishUnknown commits the existing M1/M2 ErrModelUnknown contract outcome as
// the honest terminal run.unknown for the current fence owner's own active
// streaming or stopping stream (D10/errata). It is a runflow-adapter extension,
// not a change to journal.Journal: the public Finish still refuses the unknown
// terminal, turn-started and terminal streams are refused, the stream must
// carry the current fence's owner_epoch, and RecoverOpen stays the only system
// path that marks an old-epoch or lost-owner stream unknown.
func (s *JournalStore) FinishUnknown(ctx context.Context, fence journal.OwnerFence,
	stream journal.StreamRef, out journal.Outcome,
) (journal.FinishResult, error) {
	if out.Terminal != journal.TerminalUnknown {
		return journal.FinishResult{}, fmt.Errorf("%w: FinishUnknown requires the unknown terminal", journal.ErrInvalid)
	}
	return s.finish(ctx, fence, stream, out, true)
}

func (s *JournalStore) finish(ctx context.Context, fence journal.OwnerFence, stream journal.StreamRef,
	out journal.Outcome, allowUnknown bool,
) (journal.FinishResult, error) {
	if err := s.requireConnected(); err != nil {
		return journal.FinishResult{}, err
	}
	if stream.Kind != journal.KindRun {
		return journal.FinishResult{}, fmt.Errorf("%w: Finish only accepts run streams", journal.ErrInvalid)
	}
	if out.OpKey == "" {
		return journal.FinishResult{}, fmt.Errorf("%w: Finish requires an op key", journal.ErrInvalid)
	}
	at := s.clock().UTC()
	fact, err := journal.PrepareOutcome(out, at, allowUnknown)
	if err != nil {
		return journal.FinishResult{}, err
	}
	digest := journal.DigestFinish(out)
	if err := s.requireOwnerFence(ctx, fence); err != nil {
		return journal.FinishResult{}, err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return journal.FinishResult{}, fmt.Errorf("%w: begin finish: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOwnerFence(ctx, tx, fence); err != nil {
		return journal.FinishResult{}, err
	}
	locked, err := lockStreamForWrite(ctx, tx, fence, stream)
	if err != nil {
		return journal.FinishResult{}, err
	}
	if replay, found, err := replayFinishOp(ctx, tx, stream.ID, string(out.OpKey), digest); err != nil {
		return journal.FinishResult{}, err
	} else if found {
		return replay, nil
	}
	if locked.TerminalSeq != 0 {
		return journal.FinishResult{}, journal.ErrAlreadyTerminal
	}
	if allowUnknown && locked.State != journal.StateStreaming && locked.State != journal.StateStopping {
		// D10 / errata: the current fence may close only its own active
		// streaming or stopping stream as unknown (the existing M1
		// ErrModelUnknown contract). turn-started is not yet a model-uncertain
		// run and must fail normally; terminal streams are never overwritten.
		return journal.FinishResult{}, fmt.Errorf("%w: FinishUnknown requires an active streaming or stopping stream (state=%s)", journal.ErrInvalid, locked.State)
	}
	if err := journal.ValidateFinishState(locked.State, fact.Kind); err != nil {
		return journal.FinishResult{}, err
	}
	nextOrdinal, err := lockTraceForUpdate(ctx, tx, locked.TraceID)
	if err != nil {
		return journal.FinishResult{}, err
	}
	parent, err := traceParentOrLastSignal(ctx, tx, locked.TraceID)
	if err != nil {
		return journal.FinishResult{}, err
	}
	seq := locked.LastSeq + 1
	plan, err := planFactWrites(ctx, tx, stream.ID, locked.TraceID, seq, nextOrdinal, parent,
		[]journal.ValidatedFact{fact})
	if err != nil {
		return journal.FinishResult{}, err
	}
	return s.writeTerminalAndCommit(ctx, tx, stream.ID, locked.TraceID, string(out.OpKey), digest,
		out.Summary, fact, seq, plan)
}

func (s *JournalStore) writeTerminalAndCommit(ctx context.Context, tx pgx.Tx, streamID, traceID,
	opKey, digest, summary string, fact journal.ValidatedFact, seq int64, plan writePlan,
) (journal.FinishResult, error) {
	now := s.clock().UTC()
	if err := insertWritePlan(ctx, tx, streamID, plan, now); err != nil {
		return journal.FinishResult{}, err
	}
	if err := updateTraceOrdinal(ctx, tx, traceID, plan.NextOrdinal); err != nil {
		return journal.FinishResult{}, err
	}
	terminalState := fact.Spec.ToState
	if _, err := tx.Exec(ctx, updateStreamTerminalSQL, streamID, string(terminalState),
		seq, summary, fact.At); err != nil {
		return journal.FinishResult{}, fmt.Errorf("%w: update terminal stream: %w", journal.ErrStore, err)
	}
	if s.legacyMirror {
		if err := mirrorRunTerminalTx(ctx, tx, streamID, plan.Facts, terminalState, summary, fact.At); err != nil {
			return journal.FinishResult{}, err
		}
	}
	last := plan.Facts[0]
	result := finishOpResult{Seq: seq, FactID: last.FactID, State: string(terminalState)}
	if err := insertOp(ctx, tx, streamID, "finish", opKey, digest, result, seq, now); err != nil {
		return journal.FinishResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.FinishResult{}, fmt.Errorf("%w: commit finish: %w", journal.ErrStore, err)
	}
	return journal.FinishResult{CommitResult: journal.CommitResult{Seq: seq, FactID: last.FactID},
		State: terminalState}, nil
}

func replayFinishOp(ctx context.Context, tx pgx.Tx, streamID, opKey, digest string) (journal.FinishResult, bool, error) {
	rec, found, err := lookupOp(ctx, tx, streamID, "finish", opKey)
	if err != nil || !found {
		return journal.FinishResult{}, found, err
	}
	if rec.SHA != digest {
		return journal.FinishResult{}, true, journal.ErrConflict
	}
	var stored finishOpResult
	if err := json.Unmarshal(rec.Result, &stored); err != nil {
		return journal.FinishResult{}, true, fmt.Errorf("%w: decode finish receipt: %w", journal.ErrStore, err)
	}
	return journal.FinishResult{CommitResult: journal.CommitResult{Seq: stored.Seq,
		FactID: stored.FactID, AuditEventID: stored.AuditEventID, Replayed: true},
		State: journal.State(stored.State)}, true, nil
}
