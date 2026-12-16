// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// RequestStop records an idempotent Stop operation. On an active run it
// appends run.stopping (unless already stopping) and moves the stream to
// stopping; on a terminal stream it only stores the receipt and never changes
// the terminal state or adds a fact.
func (s *JournalStore) RequestStop(ctx context.Context, fence journal.OwnerFence,
	stream journal.StreamRef, operationID string,
) (journal.StopReceipt, error) {
	if err := s.requireConnected(); err != nil {
		return journal.StopReceipt{}, err
	}
	if stream.Kind != journal.KindRun {
		return journal.StopReceipt{}, fmt.Errorf("%w: RequestStop only accepts run streams", journal.ErrInvalid)
	}
	if operationID == "" {
		return journal.StopReceipt{}, fmt.Errorf("%w: operation id is required", journal.ErrInvalid)
	}
	digest := journal.DigestStop(operationID)
	if err := s.requireOwnerFence(ctx, fence); err != nil {
		return journal.StopReceipt{}, err
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return journal.StopReceipt{}, fmt.Errorf("%w: begin stop: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOwnerFence(ctx, tx, fence); err != nil {
		return journal.StopReceipt{}, err
	}
	locked, err := lockStreamForWrite(ctx, tx, fence, stream)
	if err != nil {
		return journal.StopReceipt{}, err
	}
	if rec, found, err := lookupOp(ctx, tx, stream.ID, "stop", operationID); err != nil {
		return journal.StopReceipt{}, err
	} else if found {
		if rec.SHA != digest {
			return journal.StopReceipt{}, journal.ErrConflict
		}
		var receipt journal.StopReceipt
		if err := json.Unmarshal(rec.Result, &receipt); err != nil {
			return journal.StopReceipt{}, fmt.Errorf("%w: decode stop receipt: %w", journal.ErrStore, err)
		}
		return receipt, nil
	}
	now := s.clock().UTC()
	receipt := journal.StopReceipt{StreamID: stream.ID, OperationID: operationID,
		Outcome: journal.StopRequested, RequestedAt: now}
	if locked.TerminalSeq != 0 {
		return s.storeTerminalStop(ctx, tx, stream.ID, operationID, digest, locked.State, now)
	}
	var factSeq any
	if locked.State != journal.StateStopping {
		seq, err := s.appendStoppingFact(ctx, tx, stream.ID, locked, now)
		if err != nil {
			return journal.StopReceipt{}, err
		}
		factSeq = seq
	}
	if err := insertOp(ctx, tx, stream.ID, "stop", operationID, digest, receipt, factSeq, now); err != nil {
		return journal.StopReceipt{}, err
	}
	if s.legacyMirror {
		if err := mirrorRunStopTx(ctx, tx, stream.ID, receipt, factSeq); err != nil {
			return journal.StopReceipt{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.StopReceipt{}, fmt.Errorf("%w: commit stop: %w", journal.ErrStore, err)
	}
	return receipt, nil
}

func (s *JournalStore) storeTerminalStop(ctx context.Context, tx pgx.Tx, streamID, operationID,
	digest string, state journal.State, now time.Time,
) (journal.StopReceipt, error) {
	receipt := journal.StopReceipt{StreamID: streamID, OperationID: operationID,
		Outcome: stopOutcomeForTerminal(state), RequestedAt: now}
	if err := insertOp(ctx, tx, streamID, "stop", operationID, digest, receipt, nil, now); err != nil {
		return journal.StopReceipt{}, err
	}
	if s.legacyMirror {
		if err := mirrorRunStopReceiptTx(ctx, tx, streamID, receipt); err != nil {
			return journal.StopReceipt{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.StopReceipt{}, fmt.Errorf("%w: commit stop receipt: %w", journal.ErrStore, err)
	}
	return receipt, nil
}

func (s *JournalStore) appendStoppingFact(ctx context.Context, tx pgx.Tx, streamID string,
	locked lockedStream, now time.Time,
) (int64, error) {
	validated, err := journal.PrepareFacts(journal.KindRun, []journal.FactDraft{{
		Kind: journal.FactRunStopping, At: now,
	}})
	if err != nil {
		return 0, err
	}
	if _, err := journal.ApplyFactState(journal.KindRun, locked.State, validated[0]); err != nil {
		return 0, err
	}
	nextOrdinal, err := lockTraceForUpdate(ctx, tx, locked.TraceID)
	if err != nil {
		return 0, err
	}
	parent, err := traceParentOrLastSignal(ctx, tx, locked.TraceID)
	if err != nil {
		return 0, err
	}
	plan, err := planFactWrites(ctx, tx, streamID, locked.TraceID, locked.LastSeq+1,
		nextOrdinal, parent, validated)
	if err != nil {
		return 0, err
	}
	if err := insertWritePlan(ctx, tx, streamID, plan, now); err != nil {
		return 0, err
	}
	if err := updateTraceOrdinal(ctx, tx, locked.TraceID, plan.NextOrdinal); err != nil {
		return 0, err
	}
	seq := plan.Facts[0].Seq
	if _, err := tx.Exec(ctx, updateStreamSeqSQL, streamID, seq, string(journal.StateStopping)); err != nil {
		return 0, fmt.Errorf("%w: update stopping stream: %w", journal.ErrStore, err)
	}
	return seq, nil
}

func stopOutcomeForTerminal(state journal.State) journal.StopOutcome {
	// Lead ruling on R1: a new owner may not write an old-epoch stream, and
	// RecoverOpen keeps the stream's old owner_epoch. A new-owner RequestStop
	// on a recovered unknown stream is therefore ErrFenced before reaching this
	// branch; StopUnknown is only a label for a current-fence terminal unknown
	// stream if one is ever committed through a future path.
	switch state {
	case journal.StateStopped:
		return journal.StopStopped
	case journal.StateUnknown:
		return journal.StopUnknown
	default:
		return journal.StopAlreadyFinished
	}
}

// RecoverOpen is the fenced recovery path. It only commits run.unknown for run
// streams in the fence scope whose owner_epoch is strictly older than the
// current owner epoch and that are still active; each stream is its own
// transaction (terminal fact + outbox). Case streams, current-epoch streams
// and already-terminal streams are never touched.
//
// This is a system path without a caller operation key: it writes no
// journal_ops receipt and returns only the recovered count. After recovery the
// stream still carries the old owner_epoch: Finish is refused as already
// terminal (after the fence check), and any other new-epoch write, including
// RequestStop, remains fenced with ErrFenced under R1. RequestStop stores a
// stop-unknown receipt only for a terminal unknown stream owned by the
// current fence.
func (s *JournalStore) RecoverOpen(ctx context.Context, fence journal.OwnerFence, at time.Time) (int, error) {
	if err := s.requireConnected(); err != nil {
		return 0, err
	}
	if at.IsZero() {
		return 0, fmt.Errorf("%w: RecoverOpen requires a non-zero at timestamp", journal.ErrInvalid)
	}
	if err := s.requireOwnerFence(ctx, fence); err != nil {
		return 0, err
	}
	var epoch int64
	err := s.pool.pool.QueryRow(ctx,
		`SELECT epoch FROM agent.journal_owners WHERE scope = $1`, fence.Scope).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && epoch != fence.Epoch) {
		return 0, journal.ErrFenced
	}
	if err != nil {
		return 0, fmt.Errorf("%w: read current owner epoch: %w", journal.ErrStore, err)
	}
	rows, err := s.pool.pool.Query(ctx, `SELECT stream_id::text FROM agent.journal_streams
		WHERE kind = 'run' AND scope = $1 AND owner_epoch < $2
		  AND state IN ('turn-started','streaming','stopping')
		ORDER BY stream_id ASC`, fence.Scope, fence.Epoch)
	if err != nil {
		return 0, fmt.Errorf("%w: list fenced open runs: %w", journal.ErrStore, err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("%w: scan fenced stream: %w", journal.ErrStore, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("%w: list fenced open runs: %w", journal.ErrStore, err)
	}
	rows.Close()
	fact, err := journal.PrepareUnknown(at)
	if err != nil {
		return 0, err
	}
	recovered := 0
	for _, id := range ids {
		done, err := s.recoverOne(ctx, fence, id, fact)
		if err != nil {
			return recovered, err
		}
		if done {
			recovered++
		}
	}
	return recovered, nil
}

func (s *JournalStore) recoverOne(ctx context.Context, fence journal.OwnerFence, streamID string,
	fact journal.ValidatedFact,
) (bool, error) {
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: begin recover: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockOwnerFence(ctx, tx, fence); err != nil {
		return false, err
	}
	var (
		kind, scope, state, traceID string
		lastSeq, terminalSeq        int64
		ownerEpoch                  int64
	)
	err = tx.QueryRow(ctx, `SELECT kind, scope, state, last_seq, COALESCE(terminal_seq, 0),
			owner_epoch, trace_id::text
		FROM agent.journal_streams WHERE stream_id = $1::uuid FOR UPDATE`, streamID,
	).Scan(&kind, &scope, &state, &lastSeq, &terminalSeq, &ownerEpoch, &traceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: lock recover stream: %w", journal.ErrStore, err)
	}
	if kind != string(journal.KindRun) || scope != fence.Scope || terminalSeq != 0 ||
		ownerEpoch >= fence.Epoch {
		return false, nil
	}
	if err := journal.ValidateFinishState(journal.State(state), fact.Kind); err != nil {
		if errors.Is(err, journal.ErrAlreadyTerminal) {
			return false, nil
		}
		return false, err
	}
	nextOrdinal, err := lockTraceForUpdate(ctx, tx, traceID)
	if err != nil {
		return false, err
	}
	parent, err := traceParentOrLastSignal(ctx, tx, traceID)
	if err != nil {
		return false, err
	}
	seq := lastSeq + 1
	plan, err := planFactWrites(ctx, tx, streamID, traceID, seq, nextOrdinal, parent,
		[]journal.ValidatedFact{fact})
	if err != nil {
		return false, err
	}
	now := s.clock().UTC()
	if err := insertWritePlan(ctx, tx, streamID, plan, now); err != nil {
		return false, err
	}
	if err := updateTraceOrdinal(ctx, tx, traceID, plan.NextOrdinal); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, updateStreamTerminalSQL, streamID, string(journal.StateUnknown),
		seq, "", fact.At); err != nil {
		return false, fmt.Errorf("%w: mark recovered stream unknown: %w", journal.ErrStore, err)
	}
	if s.legacyMirror {
		if err := mirrorRunRecoverTx(ctx, tx, streamID, seq, fact.At); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("%w: commit recover: %w", journal.ErrStore, err)
	}
	return true, nil
}
