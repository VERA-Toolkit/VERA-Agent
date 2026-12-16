// SPDX-License-Identifier: Apache-2.0

package pgstore

// Idempotent, resumable backfill of pre-v10 legacy turn facts into the
// ExecutionJournal (design §6.3 step 3, S7/R3).
//
// Every run maps to deterministic identifiers: stream_id = uuidv5(ns,
// "run:"+run_id), trace_id = uuidv5(ns, "trace:"+run_id), fact_id =
// stream_id+":"+seq. Every insert is ON CONFLICT DO NOTHING, so a crash after
// any committed batch is resumed either from the returned keyset cursor or by
// re-running the whole range: the row set is identical. No historical outbox
// row and no signal_log row is created here. Legacy turns become owner_epoch=0
// streams; a new owner (epoch>=1) recovers only their non-terminal open streams
// through the fenced RecoverOpen path.

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// backfillNamespace is the fixed UUIDv5 namespace of the deterministic legacy
// backfill identifiers ("vera-agent.execution-journal.backfill.v1").
var backfillNamespace = [16]byte{
	0x76, 0x65, 0x72, 0x61, 0x2d, 0x61, 0x67, 0x65,
	0x6e, 0x74, 0x2d, 0x65, 0x6a, 0x2d, 0x62, 0x31,
}

// BackfillCursor is the (created_at, turn_id) keyset position of the last
// legacy turn processed by a committed batch.
type BackfillCursor struct {
	CreatedAt time.Time
	TurnID    string
}

// BackfillOptions configures a backfill run. BatchSize bounds one transaction
// (default 100 legacy turns); After resumes after a committed cursor; Limit
// bounds how many turns this call processes (zero means all remaining).
type BackfillOptions struct {
	BatchSize int
	After     *BackfillCursor
	Limit     int
}

// BackfillReport is the reconciliation summary of a backfill call. Rows*
// counts are rows actually inserted by this call (ON CONFLICT DO NOTHING);
// a re-run reports zero inserted rows and the same deterministic totals.
type BackfillReport struct {
	TurnsProcessed int
	// TurnsSkipped counts legacy rows already represented by an existing
	// journal stream (a deterministic stream from an earlier backfill, or a
	// journal-owned random-id stream created after v10). Skipped rows insert
	// nothing and never fabricate a second stream.
	TurnsSkipped    int
	Batches         int
	StreamsInserted int64
	FactsInserted   int64
	OpsInserted     int64
	Next            *BackfillCursor
	Done            bool
}

// BackfillJournal maps legacy agent.turns/messages/run_events/run_stops into
// journal_streams/facts/ops. Legacy terminal turns map their terminal event to
// the matching run.* terminal fact at the same seq and point terminal_seq at
// it; a missing or contradictory terminal representation is refused (never
// guessed). Legacy non-terminal turns keep their state with terminal_seq NULL.
// It never writes outbox rows, signal_log rows, or the legacy tables.
func (p *Pool) BackfillJournal(ctx context.Context, opts BackfillOptions) (BackfillReport, error) {
	if p == nil || p.pool == nil {
		return BackfillReport{}, ErrNotConnected
	}
	if err := p.Check(ctx); err != nil {
		return BackfillReport{}, err
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 100
	}
	var report BackfillReport
	cursor := opts.After
	for {
		if opts.Limit > 0 && report.TurnsProcessed >= opts.Limit {
			still, err := legacyTurnsAfterExist(ctx, p, cursor)
			if err != nil {
				return report, err
			}
			report.Done = !still
			if still {
				report.Next = cursor
			}
			return report, nil
		}
		batchSize := opts.BatchSize
		if opts.Limit > 0 {
			remaining := opts.Limit - report.TurnsProcessed
			if remaining < batchSize {
				batchSize = remaining
			}
		}
		turns, err := loadLegacyTurns(ctx, p, cursor, batchSize)
		if err != nil {
			return report, err
		}
		if len(turns) == 0 {
			report.Done = true
			report.Next = nil
			return report, nil
		}
		batch, err := p.backfillBatch(ctx, turns)
		if err != nil {
			return report, err
		}
		report.TurnsProcessed += len(turns)
		report.Batches++
		report.TurnsSkipped += batch.TurnsSkipped
		report.StreamsInserted += batch.StreamsInserted
		report.FactsInserted += batch.FactsInserted
		report.OpsInserted += batch.OpsInserted
		last := turns[len(turns)-1]
		cursor = &BackfillCursor{CreatedAt: last.createdAt, TurnID: last.turnID}
		report.Next = cursor
		if len(turns) < batchSize {
			report.Done = true
			report.Next = nil
			return report, nil
		}
	}
}

type legacyTurnRow struct {
	turnID    string
	runID     string
	sessionID string
	scope     string
	inputOp   string
	requestOp string
	state     string
	messageID string
	summary   string
	createdAt time.Time
	startedAt time.Time
	endedAt   pgtype.Timestamptz
}

func legacyTurnsAfterExist(ctx context.Context, p *Pool, cursor *BackfillCursor) (bool, error) {
	query := `SELECT EXISTS (SELECT 1 FROM agent.turns)`
	args := []any{}
	if cursor != nil {
		query = `SELECT EXISTS (SELECT 1 FROM agent.turns WHERE (created_at, turn_id) > ($1, $2::uuid))`
		args = append(args, cursor.CreatedAt, cursor.TurnID)
	}
	var exists bool
	if err := p.pool.QueryRow(ctx, query, args...).Scan(&exists); err != nil {
		return false, fmt.Errorf("%w: backfill check remaining: %w", journal.ErrStore, err)
	}
	return exists, nil
}

func loadLegacyTurns(ctx context.Context, p *Pool, cursor *BackfillCursor, limit int) ([]legacyTurnRow, error) {
	const columns = `turn_id::text, run_id::text, session_id::text, scope, input_operation_id,
		request_operation_id, state, message_id::text, summary, created_at, started_at, ended_at`
	var (
		rows pgx.Rows
		err  error
	)
	if cursor == nil {
		rows, err = p.pool.Query(ctx, `SELECT `+columns+` FROM agent.turns
			ORDER BY created_at ASC, turn_id ASC LIMIT $1`, limit)
	} else {
		rows, err = p.pool.Query(ctx, `SELECT `+columns+` FROM agent.turns
			WHERE (created_at, turn_id) > ($1, $2::uuid)
			ORDER BY created_at ASC, turn_id ASC LIMIT $3`, cursor.CreatedAt, cursor.TurnID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: backfill list legacy turns: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make([]legacyTurnRow, 0, limit)
	for rows.Next() {
		var row legacyTurnRow
		if err := rows.Scan(&row.turnID, &row.runID, &row.sessionID, &row.scope, &row.inputOp,
			&row.requestOp, &row.state, &row.messageID, &row.summary, &row.createdAt,
			&row.startedAt, &row.endedAt); err != nil {
			return nil, fmt.Errorf("%w: backfill scan legacy turn: %w", journal.ErrStore, err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: backfill list legacy turns: %w", journal.ErrStore, err)
	}
	return out, nil
}

func (p *Pool) backfillBatch(ctx context.Context, turns []legacyTurnRow) (BackfillReport, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return BackfillReport{}, fmt.Errorf("%w: backfill begin: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var report BackfillReport
	for _, turn := range turns {
		inserted, err := backfillOneRunTx(ctx, tx, turn)
		if err != nil {
			return BackfillReport{}, fmt.Errorf("backfill run %s: %w", turn.runID, err)
		}
		report.StreamsInserted += inserted.StreamsInserted
		report.FactsInserted += inserted.FactsInserted
		report.OpsInserted += inserted.OpsInserted
		report.TurnsSkipped += inserted.TurnsSkipped
	}
	if err := tx.Commit(ctx); err != nil {
		return BackfillReport{}, fmt.Errorf("%w: backfill commit: %w", journal.ErrStore, err)
	}
	return report, nil
}

type legacyEventRow struct {
	seq         int64
	eventType   string
	at          time.Time
	payloadText string
}

type legacyMessageRow struct {
	messageID string
	text      string
	digest    string
	length    int32
}

type legacyStopRow struct {
	operationID string
	outcome     string
	requestedAt time.Time
}

func backfillOneRunTx(ctx context.Context, tx pgx.Tx, turn legacyTurnRow) (BackfillReport, error) {
	var report BackfillReport
	streamID := formatUUID(uuidV5(backfillNamespace, "run:"+turn.runID))
	found, err := findBackfillStreamConflictTx(ctx, tx, turn, streamID)
	if err != nil {
		return report, err
	}
	if found {
		// Either this legacy run was already backfilled under its deterministic
		// stream id, or a journal-owned stream (random stream id) already owns
		// the run identity / unique keys. In both cases the row must be skipped:
		// inserting facts under a stream id that was not inserted would violate
		// the facts foreign key, and a second stream for the same run is never
		// allowed.
		report.TurnsSkipped = 1
		return report, nil
	}
	facts, terminalSeq, err := loadBackfillFactsTx(ctx, tx, turn)
	if err != nil {
		return report, err
	}
	streamReport, err := insertBackfilledStreamTx(ctx, tx, turn, streamID, facts)
	if err != nil {
		return report, err
	}
	if streamReport.TurnsSkipped > 0 {
		return streamReport, nil
	}
	if err := finalizeBackfillStreamTx(ctx, tx, streamID, turn, facts, terminalSeq); err != nil {
		return report, err
	}
	ops, err := backfillStopsTx(ctx, tx, streamID, turn, facts)
	if err != nil {
		return report, err
	}
	report.StreamsInserted = streamReport.StreamsInserted
	report.FactsInserted = streamReport.FactsInserted
	report.OpsInserted = ops
	return report, nil
}

// findBackfillStreamConflictTx checks whether any journal stream already
// represents the legacy turn: the deterministic stream id, the run identity,
// or either run unique key (session+input / scope+request). It is the guard
// that makes backfill idempotent on a mixed v10 database where post-upgrade
// journal turns use random stream ids. A candidate whose identity belongs to a
// different run is a conflict (returned as ErrConflict), never a silent skip.
func findBackfillStreamConflictTx(ctx context.Context, tx pgx.Tx, turn legacyTurnRow, streamID string) (bool, error) {
	var cand struct {
		streamID, runID, scope, sessionID, inputOp, requestOp string
	}
	err := tx.QueryRow(ctx, `SELECT stream_id::text, run_id::text, scope,
			COALESCE(session_id::text, ''), COALESCE(input_operation_id, ''),
			COALESCE(request_operation_id, '')
		FROM agent.journal_streams
		WHERE kind = 'run'
		  AND (stream_id = $1::uuid
		    OR (scope = $2 AND run_id = $3::uuid)
		    OR (session_id = $4::uuid AND input_operation_id = $5)
		    OR (scope = $2 AND request_operation_id = $6))
		ORDER BY (stream_id = $1::uuid) DESC, (run_id = $3::uuid) DESC
		LIMIT 1`,
		streamID, turn.scope, turn.runID, turn.sessionID, turn.inputOp, turn.requestOp).Scan(
		&cand.streamID, &cand.runID, &cand.scope, &cand.sessionID, &cand.inputOp, &cand.requestOp)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w: backfill check existing stream: %w", journal.ErrStore, err)
	}
	if cand.runID != turn.runID || cand.scope != turn.scope {
		return false, fmt.Errorf("%w: journal stream %s claimed the legacy run identity for run %s, not %s",
			journal.ErrConflict, cand.streamID, cand.runID, turn.runID)
	}
	if cand.streamID != streamID {
		// Same run, random journal-owned stream id: the post-upgrade mirrored
		// turn must also carry the same identity columns as the legacy row.
		if cand.sessionID != turn.sessionID || cand.inputOp != turn.inputOp || cand.requestOp != turn.requestOp {
			return false, fmt.Errorf("%w: journal stream %s for run %s has a different run identity than the legacy turn",
				journal.ErrConflict, cand.streamID, turn.runID)
		}
	}
	return true, nil
}

// loadBackfillFactsTx reads the legacy events/messages of one turn and maps
// them to validated journal facts.
func loadBackfillFactsTx(ctx context.Context, tx pgx.Tx, turn legacyTurnRow) ([]backfillFact, int64, error) {
	events, err := loadLegacyEventsTx(ctx, tx, turn)
	if err != nil {
		return nil, 0, err
	}
	if len(events) == 0 {
		return nil, 0, fmt.Errorf("%w: legacy turn has no events; terminal state cannot be mapped without guessing", journal.ErrInvalid)
	}
	messages, err := loadLegacyMessagesTx(ctx, tx, turn.runID)
	if err != nil {
		return nil, 0, err
	}
	return legacyEventsToFacts(turn, events, messages)
}

// insertBackfilledStreamTx inserts the trace and the stream row. The stream is
// inserted in its placeholder shape (state/last_seq/terminal_seq finalized
// after the facts exist); a zero RowsAffected is re-checked instead of blindly
// inserting facts, so a concurrent backfill or a journal-owned identity conflict
// skips the row rather than violating the facts foreign key.
func insertBackfilledStreamTx(ctx context.Context, tx pgx.Tx, turn legacyTurnRow, streamID string,
	facts []backfillFact,
) (BackfillReport, error) {
	var report BackfillReport
	traceID := formatUUID(uuidV5(backfillNamespace, "trace:"+turn.runID))
	if _, err := tx.Exec(ctx, `INSERT INTO agent.journal_traces (trace_id, next_ordinal, created_at)
		VALUES ($1::uuid, 1, $2) ON CONFLICT (trace_id) DO NOTHING`, traceID, turn.createdAt); err != nil {
		return report, fmt.Errorf("%w: backfill trace insert: %w", journal.ErrStore, err)
	}
	requestSHA := sha256Hex([]byte("legacy-backfill:" + turn.runID + ":" + turn.turnID))
	placeholderState := turn.state
	placeholderSeq := int64(len(facts))
	if stateIsTerminal(turn.state) {
		// terminal_seq has a composite FK to journal_facts: start in the
		// non-terminal placeholder shape and finalize after the facts exist.
		placeholderState = string(journal.StateTurnStarted)
		placeholderSeq = 0
	}
	var endedAt any
	if turn.endedAt.Valid {
		endedAt = turn.endedAt.Time
	}
	tag, err := tx.Exec(ctx, `INSERT INTO agent.journal_streams
		(stream_id, kind, scope, session_id, turn_id, run_id, message_id, external_key,
		 request_operation_id, input_operation_id, trace_id, state, last_seq, terminal_seq,
		 owner_epoch, summary, created_at, started_at, ended_at, request_sha256)
		VALUES ($1::uuid, 'run', $2, $3::uuid, $4::uuid, $5::uuid, $6::uuid, NULL,
		 $7, $8, $9::uuid, $10, $11, NULL, 0, $12, $13, $14, $15, $16)
		ON CONFLICT DO NOTHING`,
		streamID, turn.scope, turn.sessionID, turn.turnID, turn.runID, turn.messageID,
		turn.requestOp, turn.inputOp, traceID, placeholderState, placeholderSeq,
		turn.summary, turn.createdAt, turn.startedAt, endedAt, requestSHA)
	if err != nil {
		return report, fmt.Errorf("%w: backfill stream insert: %w", journal.ErrStore, err)
	}
	if tag.RowsAffected() == 0 {
		// A concurrent backfill committed the deterministic stream, or a
		// concurrent journal Start claimed one of the run identity unique keys
		// between the pre-check and this insert. Re-check explicitly and skip:
		// never insert facts under a stream id that was not inserted.
		found, qerr := findBackfillStreamConflictTx(ctx, tx, turn, streamID)
		if qerr != nil {
			return report, qerr
		}
		if !found {
			return report, fmt.Errorf("%w: backfill stream insert conflicted without any existing stream", journal.ErrConflict)
		}
		report.TurnsSkipped = 1
		return report, nil
	}
	report.StreamsInserted = 1
	inserted, err := insertBackfillFactsTx(ctx, tx, streamID, facts)
	if err != nil {
		return report, err
	}
	report.FactsInserted = inserted
	return report, nil
}

func insertBackfillFactsTx(ctx context.Context, tx pgx.Tx, streamID string, facts []backfillFact) (int64, error) {
	var inserted int64
	for _, fact := range facts {
		payload, err := json.Marshal(fact.payload)
		if err != nil {
			return inserted, fmt.Errorf("%w: backfill encode fact payload: %w", journal.ErrInvalid, err)
		}
		factID := factIDFor(streamID, fact.seq)
		tag, err := tx.Exec(ctx, `INSERT INTO agent.journal_facts
			(stream_id, seq, fact_id, kind, at, payload, evidence)
			VALUES ($1::uuid, $2, $3, $4, $5, $6::jsonb, '[]'::jsonb)`,
			streamID, fact.seq, factID, string(fact.kind), fact.at, string(payload))
		if err != nil {
			return inserted, fmt.Errorf("%w: backfill fact %d insert: %w", journal.ErrStore, fact.seq, err)
		}
		inserted += tag.RowsAffected()
	}
	return inserted, nil
}

func finalizeBackfillStreamTx(ctx context.Context, tx pgx.Tx, streamID string, turn legacyTurnRow,
	facts []backfillFact, terminalSeq int64,
) error {
	if !stateIsTerminal(turn.state) {
		if _, err := tx.Exec(ctx, `UPDATE agent.journal_streams SET state = $2, last_seq = $3
			WHERE stream_id = $1::uuid`, streamID, turn.state, int64(len(facts))); err != nil {
			return fmt.Errorf("%w: backfill stream finalize: %w", journal.ErrStore, err)
		}
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE agent.journal_streams
		SET state = $2, last_seq = $3, terminal_seq = $4
		WHERE stream_id = $1::uuid`, streamID, turn.state, int64(len(facts)), terminalSeq); err != nil {
		return fmt.Errorf("%w: backfill terminal stream finalize: %w", journal.ErrStore, err)
	}
	return nil
}

func stateIsTerminal(state string) bool {
	return state == string(journal.StateCompleted) || state == string(journal.StateStopped) ||
		state == string(journal.StateFailed) || state == string(journal.StateUnknown)
}

type backfillFact struct {
	seq     int64
	kind    journal.FactKind
	at      time.Time
	payload map[string]any
}

// legacyEventsToFacts maps the legacy event log one-to-one onto journal facts,
// preserving the original seq numbers (terminal fact keeps its original seq),
// and validates that the legacy state and terminal event agree.
func legacyEventsToFacts(turn legacyTurnRow, events []legacyEventRow, messages map[string]legacyMessageRow) ([]backfillFact, int64, error) {
	state := journal.State(turn.state)
	if !state.Valid() {
		return nil, 0, fmt.Errorf("%w: legacy turn state %q is not a journal state", journal.ErrInvalid, turn.state)
	}
	facts := make([]backfillFact, 0, len(events))
	var terminalSeq int64
	for i, event := range events {
		if event.seq != int64(i+1) {
			return nil, 0, fmt.Errorf("%w: legacy event seq is not contiguous at %d (got %d)", journal.ErrInvalid, i+1, event.seq)
		}
		kind, err := legacyEventFactKind(event.eventType)
		if err != nil {
			return nil, 0, err
		}
		if journal.IsTerminalFact(kind) {
			if terminalSeq != 0 {
				return nil, 0, fmt.Errorf("%w: legacy run has more than one terminal event", journal.ErrInvalid)
			}
			terminalSeq = event.seq
		}
		payload, err := legacyFactPayload(turn, kind, event, messages)
		if err != nil {
			return nil, 0, err
		}
		if err := journal.ValidateStoredFact(kind, event.at, payload, nil); err != nil {
			return nil, 0, fmt.Errorf("%w: legacy event %s at seq %d failed registry validation: %w", journal.ErrInvalid, event.eventType, event.seq, err)
		}
		facts = append(facts, backfillFact{seq: event.seq, kind: kind, at: event.at, payload: payload})
	}
	if state.Terminal() {
		want, err := terminalEventForState(state)
		if err != nil {
			return nil, 0, err
		}
		if terminalSeq == 0 {
			return nil, 0, fmt.Errorf("%w: legacy terminal turn %s has no terminal event", journal.ErrInvalid, state)
		}
		if events[len(events)-1].eventType != want {
			return nil, 0, fmt.Errorf("%w: legacy terminal turn state %s does not match terminal event %s", journal.ErrInvalid, state, events[len(events)-1].eventType)
		}
		if journal.IsTerminalFact(facts[len(facts)-1].kind) == false {
			return nil, 0, fmt.Errorf("%w: legacy terminal event is not last", journal.ErrInvalid)
		}
	} else if terminalSeq != 0 {
		return nil, 0, fmt.Errorf("%w: legacy non-terminal turn %s has a terminal event at seq %d", journal.ErrInvalid, state, terminalSeq)
	}
	return facts, terminalSeq, nil
}

func terminalEventForState(state journal.State) (string, error) {
	switch state {
	case journal.StateCompleted:
		return "turn.completed", nil
	case journal.StateStopped:
		return "turn.stopped", nil
	case journal.StateFailed:
		return "turn.failed", nil
	case journal.StateUnknown:
		return "turn.unknown", nil
	default:
		return "", fmt.Errorf("%w: legacy state %s is not terminal", journal.ErrInvalid, state)
	}
}

func legacyEventFactKind(eventType string) (journal.FactKind, error) {
	switch eventType {
	case "turn.started":
		return journal.FactRunStarted, nil
	case "message.started":
		return journal.FactMessageStarted, nil
	case "message.delta":
		return journal.FactMessageDelta, nil
	case "message.completed":
		return journal.FactMessageCompleted, nil
	case "turn.stopping":
		return journal.FactRunStopping, nil
	case "turn.completed":
		return journal.FactRunCompleted, nil
	case "turn.stopped":
		return journal.FactRunStopped, nil
	case "turn.failed":
		return journal.FactRunFailed, nil
	case "turn.unknown":
		return journal.FactRunUnknown, nil
	case "tool_call.settled":
		return journal.FactToolCallSettled, nil
	case "tool_batch.settled":
		return journal.FactToolBatchSettled, nil
	case "context.compacted":
		return journal.FactContextCompacted, nil
	case "context.compaction_failed":
		return journal.FactContextCompactionFailed, nil
	default:
		return "", fmt.Errorf("%w: legacy event type %q has no journal fact kind", journal.ErrInvalid, eventType)
	}
}

func legacyFactPayload(turn legacyTurnRow, kind journal.FactKind, event legacyEventRow,
	messages map[string]legacyMessageRow,
) (map[string]any, error) {
	payload, err := decodeFactPayload(event.payloadText)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	switch kind {
	case journal.FactRunStarted, journal.FactRunStopping:
		out = map[string]any{}
	case journal.FactMessageStarted:
		out = map[string]any{"message_id": stringOrEmpty(payload["message_id"])}
	case journal.FactMessageDelta:
		out = map[string]any{
			"message_id": stringOrEmpty(payload["message_id"]),
			"text":       stringOrEmpty(payload["text"]),
		}
	case journal.FactMessageCompleted:
		out = map[string]any{
			"message_id": stringOrEmpty(payload["message_id"]),
			"digest":     stringOrEmpty(payload["digest"]),
			"length":     payload["length"],
		}
		if message, ok := messages[stringOrEmpty(payload["message_id"])]; ok {
			out["text"] = message.text
		}
	case journal.FactRunCompleted, journal.FactRunStopped, journal.FactRunFailed, journal.FactRunUnknown:
		out = map[string]any{"reason": stringOrEmpty(payload["reason"]), "summary": turn.summary}
	default:
		out = payload
	}
	return out, nil
}

func loadLegacyEventsTx(ctx context.Context, tx pgx.Tx, turn legacyTurnRow) ([]legacyEventRow, error) {
	rows, err := tx.Query(ctx, `SELECT seq, type, at, payload::text FROM agent.run_events
		WHERE run_id = $1::uuid AND scope = $2 ORDER BY seq ASC`, turn.runID, turn.scope)
	if err != nil {
		return nil, fmt.Errorf("%w: backfill read legacy events: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	var out []legacyEventRow
	for rows.Next() {
		var row legacyEventRow
		if err := rows.Scan(&row.seq, &row.eventType, &row.at, &row.payloadText); err != nil {
			return nil, fmt.Errorf("%w: backfill scan legacy event: %w", journal.ErrStore, err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: backfill read legacy events: %w", journal.ErrStore, err)
	}
	return out, nil
}

func loadLegacyMessagesTx(ctx context.Context, tx pgx.Tx, runID string) (map[string]legacyMessageRow, error) {
	rows, err := tx.Query(ctx, `SELECT message_id::text, COALESCE(text, ''), COALESCE(digest, ''), COALESCE(length, 0)
		FROM agent.messages WHERE run_id = $1::uuid`, runID)
	if err != nil {
		return nil, fmt.Errorf("%w: backfill read legacy messages: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make(map[string]legacyMessageRow)
	for rows.Next() {
		var row legacyMessageRow
		if err := rows.Scan(&row.messageID, &row.text, &row.digest, &row.length); err != nil {
			return nil, fmt.Errorf("%w: backfill scan legacy message: %w", journal.ErrStore, err)
		}
		out[row.messageID] = row
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: backfill read legacy messages: %w", journal.ErrStore, err)
	}
	return out, nil
}

func backfillStopsTx(ctx context.Context, tx pgx.Tx, streamID string, turn legacyTurnRow,
	facts []backfillFact,
) (int64, error) {
	rows, err := tx.Query(ctx, `SELECT operation_id, outcome, requested_at FROM agent.run_stops
		WHERE run_id = $1::uuid AND scope = $2 ORDER BY requested_at ASC, operation_id ASC`, turn.runID, turn.scope)
	if err != nil {
		return 0, fmt.Errorf("%w: backfill read legacy stops: %w", journal.ErrStore, err)
	}
	var stops []legacyStopRow
	for rows.Next() {
		var row legacyStopRow
		if err := rows.Scan(&row.operationID, &row.outcome, &row.requestedAt); err != nil {
			rows.Close()
			return 0, fmt.Errorf("%w: backfill scan legacy stop: %w", journal.ErrStore, err)
		}
		stops = append(stops, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("%w: backfill read legacy stops: %w", journal.ErrStore, err)
	}
	rows.Close()
	var stoppingSeq int64
	for _, fact := range facts {
		if fact.kind == journal.FactRunStopping {
			stoppingSeq = fact.seq
			break
		}
	}
	var inserted int64
	for _, stop := range stops {
		receipt := journal.StopReceipt{StreamID: streamID, OperationID: stop.operationID,
			Outcome: journal.StopOutcome(stop.outcome), RequestedAt: stop.requestedAt}
		result, err := json.Marshal(receipt)
		if err != nil {
			return inserted, fmt.Errorf("%w: backfill encode stop receipt: %w", journal.ErrInvalid, err)
		}
		var factSeq any
		if stop.outcome == string(journal.StopRequested) && stoppingSeq > 0 {
			factSeq = stoppingSeq
		}
		tag, err := tx.Exec(ctx, `INSERT INTO agent.journal_ops
			(stream_id, op_kind, op_key, request_sha256, result, fact_seq, created_at)
			VALUES ($1::uuid, 'stop', $2, $3, $4::jsonb, $5, $6)
			ON CONFLICT DO NOTHING`,
			streamID, stop.operationID, journal.DigestStop(stop.operationID), string(result),
			factSeq, stop.requestedAt)
		if err != nil {
			return inserted, fmt.Errorf("%w: backfill stop op insert: %w", journal.ErrStore, err)
		}
		inserted += tag.RowsAffected()
	}
	return inserted, nil
}

// uuidV5 computes an RFC 4122 version-5 UUID (SHA-1) over namespace+name.
func uuidV5(namespace [16]byte, name string) [16]byte {
	h := sha1.New()
	_, _ = h.Write(namespace[:])
	_, _ = h.Write([]byte(name))
	sum := h.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	out[6] = (out[6] & 0x0f) | 0x50
	out[8] = (out[8] & 0x3f) | 0x80
	return out
}

// sha256Hex returns the lowercase hex sha256 of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
