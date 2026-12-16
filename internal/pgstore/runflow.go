// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// Store implements runflow.Store as the durable authority for turn/run facts.
// The development host's in-memory store exists only for the fake-model path; a
// persisted turn/message/event here survives a process restart, which is what
// history reads rely on.
var _ runflow.Store = (*Store)(nil)

// Statement text used by the turn/run store. They are package constants so the
// read/write distinction is auditable in one place.
const (
	selectTurnSQL = `SELECT turn_id, run_id, session_id, scope, input_operation_id, request_operation_id,
		state, message_id, created_at, started_at, ended_at, summary
		FROM agent.turns WHERE run_id = $1 AND scope = $2`

	selectTurnIDByInputSQL = `SELECT run_id FROM agent.turns WHERE session_id = $1 AND input_operation_id = $2 AND scope = $3`

	selectTurnIDByRequestSQL = `SELECT run_id, input_operation_id FROM agent.turns WHERE scope = $1 AND request_operation_id = $2`

	// last_seq starts at 1 because CreateTurn writes turn.started (seq 1) in
	// the same transaction.
	insertTurnSQL = `INSERT INTO agent.turns (turn_id, run_id, session_id, scope, input_operation_id,
		request_operation_id, state, message_id, last_seq, created_at, started_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10)
		ON CONFLICT (session_id, input_operation_id) DO NOTHING`

	bumpSeqSQL = `UPDATE agent.turns SET last_seq = last_seq + 1
		WHERE run_id = $1 AND scope = $2 AND state IN ('turn-started', 'streaming', 'stopping')
		RETURNING turn_id, last_seq`

	selectTurnStateSQL = `SELECT state FROM agent.turns WHERE run_id = $1 AND scope = $2`

	insertEventSQL = `INSERT INTO agent.run_events (run_id, scope, seq, event_id, type, at, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`

	selectEventsSQL = `SELECT e.run_id, e.seq, e.event_id, e.type, e.at, e.payload
		FROM agent.run_events e JOIN agent.turns t ON t.run_id = e.run_id
		WHERE e.run_id = $1 AND t.scope = $2 AND e.seq > $3 ORDER BY e.seq ASC`

	listFirstTurnsSQL = `SELECT turn_id, run_id, session_id, scope, input_operation_id, request_operation_id,
		state, message_id, created_at, started_at, ended_at, summary
		FROM agent.turns WHERE session_id = $1 AND scope = $2
		ORDER BY created_at ASC, turn_id ASC LIMIT $3`

	listAfterTurnsSQL = `SELECT turn_id, run_id, session_id, scope, input_operation_id, request_operation_id,
		state, message_id, created_at, started_at, ended_at, summary
		FROM agent.turns WHERE session_id = $1 AND scope = $2 AND (created_at, turn_id) > ($3, $4)
		ORDER BY created_at ASC, turn_id ASC LIMIT $5`

	selectStopSQL = `SELECT outcome, requested_at FROM agent.run_stops WHERE run_id = $1 AND operation_id = $2`

	insertStopSQL = `INSERT INTO agent.run_stops (run_id, scope, operation_id, outcome, requested_at)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (run_id, operation_id) DO NOTHING`

	lockTurnSQL = `SELECT state FROM agent.turns WHERE run_id = $1 AND scope = $2 FOR UPDATE`

	recoverTurnsSQL = `UPDATE agent.turns SET state = 'unknown', ended_at = $2, last_seq = last_seq + 1
		WHERE scope = $1 AND state IN ('turn-started', 'streaming', 'stopping')
		RETURNING run_id, turn_id, last_seq`
)

// turnRow is the scanned durable form of one agent.turns row.
type turnRow struct {
	turnID    pgtype.UUID
	runID     pgtype.UUID
	sessionID pgtype.UUID
	scope     string
	inputOp   string
	requestOp string
	state     string
	messageID pgtype.UUID
	createdAt time.Time
	startedAt time.Time
	endedAt   pgtype.Timestamptz
	summary   string
}

func scanTurnRow(row pgx.Row) (turnRow, bool, error) {
	var r turnRow
	err := row.Scan(&r.turnID, &r.runID, &r.sessionID, &r.scope, &r.inputOp, &r.requestOp,
		&r.state, &r.messageID, &r.createdAt, &r.startedAt, &r.endedAt, &r.summary)
	if errors.Is(err, pgx.ErrNoRows) {
		return turnRow{}, false, nil
	}
	if err != nil {
		return turnRow{}, false, fmt.Errorf("pgstore: read turn: %w", err)
	}
	return r, true, nil
}

func (r turnRow) turn() (runflow.Turn, error) {
	if !r.turnID.Valid || !r.runID.Valid || !r.sessionID.Valid || !r.messageID.Valid {
		return runflow.Turn{}, errors.New("pgstore: turn row carries a NULL identity")
	}
	turn := runflow.Turn{
		TurnID:             runflow.TurnID(formatUUID(r.turnID.Bytes)),
		RunID:              runflow.RunID(formatUUID(r.runID.Bytes)),
		SessionID:          sessionRefFromUUID(r.sessionID),
		Scope:              sessioninput.Scope(r.scope),
		InputOperationID:   r.inputOp,
		RequestOperationID: r.requestOp,
		State:              runflow.State(r.state),
		MessageID:          runflow.MessageID(formatUUID(r.messageID.Bytes)),
		CreatedAt:          r.createdAt,
		StartedAt:          r.startedAt,
		Summary:            r.summary,
	}
	if r.endedAt.Valid {
		turn.EndedAt = r.endedAt.Time
	}
	return turn, nil
}

// CreateTurn implements runflow.Store.
func (s *Store) CreateTurn(ctx context.Context, turn runflow.Turn, started runflow.EventDraft) (runflow.Turn, runflow.Event, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return runflow.Turn{}, runflow.Event{}, false, ErrNotConnected
	}
	turnUUID, err := parseUUID(string(turn.TurnID))
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	runUUID, err := parseUUID(string(turn.RunID))
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	sessionUUID, err := parseSessionID(turn.SessionID)
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	messageUUID, err := parseUUID(string(turn.MessageID))
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	if started.Type != runflow.EventTurnStarted {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: first event must be %s", runflow.ErrInvalid, runflow.EventTurnStarted)
	}
	if turn.State == "" {
		turn.State = runflow.StateTurnStarted
	}
	if !turn.State.Active() {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: a new run must start active", runflow.ErrInvalid)
	}

	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: begin: %v", ErrConnect, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// Idempotency key 1: one turn per admitted input operation.
	var existing pgtype.UUID
	err = tx.QueryRow(ctx, selectTurnIDByInputSQL, pgtype.UUID{Bytes: sessionUUID, Valid: true}, turn.InputOperationID, string(turn.Scope)).Scan(&existing)
	if err == nil {
		view, found, err := readTurnTx(ctx, tx, runflow.RunID(formatUUID(existing.Bytes)), turn.Scope)
		if err != nil {
			return runflow.Turn{}, runflow.Event{}, false, err
		}
		if !found {
			return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: turn exists for input but is not visible")
		}
		return view.Turn, runflow.Event{}, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: read turn by input: %w", err)
	}

	// Idempotency key 2: a turn-start operation may not be reused for another
	// input.
	var existingInput string
	err = tx.QueryRow(ctx, selectTurnIDByRequestSQL, string(turn.Scope), turn.RequestOperationID).Scan(&existing, &existingInput)
	if err == nil {
		if existingInput != turn.InputOperationID {
			return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: turn-start operation already used for another input", runflow.ErrConflict)
		}
		view, found, err := readTurnTx(ctx, tx, runflow.RunID(formatUUID(existing.Bytes)), turn.Scope)
		if err != nil {
			return runflow.Turn{}, runflow.Event{}, false, err
		}
		if !found {
			return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: turn exists for request but is not visible")
		}
		return view.Turn, runflow.Event{}, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: read turn by request: %w", err)
	}

	// Wrap the INSERT in a savepoint. The table has two unique constraints and
	// ON CONFLICT only arbitrates the input one, so a concurrent insert that
	// conflicts on agent_turns_request_uq raises 23505 and aborts the transaction.
	// Rolling back to the savepoint restores the transaction, and the winner is
	// then read with a new statement/snapshot instead of failing with 25P02
	// ("current transaction is aborted") on the aborted transaction.
	insertSP, err := tx.Begin(ctx)
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: begin turn insert savepoint: %w", err)
	}
	tag, err := insertSP.Exec(ctx, insertTurnSQL,
		pgtype.UUID{Bytes: turnUUID, Valid: true},
		pgtype.UUID{Bytes: runUUID, Valid: true},
		pgtype.UUID{Bytes: sessionUUID, Valid: true},
		string(turn.Scope),
		turn.InputOperationID,
		turn.RequestOperationID,
		string(turn.State),
		pgtype.UUID{Bytes: messageUUID, Valid: true},
		turn.CreatedAt,
		turn.StartedAt,
	)
	if err != nil {
		if rbErr := insertSP.Rollback(ctx); rbErr != nil {
			return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: rollback turn insert savepoint: %w", rbErr)
		}
		if isUniqueViolation(err) {
			return recoverTurnConflictTx(ctx, tx, turn)
		}
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: insert turn: %w", err)
	}
	if err := insertSP.Commit(ctx); err != nil {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: release turn insert savepoint: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// ON CONFLICT arbitrated on the input key: the committed winner is the
		// same turn and this call is its replay.
		view, found, err := readTurnByInputTx(ctx, tx, turn)
		if err != nil {
			return runflow.Turn{}, runflow.Event{}, false, err
		}
		if !found {
			return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: turn insert conflicted but no winner is visible")
		}
		return view.Turn, runflow.Event{}, true, nil
	}

	event, err := insertEventTx(ctx, tx, turn, 1, started)
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		// A failed commit is a technical/unknown storage outcome, never a domain
		// conflict: it says nothing about the turn-start operation being reused.
		// Wrapping it as ErrConflict made the HTTP host answer 409
		// operation_mismatch for a storage failure.
		return runflow.Turn{}, runflow.Event{}, false, turnCommitError(err)
	}
	return turn, event, false, nil
}

func readTurnByInputTx(ctx context.Context, tx pgx.Tx, turn runflow.Turn) (runflow.TurnView, bool, error) {
	sessionUUID, err := parseSessionID(turn.SessionID)
	if err != nil {
		return runflow.TurnView{}, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	var runID pgtype.UUID
	err = tx.QueryRow(ctx, selectTurnIDByInputSQL, pgtype.UUID{Bytes: sessionUUID, Valid: true}, turn.InputOperationID, string(turn.Scope)).Scan(&runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return runflow.TurnView{}, false, nil
	}
	if err != nil {
		return runflow.TurnView{}, false, fmt.Errorf("pgstore: read turn by input: %w", err)
	}
	return readTurnTx(ctx, tx, runflow.RunID(formatUUID(runID.Bytes)), turn.Scope)
}

// readTurnByRequestTx reads the committed winner of a turn-start operation. It is
// only used after a savepoint rollback on the turned transaction, so it sees the
// concurrent winner's committed row without seeing its own aborted insert.
func readTurnByRequestTx(ctx context.Context, tx pgx.Tx, turn runflow.Turn) (runflow.TurnView, bool, error) {
	var runID pgtype.UUID
	var inputOperationID string
	err := tx.QueryRow(ctx, selectTurnIDByRequestSQL, string(turn.Scope), turn.RequestOperationID).Scan(&runID, &inputOperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return runflow.TurnView{}, false, nil
	}
	if err != nil {
		return runflow.TurnView{}, false, fmt.Errorf("pgstore: read turn by request: %w", err)
	}
	return readTurnTx(ctx, tx, runflow.RunID(formatUUID(runID.Bytes)), turn.Scope)
}

// recoverTurnConflictTx resolves a 23505 on the turn INSERT after the insert
// savepoint was rolled back. The restored transaction re-reads the committed
// winner in a new statement (and therefore a fresh READ COMMITTED snapshot):
// the same input means a replay, a reused turn-start operation with another input
// is the only genuine conflict, and anything else is a technical failure.
func recoverTurnConflictTx(ctx context.Context, tx pgx.Tx, turn runflow.Turn) (runflow.Turn, runflow.Event, bool, error) {
	view, found, err := readTurnByInputTx(ctx, tx, turn)
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, err
	}
	if found {
		return view.Turn, runflow.Event{}, true, nil
	}
	winner, found, err := readTurnByRequestTx(ctx, tx, turn)
	if err != nil {
		return runflow.Turn{}, runflow.Event{}, false, err
	}
	if !found {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("pgstore: turn insert conflicted but no committed winner is visible")
	}
	if winner.Turn.InputOperationID != turn.InputOperationID {
		return runflow.Turn{}, runflow.Event{}, false, fmt.Errorf("%w: turn-start operation already used for another input", runflow.ErrConflict)
	}
	return winner.Turn, runflow.Event{}, true, nil
}

// turnCommitError classifies a failed turn-start commit. It must never be a
// domain conflict: a technical commit failure says nothing about operation
// reuse, and mapping it to runflow.ErrConflict made the HTTP host answer 409
// operation_mismatch for a storage failure. The store-wide classifier separates a
// deterministic "not committed" from an indeterminate outcome whose
// acknowledgement was lost.
func turnCommitError(err error) error {
	return classifyCommitError(err)
}

// GetTurn implements runflow.Store.
func (s *Store) GetTurn(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID) (runflow.TurnView, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return runflow.TurnView{}, false, ErrNotConnected
	}
	return readTurn(ctx, s.pool.pool, runID, scope)
}

// FindTurnByInput resolves the one-turn-per-admitted-input idempotency key of
// the read model. It is the runflow journal path's replay lookup (the journal
// Start request of a retry carries fresh server-generated ids and timestamps).
func (s *Store) FindTurnByInput(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, inputOperationID string) (runflow.TurnView, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return runflow.TurnView{}, false, ErrNotConnected
	}
	sessionUUID, err := parseSessionID(session)
	if err != nil {
		return runflow.TurnView{}, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	var runID pgtype.UUID
	err = s.pool.pool.QueryRow(ctx, selectTurnIDByInputSQL,
		pgtype.UUID{Bytes: sessionUUID, Valid: true}, inputOperationID, string(scope)).Scan(&runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return runflow.TurnView{}, false, nil
	}
	if err != nil {
		return runflow.TurnView{}, false, fmt.Errorf("pgstore: read turn by input: %w", err)
	}
	return readTurn(ctx, s.pool.pool, runflow.RunID(formatUUID(runID.Bytes)), scope)
}

// FindTurnByRequest resolves the turn-start operation idempotency key of the
// read model.
func (s *Store) FindTurnByRequest(ctx context.Context, scope sessioninput.Scope, requestOperationID string) (runflow.TurnView, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return runflow.TurnView{}, false, ErrNotConnected
	}
	var runID pgtype.UUID
	var inputOperationID string
	err := s.pool.pool.QueryRow(ctx, selectTurnIDByRequestSQL, string(scope), requestOperationID).Scan(&runID, &inputOperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return runflow.TurnView{}, false, nil
	}
	if err != nil {
		return runflow.TurnView{}, false, fmt.Errorf("pgstore: read turn by request: %w", err)
	}
	return readTurn(ctx, s.pool.pool, runflow.RunID(formatUUID(runID.Bytes)), scope)
}

func readTurn(ctx context.Context, q dbtx, runID runflow.RunID, scope sessioninput.Scope) (runflow.TurnView, bool, error) {
	runUUID, err := parseUUID(string(runID))
	if err != nil {
		return runflow.TurnView{}, false, nil
	}
	row, found, err := scanTurnRow(q.QueryRow(ctx, selectTurnSQL, pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope)))
	if err != nil || !found {
		return runflow.TurnView{}, false, err
	}
	turn, err := row.turn()
	if err != nil {
		return runflow.TurnView{}, false, err
	}
	messages, err := readMessages(ctx, q, []runflow.RunID{turn.RunID})
	if err != nil {
		return runflow.TurnView{}, false, err
	}
	return runflow.TurnView{Turn: turn, Messages: messages[turn.RunID]}, true, nil
}

func readTurnTx(ctx context.Context, tx pgx.Tx, runID runflow.RunID, scope sessioninput.Scope) (runflow.TurnView, bool, error) {
	return readTurn(ctx, tx, runID, scope)
}

// ListTurns implements runflow.Store.
func (s *Store) ListTurns(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, after *runflow.Cursor, limit int) ([]runflow.TurnView, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return nil, false, ErrNotConnected
	}
	if limit < 1 || limit > runflow.MaxPageLimit {
		return nil, false, fmt.Errorf("%w: page limit %d is out of range", runflow.ErrInvalid, limit)
	}
	sessionUUID, err := parseSessionID(session)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	fetch := limit + 1
	var rows pgx.Rows
	if after == nil {
		rows, err = s.pool.pool.Query(ctx, listFirstTurnsSQL, pgtype.UUID{Bytes: sessionUUID, Valid: true}, string(scope), fetch)
	} else {
		afterUUID, perr := parseUUID(string(after.TurnID))
		if perr != nil {
			return nil, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, perr)
		}
		rows, err = s.pool.pool.Query(ctx, listAfterTurnsSQL,
			pgtype.UUID{Bytes: sessionUUID, Valid: true}, string(scope),
			after.CreatedAt, pgtype.UUID{Bytes: afterUUID, Valid: true}, fetch)
	}
	if err != nil {
		return nil, false, fmt.Errorf("pgstore: list turns: %w", err)
	}
	turns := make([]runflow.Turn, 0, fetch)
	for rows.Next() {
		var r turnRow
		if err := rows.Scan(&r.turnID, &r.runID, &r.sessionID, &r.scope, &r.inputOp, &r.requestOp,
			&r.state, &r.messageID, &r.createdAt, &r.startedAt, &r.endedAt, &r.summary); err != nil {
			rows.Close()
			return nil, false, fmt.Errorf("pgstore: scan turn: %w", err)
		}
		turn, err := r.turn()
		if err != nil {
			rows.Close()
			return nil, false, err
		}
		turns = append(turns, turn)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, false, fmt.Errorf("pgstore: list turns: %w", err)
	}
	rows.Close()

	hasMore := len(turns) > limit
	if hasMore {
		turns = turns[:limit]
	}
	runIDs := make([]runflow.RunID, 0, len(turns))
	for _, turn := range turns {
		runIDs = append(runIDs, turn.RunID)
	}
	messagesByRun, err := readMessages(ctx, s.pool.pool, runIDs)
	if err != nil {
		return nil, false, err
	}
	views := make([]runflow.TurnView, 0, len(turns))
	for _, turn := range turns {
		views = append(views, runflow.TurnView{Turn: turn, Messages: messagesByRun[turn.RunID]})
	}
	return views, hasMore, nil
}

// AppendEvent implements runflow.Store.
func (s *Store) AppendEvent(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID, draft runflow.EventDraft, transition *runflow.Transition) (runflow.Event, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return runflow.Event{}, ErrNotConnected
	}
	if !draft.Type.Valid() {
		return runflow.Event{}, fmt.Errorf("%w: unknown event type %q", runflow.ErrInvalid, draft.Type)
	}
	if transition != nil && transition.State != "" && !transition.State.Valid() {
		return runflow.Event{}, fmt.Errorf("%w: unknown run state %q", runflow.ErrInvalid, transition.State)
	}
	runUUID, err := parseUUID(string(runID))
	if err != nil {
		return runflow.Event{}, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}

	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return runflow.Event{}, fmt.Errorf("%w: begin: %v", ErrConnect, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	turn, err := lockTurnForEvent(ctx, tx, runUUID, scope)
	if err != nil {
		return runflow.Event{}, err
	}
	seq, err := bumpSeqTx(ctx, tx, runUUID, scope)
	if err != nil {
		return runflow.Event{}, err
	}
	event, err := insertEventTx(ctx, tx, turn, seq, draft)
	if err != nil {
		return runflow.Event{}, err
	}
	if transition != nil {
		if err := applyTransitionTx(ctx, tx, turn, transition); err != nil {
			return runflow.Event{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return runflow.Event{}, fmt.Errorf("pgstore: commit event: %v", err)
	}
	return event, nil
}

// lockTurnForEvent reads and locks the turn row, reporting a terminal run as a
// conflict so no event can be appended after the terminal one.
func lockTurnForEvent(ctx context.Context, tx pgx.Tx, runUUID [16]byte, scope sessioninput.Scope) (runflow.Turn, error) {
	var state string
	err := tx.QueryRow(ctx, `SELECT state FROM agent.turns WHERE run_id = $1 AND scope = $2 FOR UPDATE`,
		pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope)).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return runflow.Turn{}, fmt.Errorf("%w: run is not visible", runflow.ErrNotFound)
	}
	if err != nil {
		return runflow.Turn{}, fmt.Errorf("pgstore: lock turn: %w", err)
	}
	if runflow.State(state).Terminal() {
		return runflow.Turn{}, fmt.Errorf("%w: run is already terminal", runflow.ErrConflict)
	}
	row, found, err := scanTurnRow(tx.QueryRow(ctx, selectTurnSQL, pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope)))
	if err != nil || !found {
		return runflow.Turn{}, fmt.Errorf("%w: run is not visible", runflow.ErrNotFound)
	}
	return row.turn()
}

func bumpSeqTx(ctx context.Context, tx pgx.Tx, runUUID [16]byte, scope sessioninput.Scope) (int64, error) {
	var seq int64
	err := tx.QueryRow(ctx,
		`UPDATE agent.turns SET last_seq = last_seq + 1 WHERE run_id = $1 AND scope = $2 RETURNING last_seq`,
		pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope)).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("pgstore: assign event seq: %w", err)
	}
	return seq, nil
}

func insertEventTx(ctx context.Context, tx pgx.Tx, turn runflow.Turn, seq int64, draft runflow.EventDraft) (runflow.Event, error) {
	payload, err := runflow.MarshalPayload(draft.Payload)
	if err != nil {
		return runflow.Event{}, err
	}
	event := runflow.Event{
		RunID:   turn.RunID,
		TurnID:  turn.TurnID,
		Seq:     seq,
		EventID: runflow.NewEventID(turn.RunID, seq),
		Type:    draft.Type,
		At:      draft.At,
		Payload: payload,
	}
	runUUID, err := parseUUID(string(turn.RunID))
	if err != nil {
		return runflow.Event{}, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	if _, err := tx.Exec(ctx, insertEventSQL,
		pgtype.UUID{Bytes: runUUID, Valid: true},
		string(turn.Scope),
		event.Seq,
		event.EventID,
		string(event.Type),
		event.At,
		string(event.Payload),
	); err != nil {
		return runflow.Event{}, fmt.Errorf("pgstore: insert event: %w", err)
	}
	return event, nil
}

func applyTransitionTx(ctx context.Context, tx pgx.Tx, turn runflow.Turn, transition *runflow.Transition) error {
	runUUID, err := parseUUID(string(turn.RunID))
	if err != nil {
		return fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	state := string(transition.State)
	var endedAt *time.Time
	if !transition.EndedAt.IsZero() {
		endedAt = &transition.EndedAt
	}
	if state != "" || endedAt != nil || transition.Summary != "" {
		if _, err := tx.Exec(ctx, `UPDATE agent.turns SET
			state = CASE WHEN $2::text = '' THEN state ELSE $2 END,
			ended_at = COALESCE($3, ended_at),
			summary = CASE WHEN $4::text = '' THEN summary ELSE $4 END
			WHERE run_id = $1 AND scope = $5`,
			pgtype.UUID{Bytes: runUUID, Valid: true}, state, endedAt, transition.Summary, string(turn.Scope)); err != nil {
			return fmt.Errorf("pgstore: apply run transition: %w", err)
		}
	}
	if transition.Message != nil {
		if err := upsertMessageTx(ctx, tx, turn, *transition.Message); err != nil {
			return err
		}
	}
	return nil
}

func upsertMessageTx(ctx context.Context, tx pgx.Tx, turn runflow.Turn, msg runflow.Message) error {
	messageUUID, err := parseUUID(string(msg.MessageID))
	if err != nil {
		return fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	runUUID, err := parseUUID(string(turn.RunID))
	if err != nil {
		return fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	var text, digest any
	var length any
	var completedAt any
	if msg.Completed() {
		text, digest, length = msg.Text, msg.Digest, msg.Length
		completedAt = msg.CompletedAt
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent.messages
		(message_id, run_id, role, state, text, digest, length, created_at, completed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (message_id) DO UPDATE SET
			state = EXCLUDED.state, text = EXCLUDED.text, digest = EXCLUDED.digest,
			length = EXCLUDED.length, completed_at = EXCLUDED.completed_at`,
		pgtype.UUID{Bytes: messageUUID, Valid: true},
		pgtype.UUID{Bytes: runUUID, Valid: true},
		msg.Role,
		msg.State,
		text,
		digest,
		length,
		msg.CreatedAt,
		completedAt,
	); err != nil {
		return fmt.Errorf("pgstore: upsert message: %w", err)
	}
	return nil
}

// Events implements runflow.Store.
func (s *Store) Events(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID, afterSeq int64) ([]runflow.Event, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return nil, ErrNotConnected
	}
	if afterSeq < 0 {
		return nil, fmt.Errorf("%w: after seq must not be negative", runflow.ErrInvalid)
	}
	if _, found, err := readTurn(ctx, s.pool.pool, runID, scope); err != nil {
		return nil, err
	} else if !found {
		return nil, fmt.Errorf("%w: run %s", runflow.ErrNotFound, runID)
	}
	runUUID, err := parseUUID(string(runID))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}
	rows, err := s.pool.pool.Query(ctx, selectEventsSQL, pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope), afterSeq)
	if err != nil {
		return nil, fmt.Errorf("pgstore: read events: %w", err)
	}
	defer rows.Close()
	events := make([]runflow.Event, 0)
	for rows.Next() {
		var (
			event    runflow.Event
			runRaw   pgtype.UUID
			eventID  string
			eventTyp string
			at       time.Time
			payload  []byte
		)
		if err := rows.Scan(&runRaw, &event.Seq, &eventID, &eventTyp, &at, &payload); err != nil {
			return nil, fmt.Errorf("pgstore: scan event: %w", err)
		}
		event.RunID = runID
		event.TurnID = ""
		event.EventID = eventID
		event.Type = runflow.EventType(eventTyp)
		event.At = at
		event.Payload = payload
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pgstore: read events: %w", err)
	}
	// Fill turn_id from the turn fact so every event envelope is complete.
	view, found, err := readTurn(ctx, s.pool.pool, runID, scope)
	if err != nil {
		return nil, err
	}
	if found {
		for i := range events {
			events[i].TurnID = view.Turn.TurnID
		}
	}
	return events, nil
}

// RecordStop implements runflow.Store.
func (s *Store) RecordStop(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID, operationID string, at time.Time) (runflow.StopReceipt, *runflow.Event, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return runflow.StopReceipt{}, nil, false, ErrNotConnected
	}
	if operationID == "" {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("%w: stop operation id is required", runflow.ErrInvalid)
	}
	runUUID, err := parseUUID(string(runID))
	if err != nil {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
	}

	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("%w: begin: %v", ErrConnect, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var state string
	err = tx.QueryRow(ctx, lockTurnSQL, pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope)).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("%w: run %s", runflow.ErrNotFound, runID)
	}
	if err != nil {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("pgstore: lock run for stop: %w", err)
	}

	var recordedOutcome string
	var recordedAt time.Time
	err = tx.QueryRow(ctx, selectStopSQL, pgtype.UUID{Bytes: runUUID, Valid: true}, operationID).Scan(&recordedOutcome, &recordedAt)
	if err == nil {
		return runflow.StopReceipt{RunID: runID, OperationID: operationID, Outcome: runflow.StopOutcome(recordedOutcome), RequestedAt: recordedAt}, nil, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("pgstore: read stop fact: %w", err)
	}

	receipt := runflow.StopReceipt{RunID: runID, OperationID: operationID, RequestedAt: at}
	runState := runflow.State(state)
	var appended *runflow.Event
	switch {
	case runState == runflow.StateStopped:
		receipt.Outcome = runflow.StopStopped
	case runState.Terminal():
		if runState == runflow.StateUnknown {
			receipt.Outcome = runflow.StopUnknown
		} else {
			receipt.Outcome = runflow.StopAlreadyFinished
		}
	default:
		receipt.Outcome = runflow.StopRequested
		if runState != runflow.StateStopping {
			if err := setRunStateTx(ctx, tx, runUUID, scope, runflow.StateStopping); err != nil {
				return runflow.StopReceipt{}, nil, false, err
			}
			seq, err := bumpSeqTx(ctx, tx, runUUID, scope)
			if err != nil {
				return runflow.StopReceipt{}, nil, false, err
			}
			turn, found, err := scanTurnRow(tx.QueryRow(ctx, selectTurnSQL, pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope)))
			if err != nil || !found {
				return runflow.StopReceipt{}, nil, false, fmt.Errorf("pgstore: read run for stop event")
			}
			turnModel, err := turn.turn()
			if err != nil {
				return runflow.StopReceipt{}, nil, false, err
			}
			event, err := insertEventTx(ctx, tx, turnModel, seq, runflow.EventDraft{
				Type:    runflow.EventTurnStopping,
				At:      at,
				Payload: map[string]string{"outcome": "stopping"},
			})
			if err != nil {
				return runflow.StopReceipt{}, nil, false, err
			}
			appended = &event
		}
	}
	if _, err := tx.Exec(ctx, insertStopSQL,
		pgtype.UUID{Bytes: runUUID, Valid: true}, string(scope), operationID, string(receipt.Outcome), at); err != nil {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("pgstore: record stop fact: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return runflow.StopReceipt{}, nil, false, fmt.Errorf("pgstore: commit stop: %v", err)
	}
	return receipt, appended, false, nil
}

func setRunStateTx(ctx context.Context, tx pgx.Tx, runUUID [16]byte, scope sessioninput.Scope, state runflow.State) error {
	if _, err := tx.Exec(ctx, `UPDATE agent.turns SET state = $2 WHERE run_id = $1 AND scope = $3`,
		pgtype.UUID{Bytes: runUUID, Valid: true}, string(state), string(scope)); err != nil {
		return fmt.Errorf("pgstore: update run state: %w", err)
	}
	return nil
}

// RecoverOpenRuns implements runflow.Store.
func (s *Store) RecoverOpenRuns(ctx context.Context, scope sessioninput.Scope, at time.Time) ([]runflow.Event, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return nil, ErrNotConnected
	}
	if scope == "" {
		return nil, fmt.Errorf("%w: a scope is required for recovery", runflow.ErrInvalid)
	}
	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: begin: %v", ErrConnect, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	rows, err := tx.Query(ctx, recoverTurnsSQL, string(scope), at)
	if err != nil {
		return nil, fmt.Errorf("pgstore: recover open runs: %w", err)
	}
	type recovered struct {
		runID  pgtype.UUID
		turnID pgtype.UUID
		seq    int64
	}
	open := make([]recovered, 0)
	for rows.Next() {
		var r recovered
		if err := rows.Scan(&r.runID, &r.turnID, &r.seq); err != nil {
			rows.Close()
			return nil, fmt.Errorf("pgstore: scan recovered run: %w", err)
		}
		open = append(open, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("pgstore: recover open runs: %w", err)
	}
	rows.Close()

	events := make([]runflow.Event, 0, len(open))
	payload, _ := runflow.MarshalPayload(map[string]string{"outcome": "unknown", "reason": "interrupted"})
	for _, r := range open {
		runID := runflow.RunID(formatUUID(r.runID.Bytes))
		turnID := runflow.TurnID(formatUUID(r.turnID.Bytes))
		event := runflow.Event{
			RunID:   runID,
			TurnID:  turnID,
			Seq:     r.seq,
			EventID: runflow.NewEventID(runID, r.seq),
			Type:    runflow.EventTurnUnknown,
			At:      at,
			Payload: payload,
		}
		if _, err := tx.Exec(ctx, insertEventSQL,
			r.runID, string(scope), event.Seq, event.EventID, string(event.Type), event.At, string(event.Payload)); err != nil {
			return nil, fmt.Errorf("pgstore: insert recovered event: %w", err)
		}
		events = append(events, event)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("pgstore: commit recovery: %v", err)
	}
	return events, nil
}

// readMessages loads the assistant messages of the given runs, keyed by run id.
func readMessages(ctx context.Context, q dbtx, runIDs []runflow.RunID) (map[runflow.RunID][]runflow.Message, error) {
	out := make(map[runflow.RunID][]runflow.Message, len(runIDs))
	for _, runID := range runIDs {
		runUUID, err := parseUUID(string(runID))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", runflow.ErrInvalid, err)
		}
		if err := readMessagesForRun(ctx, q, runID, runUUID, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readMessagesForRun(ctx context.Context, q dbtx, runID runflow.RunID, runUUID [16]byte, out map[runflow.RunID][]runflow.Message) error {
	rows, err := q.Query(ctx, `SELECT message_id, run_id, role, state, text, digest, length, created_at, completed_at
		FROM agent.messages WHERE run_id = $1 ORDER BY created_at ASC, message_id ASC`,
		pgtype.UUID{Bytes: runUUID, Valid: true})
	if err != nil {
		return fmt.Errorf("pgstore: read messages: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			messageID pgtype.UUID
			runIDRaw  pgtype.UUID
			role      string
			state     string
			text      pgtype.Text
			digest    pgtype.Text
			length    pgtype.Int4
			createdAt time.Time
			completed pgtype.Timestamptz
		)
		if err := rows.Scan(&messageID, &runIDRaw, &role, &state, &text, &digest, &length, &createdAt, &completed); err != nil {
			return fmt.Errorf("pgstore: scan message: %w", err)
		}
		runID := runflow.RunID(formatUUID(runIDRaw.Bytes))
		msg := runflow.Message{
			MessageID: runflow.MessageID(formatUUID(messageID.Bytes)),
			RunID:     runID,
			Role:      role,
			State:     state,
			CreatedAt: createdAt,
		}
		if text.Valid {
			msg.Text = text.String
		}
		if digest.Valid {
			msg.Digest = digest.String
		}
		if length.Valid {
			msg.Length = int(length.Int32)
		}
		if completed.Valid {
			msg.CompletedAt = completed.Time
		}
		out[runID] = append(out[runID], msg)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pgstore: read messages: %w", err)
	}
	return nil
}

// parseUUID converts a canonical UUID string to its 16 raw bytes.
func parseUUID(s string) ([16]byte, error) {
	raw, err := storeid.ParseSessionID(sessioninput.SessionRef(s))
	if err != nil {
		return [16]byte{}, err
	}
	return raw, nil
}

// isUniqueViolation reports whether err is a PostgreSQL unique constraint
// violation (SQLSTATE 23505).
func isUniqueViolation(err error) bool {
	type sqlState interface{ SQLState() string }
	var state sqlState
	return errors.As(err, &state) && state.SQLState() == "23505"
}
