// SPDX-License-Identifier: Apache-2.0

package pgstore

// Legacy compatibility mirror of the ExecutionJournal (design §6.2).
//
// During the EJ-2 cutover window the journal commit transaction also derives the
// legacy read model agent.turns / agent.messages / agent.run_events /
// agent.run_stops. The mirror is never a second writer: it is written inside the
// journal transaction, from the committed journal facts, and has no independent
// commit point. New fact kinds without a legacy wire event never enter
// run_events. The mirror is enabled explicitly with WithLegacyMirror, so the
// pure journal contract (EJ-1) and non-M2 consumers keep working unchanged.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

const wireEventInsertSQL = `INSERT INTO agent.run_events
	(run_id, scope, seq, event_id, type, at, payload)
	VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::jsonb)
	ON CONFLICT (run_id, seq) DO NOTHING`

const insertTurnFromJournalSQL = `INSERT INTO agent.turns
	(turn_id, run_id, session_id, scope, input_operation_id, request_operation_id,
	 state, message_id, last_seq, created_at, started_at)
	VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8::uuid, 0, $9, $9)
	ON CONFLICT DO NOTHING`

const updateMirrorTurnSQL = `UPDATE agent.turns SET state = $2, last_seq = $3
	WHERE run_id = $1::uuid AND scope = $4`

type mirrorTurn struct {
	runID              string
	scope              string
	turnID             string
	sessionID          string
	messageID          string
	inputOperationID   string
	requestOperationID string
	state              string
	lastSeq            int64
}

// loadMirrorTurn locks the legacy turns row that corresponds to a journal run
// stream. ok=false means the stream has no legacy read-model row (for example a
// journal stream written while the mirror was disabled); the mirror then skips.
func loadMirrorTurn(ctx context.Context, tx pgx.Tx, streamID string) (mirrorTurn, bool, error) {
	var row mirrorTurn
	err := tx.QueryRow(ctx, `SELECT t.run_id::text, t.scope, t.turn_id::text, t.session_id::text,
			t.message_id::text, t.input_operation_id, t.request_operation_id, t.state, t.last_seq
		FROM agent.journal_streams s
		JOIN agent.turns t ON t.run_id = s.run_id AND t.scope = s.scope
		WHERE s.stream_id = $1::uuid AND s.kind = 'run'
		FOR UPDATE OF t`, streamID,
	).Scan(&row.runID, &row.scope, &row.turnID, &row.sessionID, &row.messageID,
		&row.inputOperationID, &row.requestOperationID, &row.state, &row.lastSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return mirrorTurn{}, false, nil
	}
	if err != nil {
		return mirrorTurn{}, false, fmt.Errorf("%w: mirror lock turn: %w", journal.ErrStore, err)
	}
	return row, true, nil
}

// mirrorRunStartTx inserts the legacy turns row and its first wire events
// (turn.started) for a journal Start. created_at/started_at are the run.started
// fact timestamp so the legacy history order matches the start order.
func mirrorRunStartTx(ctx context.Context, tx pgx.Tx, streamID string, spec journal.StartSpec,
	plan writePlan,
) error {
	var (
		startedAt  time.Time
		foundStart bool
	)
	for _, fact := range plan.Facts {
		if fact.Kind == journal.FactRunStarted {
			startedAt, foundStart = fact.At, true
		}
	}
	if !foundStart {
		return fmt.Errorf("%w: mirror start has no run.started fact", journal.ErrStore)
	}
	tag, err := tx.Exec(ctx, insertTurnFromJournalSQL, spec.TurnID, spec.RunID, spec.SessionID,
		spec.Scope, spec.InputOperationID, spec.RequestOperationID, string(journal.StateTurnStarted),
		spec.MessageID, startedAt)
	if err != nil {
		return fmt.Errorf("%w: mirror insert turn: %w", journal.ErrStore, err)
	}
	if tag.RowsAffected() == 0 {
		// ON CONFLICT DO NOTHING must never silently attach a journal commit to
		// a legacy turn of a different identity sharing a unique key.
		existing, ok, lerr := loadMirrorTurn(ctx, tx, streamID)
		if lerr != nil {
			return lerr
		}
		if !ok || existing.turnID != spec.TurnID || existing.runID != spec.RunID ||
			existing.sessionID != spec.SessionID || existing.scope != spec.Scope ||
			existing.inputOperationID != spec.InputOperationID ||
			existing.requestOperationID != spec.RequestOperationID || existing.messageID != spec.MessageID {
			return fmt.Errorf("%w: mirror turn identity conflict for run %s", journal.ErrConflict, spec.RunID)
		}
	}
	return mirrorRunFactsTx(ctx, tx, streamID, plan.Facts, journal.StateTurnStarted)
}

// mirrorRunFactsTx derives the wire events and message rows of the newly
// committed facts and updates the legacy turns state/last_seq.
func mirrorRunFactsTx(ctx context.Context, tx pgx.Tx, streamID string, facts []factWrite,
	newState journal.State,
) error {
	row, ok, err := loadMirrorTurn(ctx, tx, streamID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	lastSeq, err := mirrorApplyFacts(ctx, tx, row, facts)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, updateMirrorTurnSQL, row.runID, string(newState), lastSeq, row.scope); err != nil {
		return fmt.Errorf("%w: mirror update turn: %w", journal.ErrStore, err)
	}
	return nil
}

// mirrorRunTerminalTx applies the terminal fact's wire event and the final
// legacy turn state/summary/ended_at.
func mirrorRunTerminalTx(ctx context.Context, tx pgx.Tx, streamID string, facts []factWrite,
	terminalState journal.State, summary string, endedAt time.Time,
) error {
	row, ok, err := loadMirrorTurn(ctx, tx, streamID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	lastSeq, err := mirrorApplyFacts(ctx, tx, row, facts)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE agent.turns SET state = $2, last_seq = $3,
			summary = CASE WHEN $4::text = '' THEN summary ELSE $4 END,
			ended_at = COALESCE($5, ended_at)
		WHERE run_id = $1::uuid AND scope = $6`,
		row.runID, string(terminalState), lastSeq, summary, endedAt, row.scope); err != nil {
		return fmt.Errorf("%w: mirror terminal turn: %w", journal.ErrStore, err)
	}
	return nil
}

// mirrorRunStopTx mirrors one RequestStop operation: the optional new
// run.stopping fact (legacy turn.stopping event + state) and the run_stops row.
func mirrorRunStopTx(ctx context.Context, tx pgx.Tx, streamID string, receipt journal.StopReceipt,
	factSeq any,
) error {
	if seq, ok := factSeq.(int64); ok && seq > 0 {
		var (
			kind, payloadText string
			at                time.Time
		)
		if err := tx.QueryRow(ctx, `SELECT kind, at, payload::text FROM agent.journal_facts
			WHERE stream_id = $1::uuid AND seq = $2`, streamID, seq).Scan(&kind, &at, &payloadText); err != nil {
			return fmt.Errorf("%w: mirror read stopping fact: %w", journal.ErrStore, err)
		}
		fact := factWrite{Seq: seq, Kind: journal.FactKind(kind), At: at, PayloadJSON: payloadText}
		if err := mirrorRunFactsTx(ctx, tx, streamID, []factWrite{fact}, journal.StateStopping); err != nil {
			return err
		}
	}
	return mirrorRunStopReceiptTx(ctx, tx, streamID, receipt)
}

// mirrorRunStopReceiptTx inserts the derived run_stops receipt row. The
// outcome vocabulary of run_stops and journal.StopReceipt is identical.
func mirrorRunStopReceiptTx(ctx context.Context, tx pgx.Tx, streamID string, receipt journal.StopReceipt) error {
	row, ok, err := loadMirrorTurn(ctx, tx, streamID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent.run_stops (run_id, scope, operation_id, outcome, requested_at)
		VALUES ($1::uuid, $2, $3, $4, $5) ON CONFLICT (run_id, operation_id) DO NOTHING`,
		row.runID, row.scope, receipt.OperationID, string(receipt.Outcome), receipt.RequestedAt); err != nil {
		return fmt.Errorf("%w: mirror run stop: %w", journal.ErrStore, err)
	}
	return nil
}

// mirrorRunRecoverTx appends the recovered turn.unknown wire event and marks
// the legacy turn unknown. It is the only mirror path that writes a terminal
// state for an old-epoch stream, because it mirrors the journal's fenced
// RecoverOpen commit.
func mirrorRunRecoverTx(ctx context.Context, tx pgx.Tx, streamID string, factSeq int64, at time.Time) error {
	row, ok, err := loadMirrorTurn(ctx, tx, streamID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	var (
		kind, payloadText string
	)
	if err := tx.QueryRow(ctx, `SELECT kind, payload::text FROM agent.journal_facts
		WHERE stream_id = $1::uuid AND seq = $2`, streamID, factSeq).Scan(&kind, &payloadText); err != nil {
		return fmt.Errorf("%w: mirror read recovered fact: %w", journal.ErrStore, err)
	}
	fact := factWrite{Seq: factSeq, Kind: journal.FactKind(kind), At: at, PayloadJSON: payloadText}
	lastSeq, err := mirrorApplyFacts(ctx, tx, row, []factWrite{fact})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE agent.turns SET state = 'unknown', last_seq = $2,
		ended_at = COALESCE($3, ended_at) WHERE run_id = $1::uuid AND scope = $4`,
		row.runID, lastSeq, at, row.scope); err != nil {
		return fmt.Errorf("%w: mirror recovered turn: %w", journal.ErrStore, err)
	}
	return nil
}

// mirrorApplyFacts appends the wire events of facts and their message side
// effects, returning the new legacy last_seq.
func mirrorApplyFacts(ctx context.Context, tx pgx.Tx, row mirrorTurn, facts []factWrite) (int64, error) {
	lastSeq := row.lastSeq
	for _, fact := range facts {
		evType, payload, isWire, err := mirrorWireEvent(row, fact)
		if err != nil {
			return lastSeq, err
		}
		if isWire {
			lastSeq++
			eventID := row.runID + ":" + strconv.FormatInt(lastSeq, 10)
			if _, err := tx.Exec(ctx, wireEventInsertSQL, row.runID, row.scope, lastSeq, eventID,
				evType, fact.At, string(payload)); err != nil {
				return lastSeq, fmt.Errorf("%w: mirror insert event %s: %w", journal.ErrStore, evType, err)
			}
		}
		if err := mirrorMessageTx(ctx, tx, row, fact); err != nil {
			return lastSeq, err
		}
	}
	return lastSeq, nil
}

// mirrorWireEvent maps one journal fact onto its legacy wire event type and
// payload. Non-wire fact kinds (input.accepted, model.*, tool_call.intent and
// any future non-wire fact) produce no run_events row.
func mirrorWireEvent(row mirrorTurn, fact factWrite) (string, []byte, bool, error) {
	spec, ok := journal.Spec(fact.Kind)
	if !ok {
		return "", nil, false, fmt.Errorf("%w: mirror met unregistered fact kind %q", journal.ErrStore, fact.Kind)
	}
	if !spec.WireVisible || spec.WireEvent == "" {
		return "", nil, false, nil
	}
	payload, err := decodeFactPayload(fact.PayloadJSON)
	if err != nil {
		return "", nil, false, err
	}
	var event map[string]any
	switch fact.Kind {
	case journal.FactRunStarted:
		event = map[string]any{
			"turn_id": row.turnID, "run_id": row.runID, "session_id": row.sessionID,
			"input_operation_id": stringOrEmpty(payload["input_operation_id"]),
		}
		if event["input_operation_id"] == "" {
			event["input_operation_id"] = row.inputOperationID
		}
	case journal.FactMessageStarted:
		event = map[string]any{"message_id": stringOrEmpty(payload["message_id"])}
	case journal.FactMessageDelta:
		event = map[string]any{
			"message_id": stringOrEmpty(payload["message_id"]),
			"text":       stringOrEmpty(payload["text"]),
		}
	case journal.FactMessageCompleted:
		event = map[string]any{
			"message_id": stringOrEmpty(payload["message_id"]),
			"digest":     stringOrEmpty(payload["digest"]),
			"length":     payload["length"],
		}
	case journal.FactContextCompacted:
		event = map[string]any{}
		for _, key := range []string{"outcome", "prefix_hash", "snapshot_bytes", "segment"} {
			if value, present := payload[key]; present {
				event[key] = value
			}
		}
	case journal.FactContextCompactionFailed:
		event = map[string]any{"outcome": stringOrEmpty(payload["outcome"]), "reason": stringOrEmpty(payload["reason"])}
	case journal.FactRunStopping:
		event = map[string]any{"outcome": "stopping"}
	case journal.FactRunCompleted, journal.FactRunStopped, journal.FactRunFailed, journal.FactRunUnknown:
		outcome := map[journal.FactKind]string{
			journal.FactRunCompleted: "completed", journal.FactRunStopped: "stopped",
			journal.FactRunFailed: "failed", journal.FactRunUnknown: "unknown",
		}[fact.Kind]
		event = map[string]any{"outcome": outcome}
		if reason := stringOrEmpty(payload["reason"]); reason != "" {
			event["reason"] = reason
		}
	default:
		event = payload
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return "", nil, false, fmt.Errorf("%w: mirror encode event %s: %w", journal.ErrStore, fact.Kind, err)
	}
	return string(spec.WireEvent), encoded, true, nil
}

// mirrorMessageTx derives the agent.messages row from message.started /
// message.completed facts. The streaming row is inserted once with its start
// time; completion updates text/digest/length/completed_at in place.
func mirrorMessageTx(ctx context.Context, tx pgx.Tx, row mirrorTurn, fact factWrite) error {
	if fact.Kind != journal.FactMessageStarted && fact.Kind != journal.FactMessageCompleted {
		return nil
	}
	payload, err := decodeFactPayload(fact.PayloadJSON)
	if err != nil {
		return err
	}
	messageID := stringOrEmpty(payload["message_id"])
	if messageID == "" {
		return fmt.Errorf("%w: mirror %s fact has no message_id", journal.ErrStore, fact.Kind)
	}
	if fact.Kind == journal.FactMessageStarted {
		if _, err := tx.Exec(ctx, `INSERT INTO agent.messages
			(message_id, run_id, role, state, text, digest, length, created_at, completed_at)
			VALUES ($1::uuid, $2::uuid, 'assistant', 'streaming', NULL, NULL, NULL, $3, NULL)
			ON CONFLICT (message_id) DO NOTHING`,
			messageID, row.runID, fact.At); err != nil {
			return fmt.Errorf("%w: mirror insert message: %w", journal.ErrStore, err)
		}
		return nil
	}
	length, err := jsonInt(payload["length"])
	if err != nil {
		return fmt.Errorf("%w: mirror message.completed length: %v", journal.ErrStore, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent.messages
		(message_id, run_id, role, state, text, digest, length, created_at, completed_at)
		VALUES ($1::uuid, $2::uuid, 'assistant', 'completed', $3, $4, $5, $6, $6)
		ON CONFLICT (message_id) DO UPDATE SET
			state = 'completed', text = EXCLUDED.text, digest = EXCLUDED.digest,
			length = EXCLUDED.length, completed_at = EXCLUDED.completed_at`,
		messageID, row.runID, stringOrEmpty(payload["text"]), stringOrEmpty(payload["digest"]),
		length, fact.At); err != nil {
		return fmt.Errorf("%w: mirror complete message: %w", journal.ErrStore, err)
	}
	return nil
}

func decodeFactPayload(raw string) (map[string]any, error) {
	if raw == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("%w: mirror decode fact payload: %w", journal.ErrStore, err)
	}
	if payload == nil {
		payload = map[string]any{}
	}
	return payload, nil
}

func stringOrEmpty(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func jsonInt(v any) (int32, error) {
	switch typed := v.(type) {
	case json.Number:
		n, err := typed.Int64()
		if err != nil {
			return 0, err
		}
		if n < math.MinInt32 || n > math.MaxInt32 {
			return 0, fmt.Errorf("integer %d is outside the int32 range", n)
		}
		return int32(n), nil
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) ||
			typed < math.MinInt32 || typed > math.MaxInt32 {
			return 0, fmt.Errorf("number %v is not an int32", typed)
		}
		return int32(typed), nil
	case int:
		if typed < math.MinInt32 || typed > math.MaxInt32 {
			return 0, fmt.Errorf("integer %d is outside the int32 range", typed)
		}
		return int32(typed), nil
	case int32:
		return typed, nil
	case int64:
		if typed < math.MinInt32 || typed > math.MaxInt32 {
			return 0, fmt.Errorf("integer %d is outside the int32 range", typed)
		}
		return int32(typed), nil
	default:
		return 0, fmt.Errorf("not a number: %T", v)
	}
}
