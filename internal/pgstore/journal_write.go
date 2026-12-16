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

const (
	insertRunStreamSQL = `INSERT INTO agent.journal_streams
		(stream_id, kind, scope, session_id, turn_id, run_id, message_id, external_key,
		 request_operation_id, input_operation_id, trace_id, state, last_seq, terminal_seq,
		 owner_epoch, summary, created_at, started_at, ended_at, request_sha256)
		VALUES ($1::uuid, 'run', $2, $3::uuid, $4::uuid, $5::uuid, $6::uuid, NULL,
			$7, $8, $9::uuid, $10, 0, NULL, $11, '', $12, $12, NULL, $13)
		ON CONFLICT DO NOTHING
		RETURNING stream_id::text`
	insertCaseStreamSQL = `INSERT INTO agent.journal_streams
		(stream_id, kind, scope, session_id, turn_id, run_id, message_id, external_key,
		 request_operation_id, input_operation_id, trace_id, state, last_seq, terminal_seq,
		 owner_epoch, summary, created_at, started_at, ended_at, request_sha256)
		VALUES ($1::uuid, 'case', $2, NULL, NULL, NULL, NULL, $3,
			NULL, NULL, $4::uuid, '', 0, NULL, $5, '', $6, $6, NULL, $7)
		ON CONFLICT DO NOTHING
		RETURNING stream_id::text`
	insertTraceSQL = `INSERT INTO agent.journal_traces (trace_id, next_ordinal, created_at, parent_signal_id)
		VALUES ($1::uuid, 1, $2, $3::uuid)
		ON CONFLICT (trace_id) DO NOTHING`
	lockTraceSQL = `SELECT next_ordinal FROM agent.journal_traces
		WHERE trace_id = $1::uuid FOR UPDATE`
	lastOutboxSignalSQL = `SELECT COALESCE((
		SELECT signal_id::text FROM agent.journal_outbox
		WHERE trace_id = $1::uuid ORDER BY ordinal DESC LIMIT 1
	), '')`
	traceParentSignalSQL = `SELECT COALESCE(parent_signal_id::text, '')
		FROM agent.journal_traces WHERE trace_id = $1::uuid`
	updateTraceOrdinalSQL = `UPDATE agent.journal_traces SET next_ordinal = $2 WHERE trace_id = $1::uuid`
	updateStreamSeqSQL    = `UPDATE agent.journal_streams SET last_seq = $2, state = $3
		WHERE stream_id = $1::uuid`
	updateStreamTerminalSQL = `UPDATE agent.journal_streams
		SET state = $2, last_seq = $3, terminal_seq = $3, summary = $4, ended_at = $5
		WHERE stream_id = $1::uuid`
	insertFactSQL = `INSERT INTO agent.journal_facts
		(stream_id, seq, fact_id, kind, at, payload, evidence)
		VALUES ($1::uuid, $2, $3, $4, $5, $6::jsonb, $7::jsonb)`
	insertOutboxSQL = `INSERT INTO agent.journal_outbox
		(outbox_id, trace_id, ordinal, projection, signal_id, signal_ts, parent_signal_id,
		 stream_id, fact_seq, channel_type, source, destination, topic, priority,
		 signal_payload, next_attempt_at, created_at)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5::uuid, $6, $7::uuid,
			$8::uuid, $9, $10, $11, $12, $13, $14, $15::jsonb, $16, $17)`
	insertOpSQL = `INSERT INTO agent.journal_ops
		(stream_id, op_kind, op_key, request_sha256, result, fact_seq, created_at)
		VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6, $7)`
	lookupOpSQL = `SELECT request_sha256, result::text, COALESCE(fact_seq, 0)
		FROM agent.journal_ops
		WHERE stream_id = $1::uuid AND op_kind = $2 AND op_key = $3`
	partitionExistsSQL = `SELECT EXISTS (
		SELECT 1 FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE i.inhparent = 'signal.signal_log'::regclass
			AND n.nspname = 'signal' AND c.relname = $1
	)`
)

type outboxWrite struct {
	OutboxID       string
	TraceID        string
	Ordinal        int64
	SignalID       string
	SignalTS       time.Time
	ParentSignalID string
	StreamID       string
	FactSeq        int64
	ChannelType    string
	Source         string
	Destination    string
	Topic          string
	Priority       string
	PayloadJSON    string
}

type factWrite struct {
	Seq          int64
	FactID       string
	Kind         journal.FactKind
	At           time.Time
	PayloadJSON  string
	EvidenceJSON string
	Outbox       *outboxWrite
}

type writePlan struct {
	Facts        []factWrite
	NextSeq      int64
	NextOrdinal  int64
	LastParent   string
	AuditEventID string
}

type lockedStream struct {
	Kind        journal.StreamKind
	Scope       string
	State       journal.State
	LastSeq     int64
	TerminalSeq int64
	OwnerEpoch  int64
	TraceID     string
}

// resolveTrace returns the trace id for a Start/OpenCase command and inserts
// the trace row if it does not exist yet. It intentionally does not lock the
// trace row: the global lock order is owners -> streams -> traces, so the
// trace row is locked only after the stream row exists. The INSERT ... ON
// CONFLICT DO NOTHING only ensures the trace row exists; it takes no FOR UPDATE
// row lock, so a concurrent same-trace Start/OpenCase still acquires rows in
// owners -> streams -> traces order.
func resolveTrace(ctx context.Context, tx pgx.Tx, spec journal.TraceSpec, now time.Time) (string, error) {
	traceID := spec.ID
	if traceID == "" {
		generated, err := newJournalUUID()
		if err != nil {
			return "", err
		}
		traceID = generated
	} else if err := validateUUID(traceID); err != nil {
		return "", fmt.Errorf("%w: trace id: %w", journal.ErrInvalid, err)
	}
	if spec.ParentSignalID != "" {
		if err := validateUUID(spec.ParentSignalID); err != nil {
			return "", fmt.Errorf("%w: parent signal id: %w", journal.ErrInvalid, err)
		}
	}
	if _, err := tx.Exec(ctx, insertTraceSQL, traceID, now, nullableUUID(spec.ParentSignalID)); err != nil {
		return "", fmt.Errorf("%w: insert trace: %w", journal.ErrStore, err)
	}
	return traceID, nil
}

func lockTraceForUpdate(ctx context.Context, tx pgx.Tx, traceID string) (int64, error) {
	var next int64
	err := tx.QueryRow(ctx, lockTraceSQL, traceID).Scan(&next)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("%w: trace %s does not exist", journal.ErrStore, traceID)
	}
	if err != nil {
		return 0, fmt.Errorf("%w: lock trace: %w", journal.ErrStore, err)
	}
	if next < 1 {
		return 0, fmt.Errorf("%w: trace %s next_ordinal is invalid", journal.ErrStore, traceID)
	}
	return next, nil
}

func lastOutboxSignal(ctx context.Context, tx pgx.Tx, traceID string) (string, error) {
	var id string
	if err := tx.QueryRow(ctx, lastOutboxSignalSQL, traceID).Scan(&id); err != nil {
		return "", fmt.Errorf("%w: read last outbox signal: %w", journal.ErrStore, err)
	}
	return id, nil
}

// traceParentOrLastSignal returns the parent of the next outbox row of a trace:
// the previous outbox signal when the trace already has one, otherwise the
// trace's persisted creation-time parent_signal_id (v13). A trace created
// without a parent or by an older schema keeps the legacy empty parent.
func traceParentOrLastSignal(ctx context.Context, tx pgx.Tx, traceID string) (string, error) {
	parent, err := lastOutboxSignal(ctx, tx, traceID)
	if err != nil || parent != "" {
		return parent, err
	}
	var fromTrace string
	if err := tx.QueryRow(ctx, traceParentSignalSQL, traceID).Scan(&fromTrace); err != nil {
		return "", fmt.Errorf("%w: read trace parent signal: %w", journal.ErrStore, err)
	}
	return fromTrace, nil
}

func updateTraceOrdinal(ctx context.Context, tx pgx.Tx, traceID string, next int64) error {
	if _, err := tx.Exec(ctx, updateTraceOrdinalSQL, traceID, next); err != nil {
		return fmt.Errorf("%w: update trace ordinal: %w", journal.ErrStore, err)
	}
	return nil
}

func partitionCovered(ctx context.Context, tx pgx.Tx, at time.Time) (bool, error) {
	utc := at.UTC()
	name := fmt.Sprintf("signal_log_%04d_%02d", utc.Year(), int(utc.Month()))
	var exists bool
	if err := tx.QueryRow(ctx, partitionExistsSQL, name).Scan(&exists); err != nil {
		return false, fmt.Errorf("%w: check signal partition %s: %w", journal.ErrStore, name, err)
	}
	return exists, nil
}

// planFactWrites builds the exact fact and outbox inserts for a validated fact
// list without writing anything. It validates partition coverage for every
// projected fact, allocates seq/ordinal deterministically and injects the
// journal-generated audit_event_id in memory before the single fact INSERT.
func planFactWrites(ctx context.Context, tx pgx.Tx, streamID, traceID string, seqStart, ordinalStart int64,
	parentStart string, facts []journal.ValidatedFact,
) (writePlan, error) {
	plan := writePlan{
		Facts: make([]factWrite, 0, len(facts)), NextSeq: seqStart,
		NextOrdinal: ordinalStart, LastParent: parentStart,
	}
	if parentStart != "" {
		if err := validateUUID(parentStart); err != nil {
			return plan, fmt.Errorf("%w: parent signal id: %w", journal.ErrInvalid, err)
		}
	}
	parent := parentStart
	for i, fact := range facts {
		seq := seqStart + int64(i)
		evidenceJSON, err := json.Marshal(evidenceOrEmpty(fact.Evidence))
		if err != nil {
			return plan, fmt.Errorf("%w: encode evidence: %w", journal.ErrInvalid, err)
		}
		write := factWrite{
			Seq: seq, FactID: factIDFor(streamID, seq), Kind: fact.Kind, At: fact.At,
			EvidenceJSON: string(evidenceJSON),
		}
		auditEventID := ""
		if fact.IsAudited() {
			covered, err := partitionCovered(ctx, tx, fact.At)
			if err != nil {
				return plan, err
			}
			if !covered {
				return plan, fmt.Errorf("%w: fact %s at %s", journal.ErrNoPartition, fact.Kind,
					fact.At.UTC().Format(time.RFC3339Nano))
			}
			outboxID, err := newJournalUUID()
			if err != nil {
				return plan, err
			}
			signalID, err := newJournalUUID()
			if err != nil {
				return plan, err
			}
			if fact.InjectsAuditEventID() {
				auditEventID = signalID
				plan.AuditEventID = signalID
			}
			meta, auditPayload, err := fact.AuditProjection(auditEventID)
			if err != nil {
				return plan, err
			}
			ordinal := plan.NextOrdinal
			plan.NextOrdinal++
			outboxPayload, err := journal.CanonicalPayload(auditPayload)
			if err != nil {
				return plan, fmt.Errorf("%w: canonicalize audit payload: %w", journal.ErrInvalid, err)
			}
			write.Outbox = &outboxWrite{
				OutboxID: outboxID, TraceID: traceID, Ordinal: ordinal, SignalID: signalID,
				SignalTS: fact.At.UTC().Truncate(time.Microsecond), ParentSignalID: parent,
				StreamID: streamID, FactSeq: seq, ChannelType: "agent",
				Source: meta.Source, Destination: meta.Destination, Topic: meta.Topic,
				Priority: meta.Priority, PayloadJSON: string(outboxPayload),
			}
			parent = signalID
			plan.LastParent = parent
		}
		finalPayload, err := fact.FinalFactPayload(auditEventID)
		if err != nil {
			return plan, err
		}
		write.PayloadJSON = string(finalPayload)
		plan.Facts = append(plan.Facts, write)
		plan.NextSeq = seq + 1
	}
	return plan, nil
}

func evidenceOrEmpty(refs []journal.EvidenceRef) []journal.EvidenceRef {
	if refs == nil {
		return []journal.EvidenceRef{}
	}
	return refs
}

func nullableUUID(id string) any {
	if id == "" {
		return nil
	}
	return id
}

func insertWritePlan(ctx context.Context, tx pgx.Tx, streamID string, plan writePlan, now time.Time) error {
	for _, fact := range plan.Facts {
		if _, err := tx.Exec(ctx, insertFactSQL, streamID, fact.Seq, fact.FactID,
			string(fact.Kind), fact.At, fact.PayloadJSON, fact.EvidenceJSON); err != nil {
			return fmt.Errorf("%w: insert fact %d: %w", journal.ErrStore, fact.Seq, err)
		}
		if fact.Outbox == nil {
			continue
		}
		o := fact.Outbox
		if _, err := tx.Exec(ctx, insertOutboxSQL, o.OutboxID, o.TraceID, o.Ordinal,
			journalProjection(), o.SignalID, o.SignalTS, nullableUUID(o.ParentSignalID),
			o.StreamID, o.FactSeq, o.ChannelType, o.Source, o.Destination, o.Topic,
			o.Priority, o.PayloadJSON, now, now); err != nil {
			return fmt.Errorf("%w: insert outbox for seq %d: %w", journal.ErrStore, fact.Seq, err)
		}
	}
	return nil
}

func journalProjection() string { return "signal_log" }

func lockStreamForWrite(ctx context.Context, tx pgx.Tx, fence journal.OwnerFence, ref journal.StreamRef) (lockedStream, error) {
	var locked lockedStream
	if !ref.Kind.Valid() || ref.ID == "" {
		return locked, fmt.Errorf("%w: stream kind/id is invalid", journal.ErrInvalid)
	}
	if err := validateUUID(ref.ID); err != nil {
		return locked, fmt.Errorf("%w: stream id: %w", journal.ErrInvalid, err)
	}
	var kind, state string
	err := tx.QueryRow(ctx, `SELECT kind, scope, state, last_seq, COALESCE(terminal_seq, 0),
			owner_epoch, trace_id::text
		FROM agent.journal_streams WHERE stream_id = $1::uuid FOR UPDATE`, ref.ID,
	).Scan(&kind, &locked.Scope, &state, &locked.LastSeq, &locked.TerminalSeq,
		&locked.OwnerEpoch, &locked.TraceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return locked, journal.ErrNotFound
	}
	if err != nil {
		return locked, fmt.Errorf("%w: lock stream: %w", journal.ErrStore, err)
	}
	locked.Kind = journal.StreamKind(kind)
	locked.State = journal.State(state)
	if locked.Kind != ref.Kind {
		return locked, fmt.Errorf("%w: stream %s is %s, not %s", journal.ErrInvalid, ref.ID, locked.Kind, ref.Kind)
	}
	if locked.Scope != fence.Scope || locked.OwnerEpoch != fence.Epoch {
		return locked, journal.ErrFenced
	}
	return locked, nil
}

type opRecord struct {
	SHA     string
	Result  []byte
	FactSeq int64
}

func lookupOp(ctx context.Context, tx pgx.Tx, streamID, opKind, opKey string) (opRecord, bool, error) {
	var rec opRecord
	var resultText string
	err := tx.QueryRow(ctx, lookupOpSQL, streamID, opKind, opKey).Scan(&rec.SHA, &resultText, &rec.FactSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, fmt.Errorf("%w: read journal op: %w", journal.ErrStore, err)
	}
	rec.Result = []byte(resultText)
	return rec, true, nil
}

func insertOp(ctx context.Context, tx pgx.Tx, streamID, opKind, opKey, sha string, result any, factSeq any, at time.Time) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("%w: encode journal op result: %w", journal.ErrInvalid, err)
	}
	if _, err := tx.Exec(ctx, insertOpSQL, streamID, opKind, opKey, sha, string(raw), factSeq, at); err != nil {
		return fmt.Errorf("%w: insert journal op: %w", journal.ErrStore, err)
	}
	return nil
}

type recordOpResult struct {
	Seq          int64  `json:"seq"`
	FactID       string `json:"fact_id"`
	AuditEventID string `json:"audit_event_id,omitempty"`
}

type finishOpResult struct {
	Seq          int64  `json:"seq"`
	FactID       string `json:"fact_id"`
	AuditEventID string `json:"audit_event_id,omitempty"`
	State        string `json:"state"`
}

func (s *JournalStore) requireOwnerFence(ctx context.Context, fence journal.OwnerFence) error {
	_, err := s.requireOwned(ctx, fence)
	return err
}

func validateStartSpec(spec journal.StartSpec) error {
	if spec.Scope == "" || spec.SessionID == "" || spec.TurnID == "" || spec.RunID == "" ||
		spec.MessageID == "" || spec.RequestOperationID == "" || spec.InputOperationID == "" {
		return fmt.Errorf("%w: Start requires scope, session, turn, run, message, request and input ids", journal.ErrInvalid)
	}
	if spec.Scope != spec.Fence.Scope {
		return fmt.Errorf("%w: Start scope does not match fence scope", journal.ErrInvalid)
	}
	for _, id := range []string{spec.SessionID, spec.TurnID, spec.RunID, spec.MessageID} {
		if err := validateUUID(id); err != nil {
			return fmt.Errorf("%w: %w", journal.ErrInvalid, err)
		}
	}
	return nil
}

func validateCaseSpec(spec journal.CaseSpec) error {
	if spec.Scope == "" || spec.ExternalKey == "" {
		return fmt.Errorf("%w: OpenCase requires scope and external key", journal.ErrInvalid)
	}
	if spec.Scope != spec.Fence.Scope {
		return fmt.Errorf("%w: OpenCase scope does not match fence scope", journal.ErrInvalid)
	}
	return nil
}
