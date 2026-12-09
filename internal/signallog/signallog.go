// SPDX-License-Identifier: Apache-2.0

// Package signallog is the append-only writer for signal.signal_log.
//
// signal_log is the audit source of truth: rows are only appended, never
// updated or deleted (ADR-019). The writer owns three invariants that the table
// itself cannot express:
//
//   - a single global hash chain over the receive order. curr_hash is sha256
//     over the length-prefixed encoding of signal_id, timestamp, payload and
//     prev_hash, and prev_hash is the previous link's curr_hash (ADR-019;
//     encoding documented on ChainHash);
//   - a per-trace sequence, trace_seq, starting at 1 and increasing by one for
//     every appended signal of the same trace (ADR-024);
//   - the payload guard: only a closed whitelist of flat audit-metadata JSON
//     keys is accepted, never prompt/completion body or a secret-shaped string
//     (ADR-062, ADR-091, and the bootstrap signal_log approval in doc19 §六).
//
// Bootstrap chain cost: the chain is a single global chain, so every Append
// takes one fixed advisory lock and waits for the previous append transaction.
// That serializes writers on one node. This is deliberate for the phase-2/3
// bootstrap carry (doc19 §六); a per-channel chain or an externally owned chain
// head is a stage-4 中台 handover decision, not something this writer invents.
// The tail lookup reads the newest row by created_at, which the writer keeps
// strictly increasing; without a dedicated created_at index that lookup scans
// the table, so it is acceptable for bootstrap volumes and not for a busy
// long-running central signal_log.
package signallog

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// UUID is a raw RFC 4122 UUID (16 bytes). It mirrors the representation used by
// the persistence seam and avoids a second UUID dependency.
type UUID [16]byte

// NewUUID returns a random version-4 UUID.
func NewUUID() (UUID, error) {
	b, err := storeid.NewUUIDv4()
	return UUID(b), err
}

// ParseUUID parses the canonical hyphenated text form (or the 32 hex digit
// form) into its raw bytes.
func ParseUUID(s string) (UUID, error) {
	var u UUID
	cleaned := strings.ReplaceAll(s, "-", "")
	if len(cleaned) != 32 {
		return u, fmt.Errorf("signallog: %q is not a uuid", s)
	}
	if _, err := hex.Decode(u[:], []byte(cleaned)); err != nil {
		return u, fmt.Errorf("signallog: %q is not a uuid: %w", s, err)
	}
	return u, nil
}

// String renders the canonical lowercase hyphenated form.
func (u UUID) String() string {
	return storeid.FormatUUID([16]byte(u))
}

// IsZero reports whether every byte is zero.
func (u UUID) IsZero() bool { return u == UUID{} }

// Frozen priority vocabulary from doc19 §二 (P0/P1/P2/P3).
const (
	PriorityP0 = "P0"
	PriorityP1 = "P1"
	PriorityP2 = "P2"
	PriorityP3 = "P3"
)

// Signal is the audit envelope the writer accepts. It carries exactly the
// doc19 §二 columns the writer owns; trace_seq, prev_hash, curr_hash and
// created_at are assigned inside Append.
type Signal struct {
	SignalID       UUID
	TraceID        UUID
	ParentSignalID *UUID
	ChannelType    string
	Source         string
	Destination    string
	Topic          string
	Priority       string
	Timestamp      time.Time
	Payload        []byte
}

// Stored is the link that Append committed.
type Stored struct {
	SignalID  UUID
	TraceID   UUID
	TraceSeq  int32
	PrevHash  []byte // nil for the first link of the chain
	CurrHash  []byte
	CreatedAt time.Time // receive-order key used by the chain
}

// DB is the transaction seam this package needs. pgxpool.Pool and
// pgstore.Pool both satisfy it; the writer never reaches outside the
// transaction it opens.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// chainLockKey is the fixed advisory-lock key of the bootstrap global chain.
// 0x56455241534C4F47 is "VERASLOG".
const chainLockKey int64 = 0x56455241534C4F47

const (
	chainLockSQL = "SELECT pg_advisory_xact_lock($1)"
	// traceLockSQL serializes trace_seq assignment per trace with the 64-bit
	// hash of the trace id. The global chain lock already serializes the
	// bootstrap writer; this second lock keeps the per-trace invariant correct
	// if the chain lock is later relaxed to a per-channel chain.
	traceLockSQL    = "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))"
	nextTraceSeqSQL = `SELECT COALESCE(MAX(trace_seq), 0) + 1
		FROM signal.signal_log WHERE trace_id = $1`
	tailSQL = `SELECT curr_hash, created_at FROM signal.signal_log
		ORDER BY created_at DESC, signal_id DESC LIMIT 1`
	insertSignalSQL = `INSERT INTO signal.signal_log (
			signal_id, trace_id, parent_signal_id, trace_seq,
			channel_type, source, destination, topic, priority, timestamp,
			payload, prev_hash, curr_hash, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`
)

// Writer appends signals to signal.signal_log. It is safe for concurrent use;
// concurrency is serialized by the chain advisory lock inside each Append
// transaction, not by Go-side state.
type Writer struct {
	db DB
}

// NewWriter returns a writer over db. A nil db is allowed and makes Append fail
// with ErrNotConnected after validating the signal, so the guard can be tested
// without a database.
func NewWriter(db DB) *Writer { return &Writer{db: db} }

// Append validates the signal, assigns trace_seq and the chain link, and inserts
// exactly one row.
//
// Every failure before commit -- invalid field, payload guard, missing
// partition, duplicate signal, or any lock/statement error inside the
// transaction -- is rolled back, so the row is not committed and the chain is
// not advanced.
//
// A commit error is different: it is reported as ErrStore and is indeterminate.
// The server may have made the row durable before the connection observed the
// failure, so neither "committed" nor "not committed" can be asserted. Retrying
// the exact same Signal is safe because (signal_id, timestamp) is the primary
// key and is reported as ErrDuplicateSignal; a caller must never retry with a
// freshly generated signal_id.
func (w *Writer) Append(ctx context.Context, sig Signal) (Stored, error) {
	if err := validateSignal(sig); err != nil {
		return Stored{}, err
	}
	if err := CheckPayload(sig.Payload); err != nil {
		return Stored{}, err
	}
	if w == nil || w.db == nil {
		return Stored{}, ErrNotConnected
	}
	return w.appendTx(ctx, sig)
}

// appendTx owns the write transaction: lock, assign, hash, insert, commit. It is
// a separate function so Append stays a readable validation entry point; the
// transaction-internal error identities and messages are unchanged.
func (w *Writer) appendTx(ctx context.Context, sig Signal) (Stored, error) {
	tx, rollback, err := beginTx(ctx, w.db)
	if err != nil {
		return Stored{}, fmt.Errorf("%w: begin: %v", ErrStore, err)
	}
	defer rollback()

	if err := acquireLocks(ctx, tx, sig.TraceID); err != nil {
		return Stored{}, err
	}

	// PostgreSQL stores timestamptz at microsecond precision; hash and store the
	// same truncated value so a verifier can recompute from the row.
	timestamp := sig.Timestamp.UTC().Truncate(time.Microsecond)

	traceSeq, err := nextTraceSeq(ctx, tx, sig.TraceID)
	if err != nil {
		return Stored{}, err
	}
	prevHash, tailCreatedAt, err := readChainTail(ctx, tx)
	if err != nil {
		return Stored{}, err
	}
	createdAt := nextCreatedAt(tailCreatedAt)

	currHash := ChainHash(sig.SignalID, timestamp, sig.Payload, prevHash)
	if err := insertSignal(ctx, tx, sig, timestamp, traceSeq, prevHash, currHash[:], createdAt); err != nil {
		return Stored{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return Stored{}, fmt.Errorf("%w: commit: %v", ErrStore, err)
	}
	return Stored{
		SignalID:  sig.SignalID,
		TraceID:   sig.TraceID,
		TraceSeq:  traceSeq,
		PrevHash:  cloneBytes(prevHash),
		CurrHash:  cloneBytes(currHash[:]),
		CreatedAt: createdAt,
	}, nil
}

// acquireLocks takes the global chain lock and then the per-trace lock. The
// order is fixed and matches the documented bootstrap serialization: the chain
// lock serializes every writer, and the trace lock keeps trace_seq correct if
// the chain lock is later relaxed to a per-channel chain.
func acquireLocks(ctx context.Context, tx pgx.Tx, traceID UUID) error {
	if _, err := tx.Exec(ctx, chainLockSQL, chainLockKey); err != nil {
		return fmt.Errorf("%w: acquire chain lock: %v", ErrStore, err)
	}
	if _, err := tx.Exec(ctx, traceLockSQL, traceID.String()); err != nil {
		return fmt.Errorf("%w: acquire trace lock: %v", ErrStore, err)
	}
	return nil
}

// nextTraceSeq assigns the next per-trace sequence. MAX+1 is safe under the
// trace lock and never skips or reuses a number.
func nextTraceSeq(ctx context.Context, tx pgx.Tx, traceID UUID) (int32, error) {
	var traceSeq int32
	traceUUID := pgtype.UUID{Bytes: [16]byte(traceID), Valid: true}
	if err := tx.QueryRow(ctx, nextTraceSeqSQL, traceUUID).Scan(&traceSeq); err != nil {
		return 0, fmt.Errorf("%w: assign trace_seq: %v", ErrStore, err)
	}
	if traceSeq < 1 {
		return 0, fmt.Errorf("%w: assigned trace_seq %d is not positive", ErrStore, traceSeq)
	}
	return traceSeq, nil
}

// readChainTail returns the newest link's curr_hash and created_at, or a nil
// hash and zero time when the chain is empty (the genesis link).
func readChainTail(ctx context.Context, tx pgx.Tx) ([]byte, time.Time, error) {
	var prevHash []byte
	var tailCreatedAt time.Time
	err := tx.QueryRow(ctx, tailSQL).Scan(&prevHash, &tailCreatedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, time.Time{}, nil
	case err != nil:
		return nil, time.Time{}, fmt.Errorf("%w: read chain tail: %v", ErrStore, err)
	}
	return prevHash, tailCreatedAt, nil
}

// nextCreatedAt returns the chain's receive-order key. It must be strictly
// increasing so ORDER BY created_at is an exact ordering rather than a
// tie-broken approximation; bumping by one microsecond when the clock did not
// advance (or moved backwards) keeps that guarantee without an extra query.
func nextCreatedAt(tailCreatedAt time.Time) time.Time {
	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	if !tailCreatedAt.IsZero() && !createdAt.After(tailCreatedAt) {
		createdAt = tailCreatedAt.Add(time.Microsecond)
	}
	return createdAt
}

// insertSignal writes exactly one row with the values computed by appendTx.
// Statement errors are classified into the package's error identities; the row
// is not committed when this returns an error.
func insertSignal(ctx context.Context, tx pgx.Tx, sig Signal, timestamp time.Time, traceSeq int32, prevHash, currHash []byte, createdAt time.Time) error {
	parent := pgtype.UUID{}
	if sig.ParentSignalID != nil {
		parent = pgtype.UUID{Bytes: [16]byte(*sig.ParentSignalID), Valid: true}
	}
	if _, err := tx.Exec(ctx, insertSignalSQL,
		pgtype.UUID{Bytes: [16]byte(sig.SignalID), Valid: true},
		pgtype.UUID{Bytes: [16]byte(sig.TraceID), Valid: true},
		parent,
		traceSeq,
		sig.ChannelType,
		sig.Source,
		textOrNull(sig.Destination),
		textOrNull(sig.Topic),
		sig.Priority,
		timestamp,
		sig.Payload,
		prevHash,
		currHash,
		createdAt,
	); err != nil {
		return fmt.Errorf("append signal: %w", classifyAppendError(err))
	}
	return nil
}

// validateSignal rejects a malformed envelope before any database work. The
// priority vocabulary is the frozen doc19 §二 set.
func validateSignal(sig Signal) error {
	switch {
	case sig.SignalID.IsZero():
		return fmt.Errorf("%w: signal_id is zero", ErrInvalidSignal)
	case sig.TraceID.IsZero():
		return fmt.Errorf("%w: trace_id is zero", ErrInvalidSignal)
	case sig.ParentSignalID != nil && sig.ParentSignalID.IsZero():
		return fmt.Errorf("%w: parent_signal_id is the zero UUID", ErrInvalidSignal)
	case sig.ChannelType == "":
		return fmt.Errorf("%w: channel_type is empty", ErrInvalidSignal)
	case sig.Source == "":
		return fmt.Errorf("%w: source is empty", ErrInvalidSignal)
	case sig.Timestamp.IsZero():
		return fmt.Errorf("%w: timestamp is zero", ErrInvalidSignal)
	case !validPriority(sig.Priority):
		return fmt.Errorf("%w: priority %q is not one of P0/P1/P2/P3", ErrInvalidSignal, sig.Priority)
	}
	return nil
}

func validPriority(priority string) bool {
	switch priority {
	case PriorityP0, PriorityP1, PriorityP2, PriorityP3:
		return true
	default:
		return false
	}
}

func textOrNull(value string) pgtype.Text {
	if value == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: value, Valid: true}
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
