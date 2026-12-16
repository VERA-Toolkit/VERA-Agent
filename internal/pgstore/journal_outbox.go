// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

const (
	dueHeadsSQL = `SELECT o.outbox_id::text, o.trace_id::text, o.ordinal, o.projection,
			o.signal_id::text, o.signal_ts, COALESCE(o.parent_signal_id::text, ''),
			o.stream_id::text, o.fact_seq, o.channel_type, o.source, o.destination,
			o.topic, o.priority, o.signal_payload::text, o.attempts, o.next_attempt_at,
			o.last_error_class
		FROM (
			SELECT DISTINCT ON (trace_id) *
			FROM agent.journal_outbox
			WHERE delivered_at IS NULL
			ORDER BY trace_id, ordinal ASC
		) o
		WHERE o.next_attempt_at <= $2
		ORDER BY o.trace_id ASC, o.ordinal ASC
		LIMIT $1`
	markDeliveredSQL = `UPDATE agent.journal_outbox
		SET delivered_at = $2, last_error_class = ''
		WHERE outbox_id = $1::uuid AND delivered_at IS NULL`
	markFailedSQL = `UPDATE agent.journal_outbox
		SET attempts = attempts + 1, last_error_class = $2, next_attempt_at = $3
		WHERE outbox_id = $1::uuid AND delivered_at IS NULL`
	gapSQL = `SELECT
			COUNT(*) FILTER (WHERE delivered_at IS NULL),
			COALESCE(EXTRACT(EPOCH FROM (now() - MIN(created_at) FILTER (WHERE delivered_at IS NULL))), 0)::double precision,
			COALESCE(MAX(attempts) FILTER (WHERE delivered_at IS NULL), 0),
			COALESCE((SELECT last_error_class FROM agent.journal_outbox
				WHERE trace_id = $1::uuid AND delivered_at IS NULL AND last_error_class <> ''
				ORDER BY ordinal DESC LIMIT 1), ''),
			COALESCE(MIN(fact_seq) FILTER (WHERE delivered_at IS NULL), 0)
		FROM agent.journal_outbox WHERE trace_id = $1::uuid`
)

// DueHeads implements journal.OutboxQueue: at most one due head per trace.
func (s *JournalStore) DueHeads(ctx context.Context, limit int, now time.Time) ([]journal.OutboxRow, error) {
	if err := s.requireConnected(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.pool.Query(ctx, dueHeadsSQL, limit, now)
	if err != nil {
		return nil, fmt.Errorf("%w: read due outbox rows: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make([]journal.OutboxRow, 0)
	for rows.Next() {
		var (
			row         journal.OutboxRow
			payloadText string
		)
		if err := rows.Scan(&row.OutboxID, &row.TraceID, &row.Ordinal, &row.Projection,
			&row.SignalID, &row.SignalTS, &row.ParentSignalID, &row.StreamID, &row.FactSeq,
			&row.ChannelType, &row.Source, &row.Destination, &row.Topic, &row.Priority,
			&payloadText, &row.Attempts, &row.NextAttemptAt, &row.LastErrorClass); err != nil {
			return nil, fmt.Errorf("%w: scan outbox row: %w", journal.ErrStore, err)
		}
		row.Payload = []byte(payloadText)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: read due outbox rows: %w", journal.ErrStore, err)
	}
	return out, nil
}

// WithTraceLock takes a non-blocking session advisory lock bound to a single
// acquired pool connection for the duration of fn, so the same trace is never
// dispatched concurrently while other traces proceed independently.
//
// The lock connection stays checked out while fn runs; fn (or the configured
// projector) therefore needs a second connection from the same pool. A pool
// configured with MaxConns < 2 is refused instead of self-deadlocking.
func (s *JournalStore) WithTraceLock(ctx context.Context, trace string, fn func() error) (bool, error) {
	if err := s.requireConnected(); err != nil {
		return false, err
	}
	if s.pool.pool.Config().MaxConns < 2 {
		return false, fmt.Errorf("%w: outbox trace lock requires pool MaxConns >= 2", journal.ErrInvalid)
	}
	if trace == "" {
		return false, fmt.Errorf("%w: trace id is required", journal.ErrInvalid)
	}
	conn, err := s.pool.pool.Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("%w: acquire dispatch connection: %w", journal.ErrStore, err)
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, hashtext($2))`,
		journalOutboxLockNS, outboxLockKey(trace)).Scan(&locked); err != nil {
		return false, fmt.Errorf("%w: acquire trace dispatch lock: %w", journal.ErrStore, err)
	}
	if !locked {
		return false, nil
	}
	defer func() {
		uctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var unlocked bool
		uerr := conn.QueryRow(uctx, `SELECT pg_advisory_unlock($1, hashtext($2))`,
			journalOutboxLockNS, outboxLockKey(trace)).Scan(&unlocked)
		if uerr != nil || !unlocked {
			if raw := conn.Hijack(); raw != nil {
				_ = raw.Close(context.Background())
			}
		}
	}()
	if err := fn(); err != nil {
		return true, err
	}
	return true, nil
}

// MarkDelivered marks one outbox row delivered.
func (s *JournalStore) MarkDelivered(ctx context.Context, outboxID string) error {
	if err := s.requireConnected(); err != nil {
		return err
	}
	if outboxID == "" {
		return fmt.Errorf("%w: outbox id is required", journal.ErrInvalid)
	}
	if _, err := s.pool.pool.Exec(ctx, markDeliveredSQL, outboxID, s.clock().UTC()); err != nil {
		return fmt.Errorf("%w: mark outbox delivered: %w", journal.ErrStore, err)
	}
	return nil
}

// MarkFailed increments attempts, records the bounded error class and sets the
// next retry time.
func (s *JournalStore) MarkFailed(ctx context.Context, outboxID, class string, nextAttemptAt time.Time) error {
	if err := s.requireConnected(); err != nil {
		return err
	}
	if outboxID == "" {
		return fmt.Errorf("%w: outbox id is required", journal.ErrInvalid)
	}
	if _, err := s.pool.pool.Exec(ctx, markFailedSQL, outboxID, class, nextAttemptAt); err != nil {
		return fmt.Errorf("%w: mark outbox failed: %w", journal.ErrStore, err)
	}
	return nil
}

// Drain runs the journal dispatcher over committed outbox rows.
func (s *JournalStore) Drain(ctx context.Context, limit int) (journal.DrainReport, error) {
	if s == nil || s.dispatcher == nil {
		return journal.DrainReport{}, journal.ErrNotConfigured
	}
	return s.dispatcher.Drain(ctx, limit)
}

// Gap reports the pending backlog of one trace.
func (s *JournalStore) Gap(ctx context.Context, trace journal.TraceID) (journal.GapView, error) {
	if err := s.requireConnected(); err != nil {
		return journal.GapView{}, err
	}
	if trace == "" || validateUUID(string(trace)) != nil {
		return journal.GapView{}, fmt.Errorf("%w: trace id is invalid", journal.ErrInvalid)
	}
	var (
		view          journal.GapView
		ageSeconds    float64
		pendingCount  int64
		oldestFactSeq int64
	)
	err := s.pool.pool.QueryRow(ctx, gapSQL, string(trace)).Scan(&pendingCount, &ageSeconds,
		&view.MaxAttempts, &view.LastErrorClass, &oldestFactSeq)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return journal.GapView{}, fmt.Errorf("%w: read outbox gap: %w", journal.ErrStore, err)
	}
	view.PendingCount = int(pendingCount)
	view.OldestPendingAge = time.Duration(ageSeconds * float64(time.Second))
	view.OldestFactSeq = oldestFactSeq
	return view, nil
}
