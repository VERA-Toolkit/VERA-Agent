// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"context"
	"errors"
	"sync"
	"time"
)

// OutboxRow is one committed audit intent with its complete Signal input
// frozen at commit time: signal id, timestamp, parent, envelope and canonical
// payload bytes never change across redelivery.
type OutboxRow struct {
	OutboxID       string
	TraceID        string
	Ordinal        int64
	Projection     string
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
	Payload        []byte
	Attempts       int
	NextAttemptAt  time.Time
	LastErrorClass string
}

// DrainReport summarizes one explicit Drain call.
type DrainReport struct {
	Attempted  int
	Delivered  int
	Duplicates int
	Failed     int
}

// GapView is the operational visibility of a trace's outbox backlog.
type GapView struct {
	PendingCount     int
	OldestPendingAge time.Duration
	MaxAttempts      int
	LastErrorClass   string
	OldestFactSeq    int64
}

// OutboxQueue is the storage seam consumed by the dispatcher. The PostgreSQL
// adapter implements it without taking journal stream/fact/trace row locks.
type OutboxQueue interface {
	// DueHeads returns at most limit due pending rows, at most one head (the
	// smallest pending ordinal) per trace, in deterministic order.
	DueHeads(ctx context.Context, limit int, now time.Time) ([]OutboxRow, error)
	// WithTraceLock runs fn only when the per-trace dispatch lock is acquired;
	// locked is false when another dispatcher owns that trace.
	WithTraceLock(ctx context.Context, trace string, fn func() error) (locked bool, err error)
	MarkDelivered(ctx context.Context, outboxID string) error
	MarkFailed(ctx context.Context, outboxID, class string, nextAttemptAt time.Time) error
}

// Dispatcher drives at-least-once projection of committed outbox rows. A
// failed head pauses its trace (later ordinals stay pending) while other
// traces continue. DuplicateSignal is treated as delivered.
type Dispatcher struct {
	queue     OutboxQueue
	projector Projector
	now       func() time.Time
	backoff   func(attempt int) time.Duration
	mu        sync.Mutex
}

// DispatcherOption configures a Dispatcher.
type DispatcherOption func(*Dispatcher)

// WithDispatcherClock overrides the dispatcher clock (tests).
func WithDispatcherClock(now func() time.Time) DispatcherOption {
	return func(d *Dispatcher) {
		if now != nil {
			d.now = now
		}
	}
}

// WithBackoff overrides the failure retry delay function (tests).
func WithBackoff(backoff func(attempt int) time.Duration) DispatcherOption {
	return func(d *Dispatcher) {
		if backoff != nil {
			d.backoff = backoff
		}
	}
}

// DefaultBackoff is bounded exponential backoff: 1s, 2s, ... capped at 256s.
func DefaultBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 8 {
		shift = 8
	}
	return time.Second << shift
}

// NewDispatcher builds the journal outbox dispatcher. A nil projector makes
// Drain fail closed with ErrNotConfigured.
func NewDispatcher(queue OutboxQueue, projector Projector, opts ...DispatcherOption) *Dispatcher {
	d := &Dispatcher{
		queue: queue, projector: projector,
		now:     func() time.Time { return time.Now().UTC() },
		backoff: DefaultBackoff,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// Drain attempts at most limit due trace-head rows. Projection failures are
// recorded on the outbox row (attempts++, bounded error class, backoff) and do
// not fail Drain; store failures are returned.
func (d *Dispatcher) Drain(ctx context.Context, limit int) (DrainReport, error) {
	var report DrainReport
	if d == nil || d.queue == nil {
		return report, ErrNotConnected
	}
	if d.projector == nil {
		return report, ErrNotConfigured
	}
	if limit <= 0 {
		limit = 100
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	rows, err := d.queue.DueHeads(ctx, limit, d.now().UTC())
	if err != nil {
		return report, err
	}
	for _, row := range rows {
		if err := d.dispatchRow(ctx, row, &report); err != nil {
			return report, err
		}
	}
	return report, nil
}

func (d *Dispatcher) dispatchRow(ctx context.Context, row OutboxRow, report *DrainReport) error {
	var projectionErr error
	_, err := d.queue.WithTraceLock(ctx, row.TraceID, func() error {
		report.Attempted++
		projectionErr = d.projector.Project(ctx, row)
		switch {
		case projectionErr == nil:
			if err := d.queue.MarkDelivered(ctx, row.OutboxID); err != nil {
				return err
			}
			report.Delivered++
		case errors.Is(projectionErr, ErrDuplicateSignal):
			if err := d.queue.MarkDelivered(ctx, row.OutboxID); err != nil {
				return err
			}
			report.Delivered++
			report.Duplicates++
		default:
			class := ErrorClass(projectionErr)
			next := d.now().UTC().Add(d.backoff(row.Attempts + 1))
			if err := d.queue.MarkFailed(ctx, row.OutboxID, class, next); err != nil {
				return err
			}
			report.Failed++
		}
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

// ErrorClass maps a projector error to a small bounded outbox error class.
func ErrorClass(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrDuplicateSignal):
		return "duplicate"
	case errors.Is(err, ErrNotConnected):
		return "not_connected"
	case errors.Is(err, ErrProjectorRejected):
		return "payload_rejected"
	case errors.Is(err, ErrNoPartition):
		return "no_partition"
	case errors.Is(err, ErrStore):
		return "store"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return "projector_error"
	}
}
