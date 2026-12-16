// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeQueue struct {
	mu          sync.Mutex
	rows        []OutboxRow
	delivered   map[string]bool
	failed      map[string]string
	nextAttempt map[string]time.Time
	busyTrace   string
}

func (q *fakeQueue) DueHeads(_ context.Context, limit int, now time.Time) ([]OutboxRow, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	seen := map[string]bool{}
	out := make([]OutboxRow, 0)
	for _, row := range q.rows {
		if q.delivered[row.OutboxID] || seen[row.TraceID] || row.NextAttemptAt.After(now) {
			continue
		}
		seen[row.TraceID] = true
		out = append(out, row)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

func (q *fakeQueue) WithTraceLock(_ context.Context, trace string, fn func() error) (bool, error) {
	if trace == q.busyTrace {
		return false, nil
	}
	return true, fn()
}

func (q *fakeQueue) MarkDelivered(_ context.Context, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.delivered[id] = true
	return nil
}

func (q *fakeQueue) MarkFailed(_ context.Context, id, class string, next time.Time) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.failed[id] = class
	q.nextAttempt[id] = next
	return nil
}

type fakeProjector struct {
	mu    sync.Mutex
	rows  []OutboxRow
	calls int
	byID  map[string]error
}

func (p *fakeProjector) Project(_ context.Context, row OutboxRow) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.rows = append(p.rows, row)
	return p.byID[row.OutboxID]
}

func TestDispatcherSuccessFailureAndDuplicate(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	q := &fakeQueue{
		delivered: map[string]bool{}, failed: map[string]string{},
		nextAttempt: map[string]time.Time{},
		rows: []OutboxRow{
			{OutboxID: "a1", TraceID: "ta", Ordinal: 1},
			{OutboxID: "a2", TraceID: "ta", Ordinal: 2},
			{OutboxID: "b1", TraceID: "tb", Ordinal: 1},
			{OutboxID: "c1", TraceID: "tc", Ordinal: 1},
		},
	}
	proj := &fakeProjector{byID: map[string]error{
		"a1": errors.New("audit down"),
		"b1": ErrDuplicateSignal,
	}}
	d := NewDispatcher(q, proj, WithDispatcherClock(func() time.Time { return now }))
	report, err := d.Drain(context.Background(), 10)
	if err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if report.Attempted != 3 || report.Failed != 1 || report.Delivered != 2 || report.Duplicates != 1 {
		t.Fatalf("report = %+v", report)
	}
	if _, ok := q.failed["a1"]; !ok || q.failed["a1"] != "projector_error" {
		t.Fatalf("a1 failure not recorded: %v", q.failed)
	}
	if want := now.Add(time.Second); !q.nextAttempt["a1"].Equal(want) {
		t.Fatalf("a1 next attempt = %s; want %s", q.nextAttempt["a1"], want)
	}
	if !q.delivered["b1"] || !q.delivered["c1"] || q.delivered["a1"] {
		t.Fatalf("delivered = %v", q.delivered)
	}
	if len(proj.rows) != 3 {
		t.Fatalf("projected %d rows; a2 must stay paused behind failed a1", len(proj.rows))
	}
	for _, row := range proj.rows {
		if row.OutboxID == "a2" {
			t.Fatal("later ordinal of a failed trace was projected")
		}
	}
	// Busy trace is skipped without counting.
	q.busyTrace = "tb"
	q.delivered["tb"] = false
	report, err = d.Drain(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if report.Attempted != 1 {
		t.Fatalf("busy trace counted: %+v", report)
	}
}

func TestDispatcherNotConfiguredAndErrorClass(t *testing.T) {
	if _, err := NewDispatcher(&fakeQueue{}, nil).Drain(context.Background(), 1); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil projector err = %v", err)
	}
	cases := map[error]string{
		ErrDuplicateSignal: "duplicate", ErrNotConnected: "not_connected",
		ErrProjectorRejected: "payload_rejected", ErrNoPartition: "no_partition",
		ErrStore: "store", context.DeadlineExceeded: "timeout",
		context.Canceled: "cancelled", errors.New("other"): "projector_error",
	}
	for err, want := range cases {
		if got := ErrorClass(err); got != want {
			t.Errorf("ErrorClass(%v) = %q; want %q", err, got, want)
		}
	}
	if got := DefaultBackoff(100); got != 256*time.Second {
		t.Fatalf("DefaultBackoff cap = %s", got)
	}
}
