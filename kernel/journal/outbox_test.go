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
	lockCalls   []string
	busyTrace   string
}

func (q *fakeQueue) DueHeads(_ context.Context, limit int, now time.Time) ([]OutboxRow, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	seen := map[string]bool{}
	out := make([]OutboxRow, 0)
	for _, row := range q.rows {
		if q.delivered[row.OutboxID] || seen[row.TraceID] {
			continue
		}
		// Only the smallest pending ordinal of a trace is its head; if that
		// head is in backoff, later ordinals of the trace stay blocked.
		seen[row.TraceID] = true
		if row.NextAttemptAt.After(now) {
			continue
		}
		out = append(out, row)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

func (q *fakeQueue) WithTraceLock(_ context.Context, trace string, fn func() error) (bool, error) {
	q.mu.Lock()
	q.lockCalls = append(q.lockCalls, trace)
	busy := q.busyTrace
	q.mu.Unlock()
	if trace == busy {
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
	for i := range q.rows {
		if q.rows[i].OutboxID == id {
			q.rows[i].Attempts++
			q.rows[i].NextAttemptAt = next
			q.rows[i].LastErrorClass = class
		}
	}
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
	for _, row := range q.rows {
		if row.OutboxID == "a1" && !row.NextAttemptAt.Equal(now.Add(time.Second)) {
			t.Fatalf("a1 row next_attempt = %s; want synchronized backoff", row.NextAttemptAt)
		}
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
	// Busy trace is skipped without counting or projecting; because the failed
	// trace head a1 is in backoff, ta's later ordinal a2 is not a head yet.
	q.busyTrace = "tb"
	q.lockCalls = nil
	q.delivered["b1"] = false
	callsBefore := len(proj.rows)
	report, err = d.Drain(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if report.Attempted != 0 || report.Delivered != 0 || report.Failed != 0 || report.Duplicates != 0 {
		t.Fatalf("busy trace counted: %+v", report)
	}
	if len(proj.rows) != callsBefore {
		t.Fatalf("busy trace invoked projector: calls %d -> %d", callsBefore, len(proj.rows))
	}
	if q.delivered["b1"] {
		t.Fatal("busy trace row was marked delivered")
	}
	if len(q.lockCalls) != 1 || q.lockCalls[0] != "tb" {
		t.Fatalf("trace locks tried = %v; want only [tb]", q.lockCalls)
	}
}

func TestDispatcherBackoffBlocksTraceHead(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{current: now}
	q := &fakeQueue{
		delivered: map[string]bool{}, failed: map[string]string{},
		nextAttempt: map[string]time.Time{},
		rows: []OutboxRow{
			{OutboxID: "a1", TraceID: "ta", Ordinal: 1},
			{OutboxID: "a2", TraceID: "ta", Ordinal: 2},
		},
	}
	proj := &fakeProjector{byID: map[string]error{"a1": errors.New("audit down")}}
	d := NewDispatcher(q, proj, WithDispatcherClock(clock.Now))
	report, err := d.Drain(context.Background(), 10)
	if err != nil || report.Attempted != 1 || report.Failed != 1 {
		t.Fatalf("failing Drain = %+v, %v", report, err)
	}
	if len(proj.rows) != 1 || proj.rows[0].OutboxID != "a1" {
		t.Fatalf("projected rows = %+v; want only a1", proj.rows)
	}
	// During backoff the failed head is not due and blocks a2 behind it.
	clock.Advance(999 * time.Millisecond)
	report, err = d.Drain(context.Background(), 10)
	if err != nil || report.Attempted != 0 {
		t.Fatalf("Drain during backoff = %+v, %v; want 0 attempts", report, err)
	}
	if len(proj.rows) != 1 {
		t.Fatalf("backoff did not block later ordinal: %+v", proj.rows)
	}
	// Once the backoff expires the same head is retried; only after its
	// delivery does a2 become eligible.
	clock.Advance(time.Millisecond)
	delete(proj.byID, "a1")
	report, err = d.Drain(context.Background(), 10)
	if err != nil || report.Attempted != 1 || report.Delivered != 1 {
		t.Fatalf("Drain after backoff = %+v, %v", report, err)
	}
	if len(proj.rows) != 2 || proj.rows[1].OutboxID != "a1" {
		t.Fatalf("head retry rows = %+v; want a1 only", proj.rows)
	}
	report, err = d.Drain(context.Background(), 10)
	if err != nil || report.Attempted != 1 || report.Delivered != 1 {
		t.Fatalf("Drain for a2 = %+v, %v", report, err)
	}
	if len(proj.rows) != 3 || proj.rows[2].OutboxID != "a2" {
		t.Fatalf("second ordinal rows = %+v; want a2 after a1", proj.rows)
	}
}

type fakeClock struct {
	mu      sync.Mutex
	current time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.current = c.current.Add(d)
	c.mu.Unlock()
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
