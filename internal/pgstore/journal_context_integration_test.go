// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// TestJournalPGOwnerLivenessContextCancellation proves that caller context
// cancellation or a short deadline never revokes a healthy owner: the call
// returns the context error, the owner connection/epoch stay intact, and the
// same fence can immediately write again.
func TestJournalPGOwnerLivenessContextCancellation(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	epochBefore := readerOwnerEpoch(t, p, scope)
	if epochBefore != fence.Epoch {
		t.Fatalf("owner epoch = %d; fence = %d", epochBefore, fence.Epoch)
	}
	js.mu.Lock()
	entryBefore := js.owners[scope]
	js.mu.Unlock()
	if entryBefore == nil {
		t.Fatal("owner entry missing")
	}
	run1 := mustStart(t, js, newStartSpec(scope, fence, at))
	ref1 := journal.StreamRef{Kind: journal.KindRun, ID: run1.ID}
	mustStreaming(t, js, fence, ref1, at)
	beforeFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run1.ID)
	beforeOutbox := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, run1.ID)
	beforeOps := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, run1.ID)

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := js.Record(cancelCtx, fence, ref1, "canceled-record", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1},
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Record err = %v; want context.Canceled", err)
	}
	assertOwnerIntact := func(label string) {
		t.Helper()
		if got := readerOwnerEpoch(t, p, scope); got != epochBefore {
			t.Fatalf("%s advanced journal_owners.epoch: %d -> %d", label, epochBefore, got)
		}
		js.mu.Lock()
		entry := js.owners[scope]
		lost := entry == nil || entry.lost || entry != entryBefore
		js.mu.Unlock()
		if lost {
			t.Fatalf("%s revoked or replaced the live owner entry", label)
		}
	}
	assertOwnerIntact("cancelled Record")
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run1.ID); got != beforeFacts {
		t.Fatalf("cancelled Record wrote facts: %d -> %d", beforeFacts, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, run1.ID); got != beforeOutbox {
		t.Fatalf("cancelled Record wrote outbox: %d -> %d", beforeOutbox, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, run1.ID); got != beforeOps {
		t.Fatalf("cancelled Record wrote ops: %d -> %d", beforeOps, got)
	}
	// Same fence still writes normally after the cancelled call.
	if _, err := js.Record(ctx, fence, ref1, "after-cancel-record", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1},
	}); err != nil {
		t.Fatalf("Record with same fence after cancelled call: %v", err)
	}
	assertOwnerIntact("Record after cancel")

	// Short/past deadline behaves the same as cancellation.
	deadlineCtx, cancelDeadline := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancelDeadline()
	if _, err := js.Record(deadlineCtx, fence, ref1, "deadline-record", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 2},
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline Record err = %v; want context.DeadlineExceeded", err)
	}
	assertOwnerIntact("deadline Record")
	if _, err := js.Record(ctx, fence, ref1, "after-deadline-record", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 2},
	}); err != nil {
		t.Fatalf("Record with same fence after deadline call: %v", err)
	}

	// Finish with a cancelled context leaves the stream active; same fence
	// then finishes normally.
	run2 := mustStart(t, js, newStartSpec(scope, fence, at))
	ref2 := journal.StreamRef{Kind: journal.KindRun, ID: run2.ID}
	mustStreaming(t, js, fence, ref2, at)
	if _, err := js.Finish(cancelCtx, fence, ref2, journal.Outcome{
		Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "canceled-finish",
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Finish err = %v; want context.Canceled", err)
	}
	assertOwnerIntact("cancelled Finish")
	if view, _ := js.Get(ctx, ref2); view.State != journal.StateStreaming || view.TerminalSeq != 0 {
		t.Fatalf("cancelled Finish mutated stream: %+v", view)
	}
	if _, err := js.Finish(ctx, fence, ref2, journal.Outcome{
		Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "after-cancel-finish",
	}); err != nil {
		t.Fatalf("Finish with same fence after cancelled call: %v", err)
	}
	assertOwnerIntact("Finish after cancel")

	// Cancelled / deadline AcquireOwner must not revoke the existing owner or
	// advance its epoch.
	if _, err := js.AcquireOwner(cancelCtx, scope); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled AcquireOwner err = %v; want context.Canceled", err)
	}
	assertOwnerIntact("cancelled AcquireOwner")
	if _, err := js.AcquireOwner(deadlineCtx, scope); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline AcquireOwner err = %v; want context.DeadlineExceeded", err)
	}
	assertOwnerIntact("deadline AcquireOwner")
	// The original fence still writes after the cancelled AcquireOwner.
	if _, err := js.Record(ctx, fence, ref1, "after-cancel-acquire", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 3},
	}); err != nil {
		t.Fatalf("Record with same fence after cancelled AcquireOwner: %v", err)
	}
	assertOwnerIntact("final Record")
	if got := readerOwnerEpoch(t, p, scope); got != epochBefore {
		t.Fatalf("final owner epoch = %d; want %d", got, epochBefore)
	}
}

func readerOwnerEpoch(t *testing.T, p *Pool, scope string) int64 {
	t.Helper()
	var epoch int64
	if err := p.pool.QueryRow(context.Background(),
		`SELECT epoch FROM agent.journal_owners WHERE scope = $1`, scope).Scan(&epoch); err != nil {
		t.Fatalf("read owner epoch: %v", err)
	}
	return epoch
}
