// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

func TestJournalPGTerminalOnce(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	at := clock.Now()
	stream := mustStart(t, js, newStartSpec(scope, fence, at))
	run := journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	mustStreaming(t, js, fence, run, at)
	type result struct {
		res journal.FinishResult
		err error
	}
	ch := make(chan result, 2)
	var wg sync.WaitGroup
	for _, out := range []journal.Outcome{
		{Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "finish-completed"},
		{Terminal: journal.TerminalFailed, Reason: "boom", OpKey: "finish-failed"},
	} {
		out := out
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := js.Finish(ctx, fence, run, out)
			ch <- result{res, err}
		}()
	}
	wg.Wait()
	close(ch)
	successes, conflicts := 0, 0
	var winner journal.State
	for r := range ch {
		if r.err == nil {
			successes++
			winner = r.res.State
		} else if errors.Is(r.err, journal.ErrAlreadyTerminal) {
			conflicts++
		} else {
			t.Fatalf("unexpected Finish error: %v", r.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("Finish race successes=%d conflicts=%d; want 1/1", successes, conflicts)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts
		WHERE stream_id = $1::uuid AND kind IN ('run.completed','run.stopped','run.failed','run.unknown')`, stream.ID); got != 1 {
		t.Fatalf("terminal facts = %d; want 1", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox o
		JOIN agent.journal_facts f ON f.stream_id = o.stream_id AND f.seq = o.fact_seq
		WHERE o.stream_id = $1::uuid AND f.kind IN ('run.completed','run.stopped','run.failed','run.unknown')`, stream.ID); got != 1 {
		t.Fatalf("terminal outbox rows = %d; want 1", got)
	}
	view, err := js.Get(ctx, run)
	if err != nil || view.State != winner || view.TerminalSeq == 0 {
		t.Fatalf("terminal view = %+v, %v; winner=%s", view, err, winner)
	}
	beforeFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID)
	beforeOutbox := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID)
	if _, err := js.Record(ctx, fence, run, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrAlreadyTerminal) {
		t.Fatalf("Record after terminal = %v; want ErrAlreadyTerminal", err)
	}
	if _, err := js.Finish(ctx, fence, run, journal.Outcome{Terminal: journal.TerminalFailed, Reason: "late", OpKey: "finish-late"}); !errors.Is(err, journal.ErrAlreadyTerminal) {
		t.Fatalf("second Finish = %v; want ErrAlreadyTerminal", err)
	}
	receipt, err := js.RequestStop(ctx, fence, run, "stop-after-terminal")
	if err != nil || receipt.Outcome != journal.StopAlreadyFinished {
		t.Fatalf("Stop after terminal = %+v, %v; want already-finished", receipt, err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID); got != beforeFacts {
		t.Fatalf("post-terminal Record/Finish/Stop changed facts: %d -> %d", beforeFacts, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID); got != beforeOutbox {
		t.Fatalf("post-terminal Record/Finish/Stop changed outbox: %d -> %d", beforeOutbox, got)
	}
	if after, _ := js.Get(ctx, run); after.State != winner || after.TerminalSeq != view.TerminalSeq {
		t.Fatalf("terminal state rewritten: %+v -> %+v", view, after)
	}
}

func TestJournalPGStopCancel(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	// Stop requested twice is idempotent and emits exactly one stopping fact.
	run1 := mustStart(t, js, newStartSpec(scope, fence, at))
	ref1 := journal.StreamRef{Kind: journal.KindRun, ID: run1.ID}
	mustStreaming(t, js, fence, ref1, at)
	receipt1, err := js.RequestStop(ctx, fence, ref1, "stop-1")
	if err != nil || receipt1.Outcome != journal.StopRequested {
		t.Fatalf("first Stop = %+v, %v", receipt1, err)
	}
	view, _ := js.Get(ctx, ref1)
	if view.State != journal.StateStopping {
		t.Fatalf("state after Stop = %s; want stopping", view.State)
	}
	stoppingFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid AND kind='run.stopping'`, run1.ID)
	outboxAfterStop := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, run1.ID)
	opsAfterStop := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, run1.ID)
	if stoppingFacts != 1 {
		t.Fatalf("run.stopping facts = %d; want 1", stoppingFacts)
	}
	receipt1b, err := js.RequestStop(ctx, fence, ref1, "stop-1")
	if err != nil || receipt1b != receipt1 {
		t.Fatalf("Stop replay = %+v, %v; want %+v", receipt1b, err, receipt1)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid AND kind='run.stopping'`, run1.ID); got != stoppingFacts {
		t.Fatalf("Stop replay appended another stopping fact")
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, run1.ID); got != outboxAfterStop {
		t.Fatalf("Stop replay appended outbox rows")
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, run1.ID); got != opsAfterStop {
		t.Fatalf("Stop replay appended ops")
	}
	// Completed wins after a committed Stop request.
	fin, err := js.Finish(ctx, fence, ref1, journal.Outcome{Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "finish-completed"})
	if err != nil || fin.State != journal.StateCompleted {
		t.Fatalf("Finish(completed) after Stop = %+v, %v", fin, err)
	}
	factsAfter := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run1.ID)
	outboxAfter := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, run1.ID)
	receipt2, err := js.RequestStop(ctx, fence, ref1, "stop-after-complete")
	if err != nil || receipt2.Outcome != journal.StopAlreadyFinished {
		t.Fatalf("Stop after completed = %+v, %v", receipt2, err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run1.ID); got != factsAfter {
		t.Fatal("Stop after terminal appended facts")
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, run1.ID); got != outboxAfter {
		t.Fatal("Stop after terminal appended outbox rows")
	}

	// stopped is only reachable from stopping.
	run2 := mustStart(t, js, newStartSpec(scope, fence, at))
	ref2 := journal.StreamRef{Kind: journal.KindRun, ID: run2.ID}
	mustStreaming(t, js, fence, ref2, at)
	if _, err := js.Finish(ctx, fence, ref2, journal.Outcome{Terminal: journal.TerminalStopped, Reason: "stopped", OpKey: "direct-stop"}); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("Finish(stopped) without Stop = %v; want ErrInvalid", err)
	}
	view2, _ := js.Get(ctx, ref2)
	if view2.State != journal.StateStreaming || view2.TerminalSeq != 0 {
		t.Fatalf("rejected stopped Finish mutated stream: %+v", view2)
	}
	if _, err := js.RequestStop(ctx, fence, ref2, "stop-2"); err != nil {
		t.Fatalf("RequestStop run2: %v", err)
	}
	fin2, err := js.Finish(ctx, fence, ref2, journal.Outcome{Terminal: journal.TerminalStopped, Reason: "stopped", OpKey: "finish-stopped"})
	if err != nil || fin2.State != journal.StateStopped {
		t.Fatalf("Finish(stopped) = %+v, %v", fin2, err)
	}
	receipt3, err := js.RequestStop(ctx, fence, ref2, "stop-after-stopped")
	if err != nil || receipt3.Outcome != journal.StopStopped {
		t.Fatalf("Stop after stopped = %+v, %v", receipt3, err)
	}
}

func TestJournalPGUnknownRecovery(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fenceA := mustAcquire(t, js, scope)

	run1 := mustStart(t, js, newStartSpec(scope, fenceA, at))
	ref1 := journal.StreamRef{Kind: journal.KindRun, ID: run1.ID}
	mustStreaming(t, js, fenceA, ref1, at)
	run2 := mustStart(t, js, newStartSpec(scope, fenceA, at))
	ref2 := journal.StreamRef{Kind: journal.KindRun, ID: run2.ID}
	mustStreaming(t, js, fenceA, ref2, at)
	if _, err := js.Finish(ctx, fenceA, ref2, journal.Outcome{Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "fin"}); err != nil {
		t.Fatalf("Finish run2: %v", err)
	}
	caseStream, err := js.OpenCase(ctx, journal.CaseSpec{Fence: fenceA, Scope: scope, ExternalKey: "case-" + ej1UUID(t)})
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	// Releasing the owner closes the dedicated connection and advisory lock.
	if err := js.Close(); err != nil {
		t.Fatalf("Close owner A: %v", err)
	}
	beforeFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run1.ID)
	if _, err := js.Record(ctx, fenceA, ref1, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("old owner Record = %v; want ErrFenced", err)
	}
	if _, err := js.Finish(ctx, fenceA, ref1, journal.Outcome{Terminal: journal.TerminalFailed, Reason: "x", OpKey: "old-fin"}); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("old owner Finish = %v; want ErrFenced", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run1.ID); got != beforeFacts {
		t.Fatalf("old owner wrote facts")
	}

	jsB := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond))
	t.Cleanup(func() { _ = jsB.Close() })
	fenceB, err := jsB.AcquireOwner(ctx, scope)
	if err != nil {
		t.Fatalf("AcquireOwner B: %v", err)
	}
	if fenceB.Epoch <= fenceA.Epoch {
		t.Fatalf("new owner epoch = %d; want > %d", fenceB.Epoch, fenceA.Epoch)
	}
	if _, err := jsB.Record(ctx, fenceB, ref1, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("new owner on old-epoch stream = %v; want ErrFenced", err)
	}
	if _, err := jsB.RecoverOpen(ctx, fenceA, at); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("RecoverOpen with stale fence = %v; want ErrFenced", err)
	}
	recovered, err := jsB.RecoverOpen(ctx, fenceB, at)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverOpen(B) = %d, %v; want 1, nil", recovered, err)
	}
	view1, _ := jsB.Get(ctx, ref1)
	if view1.State != journal.StateUnknown || view1.TerminalSeq == 0 {
		t.Fatalf("recovered run1 = %+v; want unknown terminal", view1)
	}
	facts1, err := jsB.Facts(ctx, ref1, 0)
	if err != nil || len(facts1) == 0 {
		t.Fatalf("read recovered facts: %v", err)
	}
	last := facts1[len(facts1)-1]
	var terminalPayload map[string]any
	if err := json.Unmarshal(last.Payload, &terminalPayload); err != nil {
		t.Fatalf("decode unknown fact payload: %v", err)
	}
	if last.Kind != journal.FactRunUnknown || terminalPayload["reason"] != "interrupted" {
		t.Fatalf("recovered terminal fact = %+v payload=%s", last, last.Payload)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox o
		JOIN agent.journal_facts f ON f.stream_id = o.stream_id AND f.seq = o.fact_seq
		WHERE o.stream_id = $1::uuid AND f.kind = 'run.unknown'`, run1.ID); got != 1 {
		t.Fatalf("run.unknown outbox rows = %d; want 1", got)
	}
	view2, _ := jsB.Get(ctx, ref2)
	if view2.State != journal.StateCompleted {
		t.Fatalf("terminal run2 was rewritten: %+v", view2)
	}
	caseAfter, _ := jsB.Get(ctx, journal.StreamRef{Kind: journal.KindCase, ID: caseStream.Stream.ID})
	if caseAfter.State != "" || caseAfter.TerminalSeq != 0 || caseAfter.LastSeq != 0 {
		t.Fatalf("case stream was touched by RecoverOpen: %+v", caseAfter)
	}
	if again, err := jsB.RecoverOpen(ctx, fenceB, at); err != nil || again != 0 {
		t.Fatalf("second RecoverOpen = %d, %v; want 0, nil", again, err)
	}
	// A stream opened by the current epoch is never auto-rewritten.
	run3 := mustStart(t, jsB, newStartSpec(scope, fenceB, at))
	ref3 := journal.StreamRef{Kind: journal.KindRun, ID: run3.ID}
	if n, err := jsB.RecoverOpen(ctx, fenceB, at.Add(time.Second)); err != nil || n != 0 {
		t.Fatalf("RecoverOpen current epoch = %d, %v; want 0", n, err)
	}
	if v3, _ := jsB.Get(ctx, ref3); v3.State != journal.StateTurnStarted || v3.TerminalSeq != 0 {
		t.Fatalf("current-epoch active stream was rewritten: %+v", v3)
	}
	if _, err := jsB.RecoverOpen(ctx, journal.OwnerFence{}, at); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("RecoverOpen without fencing = %v; want ErrFenced", err)
	}
	// A second owner cannot acquire the scope while B holds the session lock.
	jsC := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond))
	t.Cleanup(func() { _ = jsC.Close() })
	if _, err := jsC.AcquireOwner(ctx, scope); !errors.Is(err, journal.ErrOwnerBusy) {
		t.Fatalf("AcquireOwner while held = %v; want ErrOwnerBusy", err)
	}
	var epoch int64
	if err := p.pool.QueryRow(ctx, `SELECT epoch FROM agent.journal_owners WHERE scope=$1`, scope).Scan(&epoch); err != nil {
		t.Fatal(err)
	}
	if epoch != fenceB.Epoch {
		t.Fatalf("owner epoch after busy acquire = %d; want %d", epoch, fenceB.Epoch)
	}
}

func TestJournalPGFencing(t *testing.T) {
	p, jsA, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fenceA := mustAcquire(t, jsA, scope)
	runA := mustStart(t, jsA, newStartSpec(scope, fenceA, at))
	refA := journal.StreamRef{Kind: journal.KindRun, ID: runA.ID}
	caseA, err := jsA.OpenCase(ctx, journal.CaseSpec{Fence: fenceA, Scope: scope, ExternalKey: "case-" + ej1UUID(t)})
	if err != nil {
		t.Fatal(err)
	}
	caseRefA := journal.StreamRef{Kind: journal.KindCase, ID: caseA.Stream.ID}
	mustRecord(t, jsA, fenceA, caseRefA, "tier-a", journal.FactDraft{Kind: journal.FactPolicyTierDeclared, At: at,
		Payload: map[string]any{"scope": scope, "tiers": "file=read-only network=none process=shared-host"}})
	snapshot := func(streamID string) [4]int {
		return [4]int{
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, streamID),
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, streamID),
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, streamID),
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE stream_id=$1::uuid AND owner_epoch=$2`, streamID, fenceA.Epoch),
		}
	}
	beforeRun := snapshot(refA.ID)
	beforeCase := snapshot(caseRefA.ID)
	if err := jsA.Close(); err != nil {
		t.Fatal(err)
	}
	tierFact := journal.FactDraft{Kind: journal.FactPolicyTierDeclared, At: at,
		Payload: map[string]any{"scope": scope, "tiers": "file=read-only network=none process=shared-host"}}
	failOld := []error{}
	if _, err := jsA.Start(ctx, newStartSpec(scope, fenceA, at)); err == nil {
		failOld = append(failOld, errors.New("old Start succeeded"))
	} else if !errors.Is(err, journal.ErrFenced) {
		failOld = append(failOld, err)
	}
	if _, err := jsA.OpenCase(ctx, journal.CaseSpec{Fence: fenceA, Scope: scope, ExternalKey: "old-" + ej1UUID(t)}); !errors.Is(err, journal.ErrFenced) {
		failOld = append(failOld, err)
	}
	if _, err := jsA.Record(ctx, fenceA, refA, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrFenced) {
		failOld = append(failOld, err)
	}
	if _, err := jsA.Finish(ctx, fenceA, refA, journal.Outcome{Terminal: journal.TerminalFailed, Reason: "x", OpKey: "old-fin"}); !errors.Is(err, journal.ErrFenced) {
		failOld = append(failOld, err)
	}
	if _, err := jsA.RequestStop(ctx, fenceA, refA, "old-stop"); !errors.Is(err, journal.ErrFenced) {
		failOld = append(failOld, err)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jsA.AppendCaseTx(ctx, tx, fenceA, caseRefA, "old-tx", tierFact); !errors.Is(err, journal.ErrFenced) {
		failOld = append(failOld, err)
	}
	_ = tx.Rollback(ctx)
	if len(failOld) != 0 {
		t.Fatalf("old-owner write errors not all ErrFenced: %v", failOld)
	}
	if got := snapshot(refA.ID); got != beforeRun {
		t.Fatalf("old owner changed run rows: %v -> %v", beforeRun, got)
	}
	if got := snapshot(caseRefA.ID); got != beforeCase {
		t.Fatalf("old owner changed case rows: %v -> %v", beforeCase, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE scope=$1`, scope); got != 2 {
		t.Fatalf("old owner created streams: %d; want 2", got)
	}

	jsB := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond))
	t.Cleanup(func() { _ = jsB.Close() })
	fenceB, err := jsB.AcquireOwner(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	assertFenced := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, journal.ErrFenced) {
			t.Fatalf("%s = %v; want ErrFenced", name, err)
		}
	}
	_, err = jsB.Record(ctx, fenceB, refA, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}})
	assertFenced("new owner Record on old-epoch run", err)
	_, err = jsB.Finish(ctx, fenceB, refA, journal.Outcome{Terminal: journal.TerminalFailed, Reason: "x", OpKey: "b-fin"})
	assertFenced("new owner Finish on old-epoch run", err)
	_, err = jsB.RequestStop(ctx, fenceB, refA, "b-stop")
	assertFenced("new owner Stop on old-epoch run", err)
	tx, err = p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = jsB.AppendCaseTx(ctx, tx, fenceB, caseRefA, "b-tx", tierFact)
	_ = tx.Rollback(ctx)
	assertFenced("new owner AppendCaseTx on old-epoch case", err)
	if got := snapshot(refA.ID); got != beforeRun {
		t.Fatalf("new owner changed old run rows: %v -> %v", beforeRun, got)
	}
	if got := snapshot(caseRefA.ID); got != beforeCase {
		t.Fatalf("new owner changed old case rows: %v -> %v", beforeCase, got)
	}
	// The new owner opens its own streams stamped with its epoch.
	runB := mustStart(t, jsB, newStartSpec(scope, fenceB, at))
	if runB.OwnerEpoch != fenceB.Epoch {
		t.Fatalf("new stream owner_epoch=%d; want %d", runB.OwnerEpoch, fenceB.Epoch)
	}
	viewB, _ := jsB.Get(ctx, journal.StreamRef{Kind: journal.KindRun, ID: runB.ID})
	if viewB.OwnerEpoch != fenceB.Epoch {
		t.Fatalf("new owner view = %+v", viewB)
	}
	mustStreaming(t, jsB, fenceB, journal.StreamRef{Kind: journal.KindRun, ID: runB.ID}, at)

	// Dedicated-connection / advisory-lock loss fails closed until a fresh
	// AcquireOwner advances the epoch.
	scope2 := ej1Scope(t)
	jsD := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond))
	t.Cleanup(func() { _ = jsD.Close() })
	fenceD := mustAcquire(t, jsD, scope2)
	runD := mustStart(t, jsD, newStartSpec(scope2, fenceD, at))
	refD := journal.StreamRef{Kind: journal.KindRun, ID: runD.ID}
	jsD.mu.Lock()
	entry := jsD.owners[scope2]
	jsD.mu.Unlock()
	if entry == nil || entry.conn == nil {
		t.Fatal("dedicated owner connection not found")
	}
	pid := entry.conn.PgConn().PID()
	if _, err := p.pool.Exec(ctx, `SELECT pg_terminate_backend($1)`, int32(pid)); err != nil {
		t.Fatalf("terminate owner backend: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var lostErr error
	for time.Now().Before(deadline) {
		_, lostErr = jsD.Record(ctx, fenceD, refD, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}})
		if lostErr != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !errors.Is(lostErr, journal.ErrFenced) {
		t.Fatalf("write after lock loss = %v; want ErrFenced", lostErr)
	}
	beforeD := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, runD.ID)
	time.Sleep(60 * time.Millisecond)
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, runD.ID); got != beforeD {
		t.Fatal("lost owner kept writing")
	}
	fenceD2, err := jsD.AcquireOwner(ctx, scope2)
	if err != nil || fenceD2.Epoch <= fenceD.Epoch {
		t.Fatalf("re-AcquireOwner = %+v, %v; want newer epoch", fenceD2, err)
	}
	if _, err := jsD.Record(ctx, fenceD2, refD, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("new epoch on old-epoch stream = %v; want ErrFenced", err)
	}
	runD2 := mustStart(t, jsD, newStartSpec(scope2, fenceD2, at))
	if runD2.OwnerEpoch != fenceD2.Epoch {
		t.Fatalf("stream after re-acquire owner_epoch=%d; want %d", runD2.OwnerEpoch, fenceD2.Epoch)
	}

	// DB-level fencing branch: the local owner still believes it is live, but
	// journal_owners.epoch was advanced externally. lockOwnerFence (FOR SHARE)
	// must refuse every write with ErrFenced and zero rows.
	scope3 := ej1Scope(t)
	jsE := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond))
	t.Cleanup(func() { _ = jsE.Close() })
	fenceE := mustAcquire(t, jsE, scope3)
	runE := mustStart(t, jsE, newStartSpec(scope3, fenceE, at))
	refE := journal.StreamRef{Kind: journal.KindRun, ID: runE.ID}
	beforeE := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, runE.ID)
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_owners SET epoch = epoch + 1 WHERE scope = $1`, scope3); err != nil {
		t.Fatalf("simulate DB-level epoch advance: %v", err)
	}
	if _, err := jsE.Record(ctx, fenceE, refE, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("Record with DB-stale fence = %v; want ErrFenced", err)
	}
	if _, err := jsE.Start(ctx, newStartSpec(scope3, fenceE, at)); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("Start with DB-stale fence = %v; want ErrFenced", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, runE.ID); got != beforeE {
		t.Fatalf("DB-stale fence wrote facts: %d -> %d", beforeE, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE scope=$1`, scope3); got != 1 {
		t.Fatalf("DB-stale fence Start created streams: %d; want 1", got)
	}

	// Stream owner_epoch mismatch branch: owners.epoch equals the fence, but
	// the existing stream was stamped with a different epoch.
	scope4 := ej1Scope(t)
	jsF := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond))
	t.Cleanup(func() { _ = jsF.Close() })
	fenceF := mustAcquire(t, jsF, scope4)
	runF := mustStart(t, jsF, newStartSpec(scope4, fenceF, at))
	refF := journal.StreamRef{Kind: journal.KindRun, ID: runF.ID}
	beforeF := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, runF.ID)
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_streams SET owner_epoch = owner_epoch + 1 WHERE stream_id = $1::uuid`, runF.ID); err != nil {
		t.Fatalf("simulate stream epoch mismatch: %v", err)
	}
	if _, err := jsF.Record(ctx, fenceF, refF, "", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("Record with stream owner_epoch mismatch = %v; want ErrFenced", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, runF.ID); got != beforeF {
		t.Fatalf("stream owner_epoch mismatch wrote facts: %d -> %d", beforeF, got)
	}
}

type flakyProjector struct {
	mu    sync.Mutex
	inner journal.Projector
	fail  bool
}

func (f *flakyProjector) setFail(fail bool) {
	f.mu.Lock()
	f.fail = fail
	f.mu.Unlock()
}

func (f *flakyProjector) Project(ctx context.Context, row journal.OutboxRow) error {
	f.mu.Lock()
	fail := f.fail
	f.mu.Unlock()
	if fail {
		return errors.New("injected projector failure")
	}
	return f.inner.Project(ctx, row)
}

func TestJournalPGAuditGapAndRetry(t *testing.T) {
	p, _, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	flaky := &flakyProjector{inner: realAuditProjector(p)}
	js := NewJournal(p, WithJournalClock(clock.Now), WithProjector(flaky),
		WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js.Close() })
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	stream := mustStart(t, js, newStartSpec(scope, fence, at))
	ref := journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	mustStreaming(t, js, fence, ref, at)
	mustRecord(t, js, fence, ref, "deltas",
		journal.FactDraft{Kind: journal.FactMessageDelta, At: at, Payload: map[string]any{"text": "a"}},
		journal.FactDraft{Kind: journal.FactMessageDelta, At: at, Payload: map[string]any{"text": "b"}},
	)
	if _, err := js.Finish(ctx, fence, ref, journal.Outcome{Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "fin"}); err != nil {
		t.Fatal(err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID); got != 3 {
		t.Fatalf("outbox rows = %d; want 3 (input, started, completed)", got)
	}
	flaky.setFail(true)
	report, err := js.Drain(ctx, 10)
	if err != nil {
		t.Fatalf("Drain while failing: %v", err)
	}
	if report.Attempted != 1 || report.Failed != 1 || report.Delivered != 0 {
		t.Fatalf("failing Drain report = %+v", report)
	}
	gap, err := js.Gap(ctx, journal.TraceID(stream.TraceID))
	if err != nil {
		t.Fatal(err)
	}
	if gap.PendingCount != 3 || gap.MaxAttempts != 1 || gap.OldestFactSeq != 1 || gap.LastErrorClass != "projector_error" {
		t.Fatalf("gap while failing = %+v", gap)
	}
	if view, _ := js.Get(ctx, ref); view.State != journal.StateCompleted {
		t.Fatalf("projection failure changed terminal state: %+v", view)
	}
	if rows := signalRows(t, p, stream.TraceID); len(rows) != 0 {
		t.Fatalf("signal_log rows while failing = %d; want 0", len(rows))
	}
	if report, err = js.Drain(ctx, 10); err != nil || report.Failed != 1 {
		t.Fatalf("second failing Drain = %+v, %v", report, err)
	}
	if gap, _ = js.Gap(ctx, journal.TraceID(stream.TraceID)); gap.MaxAttempts != 2 {
		t.Fatalf("gap max attempts after retry = %d; want 2", gap.MaxAttempts)
	}
	flaky.setFail(false)
	report = drainAll(t, js)
	if report.Delivered != 3 || report.Duplicates != 0 || report.Failed != 0 {
		t.Fatalf("recovery Drain report = %+v", report)
	}
	outbox := allOutboxRows(t, p, stream.TraceID)
	signals := signalRows(t, p, stream.TraceID)
	if len(signals) != 3 {
		t.Fatalf("signal_log rows = %d; want 3", len(signals))
	}
	events := make([]string, 0, 3)
	for i, sig := range signals {
		if sig.SignalID != outbox[i].SignalID || sig.Timestamp.UTC() != outbox[i].SignalTS.UTC() {
			t.Fatalf("signal[%d] id/timestamp differ from outbox: %+v vs %+v", i, sig, outbox[i])
		}
		if i == 0 && sig.ParentID != "" {
			t.Fatalf("first signal parent = %q; want empty", sig.ParentID)
		}
		if i > 0 && sig.ParentID != outbox[i-1].SignalID {
			t.Fatalf("signal[%d] parent = %q; want previous %q", i, sig.ParentID, outbox[i-1].SignalID)
		}
		if sig.TraceSeq != int32(i+1) {
			t.Fatalf("signal[%d] trace_seq = %d; want %d", i, sig.TraceSeq, i+1)
		}
		var payload map[string]any
		if err := json.Unmarshal(sig.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		events = append(events, payload["event"].(string))
	}
	wantEvents := []string{"client_input_accepted", "turn_started", "turn_completed"}
	for i := range wantEvents {
		if events[i] != wantEvents[i] {
			t.Fatalf("event order = %v; want %v", events, wantEvents)
		}
	}
	if events[2] == "turn_failed" {
		t.Fatal("projection failure produced a false turn_failed signal")
	}
	if gap, _ = js.Gap(ctx, journal.TraceID(stream.TraceID)); gap.PendingCount != 0 {
		t.Fatalf("gap after recovery = %+v", gap)
	}
	// Re-deliver a row already committed to signal_log: duplicate is delivered.
	if _, err := p.pool.Exec(ctx, `UPDATE agent.journal_outbox SET delivered_at = NULL WHERE outbox_id = $1::uuid`, outbox[2].OutboxID); err != nil {
		t.Fatal(err)
	}
	report, err = js.Drain(ctx, 10)
	if err != nil || report.Delivered != 1 || report.Duplicates != 1 {
		t.Fatalf("duplicate Drain = %+v, %v", report, err)
	}
	if got := len(signalRows(t, p, stream.TraceID)); got != 3 {
		t.Fatalf("duplicate redelivery added signal rows: %d", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE outbox_id=$1::uuid AND delivered_at IS NULL`, outbox[2].OutboxID); got != 0 {
		t.Fatal("duplicate row was not marked delivered")
	}
}

type ambiguousProjector struct {
	mu    sync.Mutex
	inner journal.Projector
	mode  int
}

func (a *ambiguousProjector) setMode(mode int) {
	a.mu.Lock()
	a.mode = mode
	a.mu.Unlock()
}

func (a *ambiguousProjector) Project(ctx context.Context, row journal.OutboxRow) error {
	a.mu.Lock()
	mode := a.mode
	a.mu.Unlock()
	err := a.inner.Project(ctx, row)
	switch mode {
	case 1:
		// The signal was written, then the process died before mark delivered.
		if err == nil {
			return errors.New("process crashed before outbox mark delivered")
		}
		return err
	case 2:
		// The signal write's outcome is unknown: always report ErrStore.
		return errors.Join(journal.ErrStore, errors.New("injected ambiguous commit outcome"))
	default:
		return err
	}
}

func TestJournalPGProjectionCrashAndAmbiguous(t *testing.T) {
	p, _, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	proj := &ambiguousProjector{inner: realAuditProjector(p)}
	js := NewJournal(p, WithJournalClock(clock.Now), WithProjector(proj),
		WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js.Close() })
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	stream := mustStart(t, js, newStartSpec(scope, fence, at))
	ref := journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	mustStreaming(t, js, fence, ref, at)
	if _, err := js.Finish(ctx, fence, ref, journal.Outcome{Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "fin"}); err != nil {
		t.Fatal(err)
	}
	before := allOutboxRows(t, p, stream.TraceID)
	if len(before) != 3 {
		t.Fatalf("outbox rows = %d; want 3", len(before))
	}
	proj.setMode(1)
	report, err := js.Drain(ctx, 10)
	if err != nil || report.Failed != 1 {
		t.Fatalf("crash Drain = %+v, %v", report, err)
	}
	if rows := signalRows(t, p, stream.TraceID); len(rows) != 1 {
		t.Fatalf("signal rows after crash = %d; want 1", len(rows))
	}
	if gap, _ := js.Gap(ctx, journal.TraceID(stream.TraceID)); gap.PendingCount != 3 || gap.LastErrorClass != "projector_error" {
		t.Fatalf("crash gap = %+v", gap)
	}
	clock.Advance(24 * time.Hour)
	proj.setMode(2)
	report, err = js.Drain(ctx, 10)
	if err != nil || report.Failed != 1 {
		t.Fatalf("ambiguous Drain = %+v, %v", report, err)
	}
	if gap, _ := js.Gap(ctx, journal.TraceID(stream.TraceID)); gap.PendingCount != 3 || gap.LastErrorClass != "store" || gap.MaxAttempts != 2 {
		t.Fatalf("ambiguous gap = %+v", gap)
	}
	if rows := signalRows(t, p, stream.TraceID); len(rows) != 1 {
		t.Fatalf("ambiguous retry wrote extra rows: %d", len(rows))
	}
	proj.setMode(0)
	report = drainAll(t, js)
	if report.Delivered != 3 || report.Duplicates != 1 || report.Failed != 0 {
		t.Fatalf("settling Drain report = %+v", report)
	}
	outbox := allOutboxRows(t, p, stream.TraceID)
	signals := signalRows(t, p, stream.TraceID)
	if len(signals) != 3 {
		t.Fatalf("final signal rows = %d; want 3", len(signals))
	}
	for i := range signals {
		sig := signals[i]
		if sig.SignalID != before[i].SignalID || sig.Timestamp.UTC() != before[i].SignalTS.UTC() {
			t.Fatalf("signal[%d] id/timestamp changed after clock advance: %+v vs before %+v", i, sig, before[i])
		}
		canonical, err := journal.CanonicalPayload(before[i].Payload)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(canonical, sig.Payload) {
			t.Fatalf("signal[%d] payload bytes differ from frozen outbox payload:\n%s\n%s", i, sig.Payload, canonical)
		}
		if sig.TraceSeq != int32(i+1) {
			t.Fatalf("signal[%d] trace_seq = %d; want %d", i, sig.TraceSeq, i+1)
		}
		if i > 0 && sig.ParentID != signals[i-1].SignalID {
			t.Fatalf("signal[%d] parent chain broken", i)
		}
	}
	if view, _ := js.Get(ctx, ref); view.State != journal.StateCompleted {
		t.Fatalf("terminal state changed under projection errors: %+v", view)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid AND delivered_at IS NULL`, stream.ID); got != 0 {
		t.Fatalf("pending rows = %d; want 0", got)
	}
	_ = outbox
}
