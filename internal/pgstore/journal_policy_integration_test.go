// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

const ej1CanonicalTiers = "file=read-only network=none process=shared-host"

func policyDecisionPayload(decisionID, decision string) map[string]any {
	return map[string]any{
		"decision_id": decisionID,
		"capability_ref": map[string]any{
			"server_id": "builtin", "version": "1", "tool_name": "read_file", "digest": "cap-digest",
		},
		"capability_digest": "cap-digest",
		"tool":              "read_file",
		"decision":          decision,
		"code":              "policy_denied",
		"axis":              "file",
		"target":            "workspace/a.txt",
		"scope":             "task-1",
		"escalation":        false,
		"enforcement":       "full",
		"tiers":             ej1CanonicalTiers,
	}
}

func tierFactDraft(at time.Time, scope string) journal.FactDraft {
	return journal.FactDraft{Kind: journal.FactPolicyTierDeclared, At: at,
		Payload: map[string]any{"scope": scope, "tiers": ej1CanonicalTiers}}
}

func TestJournalPGPolicyDecisionAuditID(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	opened, err := js.OpenCase(ctx, journal.CaseSpec{Fence: fence, Scope: scope, ExternalKey: "policy-" + ej1UUID(t)})
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	ref := journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}
	decision := policyDecisionPayload("dec-1", "deny")
	res, err := js.Record(ctx, fence, ref, "dec-op", journal.FactDraft{
		Kind: journal.FactPolicyDecision, At: at, Payload: decision,
	})
	if err != nil {
		t.Fatalf("Record policy.decision: %v", err)
	}
	if res.AuditEventID == "" || res.Seq != 1 || res.FactID != opened.Stream.ID+":1" || res.Replayed {
		t.Fatalf("policy Record result = %+v", res)
	}
	facts, err := js.Facts(ctx, ref, 0)
	if err != nil || len(facts) != 1 {
		t.Fatalf("facts = %+v, %v", facts, err)
	}
	var factPayload map[string]any
	if err := json.Unmarshal(facts[0].Payload, &factPayload); err != nil {
		t.Fatal(err)
	}
	if factPayload["audit_event_id"] != res.AuditEventID {
		t.Fatalf("fact audit_event_id = %v; want %s", factPayload["audit_event_id"], res.AuditEventID)
	}
	if _, ok := decision["audit_event_id"]; ok {
		t.Fatal("journal mutated the caller's decision map")
	}
	outbox := allOutboxRows(t, p, opened.Stream.TraceID)
	if len(outbox) != 1 || outbox[0].SignalID != res.AuditEventID {
		t.Fatalf("outbox = %+v; want one row with signal_id %s", outbox, res.AuditEventID)
	}
	var auditPayload map[string]any
	if err := json.Unmarshal(outbox[0].Payload, &auditPayload); err != nil {
		t.Fatal(err)
	}
	if auditPayload["audit_event_id"] != res.AuditEventID || auditPayload["event"] != "execution_policy_decision" ||
		auditPayload["status"] != "deny" || auditPayload["tool"] != "read_file" || auditPayload["decision"] != "deny" {
		t.Fatalf("audit payload = %s", outbox[0].Payload)
	}
	for _, forbidden := range []string{"capability_ref", "capability_digest", "decision_id"} {
		if _, ok := auditPayload[forbidden]; ok {
			t.Fatalf("audit payload leaked fact-plane key %q", forbidden)
		}
	}
	gap, err := js.Gap(ctx, journal.TraceID(opened.Stream.TraceID))
	if err != nil || gap.PendingCount != 1 || gap.OldestFactSeq != 1 {
		t.Fatalf("gap before projection = %+v, %v", gap, err)
	}
	// Replay returns the exact same journal-generated audit event id.
	replay, err := js.Record(ctx, fence, ref, "dec-op", journal.FactDraft{
		Kind: journal.FactPolicyDecision, At: at, Payload: policyDecisionPayload("dec-1", "deny"),
	})
	if err != nil || !replay.Replayed || replay.AuditEventID != res.AuditEventID || replay.Seq != res.Seq {
		t.Fatalf("policy replay = %+v, %v", replay, err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, ref.ID); got != 1 {
		t.Fatalf("replay appended facts: %d", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, ref.ID); got != 1 {
		t.Fatalf("replay appended outbox rows: %d", got)
	}
	// Caller-supplied audit_event_id is refused.
	withID := policyDecisionPayload("dec-2", "allow")
	withID["audit_event_id"] = "preallocated-id"
	if _, err := js.Record(ctx, fence, ref, "bad-id", journal.FactDraft{Kind: journal.FactPolicyDecision, At: at, Payload: withID}); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("caller audit_event_id err = %v; want ErrInvalid", err)
	}
	// At most one InjectAuditEventID fact per Record.
	if _, err := js.Record(ctx, fence, ref, "two-inject",
		journal.FactDraft{Kind: journal.FactPolicyDecision, At: at, Payload: policyDecisionPayload("dec-3", "allow")},
		tierFactDraft(at, scope),
	); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("two injected facts err = %v; want ErrInvalid", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, ref.ID); got != 1 {
		t.Fatalf("rejected records wrote facts: %d", got)
	}
	tierRes, err := js.Record(ctx, fence, ref, "tier-op", tierFactDraft(at, scope))
	if err != nil {
		t.Fatalf("Record tier declaration: %v", err)
	}
	if tierRes.AuditEventID == "" || tierRes.Seq != 2 || tierRes.AuditEventID == res.AuditEventID {
		t.Fatalf("tier Record result = %+v", tierRes)
	}
	outbox = allOutboxRows(t, p, opened.Stream.TraceID)
	if len(outbox) != 2 || outbox[1].SignalID != tierRes.AuditEventID {
		t.Fatalf("tier outbox = %+v", outbox)
	}
	var tierPayload map[string]any
	if err := json.Unmarshal(outbox[1].Payload, &tierPayload); err != nil {
		t.Fatal(err)
	}
	if tierPayload["event"] != "execution_policy_tier_declared" || tierPayload["status"] != "declared" ||
		tierPayload["scope"] != scope || tierPayload["tiers"] != ej1CanonicalTiers ||
		tierPayload["audit_event_id"] != tierRes.AuditEventID || len(tierPayload) != 5 {
		t.Fatalf("tier audit payload = %s", outbox[1].Payload)
	}
	facts, _ = js.Facts(ctx, ref, 1)
	if len(facts) != 1 || !strings.Contains(string(facts[0].Payload), tierRes.AuditEventID) {
		t.Fatalf("tier fact payload = %+v", facts)
	}
}

func TestJournalPGIdempotencyConflict(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	spec := newStartSpec(scope, fence, at)
	first, err := js.Start(ctx, spec)
	if err != nil || first.Replayed {
		t.Fatalf("Start = %+v, %v", first, err)
	}
	stream := first.Stream
	run := journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	counts := func() [4]int {
		return [4]int{
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE scope=$1`, scope),
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID),
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID),
			countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, stream.ID),
		}
	}
	afterStart := counts()
	replay, err := js.Start(ctx, spec)
	if err != nil || !replay.Replayed || replay.Stream.ID != stream.ID {
		t.Fatalf("Start replay = %+v, %v", replay, err)
	}
	if got := counts(); got != afterStart {
		t.Fatalf("Start replay wrote rows: %v -> %v", afterStart, got)
	}
	changed := spec
	changed.First = append([]journal.FactDraft(nil), spec.First...)
	changed.First[0].Payload = map[string]any{"kind": "body", "content_length": 99}
	if _, err := js.Start(ctx, changed); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("Start different payload = %v; want ErrConflict", err)
	}
	changedKey := spec
	changedKey.InputOperationID = "in-" + ej1UUID(t)
	if _, err := js.Start(ctx, changedKey); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("Start same request key different input = %v; want ErrConflict", err)
	}
	if got := counts(); got != afterStart {
		t.Fatalf("conflicting Start wrote rows: %v -> %v", afterStart, got)
	}

	startFact := journal.FactDraft{Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": ej1UUID(t)}}
	rec1 := mustRecord(t, js, fence, run, "r1", startFact)
	afterRecord := counts()
	recReplay, err := js.Record(ctx, fence, run, "r1", startFact)
	if err != nil || !recReplay.Replayed || recReplay.Seq != rec1.Seq || recReplay.FactID != rec1.FactID {
		t.Fatalf("Record replay = %+v, %v", recReplay, err)
	}
	if got := counts(); got != afterRecord {
		t.Fatalf("Record replay wrote rows: %v -> %v", afterRecord, got)
	}
	different := journal.FactDraft{Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": ej1UUID(t)}}
	if _, err := js.Record(ctx, fence, run, "r1", different); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("Record same op different payload = %v; want ErrConflict", err)
	}
	if _, err := js.Record(ctx, fence, run, "r1", journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}}); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("Record same op different kind = %v; want ErrConflict", err)
	}
	if got := counts(); got != afterRecord {
		t.Fatalf("conflicting Record wrote rows: %v -> %v", afterRecord, got)
	}

	outcome := journal.Outcome{Terminal: journal.TerminalCompleted, Reason: "done", Summary: "s", OpKey: "f1"}
	fin1, err := js.Finish(ctx, fence, run, outcome)
	if err != nil || fin1.Replayed {
		t.Fatalf("Finish = %+v, %v", fin1, err)
	}
	afterFinish := counts()
	finReplay, err := js.Finish(ctx, fence, run, outcome)
	if err != nil || !finReplay.Replayed || finReplay.Seq != fin1.Seq || finReplay.FactID != fin1.FactID || finReplay.State != fin1.State {
		t.Fatalf("Finish replay = %+v, %v", finReplay, err)
	}
	if got := counts(); got != afterFinish {
		t.Fatalf("Finish replay wrote rows: %v -> %v", afterFinish, got)
	}
	differentOutcome := outcome
	differentOutcome.Terminal = journal.TerminalFailed
	if _, err := js.Finish(ctx, fence, run, differentOutcome); !errors.Is(err, journal.ErrConflict) {
		t.Fatalf("Finish same op different outcome = %v; want ErrConflict", err)
	}
	if _, err := js.Finish(ctx, fence, run, journal.Outcome{Terminal: journal.TerminalFailed, Reason: "boom", OpKey: "f2"}); !errors.Is(err, journal.ErrAlreadyTerminal) {
		t.Fatalf("Finish new op on terminal = %v; want ErrAlreadyTerminal", err)
	}
	if got := counts(); got != afterFinish {
		t.Fatalf("conflicting Finish wrote rows: %v -> %v", afterFinish, got)
	}

	run2 := mustStart(t, js, newStartSpec(scope, fence, at))
	ref2 := journal.StreamRef{Kind: journal.KindRun, ID: run2.ID}
	if _, err := js.RequestStop(ctx, fence, ref2, "s1"); err != nil {
		t.Fatalf("RequestStop: %v", err)
	}
	beforeStop := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, run2.ID)
	beforeStopFacts := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run2.ID)
	receiptA, err := js.RequestStop(ctx, fence, ref2, "s1")
	if err != nil {
		t.Fatal(err)
	}
	receiptB, err := js.RequestStop(ctx, fence, ref2, "s1")
	if err != nil || receiptA != receiptB {
		t.Fatalf("Stop replay = %+v, %+v, %v", receiptA, receiptB, err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, run2.ID); got != beforeStop {
		t.Fatalf("Stop replay appended ops: %d -> %d", beforeStop, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, run2.ID); got != beforeStopFacts {
		t.Fatal("Stop replay appended facts")
	}
}

func TestJournalPGConcurrentLockOrder(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	run := mustStart(t, js, newStartSpec(scope, fence, at))
	runRef := journal.StreamRef{Kind: journal.KindRun, ID: run.ID}
	opened, err := js.OpenCase(ctx, journal.CaseSpec{
		Fence: fence, Scope: scope, ExternalKey: "case-" + ej1UUID(t),
		Trace: journal.TraceSpec{ID: run.TraceID},
	})
	if err != nil {
		t.Fatalf("OpenCase joins existing trace: %v", err)
	}
	caseRef := journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}
	ctxTimeout, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := js.Record(ctxTimeout, fence, runRef, "run-r",
			journal.FactDraft{Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": ej1UUID(t)}},
			journal.FactDraft{Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1}},
		)
		errs <- err
	}()
	go func() {
		defer wg.Done()
		_, err := js.Record(ctxTimeout, fence, caseRef, "case-r", tierFactDraft(at, scope))
		errs <- err
	}()
	wg.Wait()
	elapsed := time.Since(started)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Record failed: %v", err)
		}
	}
	if elapsed > 3*time.Second || ctxTimeout.Err() != nil {
		t.Fatalf("concurrent same-trace commits took %s (ctx err=%v); want a bounded lock wait, not a timeout", elapsed, ctxTimeout.Err())
	}
	outbox := allOutboxRows(t, p, run.TraceID)
	if len(outbox) != 4 {
		t.Fatalf("outbox rows after concurrent commits = %d; want 4", len(outbox))
	}
	for i, row := range outbox {
		if row.Ordinal != int64(i+1) {
			t.Fatalf("outbox ordinal[%d] = %d; want %d", i, row.Ordinal, i+1)
		}
		if i > 0 && row.ParentSignalID != outbox[i-1].SignalID {
			t.Fatalf("outbox parent chain broken at ordinal %d", row.Ordinal)
		}
	}
	if got := traceNextOrdinal(t, p, run.TraceID); got != 5 {
		t.Fatalf("trace next_ordinal = %d; want 5", got)
	}
	// AppendCaseTx enters from a caller transaction that already holds a
	// domain row lock, and still follows owners -> stream -> trace.
	sessionID := ej1UUID(t)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.sessions (session_id, original_operation_id, scope, title)
		VALUES ($1::uuid, $2, $3, 'Session ej1')`, sessionID, "sess-op-"+sessionID, scope); err != nil {
		t.Fatalf("insert domain row: %v", err)
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lockedID string
	if err := tx.QueryRow(ctx, `SELECT session_id::text FROM agent.sessions WHERE session_id=$1::uuid FOR UPDATE`, sessionID).Scan(&lockedID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("lock domain row: %v", err)
	}
	res, err := js.AppendCaseTx(ctx, tx, fence, caseRef, "tx-op",
		journal.FactDraft{Kind: journal.FactPolicyDecision, At: at, Payload: policyDecisionPayload("dec-tx", "deny")},
	)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("AppendCaseTx with domain row lock: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit caller tx: %v", err)
	}
	if res.Seq != 2 || res.AuditEventID == "" {
		t.Fatalf("AppendCaseTx result = %+v", res)
	}
	outbox = allOutboxRows(t, p, run.TraceID)
	if len(outbox) != 5 || outbox[4].Ordinal != 5 || outbox[4].ParentSignalID != outbox[3].SignalID {
		t.Fatalf("outbox after AppendCaseTx = %+v", outbox)
	}
	if got := traceNextOrdinal(t, p, run.TraceID); got != 6 {
		t.Fatalf("trace next_ordinal after AppendCaseTx = %d; want 6", got)
	}
	// AppendCaseTx never accepts run streams.
	tx2, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.AppendCaseTx(ctx, tx2, fence, runRef, "bad-tx", tierFactDraft(at, scope)); !errors.Is(err, journal.ErrInvalid) {
		_ = tx2.Rollback(ctx)
		t.Fatalf("AppendCaseTx on run stream = %v; want ErrInvalid", err)
	}
	_ = tx2.Rollback(ctx)
}

func TestJournalPGMessageDeltaNoAudit(t *testing.T) {
	p, _, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	js := NewJournal(p, WithJournalClock(clock.Now), WithProjector(realAuditProjector(p)),
		WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js.Close() })
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	stream := mustStart(t, js, newStartSpec(scope, fence, at))
	ref := journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	mustStreaming(t, js, fence, ref, at)
	deltas := make([]journal.FactDraft, 0, 5)
	for i := 0; i < 5; i++ {
		deltas = append(deltas, journal.FactDraft{
			Kind: journal.FactMessageDelta, At: at, Payload: map[string]any{"text": "delta-body-" + string(rune('a'+i))},
		})
	}
	rec := mustRecord(t, js, fence, ref, "deltas", deltas...)
	if rec.Seq != 8 || rec.AuditEventID != "" {
		t.Fatalf("delta Record = %+v; want seq 8 and no audit id", rec)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid`, stream.ID); got != 2 {
		t.Fatalf("outbox rows after deltas = %d; want 2", got)
	}
	if got := traceNextOrdinal(t, p, stream.TraceID); got != 3 {
		t.Fatalf("trace next_ordinal after deltas = %d; want 3", got)
	}
	completed := mustRecord(t, js, fence, ref, "complete", journal.FactDraft{
		Kind: journal.FactMessageCompleted, At: at,
		Payload: map[string]any{"message_id": ej1UUID(t), "digest": "sha-digest", "length": 12, "text": "final-secret-body"},
	})
	if completed.Seq != 9 || completed.AuditEventID != "" {
		t.Fatalf("message.completed Record = %+v", completed)
	}
	outbox := allOutboxRows(t, p, stream.TraceID)
	if len(outbox) != 3 {
		t.Fatalf("outbox rows after message.completed = %d; want 3", len(outbox))
	}
	var completedPayload map[string]any
	if err := json.Unmarshal(outbox[2].Payload, &completedPayload); err != nil {
		t.Fatal(err)
	}
	if len(completedPayload) != 4 || completedPayload["event"] != "message_completed" ||
		completedPayload["status"] != "completed" || completedPayload["content_length"] != float64(12) ||
		completedPayload["content_sha256"] != "sha-digest" {
		t.Fatalf("message.completed audit payload = %s", outbox[2].Payload)
	}
	if _, leaked := completedPayload["text"]; leaked {
		t.Fatalf("message.completed audit leaked body: %s", outbox[2].Payload)
	}
	if _, err := js.Finish(ctx, fence, ref, journal.Outcome{Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "fin"}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	outbox = allOutboxRows(t, p, stream.TraceID)
	if len(outbox) != 4 {
		t.Fatalf("outbox rows after Finish = %d; want 4", len(outbox))
	}
	drainAll(t, js)
	signals := signalRows(t, p, stream.TraceID)
	if len(signals) != 4 {
		t.Fatalf("signal_log rows = %d; want 4 (no per-delta audit)", len(signals))
	}
	events := make([]string, 0, len(signals))
	for _, sig := range signals {
		payload := string(sig.Payload)
		if strings.Contains(payload, "delta-body-") || strings.Contains(payload, "final-secret-body") {
			t.Fatalf("body text leaked into signal_log: %s", payload)
		}
		var decoded map[string]any
		if err := json.Unmarshal(sig.Payload, &decoded); err != nil {
			t.Fatal(err)
		}
		events = append(events, decoded["event"].(string))
	}
	want := []string{"client_input_accepted", "turn_started", "message_completed", "turn_completed"}
	if strings.Join(events, ",") != strings.Join(want, ",") {
		t.Fatalf("audit events = %v; want %v", events, want)
	}
}
