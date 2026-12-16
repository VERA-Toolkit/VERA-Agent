// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// TestJournalPGPolicyTierDeclarations covers the M6 registry/case facts: a
// host declaration lives in its own host case stream with a new trace; a task
// declaration lives in the task case stream and precedes the first policy
// decision ordinal; declaration fact commit failure is fail-closed; a
// projection failure only leaves a gap and never rewrites the committed fact.
func TestJournalPGPolicyTierDeclarations(t *testing.T) {
	p, _, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	flaky := &flakyProjector{inner: realAuditProjector(p)}
	js := NewJournal(p, WithJournalClock(clock.Now), WithProjector(flaky),
		WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js.Close() })

	// Host declaration: independent host scope, independent case stream and a
	// fresh trace, never merged into any task trace.
	hostScope := "vera-agent-host"
	fenceHost := mustAcquire(t, js, hostScope)
	hostSpec := journal.CaseSpec{Fence: fenceHost, Scope: hostScope, ExternalKey: "host:inst-1:gen-1"}
	hostCase, err := js.OpenCase(ctx, hostSpec)
	if err != nil {
		t.Fatalf("OpenCase host: %v", err)
	}
	hostRef := journal.StreamRef{Kind: journal.KindCase, ID: hostCase.Stream.ID}
	hostTier, err := js.Record(ctx, fenceHost, hostRef, "host-tier-1", tierFactDraft(at, hostScope))
	if err != nil {
		t.Fatalf("Record host tier: %v", err)
	}
	if hostTier.AuditEventID == "" || hostTier.Seq != 1 {
		t.Fatalf("host tier result = %+v", hostTier)
	}
	hostTrace := hostCase.Stream.TraceID
	hostOutbox := allOutboxRows(t, p, hostTrace)
	if len(hostOutbox) != 1 || hostOutbox[0].Ordinal != 1 {
		t.Fatalf("host outbox = %+v", hostOutbox)
	}
	var hostPayload map[string]any
	if err := json.Unmarshal(hostOutbox[0].Payload, &hostPayload); err != nil {
		t.Fatal(err)
	}
	if hostPayload["event"] != "execution_policy_tier_declared" || hostPayload["status"] != "declared" ||
		hostPayload["scope"] != hostScope || hostPayload["audit_event_id"] != hostTier.AuditEventID ||
		hostPayload["tiers"] != ej1CanonicalTiers || len(hostPayload) != 5 {
		t.Fatalf("host tier audit payload = %s", hostOutbox[0].Payload)
	}
	// Projection failure only grows the gap; the committed declaration remains.
	flaky.setFail(true)
	if report, err := js.Drain(ctx, 10); err != nil || report.Failed != 1 {
		t.Fatalf("host tier failing Drain = %+v, %v", report, err)
	}
	gap, err := js.Gap(ctx, journal.TraceID(hostTrace))
	if err != nil || gap.PendingCount != 1 || gap.MaxAttempts != 1 || gap.LastErrorClass != "projector_error" {
		t.Fatalf("host tier gap = %+v, %v", gap, err)
	}
	if facts, err := js.Facts(ctx, hostRef, 0); err != nil || len(facts) != 1 || facts[0].Kind != journal.FactPolicyTierDeclared {
		t.Fatalf("committed host declaration after projection failure = %+v, %v", facts, err)
	}
	flaky.setFail(false)
	if report := drainAll(t, js); report.Delivered != 1 || report.Failed != 0 {
		t.Fatalf("host tier recovery Drain = %+v", report)
	}
	hostSignals := signalRows(t, p, hostTrace)
	if len(hostSignals) != 1 {
		t.Fatalf("host signal rows = %d; want 1", len(hostSignals))
	}
	var hostSignalPayload map[string]any
	if err := json.Unmarshal(hostSignals[0].Payload, &hostSignalPayload); err != nil {
		t.Fatal(err)
	}
	if hostSignalPayload["event"] != "execution_policy_tier_declared" || hostSignalPayload["status"] != "declared" {
		t.Fatalf("host signal payload = %s", hostSignals[0].Payload)
	}

	// Restart: old declaration stays readable; a new startup generation opens a
	// new host case stream and a new trace without rewriting the old rows.
	if err := js.Close(); err != nil {
		t.Fatal(err)
	}
	js2 := NewJournal(p, WithJournalClock(clock.Now), WithProjector(flaky),
		WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js2.Close() })
	fenceHost2, err := js2.AcquireOwner(ctx, hostScope)
	if err != nil || fenceHost2.Epoch <= fenceHost.Epoch {
		t.Fatalf("host restart AcquireOwner = %+v, %v", fenceHost2, err)
	}
	hostSpec2 := journal.CaseSpec{Fence: fenceHost2, Scope: hostScope, ExternalKey: "host:inst-1:gen-2"}
	hostCase2, err := js2.OpenCase(ctx, hostSpec2)
	if err != nil {
		t.Fatalf("OpenCase host gen2: %v", err)
	}
	if hostCase2.Stream.ID == hostCase.Stream.ID || hostCase2.Stream.TraceID == hostTrace {
		t.Fatalf("host restart reused old stream/trace: %+v vs old %+v", hostCase2.Stream, hostCase.Stream)
	}
	if !hostCase2.Replayed && hostCase2.Stream.OwnerEpoch != fenceHost2.Epoch {
		t.Fatalf("host gen2 owner epoch = %d; want %d", hostCase2.Stream.OwnerEpoch, fenceHost2.Epoch)
	}
	hostTier2, err := js2.Record(ctx, fenceHost2, journal.StreamRef{Kind: journal.KindCase, ID: hostCase2.Stream.ID},
		"host-tier-2", tierFactDraft(at, hostScope))
	if err != nil || hostTier2.AuditEventID == "" {
		t.Fatalf("Record host gen2 tier = %+v, %v", hostTier2, err)
	}
	oldFacts, err := js2.Facts(ctx, hostRef, 0)
	if err != nil || len(oldFacts) != 1 || oldFacts[0].Kind != journal.FactPolicyTierDeclared {
		t.Fatalf("old host declaration after restart = %+v, %v", oldFacts, err)
	}
	if report := drainAll(t, js2); report.Delivered != 1 || report.Failed != 0 {
		t.Fatalf("host gen2 tier drain = %+v", report)
	}
	if got := len(signalRows(t, p, hostTrace)); got != 1 {
		t.Fatalf("old host trace signal rows after restart = %d; want 1", got)
	}
	if got := len(signalRows(t, p, hostCase2.Stream.TraceID)); got != 1 {
		t.Fatalf("new host trace signal rows after restart = %d; want 1", got)
	}

	// Task declaration: same task trace/case stream, tier ordinal precedes the
	// first policy decision ordinal.
	taskID := "task-" + ej1UUID(t)
	taskScope := "m3-task/" + taskID
	fenceTask := mustAcquire(t, js2, taskScope)
	taskSpec := journal.CaseSpec{Fence: fenceTask, Scope: taskScope, ExternalKey: "task:" + taskID + ":gen:1"}
	taskCase, err := js2.OpenCase(ctx, taskSpec)
	if err != nil {
		t.Fatalf("OpenCase task: %v", err)
	}
	taskRef := journal.StreamRef{Kind: journal.KindCase, ID: taskCase.Stream.ID}
	taskTrace := taskCase.Stream.TraceID
	if taskTrace == hostTrace || taskTrace == hostCase2.Stream.TraceID {
		t.Fatalf("task trace %s merged with host trace", taskTrace)
	}
	taskTier, err := js2.Record(ctx, fenceTask, taskRef, "task-tier", tierFactDraft(at, taskScope))
	if err != nil || taskTier.Seq != 1 || taskTier.AuditEventID == "" {
		t.Fatalf("Record task tier = %+v, %v", taskTier, err)
	}
	taskDecision, err := js2.Record(ctx, fenceTask, taskRef, "task-decision", journal.FactDraft{
		Kind: journal.FactPolicyDecision, At: at, Payload: policyDecisionPayload("dec-task-1", "deny"),
	})
	if err != nil || taskDecision.Seq != 2 || taskDecision.AuditEventID == "" {
		t.Fatalf("Record task decision = %+v, %v", taskDecision, err)
	}
	taskOutbox := allOutboxRows(t, p, taskTrace)
	if len(taskOutbox) != 2 {
		t.Fatalf("task outbox = %d; want 2", len(taskOutbox))
	}
	if taskOutbox[0].Ordinal >= taskOutbox[1].Ordinal {
		t.Fatalf("task tier ordinal %d is not before decision ordinal %d", taskOutbox[0].Ordinal, taskOutbox[1].Ordinal)
	}
	var tierP, decisionP map[string]any
	if err := json.Unmarshal(taskOutbox[0].Payload, &tierP); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(taskOutbox[1].Payload, &decisionP); err != nil {
		t.Fatal(err)
	}
	if tierP["event"] != "execution_policy_tier_declared" || tierP["scope"] != taskScope ||
		tierP["audit_event_id"] != taskTier.AuditEventID {
		t.Fatalf("task tier payload = %s", taskOutbox[0].Payload)
	}
	if decisionP["event"] != "execution_policy_decision" || decisionP["audit_event_id"] != taskDecision.AuditEventID {
		t.Fatalf("task decision payload = %s", taskOutbox[1].Payload)
	}
	if taskOutbox[1].ParentSignalID != taskOutbox[0].SignalID {
		t.Fatalf("task decision parent = %q; want tier signal %q", taskOutbox[1].ParentSignalID, taskOutbox[0].SignalID)
	}
	if taskOutbox[0].TraceID != taskTrace || hostOutbox[0].TraceID != hostTrace {
		t.Fatal("host and task declarations share a trace")
	}
	// Projection failure on the task declaration only leaves a gap.
	flaky.setFail(true)
	report, err := js2.Drain(ctx, 10)
	if err != nil || report.Failed != 1 {
		t.Fatalf("task tier failing Drain = %+v, %v", report, err)
	}
	taskGap, err := js2.Gap(ctx, journal.TraceID(taskTrace))
	if err != nil || taskGap.PendingCount != 2 || taskGap.OldestFactSeq != 1 || taskGap.LastErrorClass != "projector_error" {
		t.Fatalf("task tier gap = %+v, %v", taskGap, err)
	}
	if facts, _ := js2.Facts(ctx, taskRef, 0); len(facts) != 2 {
		t.Fatalf("projection failure changed task facts: %+v", facts)
	}
	flaky.setFail(false)
	if report := drainAll(t, js2); report.Delivered != 2 || report.Failed != 0 {
		t.Fatalf("task tier recovery Drain = %+v", report)
	}
	taskSignals := signalRows(t, p, taskTrace)
	if len(taskSignals) != 2 {
		t.Fatalf("task signal rows = %d; want 2", len(taskSignals))
	}
	if taskSignals[0].SignalID != taskOutbox[0].SignalID || taskSignals[1].ParentID != taskSignals[0].SignalID {
		t.Fatalf("task signal chain = %+v", taskSignals)
	}

	// Declaration fact commit failure: OpenCase with a tier declaration First
	// fact fails closed, leaving no stream, fact or outbox row behind.
	if _, err := p.pool.Exec(ctx, `CREATE OR REPLACE FUNCTION agent.ej1_reject_tier_fact()
		RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.kind = 'policy.tier_declared' THEN RAISE EXCEPTION 'injected tier declaration commit failure'; END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatalf("create tier rejection function: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `CREATE TRIGGER ej1_reject_tier_fact BEFORE INSERT ON agent.journal_facts
		FOR EACH ROW EXECUTE FUNCTION agent.ej1_reject_tier_fact()`); err != nil {
		t.Fatalf("create tier rejection trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = p.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej1_reject_tier_fact ON agent.journal_facts`)
		_, _ = p.pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS agent.ej1_reject_tier_fact()`)
	})
	failedScope := "m3-task/" + "task-" + ej1UUID(t)
	fenceFailed := mustAcquire(t, js2, failedScope)
	tracesBefore := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_traces`)
	failedSpec := journal.CaseSpec{Fence: fenceFailed, Scope: failedScope,
		ExternalKey: "task:failed:gen:1", First: []journal.FactDraft{tierFactDraft(at, failedScope)}}
	if _, err := js2.OpenCase(ctx, failedSpec); !errors.Is(err, journal.ErrStore) {
		t.Fatalf("OpenCase with failing tier fact = %v; want ErrStore", err)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams WHERE scope=$1 AND external_key=$2`, failedScope, "task:failed:gen:1"); got != 0 {
		t.Fatalf("failed tier open left case streams: %d", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_traces`); got != tracesBefore {
		t.Fatalf("failed tier open left traces: %d -> %d", tracesBefore, got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE kind='policy.tier_declared' AND stream_id NOT IN (SELECT stream_id FROM agent.journal_streams)`); got != 0 {
		t.Fatalf("failed tier open left orphan facts: %d", got)
	}
	if _, err := p.pool.Exec(ctx, `DROP TRIGGER ej1_reject_tier_fact ON agent.journal_facts`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(ctx, `DROP FUNCTION agent.ej1_reject_tier_fact()`); err != nil {
		t.Fatal(err)
	}
	// After the failure is removed the same opening succeeds fail-open only
	// because the caller retries; no partial stream existed before.
	retried, err := js2.OpenCase(ctx, failedSpec)
	if err != nil || retried.Replayed {
		t.Fatalf("retry OpenCase after failure = %+v, %v", retried, err)
	}
}

// TestJournalPGParentSignalBoundary pins the causal-parent boundary: an
// explicit TraceSpec.ParentSignalID applies only to the first projected fact
// of that command and may name an earlier outbox signal or an external
// pre-existing signal; later facts default to the previous outbox signal.
func TestJournalPGParentSignalBoundary(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	at := clock.Now()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	runA := mustStart(t, js, newStartSpec(scope, fence, at))
	outboxA := allOutboxRows(t, p, runA.TraceID)
	if len(outboxA) != 2 {
		t.Fatalf("runA outbox = %d; want 2", len(outboxA))
	}
	earlier := outboxA[0].SignalID
	latest := outboxA[1].SignalID
	// Join the trace with an explicit parent naming the earlier (not latest)
	// outbox signal for the case stream's first projected fact.
	caseSpec := journal.CaseSpec{
		Fence: fence, Scope: scope, ExternalKey: "parent-" + ej1UUID(t),
		Trace: journal.TraceSpec{ID: runA.TraceID, ParentSignalID: earlier},
		First: []journal.FactDraft{tierFactDraft(at, scope)},
	}
	opened, err := js.OpenCase(ctx, caseSpec)
	if err != nil {
		t.Fatalf("OpenCase with explicit same-trace parent: %v", err)
	}
	caseRef := journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}
	if caseView, err := js.Get(ctx, caseRef); err != nil || caseView.LastSeq != 1 {
		t.Fatalf("OpenCase First last_seq = %+v, %v; want 1", caseView, err)
	}
	outbox := allOutboxRows(t, p, runA.TraceID)
	if len(outbox) != 3 {
		t.Fatalf("outbox after OpenCase = %d; want 3", len(outbox))
	}
	if outbox[2].Ordinal != 3 || outbox[2].ParentSignalID != earlier || outbox[2].ParentSignalID == latest {
		t.Fatalf("explicit parent not honoured: %+v (earlier=%s latest=%s)", outbox[2], earlier, latest)
	}
	// A later fact defaults to the trace's previous outbox signal.
	if _, err := js.Record(ctx, fence, caseRef, "decision", journal.FactDraft{
		Kind: journal.FactPolicyDecision, At: at, Payload: policyDecisionPayload("dec-parent", "allow"),
	}); err != nil {
		t.Fatalf("Record after explicit parent: %v", err)
	}
	outbox = allOutboxRows(t, p, runA.TraceID)
	if len(outbox) != 4 || outbox[3].ParentSignalID != outbox[2].SignalID {
		t.Fatalf("default parent after explicit parent = %+v", outbox)
	}
	// An external pre-existing signal may be named as the parent of a brand-new
	// trace's first projected fact (for example a group external request).
	external := ej1UUID(t)
	runBSpec := newStartSpec(scope, fence, at)
	runBSpec.Trace = journal.TraceSpec{ParentSignalID: external}
	runB := mustStart(t, js, runBSpec)
	outboxB := allOutboxRows(t, p, runB.TraceID)
	if len(outboxB) != 2 {
		t.Fatalf("runB outbox = %d; want 2", len(outboxB))
	}
	if outboxB[0].ParentSignalID != external {
		t.Fatalf("external parent = %q; want %s", outboxB[0].ParentSignalID, external)
	}
	if outboxB[1].ParentSignalID != outboxB[0].SignalID {
		t.Fatalf("second fact parent = %q; want first signal %s", outboxB[1].ParentSignalID, outboxB[0].SignalID)
	}
}
