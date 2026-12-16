// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
)

// A: an invalid Prechecker/Verifier result must fail before any journal append,
// so the durable chain never accepts an event that replay would reject.
func TestInvalidEvidenceResultRejectedBeforeJournalAppend(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	f.prechecker.rawResult = true
	f.prechecker.result = &m3precheck.Result{
		SchemaVersion: 1, TaskID: "task-1", Candidate: f.workspace.candidate.Key(),
		Outcome: m3precheck.OutcomePassed, // ResultSHA256 is empty: invalid evidence
	}
	if _, err := f.service.Precheck(ctx, "task-1"); err == nil {
		t.Fatal("invalid precheck evidence was accepted")
	}
	f.verifier.rawResult = true
	f.verifier.result = &m3verify.Result{
		SchemaVersion: 1, TaskID: "task-1", Candidate: f.workspace.candidate.Key(),
		Outcome: m3verify.OutcomePassed, CandidateStillCurrent: true, // ResultSHA256 empty
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-1", "agent-host"); err == nil {
		t.Fatal("invalid verification evidence was accepted")
	}
	if records, err := f.service.EvidenceRecords(ctx, "task-1"); err != nil || len(records) != 0 {
		t.Fatalf("invalid results appended evidence: %+v, %v", records, err)
	}
	_ = f.newService(t)
	// The automatic gate must also refuse the invalid precheck result without
	// writing it; the gate records the bounded host error instead.
	if _, err := f.service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil {
		t.Fatalf("BeginTurn: %v", err)
	}
	gate, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
	if err != nil || gate.Status != GatePrecheckError || gate.Reason != "precheck_host_error" {
		t.Fatalf("gate with invalid precheck result = %+v, %v", gate, err)
	}
	if records, err := f.service.EvidenceRecords(ctx, "task-1"); err != nil || len(records) != 0 {
		t.Fatalf("automatic gate appended invalid evidence: %+v, %v", records, err)
	}
	_ = f.newService(t)
}

// B: once workspace cleanup succeeded, task.closed append failure makes reads
// report unknown_task and Close retryable without touching the adapter again.
func TestCloseRetryAfterJournalFailureKeepsReadsUnknown(t *testing.T) {
	ctx := context.Background()
	store := &failKindStore{Store: NewMemoryStore(), failKind: EventTaskClosed, remaining: 1}
	f := newFixture(t, store)
	task := openTestTask(t, f.service)
	if err := f.service.Close(ctx, "task-1"); err == nil {
		t.Fatal("Close succeeded despite injected task.closed append failure")
	}
	if _, err := f.service.Get(ctx, "task-1"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("Get during pending close = %v; want ErrTaskNotFound", err)
	}
	if _, err := f.service.Evidence(ctx, "task-1"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("Evidence during pending close = %v; want ErrTaskNotFound", err)
	}
	if _, _, err := f.service.LiveTask(ctx, "task-1"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("LiveTask during pending close = %v; want ErrTaskNotFound", err)
	}
	if _, err := f.service.Open(ctx, openRequest("task-1", task.BaselineCommit)); !errors.Is(err, ErrConflict) {
		t.Fatalf("Open during pending close = %v; want ErrConflict", err)
	}
	if f.workspace.closeCalls != 1 {
		t.Fatalf("adapter close calls = %d; want 1", f.workspace.closeCalls)
	}
	if err := f.service.Close(ctx, "task-1"); err != nil {
		t.Fatalf("Close retry: %v", err)
	}
	if f.workspace.closeCalls != 1 {
		t.Fatalf("Close retry called the adapter again: calls=%d", f.workspace.closeCalls)
	}
	reopened, err := f.service.Open(ctx, openRequest("task-1", task.BaselineCommit))
	if err != nil || reopened.Generation <= task.Generation {
		t.Fatalf("Open after close retry = %+v, %v", reopened, err)
	}
	_ = f.newService(t)
}

// C1: the opening reservation stays held through rollback, so a concurrent
// second Open gets ErrConflict and cannot replace the live handle being rolled
// back. The rollback closes exactly the handle the failed Open created.
func TestOpenRollbackHoldsReservationUntilExactHandleClosed(t *testing.T) {
	ctx := context.Background()
	store := &failKindStore{Store: NewMemoryStore(), failKind: EventTaskOpened, remaining: 1}
	f := newFixture(t, store)
	f.workspace.closeStarted = make(chan struct{}, 1)
	f.workspace.closeGate = make(chan struct{})
	first := make(chan error, 1)
	go func() {
		_, err := f.service.Open(ctx, openRequest("task-1", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"))
		first <- err
	}()
	select {
	case <-f.workspace.closeStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("rollback never entered the adapter close")
	}
	if _, err := f.service.Open(ctx, openRequest("task-1", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1")); !errors.Is(err, ErrConflict) {
		t.Fatalf("second Open during rollback = %v; want ErrConflict", err)
	}
	close(f.workspace.closeGate)
	if err := <-first; err == nil {
		t.Fatal("first Open unexpectedly succeeded despite injected task.opened failure")
	}
	if f.workspace.closeCalls != 1 || f.workspace.HasTask("task-1") {
		t.Fatalf("rollback state: closeCalls=%d hasTask=%t", f.workspace.closeCalls, f.workspace.HasTask("task-1"))
	}
	if _, err := f.service.Get(ctx, "task-1"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("failed Open leaked a task: %v", err)
	}
	if task, err := f.service.Open(ctx, openRequest("task-1", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1")); err != nil {
		t.Fatalf("Open after rollback completion: %v", err)
	} else if task.TaskID != "task-1" {
		t.Fatalf("reopened task = %+v", task)
	}
}

// C2: when the rollback close itself fails, the pending rollback keeps the id
// reserved (reads still unknown) and the next Open retries that rollback before
// opening a new handle.
func TestOpenRollbackFailureStaysPendingAndRetries(t *testing.T) {
	ctx := context.Background()
	store := &failKindStore{Store: NewMemoryStore(), failKind: EventTaskOpened, remaining: 1}
	f := newFixture(t, store)
	f.workspace.closeErr = errors.New("rollback cleanup failed")
	f.workspace.closeErrOnce = true
	if _, err := f.service.Open(ctx, openRequest("task-1", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1")); err == nil {
		t.Fatal("first Open unexpectedly succeeded")
	}
	f.service.mu.Lock()
	pending := len(f.service.rollbacks) == 1 && f.service.opening["task-1"]
	f.service.mu.Unlock()
	if !pending {
		t.Fatal("failed rollback did not retain the pending state and reservation")
	}
	if !f.workspace.HasTask("task-1") {
		t.Fatal("failed rollback unexpectedly removed the live handle")
	}
	if _, err := f.service.Get(ctx, "task-1"); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("Get with pending rollback = %v; want ErrTaskNotFound", err)
	}
	task, err := f.service.Open(ctx, openRequest("task-1", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"))
	if err != nil {
		t.Fatalf("Open retry after failed rollback: %v", err)
	}
	if task.TaskID != "task-1" || f.workspace.closeCalls != 2 {
		t.Fatalf("retry result task=%+v closeCalls=%d; want task-1 and 2 adapter close calls", task, f.workspace.closeCalls)
	}
	if err := f.service.Close(ctx, "task-1"); err != nil {
		t.Fatalf("Close after rollback retry: %v", err)
	}
}

func TestWorkspaceHandleIdentityGuardsCloseAndDuplicateOpen(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	handle := f.workspace.LookupTaskHandle("task-1")
	if handle == nil {
		t.Fatal("fixture has no live handle")
	}
	wrong := &fakeHandle{taskID: "task-1"}
	if err := f.workspace.CloseTask(ctx, "task-1", wrong); err == nil {
		t.Fatal("a mismatched handle closed the live task")
	}
	if !f.workspace.HasTask("task-1") {
		t.Fatal("mismatched close dropped the live handle")
	}
	if _, err := f.workspace.OpenTask(ctx, TaskSpec{TaskID: "task-1"}); err == nil {
		t.Fatal("OpenTask overwrote an existing live handle")
	}
	if f.workspace.LookupTaskHandle("task-1") != handle {
		t.Fatal("live handle identity changed after duplicate open attempt")
	}
}

// D/N1: a module review decision persisted by the review store but failing to
// journal its binding is idempotently repaired on retry when the module packet
// is still identical and a durable review.prepared intent proves provenance.
func TestReviewBindingRepairAfterJournalFailure(t *testing.T) {
	ctx := context.Background()
	store := &failKindStore{Store: NewMemoryStore(), failKind: EventReviewBound, remaining: 1}
	f := newFixture(t, store)
	openTestTask(t, f.service)
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-1", "agent-host"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	request := DecideRequest{
		Scope: testScope, OperationID: "op-repair", CandidateManifest: f.workspace.candidate.ManifestJSON,
		Decision: m3review.DecisionAccept, Reason: "reviewed", Actor: "dev:local",
	}
	if _, err := f.service.Decide(ctx, request); err == nil {
		t.Fatal("first Decide succeeded despite injected review.bound failure")
	}
	if len(f.service.ReviewBindings("task-1")) != 0 {
		t.Fatal("review binding exists despite injected failure")
	}
	if got := countJournalEvents(t, f.store, EventReviewPrepared); got != 1 {
		t.Fatalf("review.prepared intents after first failed binding = %d; want 1", got)
	}
	existing, found, err := f.reviews.LatestDecisionByCandidate(ctx, testScope, "task-1", f.workspace.candidate.Key().ManifestSHA256)
	if err != nil || !found {
		t.Fatalf("review store existing decision = found=%t, %v", found, err)
	}
	if len(existing.Evidence) != 5 {
		t.Fatalf("existing decision evidence classes = %d; want 5", len(existing.Evidence))
	}
	var packet reviewClassPacket
	if err := json.Unmarshal([]byte(existing.Evidence[0].Content), &packet); err != nil {
		t.Fatalf("decode existing evidence packet: %v", err)
	}
	originalDigest := packet.EvidenceSHA256
	if originalDigest == "" {
		t.Fatal("existing module packet has no evidence digest")
	}
	repair, err := f.service.Decide(ctx, request)
	if err != nil || !repair.Replayed || !repair.Bound || repair.Record.DecisionID != existing.DecisionID ||
		repair.EvidenceSource != "module" {
		t.Fatalf("repaired Decide = %+v, %v; want replayed existing decision", repair, err)
	}
	bindings := f.service.ReviewBindings("task-1")
	if len(bindings) != 1 || bindings[0].DecisionID != existing.DecisionID ||
		bindings[0].EvidenceSHA256 != originalDigest {
		t.Fatalf("repaired bindings = %+v; want one binding with original digest %s", bindings, originalDigest)
	}
	again, err := f.service.Decide(ctx, request)
	if err != nil || !again.Replayed || len(f.service.ReviewBindings("task-1")) != 1 {
		t.Fatalf("third Decide not idempotent: %+v, %v, bindings=%d", again, err, len(f.service.ReviewBindings("task-1")))
	}
	if got := countJournalEvents(t, f.store, EventReviewPrepared); got != 1 {
		t.Fatalf("binding repair/retries grew review.prepared intents to %d; want 1", got)
	}
	_ = f.newService(t)
}

// N1: when evidence moved on, repair must refuse to rebind the existing record;
// restoring the exact original packet makes retry recover the original decision.
func TestReviewRepairRefusesChangedEvidenceUntilOriginalPacketReturns(t *testing.T) {
	ctx := context.Background()
	store := &failKindStore{Store: NewMemoryStore(), failKind: EventReviewBound, remaining: 1}
	f := newFixture(t, store)
	openTestTask(t, f.service)
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-1", "agent-host"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	request := DecideRequest{
		Scope: testScope, OperationID: "op-repair-negative", CandidateManifest: f.workspace.candidate.ManifestJSON,
		Decision: m3review.DecisionAccept, Reason: "reviewed", Actor: "dev:local",
	}
	if _, err := f.service.Decide(ctx, request); err == nil {
		t.Fatal("first Decide succeeded despite injected review.bound failure")
	}
	existing, found, err := f.reviews.LatestDecisionByCandidate(ctx, testScope, "task-1", f.workspace.candidate.Key().ManifestSHA256)
	if err != nil || !found {
		t.Fatalf("existing decision = found=%t, %v", found, err)
	}
	// Move evidence on: the rebuilt packet differs from the stored one.
	f.prechecker.result = &m3precheck.Result{
		Outcome: m3precheck.OutcomePassed, ResultSHA256: "sha256:" + strings.Repeat("33", 32),
	}
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("second Precheck: %v", err)
	}
	if _, err := f.service.Decide(ctx, request); !errors.Is(err, ErrReviewOriginUnproven) {
		t.Fatalf("repair with changed evidence = %v; want ErrReviewOriginUnproven", err)
	}
	if bindings := f.service.ReviewBindings("task-1"); len(bindings) != 0 {
		t.Fatalf("changed-evidence repair bound the decision: %+v", bindings)
	}
	// Restore the exact original precheck result: the current packet matches the
	// stored packet again and the original durable intent allows recovery.
	f.prechecker.result = &m3precheck.Result{
		SchemaVersion: 1, Outcome: m3precheck.OutcomePassed,
		EvaluatedAt: "2026-12-16T09:00:00Z", ResultSHA256: "sha256:" + strings.Repeat("11", 32),
	}
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("restoring Precheck: %v", err)
	}
	recovered, err := f.service.Decide(ctx, request)
	if err != nil || !recovered.Replayed || !recovered.Bound || recovered.Record.DecisionID != existing.DecisionID ||
		recovered.EvidenceSource != "module" {
		t.Fatalf("recovery after restoring original packet = %+v, %v", recovered, err)
	}
	bindings := f.service.ReviewBindings("task-1")
	if len(bindings) != 1 || bindings[0].DecisionID != existing.DecisionID {
		t.Fatalf("recovered bindings = %+v", bindings)
	}
}

// S3: a failed terminal gate commit retains the already-evaluated gate; a
// sequential retry commits it without rerunning precheck/verify or appending
// duplicate evidence.
func TestEndRunCommitRetryReusesPreparedGate(t *testing.T) {
	ctx := context.Background()
	store := &failKindStore{Store: NewMemoryStore()}
	f := newFixture(t, store)
	openTestTask(t, f.service)
	if _, err := f.service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil {
		t.Fatalf("BeginTurn: %v", err)
	}
	store.mu.Lock()
	store.failKind = EventGateChanged
	store.remaining = 1
	store.mu.Unlock()
	if _, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted}); err == nil {
		t.Fatal("first EndRun succeeded despite injected terminal gate append failure")
	}
	if f.prechecker.calls != 1 || f.verifier.calls != 1 {
		t.Fatalf("pipeline calls after failed commit = precheck %d verify %d; want 1/1", f.prechecker.calls, f.verifier.calls)
	}
	if gate, err := f.service.RunGate("task-1", "run-1"); err != nil || gate.Status != GateRunning {
		t.Fatalf("gate after failed commit = %+v, %v; want still running", gate, err)
	}
	retry, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
	if err != nil || retry.Status != GateAwaitingReview || retry.Verification != string(m3verify.OutcomePassed) {
		t.Fatalf("retry EndRun = %+v, %v", retry, err)
	}
	if f.prechecker.calls != 1 || f.verifier.calls != 1 {
		t.Fatalf("retry reran pipeline: precheck %d verify %d; want 1/1", f.prechecker.calls, f.verifier.calls)
	}
	records, err := f.service.EvidenceRecords(ctx, "task-1")
	if err != nil || len(records) != 2 {
		t.Fatalf("evidence records after retry = %d, %v; want 2 (no duplicates)", len(records), err)
	}
}

// S6: the prepared gate retry must use the same run end kind and is dropped
// when the task closes.
func TestPreparedGateRejectsKindMismatchAndClearsOnClose(t *testing.T) {
	ctx := context.Background()
	store := &failKindStore{Store: NewMemoryStore()}
	f := newFixture(t, store)
	openTestTask(t, f.service)
	if _, err := f.service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil {
		t.Fatalf("BeginTurn: %v", err)
	}
	store.mu.Lock()
	store.failKind = EventGateChanged
	store.remaining = 1
	store.mu.Unlock()
	if _, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted}); err == nil {
		t.Fatal("first EndRun succeeded despite injected terminal gate append failure")
	}
	if _, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndFailed}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatched prepared gate retry = %v; want ErrInvalid", err)
	}
	if f.prechecker.calls != 1 || f.verifier.calls != 1 {
		t.Fatalf("mismatched retry ran pipeline: precheck %d verify %d", f.prechecker.calls, f.verifier.calls)
	}
	f.service.mu.Lock()
	pending := len(f.service.pendingGates)
	f.service.mu.Unlock()
	if pending != 1 {
		t.Fatalf("pendingGates = %d; want 1 prepared entry", pending)
	}
	if err := f.service.Close(ctx, "task-1"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	f.service.mu.Lock()
	pending = len(f.service.pendingGates)
	f.service.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pendingGates after Close = %d; want 0", pending)
	}
}

// I2: NewService closes the injected FileStore when journal replay fails, so the
// exclusive writer lock cannot leak into a later open attempt.
func TestNewServiceReplayFailureReleasesFileStoreLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	store, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	record, err := newJournalRecord(1, "", EventTaskOpened, map[string]any{}) // semantically invalid Task
	if err != nil {
		t.Fatalf("newJournalRecord: %v", err)
	}
	if err := store.Append(ctx, record); err != nil {
		t.Fatalf("seed invalid journal: %v", err)
	}
	f := &fixture{
		store: store, workspace: newFakeWorkspace("task-1"),
		prechecker: &fakePrechecker{}, verifier: &fakeVerifier{}, reviews: newMemoryReviewStore(),
	}
	if _, err := NewService(f.config()); !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("NewService with invalid journal = %v; want ErrStoreCorrupt", err)
	}
	reopened, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore after failed NewService = %v; writer lock leaked", err)
	}
	_ = reopened.Close()
}

// F: a cancelled request still records its not_run verification attempt through
// a detached bounded context, even when the Store refuses cancelled contexts.
func TestCancelledVerifyEvidenceUsesDetachedStoreContext(t *testing.T) {
	store := &ctxCheckingStore{Store: NewMemoryStore()}
	f := newFixture(t, store)
	openTestTask(t, f.service)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.workspace.candidateErr = errors.New("candidate read cancelled")
	result, err := f.service.Verify(ctx, "task-1", "attempt-cancel", "host")
	if !errors.Is(err, ErrRequestCancelled) || result == nil || result.Outcome != m3verify.OutcomeNotRun {
		t.Fatalf("cancelled Verify = %+v, %v", result, err)
	}
	records, err := f.service.EvidenceRecords(context.Background(), "task-1")
	if err != nil || len(records) != 1 || records[0].Kind != EvidenceVerification {
		t.Fatalf("cancelled evidence records = %+v, %v", records, err)
	}
	_ = f.newService(t)
}

// G: LiveTask atomically pairs the Task snapshot with its live handle; after a
// restart with no live handle, Open retires the recovered task and starts a new
// generation without pairing the old domain record to a new handle.
func TestLiveTaskHandleIdentityAndRecoveredRetire(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	task := openTestTask(t, f.service)
	live, handle, err := f.service.LiveTask(ctx, "task-1")
	if err != nil || live.Generation != task.Generation || handle == nil || handle.HandleTaskID() != "task-1" {
		t.Fatalf("LiveTask = %+v, %v, %v", live, handle, err)
	}
	replayed := f.newService(t)
	restored, restoredHandle, err := replayed.LiveTask(ctx, "task-1")
	if err != nil || restored.Generation != task.Generation || restoredHandle == nil || restoredHandle != handle {
		t.Fatalf("replayed LiveTask = %+v, %v, %v; want same handle identity", restored, restoredHandle, err)
	}
	// Simulate a fresh process: same journal, a new adapter with no live handle.
	restarted := &fixture{
		store: f.store, workspace: newFakeWorkspace("task-1"),
		prechecker: &fakePrechecker{}, verifier: &fakeVerifier{}, reviews: newMemoryReviewStore(),
	}
	restartedService := restarted.newService(t)
	recovered, recoveredHandle, err := restartedService.LiveTask(ctx, "task-1")
	if err != nil || !recovered.Recovered || recoveredHandle != nil {
		t.Fatalf("restarted LiveTask = %+v, %v, %v; want recovered task with no live handle", recovered, recoveredHandle, err)
	}
	reopened, err := restartedService.Open(ctx, openRequest("task-1", task.BaselineCommit))
	if err != nil || reopened.Generation <= task.Generation {
		t.Fatalf("reopen over recovered task = %+v, %v", reopened, err)
	}
	if _, _, err := restartedService.LiveTask(ctx, "task-1"); err != nil {
		t.Fatalf("LiveTask after reopen: %v", err)
	}
}
