// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

func TestOpenTurnGateLifecycleAndReplay(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	task := openTestTask(t, f.service)
	if task.TaskID != "task-1" || task.RepoRef != "target-repo" || task.WriteSetDigest == "" {
		t.Fatalf("opened task = %+v", task)
	}
	if _, err := f.service.Open(ctx, openRequest("task-1", task.BaselineCommit)); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Open = %v; want ErrConflict", err)
	}
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-manual", "agent-host"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if gate, err := f.service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil ||
		gate.Status != GateRunning || gate.Verification != VerificationNotRun {
		t.Fatalf("BeginTurn = %+v, %v", gate, err)
	}
	if _, err := f.service.BeginTurn(ctx, "task-1", "run-x", "op-x"); !errors.Is(err, ErrRunInProgress) {
		t.Fatalf("second BeginTurn = %v; want ErrRunInProgress", err)
	}
	awaiting, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
	if err != nil || awaiting.Status != GateAwaitingReview || awaiting.Verification != string(m3verify.OutcomePassed) || awaiting.Reason != "" {
		t.Fatalf("EndRun completed = %+v, %v", awaiting, err)
	}
	if f.prechecker.calls != 2 || f.verifier.calls != 2 {
		t.Fatalf("calls = precheck %d verify %d; want 2 and 2", f.prechecker.calls, f.verifier.calls)
	}
	if got := f.verifier.attemptIDs[1]; got != AutoAttemptID("run-1") {
		t.Fatalf("auto attempt id = %q; want %q", got, AutoAttemptID("run-1"))
	}
	assertTurnEvidenceChain(t, f.service, 4)
	late, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndFailed})
	if err != nil || late != awaiting || f.prechecker.calls != 2 || f.verifier.calls != 2 {
		t.Fatalf("late completion changed the terminal gate: %+v, %v", late, err)
	}
	if _, err := f.service.BeginTurn(ctx, "task-1", "run-2", "op-2"); err != nil {
		t.Fatalf("BeginTurn run-2: %v", err)
	}
	stopped, err := f.service.EndRun(ctx, "task-1", "run-2", RunEnd{Kind: RunEndStopped})
	if err != nil || stopped.Status != GateRunStopped || stopped.Verification != VerificationNotRun {
		t.Fatalf("EndRun stopped = %+v, %v", stopped, err)
	}
	if gate, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted}); err != nil ||
		gate != (Gate{}) || f.prechecker.calls != 2 || f.verifier.calls != 2 {
		t.Fatalf("late old-run completion = %+v, %v", gate, err)
	}
	if gate, _ := f.service.RunGate("task-1", "run-1"); gate.Status != "" {
		t.Fatalf("old run gate = %+v; want zero gate", gate)
	}
	replayed := f.newService(t)
	restored, err := replayed.Get(ctx, "task-1")
	if err != nil || restored.Generation != task.Generation || restored.Gate != stopped ||
		restored.LatestRunID != "run-2" || !restored.Recovered {
		t.Fatalf("replayed task = %+v, %v", restored, err)
	}
	if _, err := replayed.Open(ctx, openRequest("task-1", task.BaselineCommit)); !errors.Is(err, ErrConflict) {
		t.Fatalf("Open over a recovered live task = %v; want ErrConflict", err)
	}
	if err := replayed.Close(ctx, "task-1"); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened, err := replayed.Open(ctx, openRequest("task-1", task.BaselineCommit))
	if err != nil || reopened.Generation <= task.Generation {
		t.Fatalf("reopened task = %+v, %v; want a new generation", reopened, err)
	}
	if records, err := replayed.EvidenceRecords(ctx, "task-1"); err != nil || len(records) != 0 {
		t.Fatalf("new generation evidence = %d records, %v; want none", len(records), err)
	}
}

// assertTurnEvidenceChain checks the four-record chain of the lifecycle test:
// manual precheck, manual verification, automatic precheck, automatic verify.
func assertTurnEvidenceChain(t *testing.T, service *Service, want int) {
	t.Helper()
	records, err := service.EvidenceRecords(context.Background(), "task-1")
	if err != nil || len(records) != want {
		t.Fatalf("evidence records = %d, %v; want %d", len(records), err, want)
	}
	for i, record := range records {
		if record.Sequence != int64(i+1) || record.RecordSHA256 == "" {
			t.Fatalf("record %d sequence/digest = %+v", i, record)
		}
		if i == 0 {
			if record.PrevSHA256 != "" || record.Kind != EvidencePrecheck {
				t.Fatalf("first record = %+v", record)
			}
			continue
		}
		if record.PrevSHA256 != records[i-1].RecordSHA256 {
			t.Fatalf("record %d does not chain to the previous record", i)
		}
	}
	if records[2].Kind != EvidencePrecheck || records[3].Kind != EvidenceVerification {
		t.Fatalf("automatic evidence kinds = %q, %q", records[2].Kind, records[3].Kind)
	}
}

func TestAutoGatePrecheckFailureSkipsVerification(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	f.prechecker.result = &m3precheck.Result{Outcome: m3precheck.OutcomeNeedsHuman}
	if _, err := f.service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil {
		t.Fatalf("BeginTurn: %v", err)
	}
	gate, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
	if err != nil || gate.Status != GatePrecheckFailed || gate.Reason != PrecheckReasonNeedsHuman ||
		gate.Verification != VerificationNotRun {
		t.Fatalf("gate = %+v, %v", gate, err)
	}
	if f.verifier.calls != 0 {
		t.Fatalf("verifier calls = %d; want 0 after a failed precheck", f.verifier.calls)
	}
	records, err := f.service.EvidenceRecords(ctx, "task-1")
	if err != nil || len(records) != 1 || records[0].Kind != EvidencePrecheck {
		t.Fatalf("evidence records = %+v, %v", records, err)
	}
}

func TestAutoGateErrorArmsMapToClosedGates(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		prepare    func(*fixture)
		wantStatus GateStatus
		wantReason string
		wantVerify string
		wantCalls  int
	}{
		{
			name:       "candidate unavailable",
			prepare:    func(f *fixture) { f.workspace.candidateErr = m3workspace.ErrCandidateInvalid },
			wantStatus: GatePrecheckError, wantReason: "candidate_unavailable",
			wantVerify: VerificationNotRun, wantCalls: 0,
		},
		{
			name:       "precheck host error",
			prepare:    func(f *fixture) { f.prechecker.err = errors.New("reviewer exploded") },
			wantStatus: GatePrecheckError, wantReason: "precheck_host_error",
			wantVerify: VerificationNotRun, wantCalls: 0,
		},
		{
			name:       "verify host error",
			prepare:    func(f *fixture) { f.verifier.err = errors.New("process exploded") },
			wantStatus: GateVerificationError, wantReason: "verify_host_error",
			wantVerify: VerificationError, wantCalls: 1,
		},
		{
			name: "failed verification still awaits review",
			prepare: func(f *fixture) {
				f.verifier.result = &m3verify.Result{Outcome: m3verify.OutcomeFailed}
			},
			wantStatus: GateAwaitingReview, wantReason: string(m3verify.OutcomeFailed),
			wantVerify: string(m3verify.OutcomeFailed), wantCalls: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			openTestTask(t, f.service)
			tc.prepare(f)
			if _, err := f.service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil {
				t.Fatalf("BeginTurn: %v", err)
			}
			gate, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
			if err != nil || gate.Status != tc.wantStatus || gate.Reason != tc.wantReason ||
				gate.Verification != tc.wantVerify {
				t.Fatalf("gate = %+v, %v", gate, err)
			}
			if f.verifier.calls != tc.wantCalls {
				t.Fatalf("verifier calls = %d; want %d", f.verifier.calls, tc.wantCalls)
			}
		})
	}
}

func TestAutoGateWithoutReviewerFailsClosed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	service, err := NewService(Config{
		Store: f.store, Workspace: f.workspace, Prechecker: nil, Verifier: f.verifier,
		VerifyManifest: m3verify.Manifest{}, Now: fixedNow,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	openTestTask(t, service)
	if _, err := service.Precheck(ctx, "task-1"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Precheck without reviewer = %v; want ErrNotConfigured", err)
	}
	if _, err := service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil {
		t.Fatalf("BeginTurn: %v", err)
	}
	gate, err := service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
	if err != nil || gate.Status != GatePrecheckError || gate.Reason != "precheck_reviewer_not_configured" {
		t.Fatalf("gate = %+v, %v", gate, err)
	}
}

func TestVerifyCancellationRecordsUnboundAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	f.workspace.candidateErr = errors.New("cancelled during candidate read")
	result, err := f.service.Verify(ctx, "task-1", "attempt-cancel", "agent-host")
	if !errors.Is(err, ErrRequestCancelled) || result == nil ||
		result.Outcome != m3verify.OutcomeNotRun || !result.Candidate.Zero() {
		t.Fatalf("Verify cancelled = %+v, %v", result, err)
	}
	records, err := f.service.EvidenceRecords(context.Background(), "task-1")
	if err != nil || len(records) != 1 || records[0].Kind != EvidenceVerification || !records[0].Candidate.Zero() {
		t.Fatalf("cancelled evidence records = %+v, %v", records, err)
	}
	f.workspace.candidateErr = errors.New("git worktree broken")
	if _, err := f.service.Verify(context.Background(), "task-1", "attempt-storage", "agent-host"); !errors.Is(err, ErrCandidateRead) {
		t.Fatalf("Verify storage failure = %v; want ErrCandidateRead", err)
	}
	records, _ = f.service.EvidenceRecords(context.Background(), "task-1")
	if len(records) != 1 {
		t.Fatalf("storage failure recorded evidence: %d records", len(records))
	}
}

// TestEndRunConcurrentCompletionRunsPipelineOnce pins the per-run completion
// claim: two callers racing on the same running gate must not both enter the
// automatic precheck -> verify pipeline (one precheck, one verify, two evidence
// records) and both callers observe the same committed gate.
func TestEndRunConcurrentCompletionRunsPipelineOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	f.prechecker.started = make(chan struct{}, 4)
	f.prechecker.release = make(chan struct{})
	if _, err := f.service.BeginTurn(ctx, "task-1", "run-1", "op-1"); err != nil {
		t.Fatalf("BeginTurn: %v", err)
	}
	type endResult struct {
		gate Gate
		err  error
	}
	first := make(chan endResult, 1)
	second := make(chan endResult, 1)
	go func() {
		gate, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
		first <- endResult{gate: gate, err: err}
	}()
	select {
	case <-f.prechecker.started:
	case <-time.After(5 * time.Second):
		t.Fatal("first EndRun never entered the precheck")
	}
	go func() {
		gate, err := f.service.EndRun(ctx, "task-1", "run-1", RunEnd{Kind: RunEndCompleted})
		second <- endResult{gate: gate, err: err}
	}()
	secondEntered := false
	select {
	case <-f.prechecker.started:
		secondEntered = true
	case <-time.After(150 * time.Millisecond):
	}
	close(f.prechecker.release)
	r1 := <-first
	r2 := <-second
	if secondEntered || f.prechecker.calls != 1 || f.verifier.calls != 1 {
		t.Fatalf("concurrent EndRun entered pipeline twice: secondEntered=%t precheck=%d verify=%d",
			secondEntered, f.prechecker.calls, f.verifier.calls)
	}
	if r1.err != nil || r2.err != nil || r1.gate != r2.gate || r1.gate.Status != GateAwaitingReview {
		t.Fatalf("concurrent EndRun results = %+v / %+v; want the same awaiting_review gate", r1, r2)
	}
	records, err := f.service.EvidenceRecords(ctx, "task-1")
	if err != nil || len(records) != 2 {
		t.Fatalf("evidence records = %d, %v; want exactly 2 (one precheck, one verification)", len(records), err)
	}
}
