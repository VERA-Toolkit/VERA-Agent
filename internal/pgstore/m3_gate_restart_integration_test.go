// SPDX-License-Identifier: Apache-2.0

package pgstore

// PostgreSQL-gated EJ-3 proof that the gate/review chain continues after a
// crash+restart with a new owner epoch:
//
//   - owner epoch A opens a task (task case stream + tier declaration + task row)
//     and starts a run whose terminal run.completed fact is committed; the host
//     dies BEFORE the watcher records the gate transition (gate still running);
//   - a second owner acquires epoch B on the same scope (new dedicated advisory
//     lock, owners.epoch advanced); replay rebuilds the task state from the
//     committed case facts of the ExecutionJournal;
//   - the committed run.completed fact is read back and fed to EndRun with fence
//     B: the automatic precheck -> verification gate commits on a NEW-epoch
//     continuation case stream (D8 forbids writing the old-epoch stream), the
//     precheck/verification evidence rows and facts are one transaction, a
//     review decision then commits atomically with its binding and
//     review.decided fact, and ReviewBindings is rebuilt from durable facts by a
//     third Service instance.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

func ccTestCandidate(taskID, diffSeed string) *m3workspace.Candidate {
	sum := sha256.Sum256([]byte(diffSeed))
	manifest := m3workspace.CandidateManifest{
		SchemaVersion:       1,
		TaskID:              taskID,
		RepoRef:             "vera-agent",
		BaselineCommit:      "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
		SingleRepo:          true,
		GitlinkBumpIncluded: false,
		WriteSetDigest:      "sha256:" + strings.Repeat("ab", 32),
		WriteSetAllow:       []string{"internal/**"},
		DefaultExcluded:     []string{"build/**"},
		Files: []m3workspace.CandidateFile{{
			Path: "internal/x.go", Status: "modified", Version: "sha256:" + strings.Repeat("cd", 32),
		}},
		DiffSHA256: hex.EncodeToString(sum[:]),
		DiffBytes:  len(diffSeed),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		panic(err)
	}
	return &m3workspace.Candidate{
		TaskID:         taskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		Files:          manifest.Files,
		Diff:           diffSeed,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   raw,
	}
}

type ccTestHandle struct{ taskID string }

func (h *ccTestHandle) HandleTaskID() string { return h.taskID }

// ccTestWorkspace is the process-local worktree double. Its live handles survive
// the simulated HostService restart only in the sense the real adapter offers
// LookupTaskHandle: the replayed recovered task reattaches when the handle is
// still present in this process, which lets the test focus on the durable
// journal/gate continuation instead of git.
type ccTestWorkspace struct {
	tasks     map[string]*ccTestHandle
	candidate *m3workspace.Candidate
}

func (w *ccTestWorkspace) OpenTask(_ context.Context, spec controlledchange.TaskSpec) (controlledchange.WorkspaceHandle, error) {
	if w.tasks[spec.TaskID] != nil {
		return nil, fmt.Errorf("workspace: task %q already open", spec.TaskID)
	}
	h := &ccTestHandle{taskID: spec.TaskID}
	w.tasks[spec.TaskID] = h
	return h, nil
}

func (w *ccTestWorkspace) CloseTask(_ context.Context, taskID string, handle controlledchange.WorkspaceHandle) error {
	current := w.tasks[taskID]
	if current != nil && current == handle {
		delete(w.tasks, taskID)
	}
	return nil
}

func (w *ccTestWorkspace) Candidate(_ context.Context, taskID string) (*m3workspace.Candidate, error) {
	if w.tasks[taskID] == nil {
		return nil, m3workspace.ErrTaskClosed
	}
	if w.candidate == nil {
		return nil, m3workspace.ErrCandidateInvalid
	}
	return w.candidate, nil
}

func (w *ccTestWorkspace) HasTask(taskID string) bool { return w.tasks[taskID] != nil }

func (w *ccTestWorkspace) LookupTaskHandle(taskID string) controlledchange.WorkspaceHandle {
	if h := w.tasks[taskID]; h != nil {
		return h
	}
	return nil
}

type ccTestPrechecker struct{}

func (ccTestPrechecker) Precheck(_ context.Context, taskID string, candidate *m3workspace.Candidate) (*m3precheck.Result, error) {
	var key controlledchange.CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	return &m3precheck.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key,
		Outcome: m3precheck.OutcomePassed, EvaluatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ResultSHA256: "sha256:" + strings.Repeat("11", 32),
	}, nil
}

type ccTestVerifier struct{}

func (ccTestVerifier) Verify(_ context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, _ string) (*m3verify.Result, error) {
	var key controlledchange.CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	return &m3verify.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key, AttemptID: attemptID,
		Outcome: m3verify.OutcomePassed, CandidateStillCurrent: true,
		ResultSHA256: "sha256:" + strings.Repeat("22", 32),
	}, nil
}

func (ccTestVerifier) Unresolved(taskID string) []m3verify.Unresolved {
	return []m3verify.Unresolved{{
		ID: "unresolved-1", TaskID: taskID, Reason: "test", Owner: "host",
		Status: m3verify.UnresolvedOpen, Cleanup: m3verify.CleanupNotStarted,
	}}
}

func ccNewUUID(t *testing.T) string {
	t.Helper()
	return ej1UUID(t)
}

func TestJournalPGM3RestartContinuesGateAndRebuildsReview(t *testing.T) {
	if testing.Short() {
		t.Skip("SKIP (ExecutionJournal EJ-3 M3 restart): short mode")
	}
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fenceA := mustAcquire(t, js, scope)
	csA, err := NewChangeStore(p, js, fenceA)
	if err != nil {
		t.Fatalf("NewChangeStore(A): %v", err)
	}
	csA.WithClock(clock.Now)
	reviews := p.NewStore()
	taskID := "task-ej3-restart-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-one\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	newService := func(cs *ChangeStore, now func() time.Time) *controlledchange.Service {
		t.Helper()
		svc, err := controlledchange.NewService(controlledchange.Config{
			Store: cs, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
			Reviews: reviews, VerifyManifest: m3verify.Manifest{}, Now: now,
		})
		if err != nil {
			t.Fatalf("controlledchange.NewService: %v", err)
		}
		return svc
	}
	svcA := newService(csA, clock.Now)
	traceA := ccNewUUID(t)
	task, err := svcA.Open(ctx, controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: traceA,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	jobID := ccNewUUID(t)
	sessionID := ccNewUUID(t)
	turnID := ccNewUUID(t)
	messageID := ccNewUUID(t)
	at := clock.Now()
	runRef := journal.StreamRef{Kind: journal.KindRun, ID: ""}
	opened, err := js.Start(ctx, journal.StartSpec{
		Fence: fenceA, Scope: scope, SessionID: sessionID, TurnID: turnID, RunID: jobID,
		MessageID: messageID, RequestOperationID: "req-" + jobID, InputOperationID: "in-" + jobID,
		Trace: journal.TraceSpec{ID: traceA},
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 2}},
			{Kind: journal.FactRunStarted, At: at},
		},
	})
	if err != nil {
		t.Fatalf("journal.Start(run): %v", err)
	}
	runRef.ID = opened.Stream.ID
	if _, err := js.Record(ctx, fenceA, runRef, "", journal.FactDraft{
		Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": messageID},
	}); err != nil {
		t.Fatalf("Record(message.started): %v", err)
	}
	if finished, err := js.Finish(ctx, fenceA, runRef, journal.Outcome{
		Terminal: journal.TerminalCompleted, Summary: "done",
		OpKey: journal.OpKey("finish-" + jobID),
	}); err != nil || finished.State != journal.StateCompleted {
		t.Fatalf("Finish(run completed) = %+v, %v", finished, err)
	}
	if gate, err := svcA.BeginTurn(ctx, taskID, jobID, "op-turn-1"); err != nil || gate.Status != controlledchange.GateRunning {
		t.Fatalf("BeginTurn = %+v, %v; want running", gate, err)
	}
	if got, err := svcA.Get(ctx, taskID); err != nil || got.Generation != task.Generation || got.Gate.Status != controlledchange.GateRunning {
		t.Fatalf("task before crash = %+v, %v; want gate running", got, err)
	}
	// ---- crash: the host dies before EndRun commits the gate transition. ----
	// A new process acquires the scope ownership: its own dedicated advisory
	// lock/connection advances the epoch. The old JournalStore is closed (its
	// session lock released) to model the old process being gone.
	if err := js.Close(); err != nil {
		t.Fatalf("close old journal store: %v", err)
	}
	jsB := NewJournal(p, WithJournalClock(clock.Now), WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = jsB.Close() })
	fenceB, err := jsB.AcquireOwner(ctx, scope)
	if err != nil {
		t.Fatalf("AcquireOwner(B): %v", err)
	}
	if fenceB.Epoch != fenceA.Epoch+1 {
		t.Fatalf("new owner epoch = %d; want %d", fenceB.Epoch, fenceA.Epoch+1)
	}
	csB, err := NewChangeStore(p, jsB, fenceB)
	if err != nil {
		t.Fatalf("NewChangeStore(B): %v", err)
	}
	csB.WithClock(clock.Now)
	svcB := newService(csB, clock.Now)
	replayed, err := svcB.Get(ctx, taskID)
	if err != nil {
		t.Fatalf("Get recovered task after restart: %v", err)
	}
	if !replayed.Recovered || replayed.Generation != task.Generation || replayed.Gate.Status != controlledchange.GateRunning {
		t.Fatalf("recovered task = %+v; want recovered generation %d with gate running", replayed, task.Generation)
	}
	// The committed run terminal fact is durable and readable by the new owner.
	runView, err := jsB.Get(ctx, runRef)
	if err != nil || runView.State != journal.StateCompleted || runView.TerminalSeq == 0 {
		t.Fatalf("committed run terminal fact after restart = %+v, %v; want completed", runView, err)
	}
	// Feed the committed terminal fact into the gate (the watcher's EndRun).
	gate, err := svcB.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted})
	if err != nil {
		t.Fatalf("EndRun after restart: %v", err)
	}
	if gate.Status != controlledchange.GateAwaitingReview || gate.Verification != string(m3verify.OutcomePassed) {
		t.Fatalf("gate after restart continuation = %+v; want awaiting_review/passed", gate)
	}
	// The continuation committed on a NEW-epoch case stream (D8): the old
	// epoch stream is never written by the new owner.
	var oldStreamID, oldTraceID string
	if err := p.pool.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND external_key=$2`, scope,
		journal.TaskCaseExternalKey(taskID, task.Generation)).Scan(&oldStreamID, &oldTraceID); err != nil {
		t.Fatalf("read initial task case stream: %v", err)
	}
	var contID, contTrace string
	var contEpoch int64
	contKey := fmt.Sprintf("%s:epoch:%d", journal.TaskCaseExternalKey(taskID, task.Generation), fenceB.Epoch)
	if err := p.pool.QueryRow(ctx, `SELECT stream_id::text, trace_id::text, owner_epoch FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND external_key=$2`, scope, contKey).Scan(&contID, &contTrace, &contEpoch); err != nil {
		t.Fatalf("read continuation task case stream: %v", err)
	}
	if contID == oldStreamID || contTrace == oldTraceID || contEpoch != fenceB.Epoch {
		t.Fatalf("continuation stream = %s trace %s epoch %d; want a new stream/trace of epoch %d", contID, contTrace, contEpoch, fenceB.Epoch)
	}
	oldFacts, err := jsB.Facts(ctx, journal.StreamRef{Kind: journal.KindCase, ID: oldStreamID}, 0)
	if err != nil {
		t.Fatalf("read old task facts: %v", err)
	}
	oldSeq := int64(0)
	if n := len(oldFacts); n > 0 {
		oldSeq = oldFacts[n-1].Seq
	}
	// Evidence + awaiting_review gate committed on the new-epoch stream.
	contFacts, err := jsB.Facts(ctx, journal.StreamRef{Kind: journal.KindCase, ID: contID}, 0)
	if err != nil {
		t.Fatalf("read continuation facts: %v", err)
	}
	kinds := make([]journal.FactKind, 0, len(contFacts))
	for _, f := range contFacts {
		kinds = append(kinds, f.Kind)
	}
	evCount := 0
	for _, k := range kinds {
		if k == journal.FactEvidenceRecorded {
			evCount++
		}
	}
	if evCount != 2 || kinds[len(kinds)-1] != journal.FactGateTransitioned {
		t.Fatalf("continuation fact kinds = %v; want precheck+verification evidence then gate.transitioned", kinds)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1 AND generation=$2`, taskID, task.Generation); n != 2 {
		t.Fatalf("cc_evidence rows after restart gate = %d; want 2", n)
	}
	// R1/D8: the new owner cannot write the old-epoch stream, and the old fence
	// is refused; both zero-write.
	oldRef := journal.StreamRef{Kind: journal.KindCase, ID: oldStreamID}
	probe := journal.FactDraft{Kind: journal.FactGateTransitioned, At: clock.Now(),
		Payload: map[string]any{"task_id": taskID, "generation": task.Generation, "run_id": jobID, "gate": map[string]any{"status": "running"}, "at": clock.Now().Format(time.RFC3339Nano)}}
	if _, err := jsB.Record(ctx, fenceB, oldRef, "", probe); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("new epoch write to old-epoch case stream = %v; want ErrFenced", err)
	}
	if _, err := jsB.Record(ctx, fenceA, oldRef, "", probe); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("old fence write after new owner = %v; want ErrFenced", err)
	}
	if facts, _ := jsB.Facts(ctx, oldRef, 0); len(facts) != len(oldFacts) || (len(facts) > 0 && facts[len(facts)-1].Seq != oldSeq) {
		t.Fatalf("old-epoch task facts changed after fenced attempts: %d -> %d", len(oldFacts), len(facts))
	}
	// ---- human review after the restart commits on the new-epoch case stream. ----
	decided, err := svcB.Decide(ctx, controlledchange.DecideRequest{
		Scope: sessioninput.Scope(scope), OperationID: "op-review-restart",
		CandidateManifest: candidate.ManifestJSON, Decision: m3review.DecisionAccept,
		Reason: "reviewed after restart", Actor: "reviewer",
	})
	if err != nil {
		t.Fatalf("Decide after restart: %v", err)
	}
	if !decided.Bound || decided.EvidenceSource != "module" {
		t.Fatalf("review after restart = %+v; want a module-bound decision", decided)
	}
	// Idempotent replay of the operation returns the original decision and adds
	// no fact (the review row, binding and review.decided fact were one tx).
	again, err := svcB.Decide(ctx, controlledchange.DecideRequest{
		Scope: sessioninput.Scope(scope), OperationID: "op-review-restart",
		CandidateManifest: candidate.ManifestJSON, Decision: m3review.DecisionAccept,
		Reason: "reviewed after restart", Actor: "reviewer",
	})
	if err != nil || !again.Replayed || again.Record.DecisionID != decided.Record.DecisionID {
		t.Fatalf("review replay = %+v, %v; want original decision replayed", again, err)
	}
	contFacts, err = jsB.Facts(ctx, journal.StreamRef{Kind: journal.KindCase, ID: contID}, 0)
	if err != nil {
		t.Fatalf("read continuation facts after review: %v", err)
	}
	last := contFacts[len(contFacts)-1]
	if last.Kind != journal.FactReviewDecided || len(last.Evidence) == 0 {
		t.Fatalf("last continuation fact = %s evidence %d; want review.decided with evidence refs", last.Kind, len(last.Evidence))
	}
	reviewFacts := 0
	for _, f := range contFacts {
		if f.Kind == journal.FactReviewDecided {
			reviewFacts++
		}
	}
	if reviewFacts != 1 {
		t.Fatalf("review.decided facts after replay = %d; want 1", reviewFacts)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.review_decisions WHERE scope=$1 AND operation_id='op-review-restart'`, scope); n != 1 {
		t.Fatalf("agent.review_decisions rows = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_review_bindings WHERE decision_id=$1::uuid`, decided.Record.DecisionID); n != 1 {
		t.Fatalf("cc_review_bindings rows = %d; want 1", n)
	}
	// A third Service (another restart) rebuilds ReviewBindings and the task
	// state from the durable facts alone.
	csC, err := NewChangeStore(p, jsB, fenceB)
	if err != nil {
		t.Fatalf("NewChangeStore(C): %v", err)
	}
	csC.WithClock(clock.Now)
	svcC := newService(csC, clock.Now)
	bindings := svcC.ReviewBindings(taskID)
	if len(bindings) != 1 || bindings[0].DecisionID != decided.Record.DecisionID ||
		bindings[0].RecordSHA256 != decided.Record.RecordSHA256 || !bindings[0].Bound ||
		len(bindings[0].EvidenceRefs) == 0 {
		t.Fatalf("rebuilt ReviewBindings after restart = %+v; want the committed binding with evidence refs", bindings)
	}
	restored, err := svcC.Get(ctx, taskID)
	if err != nil || restored.Gate.Status != controlledchange.GateAwaitingReview {
		t.Fatalf("task after second restart = %+v, %v; want awaiting_review", restored, err)
	}
	_ = restored
	_ = task
}
