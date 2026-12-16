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
	"sync"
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
	"github.com/VERA-Toolkit/VERA-Core/contracts"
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
		Outcome: m3precheck.OutcomePassed, EvaluatedAt: "2026-12-16T09:00:00Z",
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
		StartedAt: "2026-12-16T09:00:00Z", FinishedAt: "2026-12-16T09:00:01Z",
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
	latest, err := jsB.LatestTaskCaseStream(ctx, scope, taskID, task.Generation)
	if err != nil || latest.ID != contID || latest.TraceID != contTrace || latest.OwnerEpoch != fenceB.Epoch {
		t.Fatalf("LatestTaskCaseStream after restart = %+v, %v; want the new-epoch continuation stream %s (policy face resolution)", latest, err, contID)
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

// ccAmbiguousStore wraps the real ChangeStore and returns an "ambiguous commit"
// error AFTER the underlying transaction committed, once, for the armed event.
// It models a lost COMMIT acknowledgement (the caller sees an error while the
// domain row, fact and op receipt are already durable).
type ccAmbiguousStore struct {
	inner controlledchange.Store
	mu    sync.Mutex
	arm   func(controlledchange.JournalRecord) bool
	fired int
	// failCommittedRead makes CommittedTaskOpened fail once (the ambiguous task
	// open is then surfaced to the caller; the retry resolves it).
	failCommittedRead bool
	// failEvidenceReadAfterAppend makes the first CommittedEvidence read AFTER
	// an ambiguous evidence append fail once (so the ambiguous error surfaces to
	// the caller and the retry must reconcile against the committed chain).
	failEvidenceReadAfterAppend bool
	failNextEvidenceRead        bool
}

func (a *ccAmbiguousStore) Append(ctx context.Context, record controlledchange.JournalRecord) error {
	if err := a.inner.Append(ctx, record); err != nil {
		return err
	}
	a.mu.Lock()
	armed := a.arm != nil && a.arm(record)
	if armed {
		a.fired++
		a.arm = nil
		if a.failEvidenceReadAfterAppend {
			a.failNextEvidenceRead = true
		}
	}
	a.mu.Unlock()
	if armed {
		return errors.New("injected ambiguous commit error after the transaction committed")
	}
	return nil
}

func (a *ccAmbiguousStore) Replay(ctx context.Context) ([]controlledchange.JournalRecord, error) {
	return a.inner.Replay(ctx)
}

func (a *ccAmbiguousStore) CommittedTaskOpened(ctx context.Context, taskID string) (json.RawMessage, bool, error) {
	a.mu.Lock()
	if a.failCommittedRead {
		a.failCommittedRead = false
		a.mu.Unlock()
		return nil, false, errors.New("injected read failure after the ambiguous task open")
	}
	a.mu.Unlock()
	reader, ok := a.inner.(controlledchange.TaskOpenedReader)
	if !ok {
		return nil, false, nil
	}
	return reader.CommittedTaskOpened(ctx, taskID)
}

func (a *ccAmbiguousStore) CommittedEvidence(ctx context.Context, taskID string, generation int64) ([]controlledchange.EvidenceRecord, bool, error) {
	a.mu.Lock()
	if a.failNextEvidenceRead {
		a.failNextEvidenceRead = false
		a.mu.Unlock()
		return nil, false, errors.New("injected evidence read failure after the ambiguous evidence commit")
	}
	a.mu.Unlock()
	reader, ok := a.inner.(controlledchange.EvidenceReader)
	if !ok {
		return nil, false, nil
	}
	return reader.CommittedEvidence(ctx, taskID, generation)
}

func ccGateStatusOfRecord(t *testing.T, record controlledchange.JournalRecord) string {
	t.Helper()
	if record.Kind != controlledchange.EventGateChanged {
		return ""
	}
	var ev struct {
		Gate struct {
			Status string `json:"status"`
		} `json:"gate"`
	}
	if err := json.Unmarshal(record.Payload, &ev); err != nil {
		t.Fatalf("decode gateChangedEvent: %v", err)
	}
	return ev.Gate.Status
}

// TestJournalPGM3AmbiguousCommitRetryIsIdempotent proves F1: when a
// ControlledChange case event commits but the caller receives an ambiguous
// commit error, the retry (which regenerates the event At/ClosedAt) is treated
// as an idempotent replay by the stable semantic op key instead of failing
// with ErrConflict, and the live in-memory state catches up with the durable
// domain row/fact. Both the gate (EndRun -> commitGate) and the close
// (Close -> task.closed) ambiguous windows are exercised on real PostgreSQL.
func TestJournalPGM3AmbiguousCommitRetryIsIdempotent(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	realStore, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	realStore.WithClock(clock.Now)
	amb := &ccAmbiguousStore{inner: realStore}
	taskID := "task-ej3-ambig-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-ambig\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: amb, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	task, err := svc.Open(ctx, controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	jobID := ccNewUUID(t)
	// ---- evidence ambiguous commit: wrap the first evidence.appended event. ----
	amb.mu.Lock()
	amb.arm = func(record controlledchange.JournalRecord) bool {
		return record.Kind == controlledchange.EventEvidenceAppended
	}
	amb.failEvidenceReadAfterAppend = true
	amb.mu.Unlock()
	if _, err := svc.Precheck(ctx, taskID); err == nil {
		t.Fatal("first Precheck returned nil; the armed ambiguous evidence commit error should surface")
	}
	evidenceFactCount := func() int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind='evidence.recorded'`, scope)
	}
	if got := evidenceFactCount(); got != 1 {
		t.Fatalf("committed evidence.recorded facts = %d; want 1 (the ambiguous attempt did commit)", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); got != 1 {
		t.Fatalf("cc_evidence rows after ambiguous evidence commit = %d; want 1", got)
	}
	var evidenceSHA string
	if err := p.pool.QueryRow(ctx, `SELECT record_sha256 FROM agent.cc_evidence WHERE task_id=$1 AND generation=$2 AND sequence=1`,
		taskID, task.Generation).Scan(&evidenceSHA); err != nil {
		t.Fatalf("read committed evidence sha: %v", err)
	}
	// Retry Precheck: the deterministic evidence record (result timestamp) makes
	// the retry an idempotent replay; no PK violation, no duplicate fact, and the
	// in-memory evidence chain matches the committed record.
	if _, err := svc.Precheck(ctx, taskID); err != nil {
		t.Fatalf("Precheck retry after ambiguous evidence commit = %v; want idempotent replay", err)
	}
	if got := evidenceFactCount(); got != 1 {
		t.Fatalf("evidence.recorded facts after retry = %d; want still 1", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); got != 1 {
		t.Fatalf("cc_evidence rows after retry = %d; want still 1", got)
	}
	records, err := svc.EvidenceRecords(ctx, taskID)
	if err != nil || len(records) != 1 || records[0].RecordSHA256 != evidenceSHA || records[0].Sequence != 1 {
		t.Fatalf("live evidence records after retry = %+v, %v; want the committed record sha %s", records, err, evidenceSHA)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops o
		JOIN agent.journal_streams s ON s.stream_id = o.stream_id
		WHERE s.scope=$1 AND o.op_kind='record' AND o.op_key=$2`, scope,
		fmt.Sprintf("evidence:%s:%d:1", taskID, task.Generation)); n != 1 {
		t.Fatalf("evidence op receipts after retry = %d; want 1", n)
	}
	if gate, err := svc.BeginTurn(ctx, taskID, jobID, "op-turn-1"); err != nil || gate.Status != controlledchange.GateRunning {
		t.Fatalf("BeginTurn = %+v, %v; want running", gate, err)
	}
	// Commit the run terminal fact the watcher would read.
	at := clock.Now()
	sessionID, turnID, messageID := ccNewUUID(t), ccNewUUID(t), ccNewUUID(t)
	opened, err := js.Start(ctx, journal.StartSpec{
		Fence: fence, Scope: scope, SessionID: sessionID, TurnID: turnID, RunID: jobID,
		MessageID: messageID, RequestOperationID: "req-" + jobID, InputOperationID: "in-" + jobID,
		Trace: journal.TraceSpec{ID: task.TraceID},
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 2}},
			{Kind: journal.FactRunStarted, At: at},
		},
	})
	if err != nil {
		t.Fatalf("journal.Start(run): %v", err)
	}
	runRef := journal.StreamRef{Kind: journal.KindRun, ID: opened.Stream.ID}
	if _, err := js.Record(ctx, fence, runRef, "", journal.FactDraft{
		Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": messageID},
	}); err != nil {
		t.Fatalf("message.started: %v", err)
	}
	if _, err := js.Finish(ctx, fence, runRef, journal.Outcome{
		Terminal: journal.TerminalCompleted, Summary: "done", OpKey: journal.OpKey("finish-" + jobID),
	}); err != nil {
		t.Fatalf("Finish(run): %v", err)
	}

	// ---- gate ambiguous commit: wrap the awaiting_review gate.changed event. ----
	amb.mu.Lock()
	amb.arm = func(record controlledchange.JournalRecord) bool {
		return ccGateStatusOfRecord(t, record) == "awaiting_review"
	}
	amb.mu.Unlock()
	if _, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted}); err == nil {
		t.Fatal("first EndRun returned nil; the armed ambiguous commit error should surface")
	}
	if amb.fired == 0 {
		t.Fatal("ambiguous error was not injected for the awaiting_review gate transition")
	}
	gateFactCount := func() int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind='gate.transitioned' AND f.payload->'gate'->>'status'='awaiting_review'`, scope)
	}
	if got := gateFactCount(); got != 1 {
		t.Fatalf("committed awaiting_review gate facts = %d; want 1 (the ambiguous attempt did commit)", got)
	}
	var dbGate string
	if err := p.pool.QueryRow(ctx, `SELECT gate::text FROM agent.cc_tasks WHERE task_id=$1 AND generation=$2`,
		taskID, task.Generation).Scan(&dbGate); err != nil {
		t.Fatalf("read cc_tasks gate: %v", err)
	}
	if !strings.Contains(dbGate, `"awaiting_review"`) {
		t.Fatalf("DB gate after ambiguous commit = %s; want awaiting_review", dbGate)
	}
	if live, err := svc.Get(ctx, taskID); err != nil || live.Gate.Status != controlledchange.GateRunning {
		t.Fatalf("live task after ambiguous commit = %+v, %v; want still running (stale memory)", live, err)
	}
	var gateAtBefore string
	if err := p.pool.QueryRow(ctx, `SELECT f.payload->>'at' FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='gate.transitioned' AND f.payload->'gate'->>'status'='awaiting_review'`, scope).Scan(&gateAtBefore); err != nil {
		t.Fatalf("read committed gate fact at: %v", err)
	}
	// Retry with the same run/operation: must be an idempotent replay, not ErrConflict.
	retried, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted})
	if err != nil {
		t.Fatalf("EndRun retry after ambiguous commit = %v; want idempotent replay", err)
	}
	if retried.Status != controlledchange.GateAwaitingReview || retried.Verification != string(m3verify.OutcomePassed) {
		t.Fatalf("EndRun retry gate = %+v; want awaiting_review/passed", retried)
	}
	if got := gateFactCount(); got != 1 {
		t.Fatalf("awaiting_review gate facts after retry = %d; want still 1", got)
	}
	var gateAtAfter string
	if err := p.pool.QueryRow(ctx, `SELECT f.payload->>'at' FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='gate.transitioned' AND f.payload->'gate'->>'status'='awaiting_review'`, scope).Scan(&gateAtAfter); err != nil {
		t.Fatalf("read gate fact at after retry: %v", err)
	}
	if gateAtAfter != gateAtBefore {
		t.Fatalf("gate fact At changed after retry: %q -> %q; the committed request must stay canonical", gateAtBefore, gateAtAfter)
	}
	if live, err := svc.Get(ctx, taskID); err != nil || live.Gate.Status != controlledchange.GateAwaitingReview {
		t.Fatalf("live task after gate retry = %+v, %v; want awaiting_review (caught up with durable state)", live, err)
	}
	var opsCount int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM agent.journal_ops o
		JOIN agent.journal_streams s ON s.stream_id = o.stream_id
		WHERE s.scope=$1 AND o.op_kind='record' AND o.op_key=$2`, scope,
		fmt.Sprintf("gate:%s:%d:%s:awaiting_review", taskID, task.Generation, jobID)).Scan(&opsCount); err != nil || opsCount != 1 {
		t.Fatalf("awaiting_review gate op receipts = %d err=%v; want 1", opsCount, err)
	}

	// ---- close ambiguous commit: wrap task.closed. ----
	amb.mu.Lock()
	amb.arm = func(record controlledchange.JournalRecord) bool {
		return record.Kind == controlledchange.EventTaskClosed
	}
	amb.mu.Unlock()
	if err := svc.Close(ctx, taskID); err == nil {
		t.Fatal("first Close returned nil; the armed ambiguous commit error should surface")
	}
	if amb.fired != 3 {
		t.Fatalf("ambiguous errors fired = %d; want the evidence + gate + close injections (3)", amb.fired)
	}
	closedFactCount := func() int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind='task.closed'`, scope)
	}
	if got := closedFactCount(); got != 1 {
		t.Fatalf("committed task.closed facts = %d; want 1 (the ambiguous attempt did commit)", got)
	}
	var closedAtBefore time.Time
	if err := p.pool.QueryRow(ctx, `SELECT closed_at FROM agent.cc_tasks WHERE task_id=$1 AND generation=$2 AND state='closed'`,
		taskID, task.Generation).Scan(&closedAtBefore); err != nil {
		t.Fatalf("DB task after ambiguous close is not closed: %v", err)
	}
	// Retry Close: must return nil (replay), keep the first closed_at and add no fact.
	if err := svc.Close(ctx, taskID); err != nil {
		t.Fatalf("Close retry after ambiguous commit = %v; want idempotent success", err)
	}
	if got := closedFactCount(); got != 1 {
		t.Fatalf("task.closed facts after retry = %d; want still 1", got)
	}
	var closedAtAfter time.Time
	if err := p.pool.QueryRow(ctx, `SELECT closed_at FROM agent.cc_tasks WHERE task_id=$1 AND generation=$2`, taskID, task.Generation).Scan(&closedAtAfter); err != nil {
		t.Fatalf("read closed_at after retry: %v", err)
	}
	if !closedAtAfter.Equal(closedAtBefore) {
		t.Fatalf("closed_at changed after retry: %s -> %s; the committed close must stay canonical", closedAtBefore, closedAtAfter)
	}
	if _, err := svc.Get(ctx, taskID); !errors.Is(err, controlledchange.ErrTaskNotFound) {
		t.Fatalf("Get after close retry = %v; want ErrTaskNotFound", err)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops o
		JOIN agent.journal_streams s ON s.stream_id = o.stream_id
		WHERE s.scope=$1 AND o.op_kind='record' AND o.op_key=$2`, scope,
		fmt.Sprintf("closed:%s:%d", taskID, task.Generation)); n != 1 {
		t.Fatalf("closed op receipts = %d; want 1", n)
	}
}

// TestJournalPGChangeStoreAtomicRollback proves the same-transaction boundary of
// the ControlledChange adapter in the failure direction: when
// TxJournal.AppendCaseTx fails inside the caller's transaction (injected
// PostgreSQL trigger on journal_facts), the already-written domain row rolls
// back with it (no cc_tasks gate update, no cc_evidence row, no fact/op), and a
// later retry after the fault is removed commits normally.
func TestJournalPGChangeStoreAtomicRollback(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	cs, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	cs.WithClock(clock.Now)
	taskID := "task-ej3-rollback-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-rollback\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: cs, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	task, err := svc.Open(ctx, controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `CREATE OR REPLACE FUNCTION agent.ej3_fail_case_fact() RETURNS trigger AS $$
		BEGIN RAISE EXCEPTION 'ej3 injected case fact failure'; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatalf("create rollback fault function: %v", err)
	}
	t.Cleanup(func() {
		_, _ = p.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej3_fail_gate_fact ON agent.journal_facts`)
		_, _ = p.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej3_fail_evidence_fact ON agent.journal_facts`)
		_, _ = p.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej3_fail_review_fact ON agent.journal_facts`)
		_, _ = p.pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS agent.ej3_fail_case_fact()`)
	})

	// ---- gate.changed: domain UPDATE happens before AppendCaseTx; the trigger
	// fails AppendCaseTx, so the gate update must roll back with it. ----
	if _, err := p.pool.Exec(ctx, `CREATE TRIGGER ej3_fail_gate_fact BEFORE INSERT ON agent.journal_facts
		FOR EACH ROW WHEN (NEW.kind = 'gate.transitioned') EXECUTE FUNCTION agent.ej3_fail_case_fact()`); err != nil {
		t.Fatalf("create gate rollback trigger: %v", err)
	}
	jobID := ccNewUUID(t)
	if _, err := svc.BeginTurn(ctx, taskID, jobID, "op-turn-rollback"); err == nil {
		t.Fatal("BeginTurn succeeded while AppendCaseTx(gate.transitioned) was failing")
	}
	var gateStatus string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(gate->>'status','') FROM agent.cc_tasks WHERE task_id=$1 AND generation=$2`,
		taskID, task.Generation).Scan(&gateStatus); err != nil {
		t.Fatalf("read cc_tasks gate after failed BeginTurn: %v", err)
	}
	if gateStatus != "" {
		t.Fatalf("cc_tasks gate status after rolled-back BeginTurn = %q; want empty (domain row rolled back)", gateStatus)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='gate.transitioned'`, scope); n != 0 {
		t.Fatalf("gate.transitioned facts after rolled-back BeginTurn = %d; want 0", n)
	}
	if _, err := p.pool.Exec(ctx, `DROP TRIGGER IF EXISTS ej3_fail_gate_fact ON agent.journal_facts`); err != nil {
		t.Fatalf("drop gate rollback trigger: %v", err)
	}
	if gate, err := svc.BeginTurn(ctx, taskID, jobID, "op-turn-rollback"); err != nil || gate.Status != controlledchange.GateRunning {
		t.Fatalf("BeginTurn retry after rollback = %+v, %v; want running", gate, err)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='gate.transitioned'`, scope); n != 1 {
		t.Fatalf("gate.transitioned facts after retry = %d; want 1", n)
	}

	// ---- evidence.appended: cc_evidence INSERT happens before AppendCaseTx;
	// the trigger fails AppendCaseTx, so the evidence row must disappear. ----
	if _, err := p.pool.Exec(ctx, `CREATE TRIGGER ej3_fail_evidence_fact BEFORE INSERT ON agent.journal_facts
		FOR EACH ROW WHEN (NEW.kind = 'evidence.recorded') EXECUTE FUNCTION agent.ej3_fail_case_fact()`); err != nil {
		t.Fatalf("create evidence rollback trigger: %v", err)
	}
	if _, err := svc.Precheck(ctx, taskID); err == nil {
		t.Fatal("Precheck succeeded while AppendCaseTx(evidence.recorded) was failing")
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); n != 0 {
		t.Fatalf("cc_evidence rows after rolled-back Precheck = %d; want 0", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='evidence.recorded'`, scope); n != 0 {
		t.Fatalf("evidence.recorded facts after rolled-back Precheck = %d; want 0", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops o
		JOIN agent.journal_streams s ON s.stream_id = o.stream_id
		WHERE s.scope=$1 AND o.op_kind='record' AND o.op_key=$2`, scope,
		fmt.Sprintf("evidence:%s:%d:1", taskID, task.Generation)); n != 0 {
		t.Fatalf("evidence op receipts after rollback = %d; want 0", n)
	}
	if _, err := p.pool.Exec(ctx, `DROP TRIGGER IF EXISTS ej3_fail_evidence_fact ON agent.journal_facts`); err != nil {
		t.Fatalf("drop evidence rollback trigger: %v", err)
	}
	if _, err := svc.Precheck(ctx, taskID); err != nil {
		t.Fatalf("Precheck retry after rollback: %v", err)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); n != 1 {
		t.Fatalf("cc_evidence rows after Precheck retry = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='evidence.recorded'`, scope); n != 1 {
		t.Fatalf("evidence.recorded facts after Precheck retry = %d; want 1", n)
	}

	// ---- review decision: CommitReviewDecision inserts the review row and the
	// binding row before AppendCaseTx(review.decided); a failed AppendCaseTx must
	// roll back all three (review_decisions, cc_review_bindings, fact/op). ----
	if _, err := svc.Verify(ctx, taskID, "attempt-rollback", "owner-rollback"); err != nil {
		t.Fatalf("Verify before review rollback arm: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `CREATE TRIGGER ej3_fail_review_fact BEFORE INSERT ON agent.journal_facts
		FOR EACH ROW WHEN (NEW.kind = 'review.decided') EXECUTE FUNCTION agent.ej3_fail_case_fact()`); err != nil {
		t.Fatalf("create review rollback trigger: %v", err)
	}
	reviewReq := controlledchange.DecideRequest{
		Scope: sessioninput.Scope(scope), OperationID: "op-review-rollback",
		CandidateManifest: candidate.ManifestJSON, Decision: m3review.DecisionAccept,
		Reason: "review rollback arm", Actor: "reviewer",
	}
	if _, err := svc.Decide(ctx, reviewReq); err == nil {
		t.Fatal("Decide succeeded while AppendCaseTx(review.decided) was failing")
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.review_decisions WHERE scope=$1 AND operation_id='op-review-rollback'`, scope); n != 0 {
		t.Fatalf("agent.review_decisions rows after rolled-back Decide = %d; want 0", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_review_bindings WHERE task_id=$1`, taskID); n != 0 {
		t.Fatalf("cc_review_bindings rows after rolled-back Decide = %d; want 0", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='review.decided'`, scope); n != 0 {
		t.Fatalf("review.decided facts after rolled-back Decide = %d; want 0", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_ops o
		JOIN agent.journal_streams s ON s.stream_id = o.stream_id
		WHERE s.scope=$1 AND o.op_kind='record' AND left(o.op_key, 7)='review:'`, scope); n != 0 {
		t.Fatalf("review op receipts after rollback = %d; want 0", n)
	}
	if _, err := p.pool.Exec(ctx, `DROP TRIGGER IF EXISTS ej3_fail_review_fact ON agent.journal_facts`); err != nil {
		t.Fatalf("drop review rollback trigger: %v", err)
	}
	decided, err := svc.Decide(ctx, reviewReq)
	if err != nil {
		t.Fatalf("Decide retry after rollback: %v", err)
	}
	if !decided.Bound || decided.Record.DecisionID == "" {
		t.Fatalf("Decide retry result = %+v; want module-bound decision", decided)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.review_decisions WHERE scope=$1 AND operation_id='op-review-rollback'`, scope); n != 1 {
		t.Fatalf("agent.review_decisions rows after retry = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_review_bindings WHERE task_id=$1`, taskID); n != 1 {
		t.Fatalf("cc_review_bindings rows after retry = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='review.decided'`, scope); n != 1 {
		t.Fatalf("review.decided facts after retry = %d; want 1", n)
	}
}

// TestJournalPGM3AmbiguousTaskOpenRetryIsIdempotent proves the task.opened arm
// of ambiguous-commit idempotency: the first Open commits the task row + case
// stream + tier/task facts but both the Append acknowledgement and the
// CommittedTaskOpened read-back fail, so Open returns an error; the retry
// (same task id/generation, deterministic trace) recovers the canonical
// committed Task and restores the service chain position instead of
// conflicting, duplicating facts or publishing a divergent snapshot.
func TestJournalPGM3AmbiguousTaskOpenRetryIsIdempotent(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	realStore, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	realStore.WithClock(clock.Now)
	amb := &ccAmbiguousStore{inner: realStore}
	taskID := "task-ej3-open-ambig-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-open-ambig\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: amb, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	trace := ccNewUUID(t)
	request := controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: trace,
	}
	amb.mu.Lock()
	amb.arm = func(record controlledchange.JournalRecord) bool {
		return record.Kind == controlledchange.EventTaskOpened
	}
	amb.failCommittedRead = true
	amb.mu.Unlock()
	if _, err := svc.Open(ctx, request); err == nil {
		t.Fatal("first Open returned nil; the injected ambiguous commit + read-back failure should surface")
	}
	factCount := func(kind string) int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind=$2`, scope, kind)
	}
	if got := factCount("task.opened"); got != 1 {
		t.Fatalf("task.opened facts after ambiguous first Open = %d; want 1 (committed)", got)
	}
	if got := factCount("gate.transitioned"); got != 0 {
		t.Fatalf("unexpected gate facts after failed Open: %d", got)
	}
	if _, err := svc.Get(ctx, taskID); !errors.Is(err, controlledchange.ErrTaskNotFound) {
		t.Fatalf("live Get after failed first Open = %v; want ErrTaskNotFound (not published)", err)
	}
	var committedPayload string
	if err := p.pool.QueryRow(ctx, `SELECT f.payload::text FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='task.opened'`, scope).Scan(&committedPayload); err != nil {
		t.Fatalf("read committed task.opened payload: %v", err)
	}
	var committed controlledchange.Task
	if err := json.Unmarshal([]byte(committedPayload), &committed); err != nil {
		t.Fatalf("decode committed task.opened: %v", err)
	}
	if committed.TraceID != trace || committed.TaskID != taskID {
		t.Fatalf("committed task.opened = task %s trace %s; want task %s trace %s", committed.TaskID, committed.TraceID, taskID, trace)
	}
	// Retry Open with the same request: canonical commit is adopted, no duplicate.
	opened, err := svc.Open(ctx, request)
	if err != nil {
		t.Fatalf("Open retry after ambiguous commit = %v; want idempotent success", err)
	}
	if opened.Generation != committed.Generation || opened.TraceID != committed.TraceID || opened.OpenedAt != committed.OpenedAt {
		t.Fatalf("replayed task = gen %d trace %s opened %s; want canonical committed gen %d trace %s opened %s",
			opened.Generation, opened.TraceID, opened.OpenedAt, committed.Generation, committed.TraceID, committed.OpenedAt)
	}
	if got := factCount("task.opened"); got != 1 {
		t.Fatalf("task.opened facts after retry = %d; want still 1", got)
	}
	if got := factCount(string(journal.FactPolicyTierDeclared)); got != 1 {
		t.Fatalf("policy.tier_declared facts after retry = %d; want still 1", got)
	}
	if got := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1`, taskID); got != 1 {
		t.Fatalf("cc_tasks rows after retry = %d; want 1", got)
	}
	live, err := svc.Get(ctx, taskID)
	if err != nil || live.TraceID != trace || live.Generation != committed.Generation {
		t.Fatalf("live task after Open retry = %+v, %v; want the canonical committed task", live, err)
	}
	// The restored chain position lets the next domain event commit normally.
	if gate, err := svc.BeginTurn(ctx, taskID, ccNewUUID(t), "op-after-open-retry"); err != nil || gate.Status != controlledchange.GateRunning {
		t.Fatalf("BeginTurn after Open retry = %+v, %v; want running", gate, err)
	}
	if got := factCount("gate.transitioned"); got != 1 {
		t.Fatalf("gate.transitioned facts after BeginTurn = %d; want 1", got)
	}
}

// TestJournalPGM3ReplayOrderAcrossSixGenerationsFixedClock proves P2a: with a
// fixed clock every task case stream of every generation has the same
// created_at, yet replay must order the generations deterministically (by
// task.opened generation, then epoch), never by random stream UUID. Six
// open/close generations of the same task id (the sixth left open) replay
// through a fresh Service without treating the new generation as already open.
func TestJournalPGM3ReplayOrderAcrossSixGenerationsFixedClock(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	cs, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	cs.WithClock(clock.Now)
	taskID := "task-ej3-sixgen-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-sixgen\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	newSvc := func() *controlledchange.Service {
		t.Helper()
		svc, err := controlledchange.NewService(controlledchange.Config{
			Store: cs, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
			Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		return svc
	}
	svc := newSvc()
	var generations []int64
	for i := 0; i < 6; i++ {
		task, err := svc.Open(ctx, controlledchange.OpenRequest{
			TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
			BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
			Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
		})
		if err != nil {
			t.Fatalf("Open generation %d: %v", i+1, err)
		}
		generations = append(generations, task.Generation)
		if i < 5 {
			if err := svc.Close(ctx, taskID); err != nil {
				t.Fatalf("Close generation %d: %v", i+1, err)
			}
		}
	}
	for i := 1; i < len(generations); i++ {
		if generations[i] <= generations[i-1] {
			t.Fatalf("generations = %v; want strictly increasing", generations)
		}
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='task.opened'`, scope); n != 6 {
		t.Fatalf("task.opened facts = %d; want 6", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='task.closed'`, scope); n != 5 {
		t.Fatalf("task.closed facts = %d; want 5", n)
	}
	// A fresh Service replays every generation with the same fixed created_at;
	// deterministic generation ordering yields the sixth (open) generation last.
	replayed := newSvc()
	restored, err := replayed.Get(ctx, taskID)
	if err != nil {
		t.Fatalf("Get after fixed-clock multi-generation replay: %v", err)
	}
	if restored.Generation != generations[len(generations)-1] || restored.Recovered != true {
		t.Fatalf("restored task = generation %d recovered %v; want the sixth generation %d", restored.Generation, restored.Recovered, generations[len(generations)-1])
	}
}

// TestJournalPGM3ConcurrentDecideIsIdempotent drives concurrent identical
// Decide calls through the real PostgreSQL atomic review path: every caller
// succeeds with the same decision, exactly one commits the review row +
// binding + review.decided fact, and the rest replay the stored binding.
func TestJournalPGM3ConcurrentDecideIsIdempotent(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	cs, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	cs.WithClock(clock.Now)
	taskID := "task-ej3-race-decide-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-race-decide\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: cs, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := svc.Open(ctx, controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := svc.Precheck(ctx, taskID); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if _, err := svc.Verify(ctx, taskID, "attempt-race", "owner-race"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	const callers = 4
	type result struct {
		res controlledchange.DecideResult
		err error
	}
	results := make(chan result, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, derr := svc.Decide(ctx, controlledchange.DecideRequest{
				Scope: sessioninput.Scope(scope), OperationID: "op-race-1",
				CandidateManifest: candidate.ManifestJSON, Decision: m3review.DecisionAccept,
				Reason: "concurrent review", Actor: "reviewer",
			})
			results <- result{res, derr}
		}()
	}
	wg.Wait()
	close(results)
	decisionID := ""
	committed := 0
	for r := range results {
		if r.err != nil {
			t.Fatalf("concurrent Decide returned error: %v", r.err)
		}
		if !r.res.Bound || r.res.EvidenceSource != "module" {
			t.Fatalf("concurrent Decide result = %+v; want module-bound", r.res)
		}
		if decisionID == "" {
			decisionID = r.res.Record.DecisionID
		} else if r.res.Record.DecisionID != decisionID {
			t.Fatalf("concurrent Decide returned different decisions: %s vs %s", r.res.Record.DecisionID, decisionID)
		}
		if !r.res.Replayed {
			committed++
		}
	}
	if committed != 1 {
		t.Fatalf("non-replayed Decide results = %d; want exactly 1 commit", committed)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.review_decisions WHERE scope=$1 AND operation_id='op-race-1'`, scope); n != 1 {
		t.Fatalf("agent.review_decisions rows = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_review_bindings WHERE decision_id=$1::uuid`, decisionID); n != 1 {
		t.Fatalf("cc_review_bindings rows = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='review.decided'`, scope); n != 1 {
		t.Fatalf("review.decided facts = %d; want 1", n)
	}
	if bindings := svc.ReviewBindings(taskID); len(bindings) != 1 || bindings[0].DecisionID != decisionID {
		t.Fatalf("ReviewBindings = %+v; want exactly one binding for %s", bindings, decisionID)
	}
}

// TestJournalPGM3AmbiguousTaskOpenRequestMismatchRejected proves R2: after a
// task.opened commit whose acknowledgement was lost, the ambiguous-commit
// read-back must not silently adopt the old canonical Task when the retry
// request differs (baseline, write set, tiers, trace, target repo, scope). A
// mismatched retry returns ErrConflict, leaves the live workspace handle rolled
// back, does not publish a task, and never changes the committed row/facts.
// CommittedTaskOpened also validates the active owner fence/epoch.
func TestJournalPGM3AmbiguousTaskOpenRequestMismatchRejected(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	realStore, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	realStore.WithClock(clock.Now)
	amb := &ccAmbiguousStore{inner: realStore}
	taskID := "task-ej3-open-mismatch-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-open-mismatch\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: amb, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	trace := ccNewUUID(t)
	baseRequest := controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: trace,
	}
	amb.mu.Lock()
	amb.arm = func(record controlledchange.JournalRecord) bool {
		return record.Kind == controlledchange.EventTaskOpened
	}
	amb.failCommittedRead = true
	amb.mu.Unlock()
	if _, err := svc.Open(ctx, baseRequest); err == nil {
		t.Fatal("first Open returned nil; the injected ambiguous commit + read-back failure should surface")
	}
	var canonicalGeneration int64
	if err := p.pool.QueryRow(ctx, `SELECT generation FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskID).Scan(&canonicalGeneration); err != nil {
		t.Fatalf("committed canonical task row: %v", err)
	}
	factCount := func(kind string) int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind=$2`, scope, kind)
	}

	mutations := []struct {
		name   string
		mutate func(*controlledchange.OpenRequest)
	}{
		{"baseline", func(r *controlledchange.OpenRequest) { r.BaselineCommit = strings.Repeat("b", 40) }},
		{"write_set", func(r *controlledchange.OpenRequest) {
			r.WriteSet = m3workspace.WriteSet{Allow: []string{"other/**"}}
		}},
		{"tiers", func(r *controlledchange.OpenRequest) {
			r.Tiers = execpolicy.DefaultTiers().String()
		}},
		{"trace", func(r *controlledchange.OpenRequest) { r.TraceID = ccNewUUID(t) }},
		{"target_repo", func(r *controlledchange.OpenRequest) { r.TargetRepo = t.TempDir() }},
		{"scope", func(r *controlledchange.OpenRequest) {
			r.Scope = sessioninput.Scope(scope + "-other")
		}},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			request := baseRequest
			mutation.mutate(&request)
			_, err := svc.Open(ctx, request)
			if !errors.Is(err, controlledchange.ErrConflict) {
				t.Fatalf("Open with mismatched %s = %v; want ErrConflict (no silent canonical adoption)", mutation.name, err)
			}
			if ws.tasks[taskID] != nil {
				t.Fatalf("workspace handle left live after mismatched %s Open", mutation.name)
			}
			if _, err := svc.Get(ctx, taskID); !errors.Is(err, controlledchange.ErrTaskNotFound) {
				t.Fatalf("live Get after mismatched %s Open = %v; want ErrTaskNotFound (not published)", mutation.name, err)
			}
			if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1 AND state='open' AND generation=$2`,
				taskID, canonicalGeneration); n != 1 {
				t.Fatalf("canonical cc_tasks rows = %d after mismatched %s Open; want 1", n, mutation.name)
			}
			var storedBaseline, storedTrace string
			if err := p.pool.QueryRow(ctx, `SELECT baseline_commit, trace_id::text FROM agent.cc_tasks WHERE task_id=$1 AND generation=$2`,
				taskID, canonicalGeneration).Scan(&storedBaseline, &storedTrace); err != nil {
				t.Fatalf("read canonical task row: %v", err)
			}
			if storedBaseline != candidate.BaselineCommit || storedTrace != trace {
				t.Fatalf("committed task row changed by mismatched %s Open: baseline=%s trace=%s", mutation.name, storedBaseline, storedTrace)
			}
			if got := factCount("task.opened"); got != 1 {
				t.Fatalf("task.opened facts = %d after mismatched %s Open; want 1", got, mutation.name)
			}
			if got := factCount(string(journal.FactPolicyTierDeclared)); got != 1 {
				t.Fatalf("policy.tier_declared facts = %d after mismatched %s Open; want 1", got, mutation.name)
			}
		})
	}
	// The exact original request still succeeds and adopts the canonical Task.
	opened, err := svc.Open(ctx, baseRequest)
	if err != nil {
		t.Fatalf("canonical Open retry after rejected mismatches: %v", err)
	}
	if opened.Generation != canonicalGeneration || opened.TraceID != trace || opened.BaselineCommit != candidate.BaselineCommit {
		t.Fatalf("adopted task = gen %d trace %s baseline %s; want the canonical committed task", opened.Generation, opened.TraceID, opened.BaselineCommit)
	}
	if got := factCount("task.opened"); got != 1 {
		t.Fatalf("task.opened facts after canonical retry = %d; want 1", got)
	}

	// CommittedTaskOpened validates the active owner fence/epoch: after the old
	// store is closed and a new owner advances the epoch, the stale ChangeStore
	// is refused with ErrFenced and only the new-epoch store can read back.
	if err := js.Close(); err != nil {
		t.Fatalf("close epoch A journal store: %v", err)
	}
	jsB := NewJournal(p, WithJournalClock(clock.Now), WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = jsB.Close() })
	fenceB, err := jsB.AcquireOwner(ctx, scope)
	if err != nil {
		t.Fatalf("AcquireOwner(epoch B): %v", err)
	}
	if fenceB.Epoch != fence.Epoch+1 {
		t.Fatalf("new owner epoch = %d; want %d", fenceB.Epoch, fence.Epoch+1)
	}
	if _, _, err := realStore.CommittedTaskOpened(ctx, taskID); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("stale ChangeStore CommittedTaskOpened = %v; want ErrFenced", err)
	}
	csB, err := NewChangeStore(p, jsB, fenceB)
	if err != nil {
		t.Fatalf("NewChangeStore(B): %v", err)
	}
	raw, found, err := csB.CommittedTaskOpened(ctx, taskID)
	if err != nil || !found {
		t.Fatalf("new-epoch CommittedTaskOpened = found %v err %v; want the committed payload", found, err)
	}
	var canonical controlledchange.Task
	if err := json.Unmarshal(raw, &canonical); err != nil {
		t.Fatalf("decode canvas task.opened: %v", err)
	}
	if canonical.TraceID != trace || canonical.BaselineCommit != candidate.BaselineCommit {
		t.Fatalf("new-epoch CommittedTaskOpened payload = trace %s baseline %s; want canonical", canonical.TraceID, canonical.BaselineCommit)
	}
}

// ccFreshPrechecker and ccFreshVerifier mimic the production runners: every
// call returns a NEW document timestamp and a NEW result digest. Evidence
// idempotency must therefore not depend on the retry producing the same
// record digest/timestamp; it must reconcile against the committed evidence
// chain instead.
type ccFreshPrechecker struct {
	mu    sync.Mutex
	calls int
}

func (p *ccFreshPrechecker) Precheck(_ context.Context, taskID string, candidate *m3workspace.Candidate) (*m3precheck.Result, error) {
	p.mu.Lock()
	p.calls++
	n := p.calls
	p.mu.Unlock()
	var key controlledchange.CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	return &m3precheck.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key,
		Outcome:      m3precheck.OutcomePassed,
		EvaluatedAt:  time.Now().UTC().Add(time.Duration(n) * time.Millisecond).Format(time.RFC3339Nano),
		ResultSHA256: fmt.Sprintf("sha256:%064x", 0x1100+n),
	}, nil
}

type ccFreshVerifier struct {
	mu    sync.Mutex
	calls int
}

func (v *ccFreshVerifier) Verify(_ context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, _ string) (*m3verify.Result, error) {
	v.mu.Lock()
	v.calls++
	n := v.calls
	v.mu.Unlock()
	var key controlledchange.CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	now := time.Now().UTC().Add(time.Duration(n) * time.Millisecond)
	return &m3verify.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key, AttemptID: attemptID,
		Outcome: m3verify.OutcomePassed, CandidateStillCurrent: true,
		StartedAt:    now.Add(-10 * time.Millisecond).Format(time.RFC3339Nano),
		FinishedAt:   now.Format(time.RFC3339Nano),
		ResultSHA256: fmt.Sprintf("sha256:%064x", 0x2200+n),
	}, nil
}

func (v *ccFreshVerifier) Unresolved(taskID string) []m3verify.Unresolved {
	return []m3verify.Unresolved{{
		ID: "unresolved-fresh-1", TaskID: taskID, Reason: "test", Owner: "host",
		Status: m3verify.UnresolvedOpen, Cleanup: m3verify.CleanupNotStarted,
	}}
}

// TestJournalPGM3AmbiguousEvidenceEndRunRetries proves the evidence half of R1
// with production-like fresh result timestamps/digests and a real EndRun:
//
//   - arm A: the precheck evidence append commits but the acknowledgement and
//     the immediate read-back fail; EndRun returns an error (storage fault),
//     never a terminal precheck_error gate, and the running gate stays running.
//     The retry re-runs the precheck with a fresh EvaluatedAt/digest, reconciles
//     against the committed evidence chain (adopting the committed precheck),
//     runs the fresh verification and commits awaiting_review;
//   - arm B: only the acknowledgement is lost (read-back works); the same
//     EndRun call adopts the committed evidence and commits awaiting_review
//     without surfacing precheck_error.
func TestJournalPGM3AmbiguousEvidenceEndRunRetries(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scopeA := ej1Scope(t)
	fenceA := mustAcquire(t, js, scopeA)

	setupFreshTask := func(t *testing.T, scope string, fence journal.OwnerFence, taskID string,
		amb *ccAmbiguousStore, pre *ccFreshPrechecker, ver *ccFreshVerifier,
	) (*controlledchange.Service, journal.StreamRef) {
		t.Helper()
		realStore, err := NewChangeStore(p, js, fence)
		if err != nil {
			t.Fatalf("NewChangeStore: %v", err)
		}
		realStore.WithClock(clock.Now)
		amb.inner = realStore
		candidate := ccTestCandidate(taskID, "diff-"+taskID+"\n")
		ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
		svc, err := controlledchange.NewService(controlledchange.Config{
			Store: amb, Workspace: ws, Prechecker: pre, Verifier: ver,
			Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		task, err := svc.Open(ctx, controlledchange.OpenRequest{
			TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
			BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
			Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		jobID := ccNewUUID(t)
		if gate, err := svc.BeginTurn(ctx, taskID, jobID, "op-turn-1"); err != nil || gate.Status != controlledchange.GateRunning {
			t.Fatalf("BeginTurn = %+v, %v; want running", gate, err)
		}
		at := clock.Now()
		opened, err := js.Start(ctx, journal.StartSpec{
			Fence: fence, Scope: scope, SessionID: ccNewUUID(t), TurnID: ccNewUUID(t), RunID: jobID,
			MessageID: ccNewUUID(t), RequestOperationID: "req-" + jobID, InputOperationID: "in-" + jobID,
			Trace: journal.TraceSpec{ID: task.TraceID},
			First: []journal.FactDraft{
				{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 2}},
				{Kind: journal.FactRunStarted, At: at},
			},
		})
		if err != nil {
			t.Fatalf("journal.Start(run): %v", err)
		}
		runRef := journal.StreamRef{Kind: journal.KindRun, ID: opened.Stream.ID}
		if _, err := js.Record(ctx, fence, runRef, "", journal.FactDraft{
			Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": opened.Stream.MessageID},
		}); err != nil {
			t.Fatalf("message.started: %v", err)
		}
		if _, err := js.Finish(ctx, fence, runRef, journal.Outcome{
			Terminal: journal.TerminalCompleted, Summary: "done", OpKey: journal.OpKey("finish-" + jobID),
		}); err != nil {
			t.Fatalf("Finish(run): %v", err)
		}
		return svc, runRef
	}
	gateFacts := func(scope, status string) int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind='gate.transitioned' AND f.payload->'gate'->>'status'=$2`, scope, status)
	}
	runJobOf := func(scope string) string {
		var jobID string
		if err := p.pool.QueryRow(ctx, `SELECT run_id::text FROM agent.journal_streams WHERE kind='run' AND scope=$1`, scope).Scan(&jobID); err != nil {
			t.Fatalf("read run id: %v", err)
		}
		return jobID
	}

	t.Run("readback_fails_then_retry_adopts", func(t *testing.T) {
		taskID := "task-ej3-fresh-a-" + ej1UUID(t)[:8]
		amb := &ccAmbiguousStore{}
		pre, ver := &ccFreshPrechecker{}, &ccFreshVerifier{}
		svc, _ := setupFreshTask(t, scopeA, fenceA, taskID, amb, pre, ver)
		jobID := runJobOf(scopeA)
		amb.mu.Lock()
		amb.arm = func(record controlledchange.JournalRecord) bool {
			return record.Kind == controlledchange.EventEvidenceAppended
		}
		amb.failEvidenceReadAfterAppend = true
		amb.mu.Unlock()
		if _, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted}); err == nil {
			t.Fatal("EndRun returned nil while the evidence commit acknowledgement and read-back both failed")
		} else if !errors.Is(err, controlledchange.ErrEvidenceStore) {
			t.Fatalf("EndRun error = %v; want ErrEvidenceStore (retryable storage fault, not a terminal gate)", err)
		}
		if live, err := svc.Get(ctx, taskID); err != nil || live.Gate.Status != controlledchange.GateRunning {
			t.Fatalf("live gate after ambiguous evidence EndRun = %+v, %v; want still running", live, err)
		}
		if n := gateFacts(scopeA, "precheck_error"); n != 0 {
			t.Fatalf("precheck_error gate facts after EndRun storage error = %d; want 0", n)
		}
		if n := gateFacts(scopeA, "verification_error"); n != 0 {
			t.Fatalf("verification_error gate facts after EndRun storage error = %d; want 0", n)
		}
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); n != 1 {
			t.Fatalf("committed cc_evidence rows after first EndRun = %d; want 1 (precheck committed)", n)
		}
		// The retry recomputes a FRESH precheck timestamp/digest; reconciliation
		// adopts the committed precheck, verification runs fresh, gate commits.
		gate, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted})
		if err != nil {
			t.Fatalf("EndRun retry after ambiguous evidence = %v; want awaiting_review", err)
		}
		if gate.Status != controlledchange.GateAwaitingReview || gate.Verification != string(m3verify.OutcomePassed) {
			t.Fatalf("gate after retry = %+v; want awaiting_review/passed (never precheck_error)", gate)
		}
		if pre.calls != 2 || ver.calls != 1 {
			t.Fatalf("fresh runner calls = precheck %d verify %d; want 2/1 (fresh timestamps on retry)", pre.calls, ver.calls)
		}
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); n != 2 {
			t.Fatalf("cc_evidence rows after retry = %d; want 2 (one committed precheck + one verification, no duplicate precheck)", n)
		}
		records, err := svc.EvidenceRecords(ctx, taskID)
		if err != nil || len(records) != 2 || records[0].Kind != controlledchange.EvidencePrecheck || records[1].Kind != controlledchange.EvidenceVerification {
			t.Fatalf("in-memory evidence after retry = %+v, %v; want committed precheck + verification", records, err)
		}
		if gateFacts(scopeA, "precheck_error") != 0 || gateFacts(scopeA, "awaiting_review") != 1 {
			t.Fatalf("terminal gate facts = precheck_error %d awaiting_review %d; want 0/1", gateFacts(scopeA, "precheck_error"), gateFacts(scopeA, "awaiting_review"))
		}
	})

	t.Run("ack_lost_readback_adopts_same_call", func(t *testing.T) {
		scopeB := ej1Scope(t)
		fenceB := mustAcquire(t, js, scopeB)
		taskID := "task-ej3-fresh-b-" + ej1UUID(t)[:8]
		amb := &ccAmbiguousStore{}
		pre, ver := &ccFreshPrechecker{}, &ccFreshVerifier{}
		svc, _ := setupFreshTask(t, scopeB, fenceB, taskID, amb, pre, ver)
		jobID := runJobOf(scopeB)
		amb.mu.Lock()
		amb.arm = func(record controlledchange.JournalRecord) bool {
			return record.Kind == controlledchange.EventEvidenceAppended
		}
		amb.mu.Unlock()
		gate, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted})
		if err != nil {
			t.Fatalf("EndRun with lost evidence acknowledgement (read-back available) = %v; want adopted commit", err)
		}
		if gate.Status != controlledchange.GateAwaitingReview || gate.Verification != string(m3verify.OutcomePassed) {
			t.Fatalf("gate = %+v; want awaiting_review/passed", gate)
		}
		if amb.fired != 1 {
			t.Fatalf("ambiguous ack injected %d times; want 1", amb.fired)
		}
		if gateFacts(scopeB, "precheck_error") != 0 || gateFacts(scopeB, "awaiting_review") != 1 {
			t.Fatalf("terminal gate facts = precheck_error %d awaiting_review %d; want 0/1", gateFacts(scopeB, "precheck_error"), gateFacts(scopeB, "awaiting_review"))
		}
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); n != 2 {
			// precheck (ambiguous ack, adopted in the same call) + verification.
			t.Fatalf("cc_evidence rows = %d; want 2 (adopted precheck + verification, no duplicate)", n)
		}
	})
}

// TestJournalPGM3AmbiguousTaskOpenInterleavedEventsRetry proves the R2
// generation case: Task A's task.opened commits (gen 1) but the acknowledgement
// and read-back fail; while A is not yet in memory, Task B opens and advances
// the in-memory sequence, so retrying A derives a later generation number. The
// open-row uniqueness must not leave A as an invisible orphan: CommittedTaskOpened
// finds A's committed OPEN task by task_id (original generation 1), the service
// adopts that canonical generation without rolling the chain backwards, and
// A becomes a normal live task.
func TestJournalPGM3AmbiguousTaskOpenInterleavedEventsRetry(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	realStore, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	realStore.WithClock(clock.Now)
	amb := &ccAmbiguousStore{inner: realStore}
	taskA := "task-ej3-interleave-a-" + ej1UUID(t)[:8]
	taskB := "task-ej3-interleave-b-" + ej1UUID(t)[:8]
	taskC := "task-ej3-interleave-c-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskA, "diff-interleave\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: amb, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	reqA := controlledchange.OpenRequest{
		TaskID: taskA, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	}
	amb.mu.Lock()
	amb.arm = func(record controlledchange.JournalRecord) bool {
		return record.Kind == controlledchange.EventTaskOpened
	}
	amb.failCommittedRead = true
	amb.mu.Unlock()
	if _, err := svc.Open(ctx, reqA); err == nil {
		t.Fatal("first Open A returned nil; the injected ambiguous commit + read-back failure should surface")
	}
	var genA int64
	if err := p.pool.QueryRow(ctx, `SELECT generation FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskA).Scan(&genA); err != nil {
		t.Fatalf("committed open row of A: %v", err)
	}
	if genA != 1 {
		t.Fatalf("committed generation of A = %d; want 1", genA)
	}
	// Interleave: Task B opens and advances the service sequence (B open + gate).
	reqB := controlledchange.OpenRequest{
		TaskID: taskB, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	}
	taskBOpened, err := svc.Open(ctx, reqB)
	if err != nil {
		t.Fatalf("interleaved Open B: %v", err)
	}
	if _, err := svc.BeginTurn(ctx, taskB, ccNewUUID(t), "op-b-turn"); err != nil {
		t.Fatalf("BeginTurn B: %v", err)
	}
	if taskBOpened.Generation != genA {
		// Both A and B were assigned generation 1 before any system-known event
		// advanced the sequence; generation values are per-task unique, replay
		// orders the independent task streams deterministically.
		t.Fatalf("B generation = %d; expected the same pre-interleave value %d", taskBOpened.Generation, genA)
	}
	// Retry A with the SAME request. The requested generation number is now 3
	// (> committed gen 1); the open-row uniqueness would reject it, so the
	// service must adopt the committed open generation 1 by task id.
	var openRowsA int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskA).Scan(&openRowsA); err != nil {
		t.Fatalf("count open rows A: %v", err)
	}
	if openRowsA != 1 {
		t.Fatalf("open rows of A before retry = %d; want 1", openRowsA)
	}
	openedA, err := svc.Open(ctx, reqA)
	if err != nil {
		t.Fatalf("Open A retry after interleaved B events = %v; want canonical generation 1 adopted (no 23505 orphan)", err)
	}
	if openedA.Generation != genA || openedA.TraceID != reqA.TraceID {
		t.Fatalf("adopted A = generation %d trace %s; want canonical generation %d trace %s", openedA.Generation, openedA.TraceID, genA, reqA.TraceID)
	}
	if got, err := svc.Get(ctx, taskA); err != nil || got.Generation != genA {
		t.Fatalf("Get A after interleaved retry = %+v, %v; want live canonical generation %d", got, err, genA)
	}
	if got, err := svc.Get(ctx, taskB); err != nil || got.Generation != taskBOpened.Generation || got.Gate.Status != controlledchange.GateRunning {
		t.Fatalf("Get B after A adoption = %+v, %v; want unchanged B with running gate", got, err)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='task.opened' AND f.payload->>'task_id'=$2`, scope, taskA); n != 1 {
		t.Fatalf("task.opened facts for A = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1`, taskA); n != 1 {
		t.Fatalf("cc_tasks rows for A = %d; want 1 canonical open row", n)
	}
	// The chain position was not rolled back: the next open gets a NEW generation.
	reqC := controlledchange.OpenRequest{
		TaskID: taskC, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	}
	openedC, err := svc.Open(ctx, reqC)
	if err != nil {
		t.Fatalf("Open C after A adoption: %v", err)
	}
	if openedC.Generation <= genA {
		t.Fatalf("next open generation = %d; want > %d (sequence not rolled back)", openedC.Generation, genA)
	}
	// Closing and reopening A yields a strictly newer generation than its first.
	if err := svc.Close(ctx, taskA); err != nil {
		t.Fatalf("Close A: %v", err)
	}
	reopenedA, err := svc.Open(ctx, controlledchange.OpenRequest{
		TaskID: taskA, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	})
	if err != nil {
		t.Fatalf("reopen A: %v", err)
	}
	if reopenedA.Generation <= genA {
		t.Fatalf("reopened A generation = %d; want > %d", reopenedA.Generation, genA)
	}
}

// TestJournalPGM3ConcurrentCommitReviewDecision exercises the ChangeStore
// ReviewCommitter seam directly from concurrent goroutines (bypassing the
// Service mutex): the PostgreSQL ON CONFLICT (scope, operation_id) + binding
// read-back path must commit exactly one review row/binding/review.decided fact
// and return the stored binding as a replay to every other caller.
func TestJournalPGM3ConcurrentCommitReviewDecision(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	cs, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	cs.WithClock(clock.Now)
	taskID := "task-ej3-direct-race-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-direct-race\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: cs, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	task, err := svc.Open(ctx, controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID: "op-direct-race", CandidateManifest: candidate.ManifestJSON,
		Decision: m3review.DecisionReject, Reason: "direct concurrent commit", Actor: "reviewer",
	}, clock.Now())
	if err != nil {
		t.Fatalf("m3review.NewRecord: %v", err)
	}
	binding := controlledchange.ReviewBinding{
		SchemaVersion: controlledchange.SchemaVersion, TaskID: taskID, Generation: task.Generation,
		OperationID: record.OperationID, DecisionID: record.DecisionID, Candidate: record.Candidate,
		Decision: record.Decision, RecordSHA256: record.RecordSHA256, Bound: true, RecordedAt: record.DecidedAt,
		EvidenceRefs: []journal.EvidenceRef{{
			Kind:   contracts.EvidenceCandidateBaselineDiff,
			Ref:    "controlledchange/candidate/" + record.Candidate.TaskID + "/" + record.Candidate.ManifestSHA256,
			SHA256: record.Candidate.ManifestSHA256,
		}},
	}
	const callers = 4
	type outcome struct {
		stored    m3review.Record
		storedBnd controlledchange.ReviewBinding
		replayed  bool
		err       error
	}
	outcomes := make(chan outcome, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stored, bnd, replayed, cerr := cs.CommitReviewDecision(ctx, sessioninput.Scope(scope), record, binding)
			outcomes <- outcome{stored, bnd, replayed, cerr}
		}()
	}
	wg.Wait()
	close(outcomes)
	committed := 0
	for out := range outcomes {
		if out.err != nil {
			t.Fatalf("concurrent CommitReviewDecision error: %v", out.err)
		}
		if out.stored.DecisionID != record.DecisionID || out.stored.RecordSHA256 != record.RecordSHA256 ||
			out.storedBnd.DecisionID != record.DecisionID || out.storedBnd.RecordSHA256 != record.RecordSHA256 ||
			!out.storedBnd.Bound {
			t.Fatalf("concurrent CommitReviewDecision result = record %+v binding %+v; want the stored decision/binding", out.stored, out.storedBnd)
		}
		if !out.replayed {
			committed++
		}
	}
	if committed != 1 {
		t.Fatalf("non-replayed direct CommitReviewDecision results = %d; want exactly 1", committed)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.review_decisions WHERE scope=$1 AND operation_id='op-direct-race'`, scope); n != 1 {
		t.Fatalf("agent.review_decisions rows = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_review_bindings WHERE decision_id=$1::uuid`, record.DecisionID); n != 1 {
		t.Fatalf("cc_review_bindings rows = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.scope=$1 AND f.kind='review.decided'`, scope); n != 1 {
		t.Fatalf("review.decided facts = %d; want 1", n)
	}
}

// ccOutcomePrechecker returns a scripted sequence of outcomes with a fresh
// EvaluatedAt/ResultSHA on every call (production-like). It is used to prove
// that an adopted committed evidence record, not a fresh divergent result,
// decides outcomes after an ambiguous evidence commit.
type ccOutcomePrechecker struct {
	mu       sync.Mutex
	calls    int
	outcomes []m3precheck.Outcome
}

func (p *ccOutcomePrechecker) Precheck(_ context.Context, taskID string, candidate *m3workspace.Candidate) (*m3precheck.Result, error) {
	p.mu.Lock()
	n := p.calls
	p.calls++
	outcome := p.outcomes[len(p.outcomes)-1]
	if n < len(p.outcomes) {
		outcome = p.outcomes[n]
	}
	p.mu.Unlock()
	var key controlledchange.CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	return &m3precheck.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key, Outcome: outcome,
		EvaluatedAt:  time.Now().UTC().Add(time.Duration(n+1) * time.Millisecond).Format(time.RFC3339Nano),
		ResultSHA256: fmt.Sprintf("sha256:%064x", 0x3300+n),
	}, nil
}

// TestJournalPGM3AmbiguousPrecheckOutcomeUsesCommittedEvidence proves P1
// (outcome drift): the first precheck is FAILED and its evidence commits, but
// the acknowledgement and immediate read-back fail. The retry produces a FRESH
// PASSED precheck with a new timestamp/digest. The gate (and the public
// Precheck result) must follow the already-committed failed evidence, never the
// unrecorded fresh pass: gate precheck_failed, no verification evidence, no
// passed precheck row. A second arm proves Precheck's returned result is the
// committed one after an ambiguous retry.
func TestJournalPGM3AmbiguousPrecheckOutcomeUsesCommittedEvidence(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)

	gateFacts := func(scope, status string) int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind='gate.transitioned' AND f.payload->'gate'->>'status'=$2`, scope, status)
	}
	setup := func(t *testing.T, scope string, fence journal.OwnerFence, taskID string, pre *ccOutcomePrechecker, ver *ccFreshVerifier,
		amb *ccAmbiguousStore, withRun bool,
	) (*controlledchange.Service, string) {
		t.Helper()
		realStore, err := NewChangeStore(p, js, fence)
		if err != nil {
			t.Fatalf("NewChangeStore: %v", err)
		}
		realStore.WithClock(clock.Now)
		amb.inner = realStore
		candidate := ccTestCandidate(taskID, "diff-"+taskID+"\n")
		ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
		svc, err := controlledchange.NewService(controlledchange.Config{
			Store: amb, Workspace: ws, Prechecker: pre, Verifier: ver,
			Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		task, err := svc.Open(ctx, controlledchange.OpenRequest{
			TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
			BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
			Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
		})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !withRun {
			return svc, ""
		}
		jobID := ccNewUUID(t)
		if _, err := svc.BeginTurn(ctx, taskID, jobID, "op-turn-1"); err != nil {
			t.Fatalf("BeginTurn: %v", err)
		}
		at := clock.Now()
		opened, err := js.Start(ctx, journal.StartSpec{
			Fence: fence, Scope: scope, SessionID: ccNewUUID(t), TurnID: ccNewUUID(t), RunID: jobID,
			MessageID: ccNewUUID(t), RequestOperationID: "req-" + jobID, InputOperationID: "in-" + jobID,
			Trace: journal.TraceSpec{ID: task.TraceID},
			First: []journal.FactDraft{
				{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 2}},
				{Kind: journal.FactRunStarted, At: at},
			},
		})
		if err != nil {
			t.Fatalf("journal.Start(run): %v", err)
		}
		runRef := journal.StreamRef{Kind: journal.KindRun, ID: opened.Stream.ID}
		if _, err := js.Record(ctx, fence, runRef, "", journal.FactDraft{
			Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": opened.Stream.MessageID},
		}); err != nil {
			t.Fatalf("message.started: %v", err)
		}
		if _, err := js.Finish(ctx, fence, runRef, journal.Outcome{
			Terminal: journal.TerminalCompleted, Summary: "done", OpKey: journal.OpKey("finish-" + jobID),
		}); err != nil {
			t.Fatalf("Finish(run): %v", err)
		}
		return svc, jobID
	}

	t.Run("EndRun_gate_follows_committed_failed_precheck", func(t *testing.T) {
		scope := ej1Scope(t)
		fence := mustAcquire(t, js, scope)
		taskID := "task-ej3-outcome-" + ej1UUID(t)[:8]
		pre := &ccOutcomePrechecker{outcomes: []m3precheck.Outcome{m3precheck.OutcomeFailed, m3precheck.OutcomePassed}}
		ver := &ccFreshVerifier{}
		amb := &ccAmbiguousStore{}
		svc, jobID := setup(t, scope, fence, taskID, pre, ver, amb, true)
		amb.mu.Lock()
		amb.arm = func(record controlledchange.JournalRecord) bool {
			return record.Kind == controlledchange.EventEvidenceAppended
		}
		amb.failEvidenceReadAfterAppend = true
		amb.mu.Unlock()
		if _, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted}); !errors.Is(err, controlledchange.ErrEvidenceStore) {
			t.Fatalf("first EndRun error = %v; want ErrEvidenceStore", err)
		}
		// The committed evidence is the FAILED precheck (gate still running).
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE scope=$1 AND task_id=$2 AND kind='precheck' AND record::jsonb->'document'->>'outcome'='failed'`, scope, taskID); n != 1 {
			t.Fatalf("committed failed precheck evidence rows = %d; want 1", n)
		}
		if live, err := svc.Get(ctx, taskID); err != nil || live.Gate.Status != controlledchange.GateRunning {
			t.Fatalf("gate after ambiguous failed-precheck EndRun = %+v, %v; want running", live, err)
		}
		// Retry returns a FRESH PASSED precheck; adoption of committed failed
		// evidence must decide the gate: precheck_failed, no verification.
		gate, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted})
		if err != nil {
			t.Fatalf("EndRun retry = %v; want precheck_failed gate", err)
		}
		if gate.Status != controlledchange.GatePrecheckFailed || gate.Reason != controlledchange.PrecheckReasonFailed ||
			gate.Verification != controlledchange.VerificationNotRun {
			t.Fatalf("gate after outcome-drift retry = %+v; want precheck_failed/failed/not_run from committed failed evidence", gate)
		}
		if pre.calls != 2 {
			t.Fatalf("prechecker calls = %d; want 2 (fresh passed result on retry was not recorded)", pre.calls)
		}
		if ver.calls != 0 {
			t.Fatalf("verifier calls = %d; want 0 (committed failed precheck stops the gate)", ver.calls)
		}
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE scope=$1 AND task_id=$2`, scope, taskID); n != 1 {
			t.Fatalf("cc_evidence rows after outcome-drift retry = %d; want 1 (no new passed evidence appended)", n)
		}
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE scope=$1 AND task_id=$2 AND kind='verification'`, scope, taskID); n != 0 {
			t.Fatalf("verification evidence rows = %d; want 0", n)
		}
		if gateFacts(scope, "precheck_failed") != 1 || gateFacts(scope, "awaiting_review") != 0 || gateFacts(scope, "verification_error") != 0 {
			t.Fatalf("gate facts = precheck_failed %d awaiting_review %d verification_error %d; want 1/0/0",
				gateFacts(scope, "precheck_failed"), gateFacts(scope, "awaiting_review"), gateFacts(scope, "verification_error"))
		}
	})

	t.Run("Precheck_returns_committed_result", func(t *testing.T) {
		scope := ej1Scope(t)
		fence := mustAcquire(t, js, scope)
		taskID := "task-ej3-outcome-direct-" + ej1UUID(t)[:8]
		pre := &ccOutcomePrechecker{outcomes: []m3precheck.Outcome{m3precheck.OutcomeFailed, m3precheck.OutcomePassed}}
		ver := &ccFreshVerifier{}
		amb := &ccAmbiguousStore{}
		svc, _ := setup(t, scope, fence, taskID, pre, ver, amb, false)
		amb.mu.Lock()
		amb.arm = func(record controlledchange.JournalRecord) bool {
			return record.Kind == controlledchange.EventEvidenceAppended
		}
		amb.failEvidenceReadAfterAppend = true
		amb.mu.Unlock()
		if _, err := svc.Precheck(ctx, taskID); !errors.Is(err, controlledchange.ErrEvidenceStore) {
			t.Fatalf("first Precheck error = %v; want ErrEvidenceStore", err)
		}
		result, err := svc.Precheck(ctx, taskID)
		if err != nil {
			t.Fatalf("Precheck retry = %v", err)
		}
		if result.Outcome != m3precheck.OutcomeFailed {
			t.Fatalf("Precheck retry result outcome = %q; want the committed failed outcome (not the fresh passed result)", result.Outcome)
		}
		if pre.calls != 2 {
			t.Fatalf("prechecker calls = %d; want 2", pre.calls)
		}
		records, err := svc.EvidenceRecords(ctx, taskID)
		if err != nil || len(records) != 1 {
			t.Fatalf("evidence records after Precheck retry = %d, %v; want 1 committed failed precheck", len(records), err)
		}
		var committed m3precheck.Result
		if err := json.Unmarshal(records[0].Document, &committed); err != nil || committed.Outcome != m3precheck.OutcomeFailed {
			t.Fatalf("committed precheck document outcome = %q (err %v); want failed", committed.Outcome, err)
		}
	})
}

// TestJournalPGM3ScopeIsolation proves B1: all ControlledChange domain tables
// and queries are isolated by the trusted access scope. Two ChangeStores with
// different scopes/fences open the SAME task id concurrently (both succeed,
// two rows), run independent gates/evidence chains/review bindings even with
// identical operation ids, never read or alter each other's rows, and close
// independently. A new-epoch continuation ensured for scope B never touches
// scope A's streams.
func TestJournalPGM3ScopeIsolation(t *testing.T) {
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scopeAStr, scopeBStr := ej1Scope(t), ej1Scope(t)
	scopeA, scopeB := sessioninput.Scope(scopeAStr), sessioninput.Scope(scopeBStr)
	fenceA := mustAcquire(t, js, scopeAStr)
	fenceB := mustAcquire(t, js, scopeBStr)
	mkStore := func(fence journal.OwnerFence) *ChangeStore {
		t.Helper()
		cs, err := NewChangeStore(p, js, fence)
		if err != nil {
			t.Fatalf("NewChangeStore: %v", err)
		}
		cs.WithClock(clock.Now)
		return cs
	}
	csA, csB := mkStore(fenceA), mkStore(fenceB)
	taskID := "shared-task-" + ej1UUID(t)[:8]
	candA := ccTestCandidate(taskID, "diff-scope-A\n")
	candB := ccTestCandidate(taskID, "diff-scope-B\n")
	wsA := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candA}
	wsB := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candB}
	mkSvc := func(cs *ChangeStore, ws *ccTestWorkspace) *controlledchange.Service {
		t.Helper()
		svc, err := controlledchange.NewService(controlledchange.Config{
			Store: cs, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
			Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		return svc
	}
	svcA, svcB := mkSvc(csA, wsA), mkSvc(csB, wsB)
	mkReq := func(candidate *m3workspace.Candidate, scope sessioninput.Scope) controlledchange.OpenRequest {
		return controlledchange.OpenRequest{
			TaskID: taskID, Scope: scope, TargetRepo: t.TempDir(),
			BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
			Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
		}
	}
	// Parallel open of the SAME task id in two different scopes: both must succeed.
	var wg sync.WaitGroup
	var taskA, taskB controlledchange.Task
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		taskA, errA = svcA.Open(ctx, mkReq(candA, scopeA))
	}()
	go func() {
		defer wg.Done()
		taskB, errB = svcB.Open(ctx, mkReq(candB, scopeB))
	}()
	wg.Wait()
	if errA != nil || errB != nil {
		t.Fatalf("parallel same-task open across scopes = A err %v / B err %v; want both success", errA, errB)
	}
	if taskA.Generation != 1 || taskB.Generation != 1 || taskA.Scope != scopeA || taskB.Scope != scopeB {
		t.Fatalf("opens = A gen %d scope %s / B gen %d scope %s; want both gen 1 in their own scope", taskA.Generation, taskA.Scope, taskB.Generation, taskB.Scope)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskID); n != 2 {
		t.Fatalf("cc_tasks open rows for the shared task id = %d; want 2 (scope A + scope B)", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, scopeA, taskID); n != 1 {
		t.Fatalf("cc_tasks rows in scope A = %d; want 1", n)
	}
	// Gate write in A must not touch B's row.
	if gate, err := svcA.BeginTurn(ctx, taskID, ccNewUUID(t), "op-turn-A"); err != nil || gate.Status != controlledchange.GateRunning {
		t.Fatalf("BeginTurn A = %+v, %v; want running", gate, err)
	}
	if liveB, err := svcB.Get(ctx, taskID); err != nil || liveB.Gate.Status != "" {
		t.Fatalf("B task after A BeginTurn = %+v, %v; want its gate untouched (empty)", liveB, err)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2 AND gate->>'status'='running'`, scopeAStr, taskID); n != 1 {
		t.Fatalf("scope A running gate rows = %d; want 1", n)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2 AND COALESCE(gate->>'status','')=''`, scopeBStr, taskID); n != 1 {
		t.Fatalf("scope B rows with untouched gate = %d; want 1", n)
	}
	countEvidence := func(scope string) int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.cc_evidence WHERE scope=$1 AND task_id=$2`, scope, taskID)
	}
	// Independent evidence chains (both starting at sequence 1) in the two scopes.
	if _, err := svcA.Precheck(ctx, taskID); err != nil {
		t.Fatalf("Precheck A: %v", err)
	}
	if _, err := svcA.Verify(ctx, taskID, "attempt-A", "owner-A"); err != nil {
		t.Fatalf("Verify A: %v", err)
	}
	if countEvidence(scopeAStr) != 2 || countEvidence(scopeBStr) != 0 {
		t.Fatalf("evidence rows after A = A %d / B %d; want 2/0", countEvidence(scopeAStr), countEvidence(scopeBStr))
	}
	if _, err := svcB.Precheck(ctx, taskID); err != nil {
		t.Fatalf("Precheck B: %v", err)
	}
	if _, err := svcB.Verify(ctx, taskID, "attempt-B", "owner-B"); err != nil {
		t.Fatalf("Verify B: %v", err)
	}
	if countEvidence(scopeAStr) != 2 || countEvidence(scopeBStr) != 2 {
		t.Fatalf("evidence rows after B = A %d / B %d; want 2/2", countEvidence(scopeAStr), countEvidence(scopeBStr))
	}
	for _, scope := range []string{scopeAStr, scopeBStr} {
		var minSeq, maxSeq int64
		if err := p.pool.QueryRow(ctx, `SELECT min(sequence), max(sequence) FROM agent.cc_evidence WHERE scope=$1 AND task_id=$2`, scope, taskID).Scan(&minSeq, &maxSeq); err != nil {
			t.Fatalf("evidence sequence range in scope %s: %v", scope, err)
		}
		if minSeq != 1 || maxSeq != 2 {
			t.Fatalf("evidence sequences in scope %s = %d..%d; want 1..2 (per-scope chains)", scope, minSeq, maxSeq)
		}
	}
	// Same operation id and same task id in both scopes: independent review rows,
	// bindings and review.decided facts.
	decA, errA := svcA.Decide(ctx, controlledchange.DecideRequest{
		Scope: scopeA, OperationID: "op-shared", CandidateManifest: candA.ManifestJSON,
		Decision: m3review.DecisionAccept, Reason: "scope A review", Actor: "reviewer",
	})
	if errA != nil || !decA.Bound {
		t.Fatalf("Decide A = %+v, %v; want bound", decA, errA)
	}
	decB, errB := svcB.Decide(ctx, controlledchange.DecideRequest{
		Scope: scopeB, OperationID: "op-shared", CandidateManifest: candB.ManifestJSON,
		Decision: m3review.DecisionAccept, Reason: "scope B review", Actor: "reviewer",
	})
	if errB != nil || !decB.Bound {
		t.Fatalf("Decide B = %+v, %v; want bound", decB, errB)
	}
	if decA.Record.DecisionID == decB.Record.DecisionID {
		t.Fatalf("review decisions in scope A and B share decision id %s; want independent rows", decA.Record.DecisionID)
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.review_decisions WHERE operation_id='op-shared' AND scope IN ($1,$2)`, string(scopeA), string(scopeB)); n != 2 {
		t.Fatalf("agent.review_decisions rows for the shared operation id across scopes = %d; want 2", n)
	}
	for _, tc := range []struct {
		name      string
		scope     sessioninput.Scope
		decision  string
		decisionA controlledchange.DecideResult
	}{{"A", scopeA, decA.Record.DecisionID, decA}, {"B", scopeB, decB.Record.DecisionID, decB}} {
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.cc_review_bindings WHERE scope=$1 AND task_id=$2 AND operation_id='op-shared' AND decision_id=$3::uuid`,
			string(tc.scope), taskID, tc.decision); n != 1 {
			t.Fatalf("cc_review_bindings rows in scope %s = %d; want 1", tc.name, n)
		}
		if n := countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.scope=$1 AND f.kind='review.decided'`, string(tc.scope)); n != 1 {
			t.Fatalf("review.decided facts in scope %s = %d; want 1", tc.name, n)
		}
	}
	if b := svcA.ReviewBindings(taskID); len(b) != 1 || b[0].DecisionID != decA.Record.DecisionID {
		t.Fatalf("ReviewBindings A = %+v; want only decision %s", b, decA.Record.DecisionID)
	}
	if b := svcB.ReviewBindings(taskID); len(b) != 1 || b[0].DecisionID != decB.Record.DecisionID {
		t.Fatalf("ReviewBindings B = %+v; want only decision %s", b, decB.Record.DecisionID)
	}
	// Close A only: B remains open and usable.
	if err := svcA.Close(ctx, taskID); err != nil {
		t.Fatalf("Close A: %v", err)
	}
	var stateA, stateB string
	if err := p.pool.QueryRow(ctx, `SELECT state FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, string(scopeA), taskID).Scan(&stateA); err != nil {
		t.Fatalf("read scope A state: %v", err)
	}
	if err := p.pool.QueryRow(ctx, `SELECT state FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, string(scopeB), taskID).Scan(&stateB); err != nil {
		t.Fatalf("read scope B state: %v", err)
	}
	if stateA != "closed" || stateB != "open" {
		t.Fatalf("states after Close A = A %s / B %s; want closed/open (close is scope-local)", stateA, stateB)
	}
	if liveB, err := svcB.Get(ctx, taskID); err != nil || liveB.State != controlledchange.TaskStateOpen {
		t.Fatalf("B Get after A Close = %+v, %v; want still open", liveB, err)
	}
	// New-epoch continuation for scope B must not touch scope A's streams/facts.
	if err := js.Close(); err != nil {
		t.Fatalf("close epoch A journal store: %v", err)
	}
	js2 := NewJournal(p, WithJournalClock(clock.Now), WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js2.Close() })
	fenceB2, err := js2.AcquireOwner(ctx, scopeBStr)
	if err != nil {
		t.Fatalf("AcquireOwner(scope B epoch 2): %v", err)
	}
	if fenceB2.Epoch != fenceB.Epoch+1 {
		t.Fatalf("scope B new epoch = %d; want %d", fenceB2.Epoch, fenceB.Epoch+1)
	}
	csB2, err := NewChangeStore(p, js2, fenceB2)
	if err != nil {
		t.Fatalf("NewChangeStore(scope B epoch 2): %v", err)
	}
	csB2.WithClock(clock.Now)
	cont, err := csB2.EnsureTaskCaseStream(ctx, taskID, taskB.Generation)
	if err != nil {
		t.Fatalf("EnsureTaskCaseStream(scope B): %v", err)
	}
	wantContKey := fmt.Sprintf("task:%s:gen:%d:epoch:%d", taskID, taskB.Generation, fenceB2.Epoch)
	if cont.ExternalKey != wantContKey || cont.Scope != string(scopeB) || cont.OwnerEpoch != fenceB2.Epoch {
		t.Fatalf("continuation stream = scope %s key %s owner_epoch %d; want scope %s key %s epoch %d",
			cont.Scope, cont.ExternalKey, cont.OwnerEpoch, scopeB, wantContKey, fenceB2.Epoch)
	}
	countContinuations := func(scope sessioninput.Scope) int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_streams
			WHERE scope=$1 AND kind='case' AND left(external_key, length($2))=$2 AND external_key LIKE '%:epoch:%'`,
			string(scope), "task:"+taskID)
	}
	if countContinuations(scopeB) != 1 || countContinuations(scopeA) != 0 {
		t.Fatalf("continuation streams = B %d / A %d; want 1/0 (lazy continuation is scope-local)", countContinuations(scopeB), countContinuations(scopeA))
	}
	// Evidence read-back under scope B's new ChangeStore returns only B's records.
	evB, found, err := csB2.CommittedEvidence(ctx, taskID, taskB.Generation)
	if err != nil || !found || len(evB) != 2 {
		t.Fatalf("CommittedEvidence B = %d rows, found %v, err %v; want 2", len(evB), found, err)
	}
	for _, rec := range evB {
		if rec.Candidate != candB.Key() {
			t.Fatalf("scope B evidence read back candidate %s; want only B's candidate", rec.Candidate.ManifestSHA256)
		}
	}
	// Close B via a fresh Service after the epoch change; B closes, A stays closed.
	svcB2 := mkSvc(csB2, wsB)
	if _, err := svcB2.Get(ctx, taskID); err != nil {
		t.Fatalf("Get B after scope B replay: %v", err)
	}
	if err := svcB2.Close(ctx, taskID); err != nil {
		t.Fatalf("Close B: %v", err)
	}
	for _, tc := range []struct {
		name  string
		scope sessioninput.Scope
	}{{"A", scopeA}, {"B", scopeB}} {
		var state string
		if err := p.pool.QueryRow(ctx, `SELECT state FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, string(tc.scope), taskID).Scan(&state); err != nil {
			t.Fatalf("read scope %s final state: %v", tc.name, err)
		}
		if state != "closed" {
			t.Fatalf("scope %s final state = %s; want closed", tc.name, state)
		}
		if n := countEvidence(string(tc.scope)); n != 2 {
			t.Fatalf("scope %s evidence rows at end = %d; want 2 (unchanged)", tc.name, n)
		}
	}
	if n := countJournalRows(t, p, `SELECT count(*) FROM agent.review_decisions WHERE operation_id='op-shared' AND scope IN ($1,$2)`, string(scopeA), string(scopeB)); n != 2 {
		t.Fatalf("review rows at end = %d; want 2", n)
	}
}
