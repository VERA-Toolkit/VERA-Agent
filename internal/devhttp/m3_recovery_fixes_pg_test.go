// SPDX-License-Identifier: Apache-2.0

package devhttp

// PostgreSQL + real git worktree regression proofs for the C4 recovery review
// findings: continue idempotent replay/parameter conflicts, gate-before-
// activation ordering, orphan successor reconciliation, kernel concurrency
// protection, worktree re-validation before continue, and reviewer gating.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// TestJournalPGM3ContinueRevalidatesWorktree proves a worktree HEAD moved after
// the startup recovery pass still makes continue fail closed: the successor is
// not created, the model is not called, and the explicit recovery_unavailable
// gap names the failed worktree validation.
func TestJournalPGM3ContinueRevalidatesWorktree(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("ej3-wtmove-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, thinking, nil, true)
	taskID := fmt.Sprintf("wtmove-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	pgA.close()

	modelB := finalReasoningModel()
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, nil, false)
	handle := pgB.h.m3live.handle(taskID)
	if handle == nil || handle.task == nil {
		t.Fatal("recovery pass did not install a live worktree handle")
	}
	// The startup pass saw a clean HEAD; move it afterwards (M3 never commits,
	// so this is a host-detected violation).
	m3Git(t, handle.task.Worktree(), "commit", "--allow-empty", "-q", "-m", "moved after recovery")
	runsBefore := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	rec := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-moved"}`)
	assertStatus(t, rec, http.StatusServiceUnavailable)
	body := decodeBody(t, rec)
	gap := object(t, body, "gap")
	if body["outcome"] != "gap" || gap["reason"] != "recovery_unavailable" || gap["detail"] != "worktree_head_changed" {
		t.Fatalf("continue after worktree HEAD move = %v; want gap recovery_unavailable/worktree_head_changed", body)
	}
	if runsAfter := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); runsAfter != runsBefore {
		t.Fatalf("continue after worktree HEAD move created run streams: %d -> %d", runsBefore, runsAfter)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("continue after worktree HEAD move called the model %d times; want 0", calls)
	}
}

// TestJournalPGM3RecoveryReconcilesOrphanSuccessor proves a successor whose
// Start committed but whose BeginTurn never happened (crash between the two) is
// discovered by the recovery pass through Task.RunSessionID + journal List,
// bound to the task gate as terminal unknown, never auto-executed, and can be
// continued explicitly without a permanent dead end.
func TestJournalPGM3RecoveryReconcilesOrphanSuccessor(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("ej3-orphan-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, thinking, nil, true)
	taskID := fmt.Sprintf("orphan-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	pgA.close()

	pgB := newM3RecoveryPGEnv(t, finalReasoningModel(), scope, repo, baseline, base, thinking, nil, false)
	handleB := pgB.h.m3live.handle(taskID)
	if handleB == nil || handleB.run == nil {
		t.Fatal("recovery pass did not build the task-bound run host")
	}
	// Kernel-level Start of a successor without BeginTurn/Activate: exactly the
	// committed-then-crashed orphan window from the design (§183).
	started, err := handleB.run.svc.ContinueTurn(ctx, scope, handleB.run.session, "orphan-op",
		m3RunInputOperationID("orphan-op"), runflow.RunID(oldRunID))
	if err != nil {
		t.Fatalf("kernel ContinueTurn(orphan): %v", err)
	}
	orphanRunID := string(started.Turn.RunID)
	var orphanState string
	if err := pgB.raw.QueryRow(ctx, `SELECT state FROM agent.journal_streams WHERE kind='run' AND run_id=$1::uuid`, orphanRunID).Scan(&orphanState); err != nil || orphanState != string(journal.StateTurnStarted) {
		t.Fatalf("orphan successor state = %q, %v; want turn-started (not executed)", orphanState, err)
	}
	var latestBefore string
	if err := pgB.raw.QueryRow(ctx, `SELECT latest_run_id FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, string(scope), taskID).Scan(&latestBefore); err != nil || latestBefore != oldRunID {
		t.Fatalf("task latest_run_id before orphan recovery = %q, %v; want predecessor %s", latestBefore, err, oldRunID)
	}
	pgB.close()

	// New owner epoch: RecoverOpen closes the orphan turn-started stream as
	// unknown(interrupted); the recovery pass discovers and reconciles it.
	modelC := finalReasoningModel()
	pgC := newM3RecoveryPGEnv(t, modelC, scope, repo, baseline, base, thinking, nil, false)
	var latestAfter, gateAfter string
	if err := pgC.raw.QueryRow(ctx, `SELECT latest_run_id, COALESCE(gate->>'status','') FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, string(scope), taskID).Scan(&latestAfter, &gateAfter); err != nil {
		t.Fatalf("read task after orphan reconciliation: %v", err)
	}
	if latestAfter != orphanRunID || gateAfter != "run_unknown" {
		t.Fatalf("task after orphan reconciliation latest=%q gate=%q; want orphan %s with gate run_unknown", latestAfter, gateAfter, orphanRunID)
	}
	// The orphan run is readable, and the task gate is not stuck running.
	getRun := do(t, pgC.env.handler, http.MethodGet, "/m3/tasks/"+taskID+"/runs/"+orphanRunID, "")
	assertStatus(t, getRun, http.StatusOK)
	if runDoc := object(t, decodeBody(t, getRun), "run"); runDoc["state"] != string(journal.StateUnknown) {
		t.Fatalf("orphan run view state = %v; want unknown", runDoc["state"])
	}
	// Explicit continue from the reconciled orphan succeeds and continues the
	// logical lineage (root round 1 + zero-round orphan) with full history.
	cont := do(t, pgC.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+orphanRunID+"/continue", `{"operation_id":"continue-after-orphan"}`)
	assertStatus(t, cont, http.StatusCreated)
	newRunID := runIDOf(t, decodeBody(t, cont))
	deadline := time.Now().Add(30 * time.Second)
	for {
		var st string
		if err := pgC.raw.QueryRow(ctx, `SELECT state FROM agent.journal_streams WHERE kind='run' AND run_id=$1::uuid`, newRunID).Scan(&st); err == nil &&
			(st == string(journal.StateCompleted) || st == string(journal.StateFailed) || st == string(journal.StateStopped) || st == string(journal.StateUnknown)) {
			if st != string(journal.StateCompleted) {
				t.Fatalf("successor after orphan continue state = %s; want completed", st)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("successor after orphan continue did not reach a terminal state in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
	calls, requests := modelC.snapshot()
	if calls != 1 || len(requests) != 1 {
		t.Fatalf("model calls after orphan continue = %d; want 1", calls)
	}
	req := requests[0]
	if req.Round != 1 || len(req.ToolBatches) != 1 ||
		req.ToolBatches[0].ReasoningContent != "recovery reasoning one" || !req.ToolBatches[0].ReasoningPresent {
		t.Fatalf("request after orphan continue round=%d batches=%d; want full lineage round 1 with predecessor reasoning", req.Round, len(req.ToolBatches))
	}
}

// TestJournalPGM3ContinueKernelConcurrencyAndReplayParameters proves:
//   - concurrent kernel ContinueTurn calls with different operations from one
//     predecessor commit at most one successor (the rest conflict);
//   - a duplicate operation with a different input operation id or session is
//     a conflict, never a replay;
//   - the exact same operation parameters resolve as a replay of the same run;
//   - a later different operation from an already-continued predecessor is
//     refused without a second successor.
func TestJournalPGM3ContinueKernelConcurrencyAndReplayParameters(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("ej3-conc-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, thinking, nil, true)
	taskID := fmt.Sprintf("conc-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	pgA.close()

	modelB := finalReasoningModel()
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, nil, false)
	handle := pgB.h.m3live.handle(taskID)
	if handle == nil || handle.run == nil {
		t.Fatal("recovery pass did not build the task-bound run host")
	}
	svc, session := handle.run.svc, handle.run.session
	fromRun := runflow.RunID(oldRunID)
	const workers = 4
	type outcome struct {
		res runflow.StartResult
		err error
	}
	results := make([]outcome, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			op := fmt.Sprintf("kernel-op-%d", i)
			res, err := svc.ContinueTurn(ctx, scope, session, op, m3RunInputOperationID(op), fromRun)
			results[i] = outcome{res: res, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	var winner runflow.StartResult
	winnerOp := ""
	successes := 0
	for i, r := range results {
		if r.err == nil {
			successes++
			winner = r.res
			winnerOp = fmt.Sprintf("kernel-op-%d", i)
			continue
		}
		if !errors.Is(r.err, runflow.ErrConflict) {
			t.Fatalf("concurrent ContinueTurn[%d] error = %v; want ErrConflict", i, r.err)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent ContinueTurn successes = %d; want exactly 1", successes)
	}
	winnerRunID := string(winner.Turn.RunID)
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); n != 2 {
		t.Fatalf("run streams after concurrent continues = %d; want 2 (predecessor + one successor)", n)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("unactivated successor called the model %d times; want 0", calls)
	}
	// Exact replay resolves the same successor.
	replayed, found, err := svc.LookupContinueReplay(ctx, scope, session, winnerOp, m3RunInputOperationID(winnerOp), fromRun)
	if err != nil || !found || string(replayed.Turn.RunID) != winnerRunID || !replayed.Replayed {
		t.Fatalf("LookupContinueReplay(same parameters) = (%+v, %v, %v); want replay of %s", replayed, found, err, winnerRunID)
	}
	// Same request operation with a different input operation id conflicts.
	if _, _, err := svc.LookupContinueReplay(ctx, scope, session, winnerOp, "m3-turn/other-input", fromRun); !errors.Is(err, runflow.ErrConflict) {
		t.Fatalf("replay with different input operation id = %v; want ErrConflict", err)
	}
	if _, err := svc.ContinueTurn(ctx, scope, session, winnerOp, "m3-turn/other-input", fromRun); !errors.Is(err, runflow.ErrConflict) {
		t.Fatalf("ContinueTurn with same request op and different input op = %v; want ErrConflict", err)
	}
	// Same request operation from a different session conflicts.
	otherSession := sessioninput.SessionRef(newPGTestUUID(t))
	if _, _, err := svc.LookupContinueReplay(ctx, scope, otherSession, winnerOp, m3RunInputOperationID(winnerOp), fromRun); !errors.Is(err, runflow.ErrConflict) {
		t.Fatalf("replay from a different session = %v; want ErrConflict", err)
	}
	// A later different operation from the already-continued predecessor conflicts.
	if _, err := svc.ContinueTurn(ctx, scope, session, "late-op", m3RunInputOperationID("late-op"), fromRun); !errors.Is(err, runflow.ErrConflict) {
		t.Fatalf("late ContinueTurn from already-continued predecessor = %v; want ErrConflict", err)
	}
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); n != 2 {
		t.Fatalf("run streams after refused replays = %d; want 2", n)
	}
}

// TestJournalPGM3ContinueRequiresReviewer proves continue applies the same
// precheck reviewer startup gate as a normal turn: without a reviewer the route
// refuses 503 precheck_reviewer_not_configured before touching any run.
func TestJournalPGM3ContinueRequiresReviewer(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("ej3-rev-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingDisabled}
	pg := newM3RecoveryPGEnv(t, runflow.NewFakeModel(), scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("rev-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, baseline, []string{"readme.txt"})
	pg.h.cfg.M3.Reviewer = nil
	rec := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+newPGTestUUID(t)+"/continue", `{"operation_id":"continue-no-reviewer"}`)
	assertRefused(t, rec, http.StatusServiceUnavailable, "not_configured", "precheck_reviewer_not_configured")
}

// TestJournalPGM3ContinueRejectsRequestedModelMismatch proves a successor host
// configured with another requested model identity is refused with
// binding_mismatch before any new run stream or model call.
func TestJournalPGM3ContinueRejectsRequestedModelMismatch(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("ej3-model-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, thinking, nil, true)
	taskID := fmt.Sprintf("model-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	pgA.close()
	modelB := finalReasoningModel()
	modelB.identity = &runflow.ModelIdentity{RequestedModel: "different-model", Protocol: runflow.ModelProtocolOpenAIChat}
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, nil, false)
	runsBefore := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	rec := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-model"}`)
	assertStatus(t, rec, http.StatusConflict)
	if refusal := object(t, decodeBody(t, rec), "refusal"); refusal["reason"] != "binding_mismatch" {
		t.Fatalf("requested-model mismatch refusal = %v; want reason binding_mismatch", refusal)
	}
	if runsAfter := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); runsAfter != runsBefore {
		t.Fatalf("requested-model mismatch continue created run streams: %d -> %d", runsBefore, runsAfter)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("requested-model mismatch continue called the model %d times; want 0", calls)
	}
}

// seedOldFailedRunStreams inserts count old terminal failed run streams in the
// task's scope/session, all older than baseTime. They mirror historical failed
// runs of the same synthetic session (the oldest-page hazard for orphan
// discovery). They are inserted as admin fixture rows because the live owner
// fence belongs to the current test host; recovery only reads them via
// journal.List and must never bind any of them.
func seedOldFailedRunStreams(t *testing.T, raw *pgxpool.Pool, scope, sessionID, traceID string, count int, baseTime time.Time) []string {
	t.Helper()
	ctx := context.Background()
	runIDs := make([]string, 0, count)
	for i := 0; i < count; i++ {
		streamID, turnID, runID, messageID := newPGTestUUID(t), newPGTestUUID(t), newPGTestUUID(t), newPGTestUUID(t)
		createdAt := baseTime.Add(time.Duration(i) * time.Second)
		reqOp := fmt.Sprintf("old-failed-op-%d-%s", i, runID[:8])
		inputOp := fmt.Sprintf("old-failed-in-%d-%s", i, runID[:8])
		if _, err := raw.Exec(ctx, `INSERT INTO agent.journal_streams
			(stream_id, kind, scope, session_id, turn_id, run_id, message_id, external_key,
			 request_operation_id, input_operation_id, trace_id, state, last_seq, terminal_seq,
			 owner_epoch, summary, created_at, started_at, ended_at, request_sha256)
			VALUES ($1::uuid, 'run', $2, $3::uuid, $4::uuid, $5::uuid, $6::uuid, NULL,
			 $7, $8, $9::uuid, 'turn-started', 0, NULL, 1, '', $10, $10, NULL, $11)`,
			streamID, scope, sessionID, turnID, runID, messageID, reqOp, inputOp, traceID, createdAt, "old-failed-sha-"+runID); err != nil {
			t.Fatalf("seed old failed stream %d: %v", i, err)
		}
		if _, err := raw.Exec(ctx, `INSERT INTO agent.journal_facts
			(stream_id, seq, fact_id, kind, at, payload, evidence)
			VALUES ($1::uuid, 1, $2, 'run.failed', $3, '{"reason":"old_failed","summary":""}'::jsonb, '[]'::jsonb)`,
			streamID, "old-failed-fact-"+runID, createdAt); err != nil {
			t.Fatalf("seed old failed fact %d: %v", i, err)
		}
		if _, err := raw.Exec(ctx, `UPDATE agent.journal_streams SET state='failed', last_seq=1, terminal_seq=1, ended_at=$2
			WHERE stream_id=$1::uuid`, streamID, createdAt); err != nil {
			t.Fatalf("finalize old failed stream %d: %v", i, err)
		}
		runIDs = append(runIDs, runID)
	}
	return runIDs
}

// TestJournalPGM3RecoveryIgnoresOldRunsBeyondFirstPage is the regression for the
// oldest-page orphan hazard: more than 100 old failed run streams exist in the
// task session before the real latest run. Recovery must page through all run
// streams to find the true newest stream and must never bind an older run as an
// orphan (LatestRunID and gate stay bound to the real recovered run).
func TestJournalPGM3RecoveryIgnoresOldRunsBeyondFirstPage(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("ej3-pages-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, thinking, nil, true)
	taskID := fmt.Sprintf("pages-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	var oldStreamID, traceID, sessionID string
	if err := pgA.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams WHERE kind='run' AND run_id=$1::uuid`, oldRunID).Scan(&oldStreamID, &traceID); err != nil {
		t.Fatalf("read old run stream/trace: %v", err)
	}
	if err := pgA.raw.QueryRow(ctx, `SELECT payload->>'run_session_id' FROM agent.journal_facts
		WHERE kind='task.opened' AND payload->>'task_id'=$1 ORDER BY seq DESC LIMIT 1`, taskID).Scan(&sessionID); err != nil || sessionID == "" {
		t.Fatalf("read persisted run_session_id = %q, %v", sessionID, err)
	}
	pgA.close()
	oldRunIDs := seedOldFailedRunStreams(t, pgA.raw, string(scope), sessionID, traceID, 101, time.Now().UTC().Add(-2*time.Hour))
	oldSet := make(map[string]bool, len(oldRunIDs))
	for _, id := range oldRunIDs {
		oldSet[id] = true
	}

	pgB := newM3RecoveryPGEnv(t, finalReasoningModel(), scope, repo, baseline, base, thinking, nil, false)
	var latestID, gateStatus string
	if err := pgB.raw.QueryRow(ctx, `SELECT latest_run_id, COALESCE(gate->>'status','') FROM agent.cc_tasks
		WHERE scope=$1 AND task_id=$2`, string(scope), taskID).Scan(&latestID, &gateStatus); err != nil {
		t.Fatalf("read task after recovery with old streams: %v", err)
	}
	if oldSet[latestID] {
		t.Fatalf("recovery rebound LatestRunID to an old failed run %s (was %s); gate=%s", latestID, oldRunID, gateStatus)
	}
	if latestID != oldRunID || gateStatus != "run_unknown" {
		t.Fatalf("task after recovery with 101 old runs: latest_run_id=%q gate=%q; want %s / run_unknown", latestID, gateStatus, oldRunID)
	}
	// The recovered task stays readable and the old runs remain untouched.
	rec := do(t, pgB.env.handler, http.MethodGet, "/m3/tasks/"+taskID, "")
	assertStatus(t, rec, http.StatusOK)
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); n != 102 {
		t.Fatalf("run streams after recovery = %d; want 102 (101 old failed + recovered predecessor)", n)
	}
}

// TestJournalPGM3ContinueLateReplayAfterNewerRun pins the contract for a late
// same-operation continue retry after the task has moved on to a newer run
// (for example a new /turns): the handler refuses 409 not_latest_run instead of
// replaying the old successor, creates no run stream, calls no model, and
// registers no duplicate watcher.
func TestJournalPGM3ContinueLateReplayAfterNewerRun(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("ej3-late-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, thinking, nil, true)
	taskID := fmt.Sprintf("late-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	pgA.close()

	modelB := finalReasoningModel()
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, nil, false)
	cont := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-late"}`)
	assertStatus(t, cont, http.StatusCreated)
	successorID := runIDOf(t, decodeBody(t, cont))
	waitRecoveryRunTerminal(t, pgB.raw, successorID)
	waitRecoveryGateSettled(t, pgB.raw, string(scope), taskID)
	// Retry same op before any newer run exists: replay works.
	replay := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-late"}`)
	assertStatus(t, replay, http.StatusOK)
	if body := decodeBody(t, replay); body["outcome"] != "replayed" || runIDOf(t, body) != successorID {
		t.Fatalf("same-op replay before newer run = %v; want replayed %s", body, successorID)
	}
	// A new explicit turn moves LatestRunID to a newer run.
	turn2 := m3RunStart(t, pgB.env.handler, taskID, "turn-op-2", "second turn")
	newerRunID := runIDOf(t, turn2)
	if newerRunID == successorID || newerRunID == oldRunID {
		t.Fatalf("second turn run id = %s; want a new run", newerRunID)
	}
	waitRecoveryRunTerminal(t, pgB.raw, newerRunID)
	waitRecoveryGateSettled(t, pgB.raw, string(scope), taskID)
	runsBefore := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	callsBefore, _ := modelB.snapshot()
	late := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-late"}`)
	assertStatus(t, late, http.StatusConflict)
	if refusal := object(t, decodeBody(t, late), "refusal"); refusal["reason"] != "not_latest_run" {
		t.Fatalf("late retry refusal = %v; want reason not_latest_run", refusal)
	}
	if runsAfter := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); runsAfter != runsBefore {
		t.Fatalf("late retry created run streams: %d -> %d", runsBefore, runsAfter)
	}
	if callsAfter, _ := modelB.snapshot(); callsAfter != callsBefore {
		t.Fatalf("late retry called the model: %d -> %d", callsBefore, callsAfter)
	}
	handle := pgB.h.m3live.handle(taskID)
	if handle == nil || handle.run == nil {
		t.Fatal("live run host missing")
	}
	// predecessor + successor + the new turn; each registered at most once.
	if got := handle.run.watcherCount(); got != 2 {
		t.Fatalf("registered watchers = %d; want 2 (successor + newer turn, no duplicate replay watcher)", got)
	}
}

func waitRecoveryRunTerminal(t *testing.T, raw *pgxpool.Pool, runID string) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var state string
		if err := raw.QueryRow(context.Background(), `SELECT state FROM agent.journal_streams WHERE kind='run' AND run_id=$1::uuid`, runID).Scan(&state); err == nil &&
			(state == "completed" || state == "stopped" || state == "failed" || state == "unknown") {
			return state
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s did not reach a terminal state in time", runID)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitRecoveryGateSettled(t *testing.T, raw *pgxpool.Pool, scope, taskID string) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var status string
		if err := raw.QueryRow(context.Background(), `SELECT COALESCE(gate->>'status','') FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, scope, taskID).Scan(&status); err == nil &&
			status != "" && status != "running" {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("task %s gate did not settle in time", taskID)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
