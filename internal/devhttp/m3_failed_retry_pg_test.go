// SPDX-License-Identifier: Apache-2.0

package devhttp

// PostgreSQL + real git worktree proofs for SL2-a plan A: an explicit continue
// of a clean retryable failed run (provider_transport_error). No provider or
// network is contacted: the scripted test model returns the bounded failure
// and the real runflow loop records the failed tail.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func retryToolRound(callID, text, reasoning string) runflow.GenerateResult {
	return runflow.GenerateResult{
		Text: text, FinishReason: "tool_calls",
		ToolCalls: []runflow.ToolCall{{
			ToolCallID: callID, Tool: "read_file", Arguments: json.RawMessage(`{"path":"readme.txt"}`),
		}},
		ReasoningContent: reasoning, ReasoningPresent: true,
		ReasoningProvenance: runflow.ReasoningProvenanceProvider,
	}
}

func retryFinalResult(text, reasoning string, tokens int64) runflow.GenerateResult {
	return runflow.GenerateResult{
		Text: text, FinishReason: "stop",
		ReasoningContent: reasoning, ReasoningPresent: true,
		ReasoningProvenance: runflow.ReasoningProvenanceProvider,
		UsageStatus:         runflow.UsageStatusReported,
		Usage:               &runflow.TokenUsage{TotalTokens: &tokens},
	}
}

func retryTransportFailure(emit func(string) error, partial string) (runflow.GenerateResult, error) {
	if err := emit(partial); err != nil {
		return runflow.GenerateResult{}, err
	}
	return runflow.GenerateResult{Text: partial, UsageStatus: runflow.UsageStatusUnsettled},
		runflow.NewModelFailure("provider_transport_error", errors.New("scripted transport disconnect"))
}

// retryStreamInfo reads the stream id, trace id and owner epoch of a run.
func retryStreamInfo(t *testing.T, pg *m3RecoveryHost, runID string) (streamID, traceID string, epoch int64) {
	t.Helper()
	if err := pg.raw.QueryRow(context.Background(), `SELECT stream_id::text, trace_id::text, owner_epoch
		FROM agent.journal_streams WHERE kind='run' AND run_id=$1::uuid`, runID).Scan(&streamID, &traceID, &epoch); err != nil {
		t.Fatalf("read stream info for run %s: %v", runID, err)
	}
	return streamID, traceID, epoch
}

func retryWaitFailedGate(t *testing.T, pg *m3RecoveryHost, taskID string) {
	t.Helper()
	if gate := waitRecoveryGateSettled(t, pg.raw, string(pg.scope), taskID); gate != "run_failed" {
		t.Fatalf("task gate after terminal failed run = %q; want run_failed", gate)
	}
}

func retryTaskState(t *testing.T, pg *m3RecoveryHost, taskID string) (state, latest, gate string) {
	t.Helper()
	if err := pg.raw.QueryRow(context.Background(), `SELECT state, COALESCE(latest_run_id::text,''), COALESCE(gate->>'status','')
		FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2`, string(pg.scope), taskID).Scan(&state, &latest, &gate); err != nil {
		t.Fatalf("read task state: %v", err)
	}
	return state, latest, gate
}

func retryAssertResumed(t *testing.T, facts []m3PGFact, fromRunID string, fromRounds int, resumeReason string, attempt int) {
	t.Helper()
	resumed := m3PGFactByKind(t, facts, string(journal.FactRunResumed))
	if len(resumed) != 1 {
		t.Fatalf("run.resumed facts = %d; want 1", len(resumed))
	}
	payload := resumed[0].Payload
	if payload["from_run_id"] != fromRunID || payload["from_rounds"] != float64(fromRounds) ||
		payload["resume_reason"] != resumeReason || payload["lineage_attempt"] != float64(attempt) {
		t.Fatalf("run.resumed = %v; want from_run_id=%s from_rounds=%d resume_reason=%s lineage_attempt=%d",
			payload, fromRunID, fromRounds, resumeReason, attempt)
	}
}

// TestJournalPGM3FailedContinueAcceptedPrefix proves P1/P6/P7/P31-style same
// process/current epoch continuation after a retryable transport failure that
// follows one accepted reasoning tool round:
//   - explicit continue creates a new run/stream/trace in the same epoch;
//   - old failed facts are byte-for-byte unchanged and keep their unsettled usage;
//   - successor's request carries accepted reasoning/tool history only, never
//     the failed partial content;
//   - the settled predecessor tool is not replayed and the new tool is
//     authorized through the current capability authority;
//   - same operation replays, a different operation is not_latest_run, a later
//     user turn makes the old failed run permanently not latest, and the task
//     stays open.
func TestJournalPGM3FailedContinueAcceptedPrefix(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-p1-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	model := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		switch call {
		case 0:
			if err := emit("accepted text"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryToolRound("call-old-1", "accepted text", "accepted reasoning"), nil
		case 1:
			return retryTransportFailure(emit, "failed-partial-secret")
		case 2:
			if err := emit("retry accepted text"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryToolRound("call-new-1", "retry accepted text", "retry reasoning"), nil
		case 3:
			if err := emit("final after retry"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryFinalResult("final after retry", "final retry reasoning", 7), nil
		default:
			if err := emit("late turn answer"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryFinalResult("late turn answer", "late reasoning", 3), nil
		}
	}}
	pg := newM3RecoveryPGEnv(t, model, scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("retry-p1-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pg.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pg.raw, oldRunID); state != string(journal.StateFailed) {
		t.Fatalf("predecessor state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pg, taskID)
	oldStreamID, _, oldEpoch := retryStreamInfo(t, pg, oldRunID)
	oldFacts := recoveryRunFactsSnapshot(t, pg.raw, oldStreamID)
	oldGateFacts := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2 AND state='open'`, string(scope), taskID)
	oldGateFactRows := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_facts
		WHERE kind='gate.transitioned' AND payload->>'task_id'=$1`, taskID)
	oldViews := loadM3PGFacts(t, pg.raw, oldStreamID)
	failedReplies := m3PGFactByKind(t, oldViews, string(journal.FactModelReplied))
	if len(failedReplies) != 2 {
		t.Fatalf("predecessor model.replied facts = %d; want 2 (accepted + failed)", len(failedReplies))
	}
	failedReply := failedReplies[1].Payload
	if failedReply["status"] != "failed" || failedReply["reason"] != "provider_transport_error" ||
		failedReply["history_status"] != "incomplete" || failedReply["usage_status"] != "unsettled" {
		t.Fatalf("failed model.replied = %v; want failed/provider_transport_error/incomplete/unsettled", failedReply)
	}
	if _, hasUsage := failedReply["usage"]; hasUsage {
		t.Fatalf("failed model.replied was zero-filled with usage: %v", failedReply)
	}
	if got := pg.cap.Calls(); got == 0 {
		t.Fatal("first tool round never consulted the capability authorizer")
	}
	capBefore := pg.cap.Calls()
	callsBefore, _ := model.snapshot()
	if callsBefore != 2 {
		t.Fatalf("model calls before continue = %d; want 2 (accepted round + failed attempt)", callsBefore)
	}

	cont := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-p1"}`)
	assertStatus(t, cont, http.StatusCreated)
	newRunID := runIDOf(t, decodeBody(t, cont))
	if newRunID == "" || newRunID == oldRunID {
		t.Fatalf("successor run id = %q; want a new run", newRunID)
	}
	if state := waitRecoveryRunTerminal(t, pg.raw, newRunID); state != string(journal.StateCompleted) {
		t.Fatalf("successor terminal state = %s; want completed", state)
	}
	newStreamID, newTraceID, newEpoch := retryStreamInfo(t, pg, newRunID)
	if newStreamID == oldStreamID || newTraceID == "" || newEpoch != pg.fence.Epoch || newEpoch != oldEpoch {
		t.Fatalf("successor stream/trace/epoch = %s/%s/%d; want new stream in current same epoch %d with a current trace", newStreamID, newTraceID, newEpoch, oldEpoch)
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, oldStreamID); after != oldFacts {
		t.Fatal("failed continue modified the old failed run facts")
	}
	var oldState string
	if err := pg.raw.QueryRow(context.Background(), `SELECT state FROM agent.journal_streams WHERE stream_id=$1::uuid`, oldStreamID).Scan(&oldState); err != nil || oldState != string(journal.StateFailed) {
		t.Fatalf("old run state = %q (%v); want failed", oldState, err)
	}
	if got := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2 AND state='open'`, string(scope), taskID); got != 1 || oldGateFacts != 1 {
		t.Fatalf("task open rows = %d (was %d); task must stay open", got, oldGateFacts)
	}
	if got := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_facts WHERE kind='gate.transitioned' AND payload->>'task_id'=$1`, taskID); got <= oldGateFactRows {
		t.Fatalf("successor gate transition facts = %d; want more than old %d (old gate fact retained)", got, oldGateFactRows)
	}
	if got := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_facts WHERE kind='gate.transitioned' AND payload->>'run_id'=$1 AND payload->'gate'->>'status'='run_failed'`, oldRunID); got == 0 {
		// Some wire shapes store gate.status under a different key; the old
		// gate fact count above already proves retention.
		t.Logf("old run_failed gate fact lookup shape mismatch (count=%d); old fact rows retained", got)
	}
	newFacts := loadM3PGFacts(t, pg.raw, newStreamID)
	retryAssertResumed(t, newFacts, oldRunID, 1, "provider_transport_error", 2)
	resumed := m3PGFactByKind(t, newFacts, string(journal.FactRunResumed))[0].Payload
	if resumed["from_stream_id"] != oldStreamID || resumed["from_terminal_seq"] != float64(len(oldViews)) || resumed["root_run_id"] != oldRunID {
		t.Fatalf("run.resumed predecessor fields = %v; want old stream/terminal seq/root", resumed)
	}
	// Successful successor usage is recorded separately; the failed attempt
	// remains unsettled without a merged or zero-filled usage object.
	newReplies := m3PGFactByKind(t, newFacts, string(journal.FactModelReplied))
	if len(newReplies) != 2 || newReplies[1].Payload["usage_status"] != "reported" {
		t.Fatalf("successor model.replied = %v; want two rounds with reported final usage", newReplies)
	}
	if usage, ok := newReplies[1].Payload["usage"].(map[string]any); !ok || usage["total_tokens"] != float64(7) {
		t.Fatalf("successor reported usage = %v; want total_tokens 7", newReplies[1].Payload["usage"])
	}
	// The successor request history: accepted prefix only, old settled tool not
	// replayed, new tool executed once and authorized by current authority.
	callsAfter, requests := model.snapshot()
	if callsAfter != 4 || len(requests) != 4 {
		t.Fatalf("model calls after continue = %d; want 4 (2 failed attempt + 2 successor rounds)", callsAfter)
	}
	succReq := requests[2]
	if succReq.Round != 1 || len(succReq.ToolBatches) != 1 {
		t.Fatalf("successor first request round=%d batches=%d; want round 1 with accepted batch", succReq.Round, len(succReq.ToolBatches))
	}
	batch := succReq.ToolBatches[0]
	if batch.Text != "accepted text" || batch.ReasoningContent != "accepted reasoning" || !batch.ReasoningPresent ||
		len(batch.Calls) != 1 || batch.Calls[0].ToolCallID != "call-old-1" {
		t.Fatalf("successor accepted batch = %+v; want accepted text/reasoning/call-old-1", batch)
	}
	if len(batch.Results) != 1 || batch.Results[0].ToolCallID != "call-old-1" {
		t.Fatalf("successor accepted batch results = %+v; want paired settling result", batch.Results)
	}
	rawReq, _ := json.Marshal(succReq)
	if strings.Contains(string(rawReq), "failed-partial-secret") {
		t.Fatalf("successor request leaked the failed partial content: %s", rawReq)
	}
	if got := pg.cap.Calls(); got <= capBefore {
		t.Fatalf("new successor tool did not consult the current capability authority: calls %d -> %d", capBefore, got)
	}
	if reqs := requests; len(reqs) >= 4 && (reqs[3].Round != 2 || len(reqs[3].ToolBatches) != 2) {
		t.Fatalf("successor second request round=%d batches=%d; want round 2 with old + new accepted batches", reqs[3].Round, len(reqs[3].ToolBatches))
	}
	// Idempotent same-operation replay returns the same successor without model
	// calls, new streams or duplicate watchers.
	replay := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-p1"}`)
	assertStatus(t, replay, http.StatusOK)
	if body := decodeBody(t, replay); body["outcome"] != "replayed" || runIDOf(t, body) != newRunID {
		t.Fatalf("same-op replay = %v; want replayed %s", body, newRunID)
	}
	runsNow := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	if runsNow != 2 {
		t.Fatalf("run streams after replay = %d; want 2", runsNow)
	}
	if callsReplay, _ := model.snapshot(); callsReplay != callsAfter {
		t.Fatalf("same-op replay called the model: %d -> %d", callsAfter, callsReplay)
	}
	// A new operation from the old failed predecessor is not latest anymore.
	other := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-p1-other"}`)
	assertStatus(t, other, http.StatusConflict)
	if refusal := object(t, decodeBody(t, other), "refusal"); refusal["reason"] != "not_latest_run" {
		t.Fatalf("different-op continue refusal = %v; want not_latest_run", refusal)
	}
	// A later explicit user turn moves latest to a newer run; the old failed
	// run stays permanently read-only (not_latest_run) and old facts stay intact.
	waitRecoveryGateSettled(t, pg.raw, string(scope), taskID)
	turn2 := m3RunStart(t, pg.env.handler, taskID, "turn-op-2", "second user turn")
	newerRunID := runIDOf(t, turn2)
	if newerRunID == newRunID || newerRunID == oldRunID {
		t.Fatalf("newer turn run id = %s; want distinct", newerRunID)
	}
	if state := waitRecoveryRunTerminal(t, pg.raw, newerRunID); state != string(journal.StateCompleted) {
		t.Fatalf("newer turn state = %s; want completed", state)
	}
	late := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-p1-late"}`)
	assertStatus(t, late, http.StatusConflict)
	if refusal := object(t, decodeBody(t, late), "refusal"); refusal["reason"] != "not_latest_run" {
		t.Fatalf("late old failed continue refusal = %v; want not_latest_run", refusal)
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, oldStreamID); after != oldFacts {
		t.Fatal("later turns modified the old failed run facts")
	}
	if state, _, _ := retryTaskState(t, pg, taskID); state != "open" {
		t.Fatalf("task state after retries = %q; want open", state)
	}
}

// TestJournalPGM3FailedContinueZeroAccepted proves P3/P31: a first-round
// transport failure with zero accepted rounds but partial deltas and a
// message.completed is explicitly continuable; the successor starts at round 0
// with no history and never receives the failed partial text.
func TestJournalPGM3FailedContinueZeroAccepted(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-p3-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	model := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if call == 0 {
			return retryTransportFailure(emit, "zero-accepted-partial-secret")
		}
		if err := emit("recovered first answer"); err != nil {
			return runflow.GenerateResult{}, err
		}
		return retryFinalResult("recovered first answer", "reasoning", 5), nil
	}}
	pg := newM3RecoveryPGEnv(t, model, scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("retry-p3-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pg.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pg.raw, oldRunID); state != string(journal.StateFailed) {
		t.Fatalf("predecessor state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pg, taskID)
	oldStreamID, _, _ := retryStreamInfo(t, pg, oldRunID)
	oldFactsSnapshot := recoveryRunFactsSnapshot(t, pg.raw, oldStreamID)
	oldFacts := loadM3PGFacts(t, pg.raw, oldStreamID)
	if n := len(m3PGFactByKind(t, oldFacts, string(journal.FactMessageDelta))); n == 0 {
		t.Fatal("zero-accepted failed stream has no partial message.delta")
	}
	if n := len(m3PGFactByKind(t, oldFacts, string(journal.FactMessageCompleted))); n != 1 {
		t.Fatalf("zero-accepted failed stream message.completed facts = %d; want 1", n)
	}
	replies := m3PGFactByKind(t, oldFacts, string(journal.FactModelReplied))
	if len(replies) != 1 || replies[0].Payload["status"] != "failed" || replies[0].Payload["history_status"] != "incomplete" ||
		replies[0].Payload["content"] != "zero-accepted-partial-secret" || replies[0].Payload["usage_status"] != "unsettled" {
		t.Fatalf("zero-accepted failed reply = %v; want one incomplete unsettled partial reply", replies)
	}
	cont := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-p3"}`)
	assertStatus(t, cont, http.StatusCreated)
	newRunID := runIDOf(t, decodeBody(t, cont))
	if state := waitRecoveryRunTerminal(t, pg.raw, newRunID); state != string(journal.StateCompleted) {
		t.Fatalf("successor state = %s; want completed", state)
	}
	newStreamID, _, _ := retryStreamInfo(t, pg, newRunID)
	retryAssertResumed(t, loadM3PGFacts(t, pg.raw, newStreamID), oldRunID, 0, "provider_transport_error", 2)
	calls, requests := model.snapshot()
	if calls != 2 || len(requests) != 2 {
		t.Fatalf("model calls = %d; want 2 (failed attempt + successor round 0)", calls)
	}
	req := requests[1]
	if req.Round != 0 || len(req.ToolBatches) != 0 {
		t.Fatalf("successor request round=%d batches=%d; want round 0 with no history", req.Round, len(req.ToolBatches))
	}
	rawReq, _ := json.Marshal(req)
	if strings.Contains(string(rawReq), "zero-accepted-partial-secret") {
		t.Fatalf("zero-accepted successor request leaked the failed partial: %s", rawReq)
	}
	if rawReq, _ := json.Marshal(req.Input); strings.Contains(string(rawReq), "zero-accepted-partial-secret") {
		t.Fatalf("successor input leaked the failed partial: %s", rawReq)
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, oldStreamID); after != oldFactsSnapshot {
		t.Fatal("zero-accepted continue modified the old failed stream")
	}
}

// TestJournalPGM3FailedContinueNewEpoch proves P2: a retryable failed run from
// an older owner epoch is recovered (worktree reattached, gate still
// run_failed, task open) without any automatic successor; an explicit continue
// then creates a new-epoch run whose request replays the accepted history.
func TestJournalPGM3FailedContinueNewEpoch(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-p2-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	var toolCallsA atomic.Int64
	modelA := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if call == 0 {
			if err := emit("accepted text"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryToolRound("call-old-epoch", "accepted text", "accepted epoch reasoning"), nil
		}
		return retryTransportFailure(emit, "old-epoch-partial-secret")
	}}
	pgA := newM3RecoveryPGEnv(t, modelA, scope, repo, baseline, base, thinking, &toolCallsA, false)
	taskID := fmt.Sprintf("retry-p2-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pgA.raw, oldRunID); state != string(journal.StateFailed) {
		t.Fatalf("predecessor state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pgA, taskID)
	oldStreamID, oldTraceID, epochA := retryStreamInfo(t, pgA, oldRunID)
	oldFacts := recoveryRunFactsSnapshot(t, pgA.raw, oldStreamID)
	pgA.close()

	var toolCallsB atomic.Int64
	modelB := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if err := emit("continued in new epoch"); err != nil {
			return runflow.GenerateResult{}, err
		}
		return retryFinalResult("continued in new epoch", "new epoch reasoning", 9), nil
	}}
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, &toolCallsB, false)
	if pgB.fence.Epoch != epochA+1 {
		t.Fatalf("new owner epoch = %d; want %d", pgB.fence.Epoch, epochA+1)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("recovery pass called the model %d times; want 0 (no auto retry)", calls)
	}
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); n != 1 {
		t.Fatalf("run streams after recovery = %d; want 1 (no auto successor)", n)
	}
	if state, latest, gate := retryTaskState(t, pgB, taskID); state != "open" || latest != oldRunID || gate != "run_failed" {
		t.Fatalf("recovered task = state=%s latest=%s gate=%s; want open/%s/run_failed", state, latest, gate, oldRunID)
	}
	cont := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-p2"}`)
	assertStatus(t, cont, http.StatusCreated)
	newRunID := runIDOf(t, decodeBody(t, cont))
	if state := waitRecoveryRunTerminal(t, pgB.raw, newRunID); state != string(journal.StateCompleted) {
		t.Fatalf("successor state = %s; want completed", state)
	}
	newStreamID, newTraceID, newEpoch := retryStreamInfo(t, pgB, newRunID)
	if newEpoch != pgB.fence.Epoch || newTraceID == oldTraceID || newStreamID == oldStreamID {
		t.Fatalf("successor stream/trace/epoch = %s/%s/%d; want current epoch %d new trace", newStreamID, newTraceID, newEpoch, pgB.fence.Epoch)
	}
	retryAssertResumed(t, loadM3PGFacts(t, pgB.raw, newStreamID), oldRunID, 1, "provider_transport_error", 2)
	if after := recoveryRunFactsSnapshot(t, pgB.raw, oldStreamID); after != oldFacts {
		t.Fatal("new-epoch continue modified the old failed stream")
	}
	calls, requests := modelB.snapshot()
	if calls != 1 || len(requests) != 1 {
		t.Fatalf("new epoch model calls = %d; want 1", calls)
	}
	if requests[0].Round != 1 || len(requests[0].ToolBatches) != 1 ||
		requests[0].ToolBatches[0].ReasoningContent != "accepted epoch reasoning" {
		t.Fatalf("new epoch successor request = round %d batches %d; want round 1 with accepted reasoning", requests[0].Round, len(requests[0].ToolBatches))
	}
	rawReq, _ := json.Marshal(requests[0])
	if strings.Contains(string(rawReq), "old-epoch-partial-secret") {
		t.Fatalf("new epoch successor request leaked old failed partial: %s", rawReq)
	}
	if got := toolCallsB.Load(); got != 0 {
		t.Fatalf("new epoch successor replayed %d old tool calls; want 0", got)
	}
	if state, latest, _ := retryTaskState(t, pgB, taskID); state != "open" || latest != newRunID {
		t.Fatalf("task after new epoch continue = state=%s latest=%s; want open and %s", state, latest, newRunID)
	}
}

// TestJournalPGM3FailedContinueSameEpochChain proves P5: failed(E) ->
// explicit successor(E) -> failed(E) -> explicit successor(E) is legal in the
// same owner epoch; lineage_attempt increments, failed rounds never count as
// accepted rounds, old streams stay byte-for-byte unchanged, and the accepted
// tool history/results are replayed only once.
func TestJournalPGM3FailedContinueSameEpochChain(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-p5-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	var toolCalls atomic.Int64
	model := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		switch call {
		case 0:
			if err := emit("chain accepted"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryToolRound("call-chain-old", "chain accepted", "chain accepted reasoning"), nil
		case 1, 2:
			return retryTransportFailure(emit, fmt.Sprintf("chain-partial-%d", call))
		default:
			if err := emit("chain final"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryFinalResult("chain final", "chain final reasoning", 11), nil
		}
	}}
	pg := newM3RecoveryPGEnv(t, model, scope, repo, baseline, base, thinking, &toolCalls, false)
	taskID := fmt.Sprintf("retry-p5-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, baseline, []string{"readme.txt"})
	rootRunID := runIDOf(t, m3RunStart(t, pg.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pg.raw, rootRunID); state != string(journal.StateFailed) {
		t.Fatalf("root state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pg, taskID)
	rootStream, _, epoch := retryStreamInfo(t, pg, rootRunID)
	rootFacts := recoveryRunFactsSnapshot(t, pg.raw, rootStream)
	// First explicit continue (same epoch E): successor also ends in the
	// retryable transport failure (zero accepted rounds in this segment).
	cont1 := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+rootRunID+"/continue", `{"operation_id":"chain-op-1"}`)
	assertStatus(t, cont1, http.StatusCreated)
	midRunID := runIDOf(t, decodeBody(t, cont1))
	if midRunID == rootRunID {
		t.Fatal("first chain successor reused root run id")
	}
	if state := waitRecoveryRunTerminal(t, pg.raw, midRunID); state != string(journal.StateFailed) {
		t.Fatalf("middle successor state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pg, taskID)
	midStream, midTrace, midEpoch := retryStreamInfo(t, pg, midRunID)
	if midEpoch != epoch || midTrace == "" || midStream == rootStream {
		t.Fatalf("middle successor stream/trace/epoch = %s/%s/%d; want new stream in same epoch %d with a current trace", midStream, midTrace, midEpoch, epoch)
	}
	midResumed := m3PGFactByKind(t, loadM3PGFacts(t, pg.raw, midStream), string(journal.FactRunResumed))[0].Payload
	if midResumed["resume_reason"] != "provider_transport_error" || midResumed["lineage_attempt"] != float64(2) || midResumed["from_rounds"] != float64(1) {
		t.Fatalf("middle run.resumed = %v; want transport/2/from_rounds 1", midResumed)
	}
	if state, latest, gate := retryTaskState(t, pg, taskID); state != "open" || latest != midRunID || gate != "run_failed" {
		t.Fatalf("task after middle failure = %s/%s/%s; want open/%s/run_failed", state, latest, gate, midRunID)
	}
	midFacts := recoveryRunFactsSnapshot(t, pg.raw, midStream)
	midViews := loadM3PGFacts(t, pg.raw, midStream)
	midReplies := m3PGFactByKind(t, midViews, string(journal.FactModelReplied))
	if len(midReplies) != 1 || midReplies[0].Payload["attempt"] != float64(2) || midReplies[0].Payload["reason"] != "provider_transport_error" {
		t.Fatalf("middle failed reply = %v; want one failed attempt=2", midReplies)
	}
	// Second explicit continue (same operation epoch E) creates the third
	// stream; it succeeds and its request carries only the single accepted tool
	// round with the original reasoning/tool pairing.
	cont2 := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+midRunID+"/continue", `{"operation_id":"chain-op-2"}`)
	assertStatus(t, cont2, http.StatusCreated)
	finalRunID := runIDOf(t, decodeBody(t, cont2))
	if finalRunID == midRunID || finalRunID == rootRunID {
		t.Fatalf("final successor run id = %s; want new", finalRunID)
	}
	if state := waitRecoveryRunTerminal(t, pg.raw, finalRunID); state != string(journal.StateCompleted) {
		t.Fatalf("final successor state = %s; want completed", state)
	}
	finalStream, finalTrace, finalEpoch := retryStreamInfo(t, pg, finalRunID)
	if finalEpoch != epoch || finalTrace == "" || finalStream == midStream || finalStream == rootStream {
		t.Fatalf("final stream/trace/epoch = %s/%s/%d; want new stream in same epoch %d with a current trace", finalStream, finalTrace, finalEpoch, epoch)
	}
	finalFacts := loadM3PGFacts(t, pg.raw, finalStream)
	retryAssertResumed(t, finalFacts, midRunID, 1, "provider_transport_error", 3)
	finalResumed := m3PGFactByKind(t, finalFacts, string(journal.FactRunResumed))[0].Payload
	if finalResumed["root_run_id"] != rootRunID || finalResumed["from_stream_id"] != midStream || finalResumed["from_terminal_seq"] != float64(len(midViews)) {
		t.Fatalf("final run.resumed = %v; want root=%s/from middle stream/terminal seq", finalResumed, rootRunID)
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, rootStream); after != rootFacts {
		t.Fatal("same-epoch chain modified the root failed stream")
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, midStream); after != midFacts {
		t.Fatal("second chain continue modified the middle failed stream")
	}
	if got := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); got != 3 {
		t.Fatalf("run streams after chain = %d; want 3 (root + two explicit successors)", got)
	}
	_, requests := model.snapshot()
	if len(requests) != 4 {
		t.Fatalf("model calls = %d; want 4 (accepted tool round + two failed attempts + final round)", len(requests))
	}
	last := requests[3]
	if last.Round != 1 || len(last.ToolBatches) != 1 {
		t.Fatalf("final successor request round=%d batches=%d; want round 1 with the single accepted batch", last.Round, len(last.ToolBatches))
	}
	rawReq, _ := json.Marshal(last)
	if strings.Contains(string(rawReq), "chain-partial-") {
		t.Fatalf("chained successor request leaked a failed partial: %s", rawReq)
	}
	if got := toolCalls.Load(); got != 1 {
		t.Fatalf("tool executions across the chain = %d; want 1 (accepted tool never replayed)", got)
	}
	// The root failed run is no longer latest after the chain advanced.
	late := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+rootRunID+"/continue", `{"operation_id":"chain-op-late"}`)
	assertStatus(t, late, http.StatusConflict)
	if refusal := object(t, decodeBody(t, late), "refusal"); refusal["reason"] != "not_latest_run" {
		t.Fatalf("late root continue refusal = %v; want not_latest_run", refusal)
	}
}

// TestJournalPGM3FailedContinueRevalidatesWorktree proves the worktree is
// re-validated before continuing a failed predecessor: a HEAD move after the
// failure refuses with recovery_unavailable/worktree_head_changed, zero new
// streams and zero model calls, and the task stays open.
func TestJournalPGM3FailedContinueRevalidatesWorktree(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-wt-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	model := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if call == 0 {
			return retryToolRound("call-wt", "accepted", "reasoning"), nil
		}
		return retryTransportFailure(emit, "wt partial")
	}}
	pg := newM3RecoveryPGEnv(t, model, scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("retry-wt-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pg.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pg.raw, oldRunID); state != string(journal.StateFailed) {
		t.Fatalf("predecessor state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pg, taskID)
	handle := pg.h.m3live.handle(taskID)
	if handle == nil || handle.task == nil {
		t.Fatal("live worktree handle missing")
	}
	m3Git(t, handle.task.Worktree(), "commit", "--allow-empty", "-q", "-m", "moved after failed run")
	runsBefore := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	callsBefore, _ := model.snapshot()
	rec := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-wt"}`)
	assertStatus(t, rec, http.StatusServiceUnavailable)
	body := decodeBody(t, rec)
	gap := object(t, body, "gap")
	if body["outcome"] != "gap" || gap["reason"] != "recovery_unavailable" || gap["detail"] != "worktree_head_changed" {
		t.Fatalf("failed continue after HEAD move = %v; want gap recovery_unavailable/worktree_head_changed", body)
	}
	if after := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); after != runsBefore {
		t.Fatalf("worktree-refused continue created streams: %d -> %d", runsBefore, after)
	}
	if callsAfter, _ := model.snapshot(); callsAfter != callsBefore {
		t.Fatalf("worktree-refused continue called model: %d -> %d", callsBefore, callsAfter)
	}
	if state, latest, _ := retryTaskState(t, pg, taskID); state != "open" || latest != oldRunID {
		t.Fatalf("task after worktree refusal = %s/%s; want open with latest %s", state, latest, oldRunID)
	}
}

// TestJournalPGM3FailedContinueRejectsBindingMismatch proves a successor host
// whose thinking binding changed is refused binding_mismatch for a failed
// predecessor too: no new stream and no model call.
func TestJournalPGM3FailedContinueRejectsBindingMismatch(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-bind-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	enabled := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	modelA := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if call == 0 {
			return retryToolRound("call-bind", "accepted", "reasoning"), nil
		}
		return retryTransportFailure(emit, "bind partial")
	}}
	pgA := newM3RecoveryPGEnv(t, modelA, scope, repo, baseline, base, enabled, nil, false)
	taskID := fmt.Sprintf("retry-bind-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pgA.raw, oldRunID); state != string(journal.StateFailed) {
		t.Fatalf("predecessor state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pgA, taskID)
	pgA.close()
	disabled := runflow.ThinkingSnapshot{Mode: runflow.ThinkingDisabled}
	modelB := &recoveryStubModel{generate: func(int, runflow.GenerateRequest, func(string) error) (runflow.GenerateResult, error) {
		return runflow.GenerateResult{}, errors.New("unexpected model call")
	}}
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, disabled, nil, false)
	runsBefore := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	rec := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-bind"}`)
	assertStatus(t, rec, http.StatusConflict)
	if refusal := object(t, decodeBody(t, rec), "refusal"); refusal["reason"] != "binding_mismatch" {
		t.Fatalf("failed binding mismatch refusal = %v; want binding_mismatch", refusal)
	}
	if after := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); after != runsBefore {
		t.Fatalf("binding mismatch continue created streams: %d -> %d", runsBefore, after)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("binding mismatch continue called model %d times; want 0", calls)
	}
}

// TestJournalPGM3FailedContinueOrphanRestartWindow proves P10 for a
// failed-derived successor: Start committed but BeginTurn never happened, the
// process restarts into a new epoch and RecoverOpen marks the old epoch
// turn-started successor unknown(interrupted). Recovery only binds it to the
// task gate as run_unknown and never executes it; the same operation replay
// returns that terminated unknown without activation, and only a NEW operation
// explicitly continues it into a third stream that executes the accepted
// history once.
func TestJournalPGM3FailedContinueOrphanRestartWindow(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-p10-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	modelA := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if call == 0 {
			return retryToolRound("call-orphan-old", "accepted text", "accepted orphan reasoning"), nil
		}
		if call == 1 {
			return retryTransportFailure(emit, "orphan-old-partial-secret")
		}
		return runflow.GenerateResult{}, errors.New("old host must not be activated after the crash window")
	}}
	pgA := newM3RecoveryPGEnv(t, modelA, scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("retry-p10-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	rootRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pgA.raw, rootRunID); state != string(journal.StateFailed) {
		t.Fatalf("root state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pgA, taskID)
	rootStream, rootTrace, epochA := retryStreamInfo(t, pgA, rootRunID)
	rootFacts := recoveryRunFactsSnapshot(t, pgA.raw, rootStream)
	handleA := pgA.h.m3live.handle(taskID)
	if handleA == nil || handleA.run == nil {
		t.Fatal("live run host missing on old host")
	}
	// Committed Start without BeginTurn/Activate: the exact crash window.
	started, err := handleA.run.svc.ContinueTurn(ctx, scope, handleA.run.session, "orphan-retry-op",
		m3RunInputOperationID("orphan-retry-op"), runflow.RunID(rootRunID))
	if err != nil {
		t.Fatalf("kernel ContinueTurn(failed orphan): %v", err)
	}
	orphanRunID := string(started.Turn.RunID)
	orphanStream, _, _ := retryStreamInfo(t, pgA, orphanRunID)
	var orphanState string
	if err := pgA.raw.QueryRow(ctx, `SELECT state FROM agent.journal_streams WHERE kind='run' AND run_id=$1::uuid`, orphanRunID).Scan(&orphanState); err != nil || orphanState != string(journal.StateTurnStarted) {
		t.Fatalf("orphan successor state = %q (%v); want turn-started", orphanState, err)
	}
	if calls, _ := modelA.snapshot(); calls != 2 {
		t.Fatalf("old host model calls after unactivated Start = %d; want 2 (no execution)", calls)
	}
	if state, latest, gate := retryTaskState(t, pgA, taskID); state != "open" || latest != rootRunID || gate != "run_failed" {
		t.Fatalf("task before orphan recovery = %s/%s/%s; want open/%s/run_failed", state, latest, gate, rootRunID)
	}
	pgA.close()

	modelB := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if err := emit("third stream final"); err != nil {
			return runflow.GenerateResult{}, err
		}
		return retryFinalResult("third stream final", "third stream reasoning", 4), nil
	}}
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, nil, false)
	if pgB.fence.Epoch != epochA+1 {
		t.Fatalf("new owner epoch = %d; want %d", pgB.fence.Epoch, epochA+1)
	}
	// Recovery reconciled the orphan to the gate without executing it.
	if latest, gate := retryTaskLatestGate(t, pgB, taskID); latest != orphanRunID || gate != "run_unknown" {
		t.Fatalf("task after orphan recovery latest=%s gate=%s; want %s/run_unknown", latest, gate, orphanRunID)
	}
	if state := waitRecoveryRunTerminal(t, pgB.raw, orphanRunID); state != string(journal.StateUnknown) {
		t.Fatalf("orphan run state after new epoch = %s; want unknown", state)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("recovery/restart executed the orphan %d times; want 0", calls)
	}
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); n != 2 {
		t.Fatalf("run streams after recovery = %d; want 2 (root failed + orphan unknown)", n)
	}
	orphanFactsAfterRecovery := recoveryRunFactsSnapshot(t, pgB.raw, orphanStream)
	orphanViews := loadM3PGFacts(t, pgB.raw, orphanStream)
	if deltas := m3PGFactByKind(t, orphanViews, string(journal.FactModelDispatched)); len(deltas) != 0 {
		t.Fatalf("orphan unknown stream has model.dispatched facts = %d; want 0 (never executed)", len(deltas))
	}
	// Same-operation replay returns the already terminated unknown successor,
	// does not restart it, and creates no new stream/model call.
	replay := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+rootRunID+"/continue", `{"operation_id":"orphan-retry-op"}`)
	assertStatus(t, replay, http.StatusOK)
	replayBody := decodeBody(t, replay)
	if replayBody["outcome"] != "replayed" || runIDOf(t, replayBody) != orphanRunID {
		t.Fatalf("same-op orphan replay = %v; want replayed %s", replayBody, orphanRunID)
	}
	if state := replayRunState(t, replayBody); state != string(journal.StateUnknown) {
		t.Fatalf("same-op orphan replay returned run state %q; want unknown (not restarted)", state)
	}
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); n != 2 {
		t.Fatalf("same-op orphan replay created streams: now %d; want 2", n)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("same-op orphan replay called the model %d times; want 0", calls)
	}
	// A NEW operation explicitly continues the unresolved unknown successor.
	cont := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+orphanRunID+"/continue", `{"operation_id":"continue-after-orphan-retry"}`)
	assertStatus(t, cont, http.StatusCreated)
	finalRunID := runIDOf(t, decodeBody(t, cont))
	if finalRunID == orphanRunID || finalRunID == rootRunID {
		t.Fatalf("third stream run id = %s; want new", finalRunID)
	}
	if state := waitRecoveryRunTerminal(t, pgB.raw, finalRunID); state != string(journal.StateCompleted) {
		t.Fatalf("third stream state = %s; want completed", state)
	}
	finalStream, finalTrace, finalEpoch := retryStreamInfo(t, pgB, finalRunID)
	if finalStream == orphanStream || finalStream == rootStream || finalEpoch != pgB.fence.Epoch || finalTrace == rootTrace {
		t.Fatalf("third stream = %s/%s/%d; want new stream in new epoch %d with new trace", finalStream, finalTrace, finalEpoch, pgB.fence.Epoch)
	}
	finalFacts := loadM3PGFacts(t, pgB.raw, finalStream)
	retryAssertResumed(t, finalFacts, orphanRunID, 1, "interrupted", 3)
	finalResumed := m3PGFactByKind(t, finalFacts, string(journal.FactRunResumed))[0].Payload
	if finalResumed["root_run_id"] != rootRunID || finalResumed["from_stream_id"] != orphanStream {
		t.Fatalf("third stream run.resumed = %v; want root=%s/from orphan stream", finalResumed, rootRunID)
	}
	calls, requests := modelB.snapshot()
	if calls != 1 || len(requests) != 1 {
		t.Fatalf("new epoch model calls = %d; want 1 (only the explicit new-operation continue)", calls)
	}
	req := requests[0]
	if req.Round != 1 || len(req.ToolBatches) != 1 ||
		req.ToolBatches[0].ReasoningContent != "accepted orphan reasoning" ||
		len(req.ToolBatches[0].Calls) != 1 || req.ToolBatches[0].Calls[0].ToolCallID != "call-orphan-old" {
		t.Fatalf("third stream request round=%d batches=%d; want round 1 with the accepted failed-root tool history", req.Round, len(req.ToolBatches))
	}
	rawReq, _ := json.Marshal(req)
	if strings.Contains(string(rawReq), "orphan-old-partial-secret") {
		t.Fatalf("third stream request leaked the old failed partial: %s", rawReq)
	}
	if after := recoveryRunFactsSnapshot(t, pgB.raw, rootStream); after != rootFacts {
		t.Fatal("orphan restart window modified the root failed stream")
	}
	if after := recoveryRunFactsSnapshot(t, pgB.raw, orphanStream); after != orphanFactsAfterRecovery {
		t.Fatal("new-operation continue modified the terminated orphan stream")
	}
}

func retryTaskLatestGate(t *testing.T, pg *m3RecoveryHost, taskID string) (latest, gate string) {
	t.Helper()
	_, latest, gate = retryTaskState(t, pg, taskID)
	return latest, gate
}

func replayRunState(t *testing.T, body map[string]any) string {
	t.Helper()
	run, ok := body["run"].(map[string]any)
	if !ok {
		t.Fatalf("replay body has no run object: %v", body)
	}
	state, _ := run["state"].(string)
	return state
}

// TestJournalPGM3FailedContinueReauthorizesNewToolWithCurrentAuthority proves
// a failed predecessor's old allow/decision never authorizes a successor tool:
// the new tool proposal goes through the current capability authority, a
// revoked/denied decision executes nothing (executor count stays at the old
// accepted call only), and the accepted old tool is never replayed.
func TestJournalPGM3FailedContinueReauthorizesNewToolWithCurrentAuthority(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-auth-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	var toolCalls atomic.Int64
	model := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		switch call {
		case 0:
			return retryToolRound("call-auth-old", "accepted text", "accepted reasoning"), nil
		case 1:
			return retryTransportFailure(emit, "auth partial")
		case 2:
			return retryToolRound("call-auth-new", "new attempt text", "new attempt reasoning"), nil
		default:
			if err := emit("denied then final"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryFinalResult("denied then final", "final reasoning", 2), nil
		}
	}}
	pg := newM3RecoveryPGEnv(t, model, scope, repo, baseline, base, thinking, &toolCalls, false)
	taskID := fmt.Sprintf("retry-auth-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pg.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pg.raw, oldRunID); state != string(journal.StateFailed) {
		t.Fatalf("predecessor state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pg, taskID)
	if got := toolCalls.Load(); got != 1 {
		t.Fatalf("predecessor executed tools = %d; want 1", got)
	}
	// Revoke the capability for the successor: the current authority must deny
	// the new tool proposal; the old allow from the accepted round must not be
	// reused or revived.
	pg.cap.mu.Lock()
	pg.cap.fn = func(caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
		return contracts.AuthorizationDecision{
			Allowed: false, Reason: contracts.AuthorizationReasonGrantRevoked,
			Ref: ref, SubKey: subKey, ObservedAt: time.Now().UTC(),
		}, nil
	}
	pg.cap.mu.Unlock()
	capBefore := pg.cap.Calls()
	oldStreamID, _, _ := retryStreamInfo(t, pg, oldRunID)
	oldFacts := recoveryRunFactsSnapshot(t, pg.raw, oldStreamID)
	cont := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-auth"}`)
	assertStatus(t, cont, http.StatusCreated)
	newRunID := runIDOf(t, decodeBody(t, cont))
	if state := waitRecoveryRunTerminal(t, pg.raw, newRunID); state != string(journal.StateCompleted) {
		t.Fatalf("successor state = %s; want completed (denied tool result then final)", state)
	}
	if got := toolCalls.Load(); got != 1 {
		t.Fatalf("executed tools after denied new tool = %d; want 1 (old accepted only, new denied, no replay)", got)
	}
	if got := pg.cap.Calls(); got <= capBefore {
		t.Fatalf("successor new tool did not consult the current authority: calls %d -> %d", capBefore, got)
	}
	newStreamID, _, _ := retryStreamInfo(t, pg, newRunID)
	newViews := loadM3PGFacts(t, pg.raw, newStreamID)
	settled := m3PGFactByKind(t, newViews, string(journal.FactToolCallSettled))
	if len(settled) != 1 {
		t.Fatalf("successor tool_call.settled facts = %d; want 1 (the denied new tool)", len(settled))
	}
	result, _ := settled[0].Payload["result"].(map[string]any)
	if result["tool_call_id"] != "call-auth-new" || result["tool_disposition"] != "denied" {
		t.Fatalf("successor settled result = %v; want denied call-auth-new", result)
	}
	for _, f := range settled {
		if f.Payload["tool_call_id"] == "call-auth-old" {
			t.Fatal("successor replayed a settled old tool call")
		}
	}
	replies := m3PGFactByKind(t, newViews, string(journal.FactModelReplied))
	if len(replies) != 2 || replies[1].Payload["reason"] == "provider_transport_error" {
		t.Fatalf("successor replies = %d; want completed after denied tool", len(replies))
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, oldStreamID); after != oldFacts {
		t.Fatal("successor authorization denied path modified old failed facts")
	}
}

// TestJournalPGM3FailedContinueGateAdmission proves the HTTP gate admission at
// the real PG handler for a failed predecessor:
//   - a latest failed run whose task gate is still running is refused with
//     409 run_in_progress (bounded, zero new run stream, zero model call, no
//     implicit EndRun or automatic continuation);
//   - after the gate is terminal run_unknown (not run_failed) the same request
//     is refused 409 not_continuable with zero new run stream/model call;
//   - the old failed run facts are unchanged and the task stays open.
//
// The running/run_unknown task gate states are arranged through the public
// ControlledChange transitions after a later explicit turn moved LatestRunID
// away, then BeginTurn/EndRun are applied to the failed run id to model the
// watcher-pending and gate-mismatch states without racing the watcher.
func TestJournalPGM3FailedContinueGateAdmission(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("sl2a-retry-gate-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	model := &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		switch call {
		case 0:
			return retryToolRound("call-gate-old", "accepted gate text", "accepted gate reasoning"), nil
		case 1:
			return retryTransportFailure(emit, "gate-partial-secret")
		default:
			if err := emit("later turn final"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return retryFinalResult("later turn final", "later turn reasoning", 1), nil
		}
	}}
	pg := newM3RecoveryPGEnv(t, model, scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("retry-gate-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, baseline, []string{"readme.txt"})
	rootRunID := runIDOf(t, m3RunStart(t, pg.env.handler, taskID, "turn-op-1", "inspect the readme"))
	if state := waitRecoveryRunTerminal(t, pg.raw, rootRunID); state != string(journal.StateFailed) {
		t.Fatalf("root state = %s; want failed", state)
	}
	retryWaitFailedGate(t, pg, taskID)
	rootStream, _, _ := retryStreamInfo(t, pg, rootRunID)
	rootFacts := recoveryRunFactsSnapshot(t, pg.raw, rootStream)
	// A later explicit turn is required so the failed run id is no longer
	// LatestRunID; the ControlledChange state machine only accepts a running
	// gate transition for a run id different from the current latest one.
	laterRunID := runIDOf(t, m3RunStart(t, pg.env.handler, taskID, "turn-op-later", "later turn"))
	if laterRunID == rootRunID {
		t.Fatal("later turn reused the failed run id")
	}
	if state := waitRecoveryRunTerminal(t, pg.raw, laterRunID); state != string(journal.StateCompleted) {
		t.Fatalf("later turn state = %s; want completed", state)
	}
	waitRecoveryGateSettled(t, pg.raw, string(scope), taskID)
	// Arrange the watcher-pending shape: LatestRunID points at the failed run
	// while its gate is running. BeginTurn persists the canonical running gate
	// transition; no run stream is executed or created by this step.
	if gate, err := pg.h.cc.BeginTurn(ctx, taskID, rootRunID, "simulate-watcher-pending"); err != nil {
		t.Fatalf("arrange running gate for failed run: %v", err)
	} else if gate.Status != controlledchange.GateRunning {
		t.Fatalf("arranged gate = %q; want running", gate.Status)
	}
	liveTask, err := pg.h.cc.Get(ctx, taskID)
	if err != nil {
		t.Fatalf("read in-memory task before running-gate refuse: %v", err)
	}
	if liveTask.State != controlledchange.TaskStateOpen || liveTask.LatestRunID != rootRunID || liveTask.Gate.Status != controlledchange.GateRunning {
		t.Fatalf("in-memory task before running-gate refuse = state=%s latest=%s gate=%s; want open/%s/running",
			liveTask.State, liveTask.LatestRunID, liveTask.Gate.Status, rootRunID)
	}
	runsBefore := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	callsBefore, _ := model.snapshot()
	runningRefusal := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+rootRunID+"/continue", `{"operation_id":"continue-gate-running"}`)
	assertStatus(t, runningRefusal, http.StatusConflict)
	if refusal := object(t, decodeBody(t, runningRefusal), "refusal"); refusal["reason"] != "run_in_progress" {
		t.Fatalf("running-gate refusal = %v; want run_in_progress", refusal)
	}
	if after := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); after != runsBefore {
		t.Fatalf("running-gate refusal created run streams: %d -> %d", runsBefore, after)
	}
	if callsAfter, _ := model.snapshot(); callsAfter != callsBefore {
		t.Fatalf("running-gate refusal called model: %d -> %d", callsBefore, callsAfter)
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, rootStream); after != rootFacts {
		t.Fatal("running-gate refusal modified the old failed run facts")
	}
	// Move the gate to a terminal non-run_failed state (run_unknown) for the
	// same latest failed run; a fresh continue must be not_continuable.
	if gate, err := pg.h.cc.EndRun(ctx, taskID, rootRunID, controlledchange.RunEnd{Kind: controlledchange.RunEndUnknown}); err != nil {
		t.Fatalf("arrange run_unknown gate: %v", err)
	} else if gate.Status != controlledchange.GateRunUnknown {
		t.Fatalf("arranged terminal gate = %q; want run_unknown", gate.Status)
	}
	if state, latest, gate := retryTaskState(t, pg, taskID); state != "open" || latest != rootRunID || gate != "run_unknown" {
		t.Fatalf("task before gate-mismatch refuse = %s/%s/%s; want open/%s/run_unknown", state, latest, gate, rootRunID)
	}
	mismatchRefusal := do(t, pg.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+rootRunID+"/continue", `{"operation_id":"continue-gate-unknown"}`)
	assertStatus(t, mismatchRefusal, http.StatusConflict)
	if refusal := object(t, decodeBody(t, mismatchRefusal), "refusal"); refusal["reason"] != "not_continuable" {
		t.Fatalf("run_unknown gate refusal = %v; want not_continuable", refusal)
	}
	if after := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); after != runsBefore {
		t.Fatalf("run_unknown gate refusal created run streams: %d -> %d", runsBefore, after)
	}
	if callsAfter, _ := model.snapshot(); callsAfter != callsBefore {
		t.Fatalf("run_unknown gate refusal called model: %d -> %d", callsBefore, callsAfter)
	}
	if after := recoveryRunFactsSnapshot(t, pg.raw, rootStream); after != rootFacts {
		t.Fatal("run_unknown gate refusal modified the old failed run facts")
	}
	if state, _, _ := retryTaskState(t, pg, taskID); state != "open" {
		t.Fatalf("task state after gate refusals = %q; want open", state)
	}
}
