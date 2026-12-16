// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
)

// BeginTurn binds the newest run to the task and moves the gate to running. A
// second turn whose operation differs while the gate is running is refused with
// ErrRunInProgress; a repeated call for the same run/operation is idempotent.
func (s *Service) BeginTurn(ctx context.Context, taskID, runID, operationID string) (Gate, error) {
	if runID == "" || operationID == "" {
		return Gate{}, fmt.Errorf("%w: run id and operation id are required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil {
		return Gate{}, ErrTaskNotFound
	}
	if state.task.Gate.Status == GateRunning {
		if state.task.LatestRunID == runID && state.task.LatestOperationID == operationID {
			return state.task.Gate, nil
		}
		return Gate{}, ErrRunInProgress
	}
	gate := runningGate()
	event := gateChangedEvent{
		TaskID:      taskID,
		Generation:  state.task.Generation,
		RunID:       runID,
		OperationID: operationID,
		Gate:        gate,
		At:          s.stamp(),
	}
	if err := validateGateTransition(state.task, event); err != nil {
		return Gate{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, err := s.appendEventLocked(ctx, EventGateChanged, event); err != nil {
		return Gate{}, err
	}
	state.task.LatestRunID = runID
	state.task.LatestOperationID = operationID
	state.task.Gate = gate
	return gate, nil
}

// RunGate returns the gate of runID when it is the task's latest run, and the
// zero gate otherwise. A late reader of an old run never sees the newer gate.
func (s *Service) RunGate(taskID, runID string) (Gate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil {
		return Gate{}, ErrTaskNotFound
	}
	if state.task.LatestRunID != runID {
		return Gate{}, nil
	}
	return state.task.Gate, nil
}

// EndRun applies the bounded terminal fact of one run. Only the latest run's
// running gate can advance, and a terminal gate is never overwritten: a late
// or duplicate completion of the same run returns the existing gate unchanged.
// A completed run enters the automatic precheck -> verification gate.
func (s *Service) EndRun(ctx context.Context, taskID, runID string, end RunEnd) (Gate, error) {
	if end.Kind != RunEndCompleted {
		if _, ok := gateForRunEnd(end.Kind); !ok {
			return Gate{}, fmt.Errorf("%w: unknown run end %q", ErrInvalid, end.Kind)
		}
	}
	s.mu.Lock()
	state := s.tasks[taskID]
	if state == nil {
		s.mu.Unlock()
		return Gate{}, ErrTaskNotFound
	}
	if state.task.LatestRunID != runID || state.task.Gate.Status == "" {
		gate := Gate{}
		if state.task.LatestRunID == runID {
			gate = state.task.Gate
		}
		s.mu.Unlock()
		return gate, nil
	}
	if state.task.Gate.Status != GateRunning {
		gate := state.task.Gate
		s.mu.Unlock()
		return gate, nil
	}
	key := runKey{taskID: taskID, generation: state.task.Generation, runID: runID}
	prepared, hasPrepared := s.pendingGates[key]
	if hasPrepared && prepared.kind != end.Kind {
		s.mu.Unlock()
		return Gate{}, fmt.Errorf("%w: run end retry kind %q does not match prepared %q", ErrInvalid, end.Kind, prepared.kind)
	}
	if claim := s.ending[key]; claim != nil {
		s.mu.Unlock()
		select {
		case <-claim.done:
			return claim.gate, claim.err
		case <-ctx.Done():
			return Gate{}, ErrRequestCancelled
		}
	}
	claim := &runCompletion{done: make(chan struct{})}
	s.ending[key] = claim
	task := cloneTask(state.task)
	s.mu.Unlock()

	gate, gateErr := s.prepareEndRunGate(ctx, task, key, end, prepared, hasPrepared)
	if gateErr != nil {
		// Storage/ambiguous evidence failure: do not stage or commit a terminal
		// gate. The running gate stays as-is and the caller may retry EndRun;
		// the evidence chain is reconciled on the retry.
		claim.err = gateErr
		s.finishRunClaim(key, claim)
		return Gate{}, gateErr
	}
	committed, err := s.commitGate(ctx, taskID, task.Generation, runID, gate)
	if err == nil {
		s.mu.Lock()
		delete(s.pendingGates, key)
		s.mu.Unlock()
	}
	claim.gate = committed
	claim.err = err
	s.finishRunClaim(key, claim)
	return committed, err
}

// prepareEndRunGate evaluates (or reuses the prepared) terminal gate and stages
// it for a commit retry. A storage error (ErrEvidenceStore) leaves the running
// gate untouched and stages nothing, so EndRun can be retried.
func (s *Service) prepareEndRunGate(ctx context.Context, task Task, key runKey, end RunEnd,
	prepared preparedGate, hasPrepared bool,
) (Gate, error) {
	if hasPrepared {
		// A previous sequential attempt already ran precheck/verify and only the
		// gate commit failed; retry the commit without re-running the pipeline.
		return prepared.gate, nil
	}
	gate := Gate{}
	var err error
	if end.Kind == RunEndCompleted {
		gate, err = s.completeRunGate(ctx, task)
	} else {
		gate, _ = gateForRunEnd(end.Kind)
	}
	if err != nil {
		return Gate{}, err
	}
	s.mu.Lock()
	if _, still := s.tasks[task.TaskID]; still {
		s.pendingGates[key] = preparedGate{gate: gate, kind: end.Kind}
	}
	s.mu.Unlock()
	return gate, nil
}

// finishRunClaim publishes the in-flight EndRun result to concurrent waiters
// and releases the per-task claim.
func (s *Service) finishRunClaim(key runKey, claim *runCompletion) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ending[key] == claim {
		delete(s.ending, key)
	}
	close(claim.done)
}

// completeRunGate runs the automatic same-candidate precheck -> verification
// gate and returns the terminal gate it wants to commit. Evidence records are
// appended as each result is produced. Ordinary precheck/verify host failures
// map onto a bounded gate error code, never free-form text. A durable evidence
// store failure (ErrEvidenceStore, including an ambiguous commit whose read-back
// also failed) is returned as an error instead: it must never downgrade a
// passed precheck into a terminal precheck_error gate.
func (s *Service) completeRunGate(ctx context.Context, task Task) (Gate, error) {
	if s.cfg.Prechecker == nil {
		return terminalGate(GatePrecheckError, "precheck_reviewer_not_configured", VerificationNotRun), nil
	}
	candidate, err := s.cfg.Workspace.Candidate(ctx, task.TaskID)
	if err != nil {
		return terminalGate(GatePrecheckError, "candidate_unavailable", VerificationNotRun), nil
	}
	precheck, err := s.cfg.Prechecker.Precheck(ctx, task.TaskID, candidate)
	if err != nil {
		return terminalGate(GatePrecheckError, "precheck_host_error", VerificationNotRun), nil
	}
	committedPrecheck, err := s.recordPrecheckResult(ctx, task, precheck)
	if err != nil {
		if errors.Is(err, ErrEvidenceStore) {
			return Gate{}, err
		}
		return terminalGate(GatePrecheckError, "precheck_host_error", VerificationNotRun), nil
	}
	// Decide the gate on the effective evidence record (which may be the
	// already-committed record adopted by reconciliation), never on a fresh
	// result that was not recorded.
	if !committedPrecheck.Passed() {
		return terminalGate(GatePrecheckFailed, PrecheckFailedReason(committedPrecheck), VerificationNotRun), nil
	}
	verified, err := s.cfg.Verifier.Verify(ctx, task.TaskID, candidate, AutoAttemptID(task.LatestRunID), AutoVerifyOwner)
	if err != nil {
		return terminalGate(GateVerificationError, "verify_host_error", VerificationError), nil
	}
	committedVerified, err := s.recordAutoVerification(ctx, task, verified)
	if err != nil {
		if errors.Is(err, ErrEvidenceStore) {
			return Gate{}, err
		}
		return terminalGate(GateVerificationError, "verify_host_error", VerificationError), nil
	}
	reason := ""
	if !committedVerified.Passed() {
		reason = string(committedVerified.Outcome)
	}
	return terminalGate(GateAwaitingReview, reason, VerificationOf(committedVerified)), nil
}

// recordAutoVerification appends the automatic verification result. A nil
// result is a host error rather than evidence.
func (s *Service) recordAutoVerification(ctx context.Context, task Task, verified *m3verify.Result) (*m3verify.Result, error) {
	if verified == nil {
		return nil, fmt.Errorf("%w: verification returned no result", ErrInvalid)
	}
	if verified.TaskID != "" && verified.TaskID != task.TaskID {
		return nil, fmt.Errorf("%w: verification result is for another task", ErrInvalid)
	}
	document, err := json.Marshal(verified)
	if err != nil {
		return nil, fmt.Errorf("controlledchange: encode verification result: %w", err)
	}
	observedAt := evidenceObservedAt(firstNonEmptyStamp(verified.FinishedAt, verified.StartedAt), s.now())
	record, err := s.recordEvidence(ctx, task.TaskID, task.Generation, EvidenceVerification, verified.Candidate, verified.ResultSHA256, document, observedAt)
	if err != nil {
		return nil, err
	}
	var committed m3verify.Result
	if err := decodeEvidenceDocument(record, &committed); err != nil {
		return nil, fmt.Errorf("%w: decode committed verification evidence", ErrStoreCorrupt)
	}
	return &committed, nil
}

// commitGate persists one gate transition for the still-running latest run.
// If the run is no longer the latest running run (for example a newer turn was
// started or the task closed), the transition is discarded and the current
// gate is returned unchanged.
func (s *Service) commitGate(ctx context.Context, taskID string, generation int64, runID string, gate Gate) (Gate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.task.Generation != generation {
		return Gate{}, nil
	}
	if state.task.LatestRunID != runID || state.task.Gate.Status != GateRunning {
		return state.task.Gate, nil
	}
	gate = gate.normalised()
	event := gateChangedEvent{
		TaskID:      taskID,
		Generation:  generation,
		RunID:       runID,
		OperationID: state.task.LatestOperationID,
		Gate:        gate,
		At:          s.stamp(),
	}
	if err := validateGateTransition(state.task, event); err != nil {
		return Gate{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, err := s.appendEventLocked(ctx, EventGateChanged, event); err != nil {
		return Gate{}, err
	}
	state.task.Gate = gate
	return gate, nil
}
