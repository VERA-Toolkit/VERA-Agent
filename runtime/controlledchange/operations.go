// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// cleanupTimeout bounds the detached rollback of an open whose durable append
// failed after the worktree was created.
const cleanupTimeout = 15 * time.Second

// evidenceWriteTimeout bounds a detached evidence journal append so a cancelled
// request cannot lose the attempt fact while a store that honours ctx is used.
const evidenceWriteTimeout = 15 * time.Second

// Open validates the request, reserves the task id, opens the injected worktree
// and journals the new Task generation. The reservation stays held until a
// failed open's rollback of the exact opened handle has completed; a failed
// rollback stays recorded as pending and is retried by the next Open of the id.
func (s *Service) Open(ctx context.Context, request OpenRequest) (Task, error) {
	if err := validateOpenRequest(request); err != nil {
		return Task{}, err
	}
	if err := s.retryPendingRollback(ctx, request.TaskID); err != nil {
		return Task{}, err
	}
	if err := s.reserveOpen(ctx, request.TaskID); err != nil {
		return Task{}, err
	}
	spec := TaskSpec{
		TaskID:         request.TaskID,
		Scope:          request.Scope,
		TargetRepo:     request.TargetRepo,
		BaselineCommit: request.BaselineCommit,
		WriteSet:       request.WriteSet.Clone(),
		Tiers:          request.Tiers,
		TraceID:        request.TraceID,
	}
	handle, err := s.cfg.Workspace.OpenTask(ctx, spec)
	if err != nil {
		s.releaseOpen(request.TaskID)
		return Task{}, err
	}
	task, err := s.publishOpened(ctx, request, handle)
	if err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		closeErr := s.cfg.Workspace.CloseTask(rollbackCtx, request.TaskID, handle)
		cancel()
		if closeErr != nil {
			s.mu.Lock()
			s.rollbacks[request.TaskID] = handle
			// Keep s.opening reserved until the rollback succeeds.
			s.mu.Unlock()
			return Task{}, fmt.Errorf("%w: open rollback failed and remains pending: %w", err, closeErr)
		}
		s.releaseOpen(request.TaskID)
		return Task{}, err
	}
	return cloneTask(task), nil
}

// retryPendingRollback retries a previously failed rollback of the exact handle
// that open created. While it is pending the task id stays reserved.
func (s *Service) retryPendingRollback(ctx context.Context, taskID string) error {
	s.mu.Lock()
	handle, pending := s.rollbacks[taskID]
	s.mu.Unlock()
	if !pending {
		return nil
	}
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	err := s.cfg.Workspace.CloseTask(rollbackCtx, taskID, handle)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRollbackPending, err)
	}
	s.mu.Lock()
	if current, ok := s.rollbacks[taskID]; ok && current == handle {
		delete(s.rollbacks, taskID)
		delete(s.opening, taskID)
	}
	s.mu.Unlock()
	return nil
}

// validateOpenRequest re-checks the host request bounds owned by the module.
func validateOpenRequest(request OpenRequest) error {
	if !m3workspace.ValidTaskID(request.TaskID) {
		return fmt.Errorf("%w: invalid task id", ErrInvalid)
	}
	if strings.TrimSpace(request.BaselineCommit) == "" || len(request.BaselineCommit) > 256 {
		return fmt.Errorf("%w: invalid baseline commit", ErrInvalid)
	}
	if strings.TrimSpace(request.TargetRepo) == "" || !filepath.IsAbs(request.TargetRepo) {
		return fmt.Errorf("%w: target repository must be an absolute path", ErrInvalid)
	}
	if err := request.WriteSet.Validate(); err != nil {
		return err
	}
	return nil
}

// reserveOpen marks one task id as opening. A recovered task from a previous
// process that has no live workspace handle is retired first so the same id can
// be opened as a new generation.
func (s *Service) reserveOpen(ctx context.Context, taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opening[taskID] {
		return ErrConflict
	}
	if _, pending := s.rollbacks[taskID]; pending {
		return ErrRollbackPending
	}
	if existing := s.tasks[taskID]; existing != nil {
		if !existing.task.Recovered || s.workspaceHasTask(taskID) {
			return ErrConflict
		}
		event := taskClosedEvent{TaskID: taskID, Generation: existing.task.Generation, ClosedAt: s.stamp(), Reason: "workspace_missing"}
		if _, err := s.appendEventLocked(ctx, EventTaskClosed, event); err != nil {
			return err
		}
		delete(s.tasks, taskID)
	}
	s.opening[taskID] = true
	return nil
}

func (s *Service) releaseOpen(taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.opening, taskID)
}

// workspaceHasTask probes the optional presence adapter.
func (s *Service) workspaceHasTask(taskID string) bool {
	presence, ok := s.cfg.Workspace.(TaskPresence)
	if !ok {
		return false
	}
	return presence.HasTask(taskID)
}

// publishOpened journals the new Task generation and publishes it. On an append
// failure the opening reservation is intentionally kept: the caller must
// rollback the opened handle before releasing it.
func (s *Service) publishOpened(ctx context.Context, request OpenRequest, handle WorkspaceHandle) (Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opening[request.TaskID] {
		return Task{}, fmt.Errorf("%w: task open was not reserved", ErrInvalid)
	}
	task := Task{
		SchemaVersion:  SchemaVersion,
		TaskID:         request.TaskID,
		Generation:     s.lastSequence + 1,
		Scope:          request.Scope,
		TargetRepo:     request.TargetRepo,
		RepoRef:        filepath.Base(request.TargetRepo),
		BaselineCommit: request.BaselineCommit,
		WriteSet:       request.WriteSet.Clone(),
		WriteSetDigest: request.WriteSet.Digest(),
		Tiers:          request.Tiers,
		State:          TaskStateOpen,
		OpenedAt:       s.stamp(),
		Gate:           Gate{},
		TraceID:        request.TraceID,
	}
	if locator, ok := handle.(TaskLocator); ok && locator != nil {
		task.WorktreeDir, task.RunSessionID = locator.LocateTask()
	}
	if _, err := s.appendEventLocked(ctx, EventTaskOpened, task); err != nil {
		// Ambiguous-commit recovery: the store may have committed task.opened but
		// returned an error. A durable store that exposes the committed task.opened
		// payload lets the retry adopt the canonical Task (its original OpenedAt
		// and TraceID) and restore the in-memory chain position instead of
		// reporting a conflict or publishing a divergent live snapshot.
		if reader, ok := s.cfg.Store.(TaskOpenedReader); ok {
			if raw, found, rerr := reader.CommittedTaskOpened(ctx, request.TaskID); rerr == nil && found {
				var canonical Task
				if json.Unmarshal(raw, &canonical) == nil {
					if !taskOpenedMatchesRequest(canonical, task) {
						// Never adopt a committed task.opened of a different request
						// (different baseline/write set/tiers/scope/target/trace): the
						// host adapter has already built its handle for THIS request,
						// so silent adoption would diverge domain state from the live
						// handle. A mismatched retry is an explicit conflict.
						return Task{}, fmt.Errorf("%w: committed task.opened for %q generation %d does not match this open request",
							ErrConflict, request.TaskID, task.Generation)
					}
					// Adopt the canonical committed generation. When the committed
					// open is exactly the next chain position, advance the in-memory
					// chain; when other task events committed in between (so the
					// requested generation number moved past the committed one), keep
					// the current chain position and publish the original generation
					// instead of rolling the sequence backwards.
					if canonical.Generation == s.lastSequence+1 {
						if record, nerr := newJournalRecord(s.lastSequence+1, s.lastRecordSHA, EventTaskOpened, canonical); nerr == nil {
							s.lastSequence = record.Sequence
							s.lastRecordSHA = record.RecordSHA256
						}
					} else if canonical.Generation > s.lastSequence {
						s.lastSequence = canonical.Generation
					}
					delete(s.opening, request.TaskID)
					s.tasks[request.TaskID] = &taskState{task: canonical, handle: handle}
					return cloneTask(canonical), nil
				}
			}
		}
		return Task{}, err
	}
	delete(s.opening, request.TaskID)
	s.tasks[request.TaskID] = &taskState{task: task, handle: handle}
	return task, nil
}

// taskOpenedMatchesRequest compares the committed canonical Task with the Task
// built for the current open request on every identity/contract field the
// adapter used to build the live handle and run host.
func taskOpenedMatchesRequest(canonical, requested Task) bool {
	return canonical.SchemaVersion == SchemaVersion &&
		canonical.TaskID == requested.TaskID &&
		canonical.Scope == requested.Scope &&
		canonical.TargetRepo == requested.TargetRepo &&
		canonical.RepoRef == requested.RepoRef &&
		canonical.BaselineCommit == requested.BaselineCommit &&
		canonical.WriteSetDigest == requested.WriteSetDigest &&
		canonical.WriteSet.Digest() == requested.WriteSet.Digest() &&
		slices.Equal(canonical.WriteSet.Allow, requested.WriteSet.Allow) &&
		slices.Equal(canonical.WriteSet.Exclude, requested.WriteSet.Exclude) &&
		canonical.Tiers == requested.Tiers &&
		canonical.TraceID == requested.TraceID &&
		canonical.State == TaskStateOpen
}

// Get returns the open, still-live Task snapshot. A task whose workspace is
// closed while task.closed is waiting to be journaled is not readable as live;
// Close itself remains retryable by task id until the event is durable.
func (s *Service) Get(_ context.Context, taskID string) (Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.workspaceClosed {
		return Task{}, ErrTaskNotFound
	}
	return cloneTask(state.task), nil
}

// LiveTask atomically returns the open Task snapshot together with the exact
// worktree handle opened for that generation. A handler never pairs a domain
// snapshot with a separately looked-up handle.
func (s *Service) LiveTask(_ context.Context, taskID string) (Task, WorkspaceHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.workspaceClosed {
		return Task{}, nil, ErrTaskNotFound
	}
	return cloneTask(state.task), state.handle, nil
}

// Close closes the live worktree through the injected adapter and journals the
// task.closed event. Once the adapter accepted cleanup the task is marked
// workspaceClosed: all reads report unknown_task, and a failed task.closed
// append leaves Close retryable without calling the adapter again. A failed
// adapter cleanup leaves the task fully open and retryable.
func (s *Service) Close(ctx context.Context, taskID string) error {
	s.mu.Lock()
	state := s.tasks[taskID]
	if state == nil {
		s.mu.Unlock()
		return ErrTaskNotFound
	}
	generation := state.task.Generation
	handle := state.handle
	alreadyClosed := state.workspaceClosed
	s.mu.Unlock()
	if !alreadyClosed {
		if err := s.cfg.Workspace.CloseTask(ctx, taskID, handle); err != nil {
			return err
		}
		s.mu.Lock()
		state = s.tasks[taskID]
		if state == nil || state.task.Generation != generation {
			s.mu.Unlock()
			return ErrTaskNotFound
		}
		state.workspaceClosed = true
		state.handle = nil
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state = s.tasks[taskID]
	if state == nil || state.task.Generation != generation {
		return ErrTaskNotFound
	}
	event := taskClosedEvent{TaskID: taskID, Generation: generation, ClosedAt: s.stamp()}
	if _, err := s.appendEventLocked(ctx, EventTaskClosed, event); err != nil {
		return fmt.Errorf("controlledchange: record task.closed after workspace cleanup (close is retryable): %w", err)
	}
	s.forgetPreparedGatesLocked(taskID, generation)
	delete(s.tasks, taskID)
	delete(s.recoveryReasons, taskID)
	return nil
}

// OpenTasks returns detached copies of every open task currently replayed or
// opened in this service, ordered by task id. It is a pure read used by the
// host's startup recovery pass; it never writes or retires a task.
func (s *Service) OpenTasks() []Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Task, 0, len(s.tasks))
	for _, state := range s.tasks {
		if state == nil || state.workspaceClosed {
			continue
		}
		out = append(out, cloneTask(state.task))
	}
	slices.SortFunc(out, func(a, b Task) int {
		switch {
		case a.TaskID < b.TaskID:
			return -1
		case a.TaskID > b.TaskID:
			return 1
		default:
			return 0
		}
	})
	return out
}

// AttachRecoveredHandle binds a handle rebuilt by the new owner's recovery pass
// to a replayed open task. It validates the generation and handle identity and
// only changes process-local state: no fact is appended and the durable task
// snapshot is untouched. Attaching the same handle twice is idempotent; a
// different handle for an already attached task is a conflict.
func (s *Service) AttachRecoveredHandle(taskID string, generation int64, handle WorkspaceHandle) (Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.workspaceClosed {
		return Task{}, ErrTaskNotFound
	}
	if state.task.Generation != generation {
		return Task{}, fmt.Errorf("%w: recovered task generation does not match", ErrConflict)
	}
	if !state.task.Recovered {
		if state.handle == handle && handle != nil {
			return cloneTask(state.task), nil
		}
		return Task{}, fmt.Errorf("%w: only a recovered task accepts a recovered handle", ErrInvalid)
	}
	if handle == nil || handle.HandleTaskID() != taskID {
		return Task{}, fmt.Errorf("%w: handle does not belong to the recovered task", ErrInvalid)
	}
	if state.handle != nil && state.handle != handle {
		return Task{}, fmt.Errorf("%w: recovered task already has a different live handle", ErrConflict)
	}
	state.handle = handle
	delete(s.recoveryReasons, taskID)
	return cloneTask(state.task), nil
}

// MarkRecoveryUnavailable records the process-local bounded reason a recovered
// task could not be rebuilt (missing locator, failed worktree validation,
// unreadable run, ...). It never writes a task.closed fact, never deletes the
// task and never changes its durable snapshot.
func (s *Service) MarkRecoveryUnavailable(taskID string, generation int64, reason string) {
	if strings.TrimSpace(reason) == "" {
		reason = "recovery_unavailable"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.workspaceClosed || state.handle != nil || !state.task.Recovered ||
		state.task.Generation != generation {
		return
	}
	s.recoveryReasons[taskID] = reason
}

// RecoveryUnavailable reports the bounded process-local recovery failure reason
// of an open recovered task that has no live handle. The second result is
// false when no failure was recorded.
func (s *Service) RecoveryUnavailable(taskID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.handle != nil {
		return "", false
	}
	reason, ok := s.recoveryReasons[taskID]
	return reason, ok
}

// Abandon retires a task recovered from a previous process whose process-local
// workspace handle no longer exists. A task opened in this process is never
// abandoned: it must go through Close and its adapter cleanup.
func (s *Service) Abandon(ctx context.Context, taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil {
		return ErrTaskNotFound
	}
	if !state.task.Recovered {
		return fmt.Errorf("%w: only a recovered task can be abandoned", ErrInvalid)
	}
	event := taskClosedEvent{TaskID: taskID, Generation: state.task.Generation, ClosedAt: s.stamp(), Reason: "workspace_missing"}
	if _, err := s.appendEventLocked(ctx, EventTaskClosed, event); err != nil {
		return err
	}
	s.forgetPreparedGatesLocked(taskID, state.task.Generation)
	delete(s.tasks, taskID)
	delete(s.recoveryReasons, taskID)
	return nil
}

// forgetPreparedGatesLocked drops process-local prepared gate retry entries of
// a closing task generation.
func (s *Service) forgetPreparedGatesLocked(taskID string, generation int64) {
	for key := range s.pendingGates {
		if key.taskID == taskID && key.generation == generation {
			delete(s.pendingGates, key)
		}
	}
}

// classifyCandidateError maps a failed live candidate read onto the module's
// closed error classes. A cancelled request is not a storage fault.
func (s *Service) classifyCandidateError(ctx context.Context, err error) error {
	if errors.Is(err, m3workspace.ErrTaskClosed) {
		return ErrTaskNotFound
	}
	if ctx.Err() != nil {
		return ErrRequestCancelled
	}
	return fmt.Errorf("%w: %w", ErrCandidateRead, err)
}

// Precheck runs the injected same-candidate precheck on the live candidate and
// appends the result as the task generation's latest precheck evidence.
func (s *Service) Precheck(ctx context.Context, taskID string) (*m3precheck.Result, error) {
	if s.cfg.Prechecker == nil {
		return nil, ErrNotConfigured
	}
	task, err := s.Get(ctx, taskID)
	if err != nil {
		return nil, err
	}
	candidate, err := s.cfg.Workspace.Candidate(ctx, taskID)
	if err != nil {
		return nil, s.classifyCandidateError(ctx, err)
	}
	result, err := s.cfg.Prechecker.Precheck(ctx, taskID, candidate)
	if err != nil {
		if errors.Is(err, m3workspace.ErrTaskClosed) {
			return nil, ErrTaskNotFound
		}
		return nil, err
	}
	stored, err := s.recordPrecheckResult(ctx, task, result)
	if err != nil {
		return nil, err
	}
	return stored, nil
}

// recordPrecheckResult records the precheck result and returns the result
// represented by the effective (newly committed or already-committed adopted)
// evidence record. Callers deciding outcomes (Precheck, the automatic gate)
// must use the returned result, never a fresh result that was not recorded.
func (s *Service) recordPrecheckResult(ctx context.Context, task Task, result *m3precheck.Result) (*m3precheck.Result, error) {
	if result == nil {
		return nil, fmt.Errorf("%w: precheck returned no result", ErrInvalid)
	}
	if result.TaskID != "" && result.TaskID != task.TaskID {
		return nil, fmt.Errorf("%w: precheck result is for another task", ErrInvalid)
	}
	document, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("controlledchange: encode precheck result: %w", err)
	}
	observedAt := evidenceObservedAt(result.EvaluatedAt, s.now())
	record, err := s.recordEvidence(ctx, task.TaskID, task.Generation, EvidencePrecheck, result.Candidate, result.ResultSHA256, document, observedAt)
	if err != nil {
		return nil, err
	}
	var committed m3precheck.Result
	if err := decodeEvidenceDocument(record, &committed); err != nil {
		return nil, fmt.Errorf("%w: decode committed precheck evidence", ErrStoreCorrupt)
	}
	return &committed, nil
}

// Verify runs the injected fixed verification on the live candidate and
// appends the result as the task generation's latest verification evidence. A
// request cancelled before the candidate could be read still records the
// not_run attempt fact (no candidate binding) before returning
// ErrRequestCancelled.
func (s *Service) Verify(ctx context.Context, taskID, attemptID, owner string) (*m3verify.Result, error) {
	task, err := s.Get(ctx, taskID)
	if err != nil {
		return nil, err
	}
	candidate, err := s.cfg.Workspace.Candidate(ctx, taskID)
	if err != nil {
		if errors.Is(err, m3workspace.ErrTaskClosed) {
			return nil, ErrTaskNotFound
		}
		if ctx.Err() != nil {
			return s.recordCancelledVerify(ctx, task, attemptID)
		}
		return nil, fmt.Errorf("%w: %w", ErrCandidateRead, err)
	}
	result, err := s.cfg.Verifier.Verify(ctx, taskID, candidate, attemptID, owner)
	if err != nil {
		if errors.Is(err, m3workspace.ErrTaskClosed) {
			return nil, ErrTaskNotFound
		}
		return nil, err
	}
	// A cancelled verify request still produces a real cancelled/timed-out
	// result that must be recorded. Detach only the bounded evidence write from
	// the already-cancelled request context so durable evidence reconciliation
	// and append are not aborted by that cancellation.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), evidenceWriteTimeout)
	defer cancel()
	stored, err := s.recordAutoVerification(recordCtx, task, result)
	if err != nil {
		return nil, err
	}
	return stored, nil
}

// recordCancelledVerify records the not_run attempt of a request the host
// cancelled before reading a candidate. The document carries no candidate
// binding.
func (s *Service) recordCancelledVerify(ctx context.Context, task Task, attemptID string) (*m3verify.Result, error) {
	observedAt := s.now()
	notRun := m3verify.NewNotRunResult(task.TaskID, attemptID, CancelledBeforeCandidateReason, observedAt)
	document, err := json.Marshal(notRun)
	if err != nil {
		return nil, fmt.Errorf("controlledchange: encode cancelled verification: %w", err)
	}
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), evidenceWriteTimeout)
	defer cancel()
	if _, err := s.recordEvidence(recordCtx, task.TaskID, task.Generation, EvidenceVerification, notRun.Candidate, notRun.ResultSHA256, document, observedAt); err != nil {
		return nil, err
	}
	return notRun, ErrRequestCancelled
}

// recordEvidence appends one immutable EvidenceRecord for the open task
// generation.
func (s *Service) recordEvidence(ctx context.Context, taskID string, generation int64, kind EvidenceRecordKind, candidate CandidateKey, digest string, document []byte, observedAt time.Time) (EvidenceRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.workspaceClosed || state.task.Generation != generation {
		return EvidenceRecord{}, ErrTaskNotFound
	}
	key := evidenceKey{taskID: taskID, generation: generation}
	// Durable adapters expose the committed evidence chain. Reconcile it before
	// appending so a retry after an ambiguous commit (whose result/document
	// timestamp may be fresh on every attempt) adopts the already-committed
	// record of this attempt instead of conflicting on the same sequence.
	if reader, ok := s.cfg.Store.(EvidenceReader); ok {
		adopted, replay, err := s.reconcileCommittedEvidenceLocked(ctx, reader, taskID, generation, kind, candidate)
		if err != nil {
			return EvidenceRecord{}, err
		}
		if replay {
			return adopted, nil
		}
	}
	list := s.evidence[key]
	previous := ""
	next := int64(1)
	if n := len(list); n > 0 {
		previous = list[n-1].RecordSHA256
		next = list[n-1].Sequence + 1
	}
	record := EvidenceRecord{
		SchemaVersion: EvidenceSchemaVersion,
		TaskID:        taskID,
		Generation:    generation,
		Sequence:      next,
		Kind:          kind,
		Candidate:     candidate,
		Digest:        digest,
		Document:      append(json.RawMessage(nil), document...),
		RecordedAt:    observedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		PrevSHA256:    previous,
	}
	record.RecordSHA256 = record.digest()
	if err := s.validateNextEvidenceLocked(record); err != nil {
		return EvidenceRecord{}, err
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), evidenceWriteTimeout)
	_, err := s.appendEventLocked(writeCtx, EventEvidenceAppended, record)
	if err != nil {
		// Ambiguous commit: the store may have committed the record despite
		// returning an error. Read the committed chain back and adopt the record
		// of this attempt (same sequence/kind/candidate/previous link) instead of
		// returning a conflict to the caller (in particular before the automatic
		// gate would otherwise degrade a passed precheck into precheck_error).
		readCtx, readCancel := context.WithTimeout(context.WithoutCancel(ctx), evidenceWriteTimeout)
		if reader, ok := s.cfg.Store.(EvidenceReader); ok {
			committed, found, rerr := reader.CommittedEvidence(readCtx, taskID, generation)
			if rerr == nil && found && len(committed) == len(list)+1 {
				last := committed[len(committed)-1]
				if last.Sequence == record.Sequence && last.PrevSHA256 == record.PrevSHA256 &&
					last.TaskID == taskID && last.Generation == generation &&
					last.Kind == kind && last.Candidate == candidate {
					if verr := validateEvidenceRecord(last); verr == nil {
						readCancel()
						cancel()
						s.appendEvidenceRecordMemoryLocked(last)
						return cloneEvidenceRecord(last), nil
					}
				}
			}
		}
		readCancel()
		cancel()
		return EvidenceRecord{}, fmt.Errorf("%w: %w", ErrEvidenceStore, err)
	}
	cancel()
	s.appendEvidenceRecordMemoryLocked(record)
	return cloneEvidenceRecord(record), nil
}

// reconcileCommittedEvidenceLocked aligns the in-memory evidence chain with
// the durable committed chain of one task generation. When the durable chain
// has records beyond memory (an earlier ambiguous commit the caller is
// retrying), the missing records are validated and adopted; if the last
// adopted record is the evidence of this requested attempt (same kind and
// candidate), it is returned as the idempotent replay result without appending
// a fresh duplicate. The caller holds s.mu.
func (s *Service) reconcileCommittedEvidenceLocked(ctx context.Context, reader EvidenceReader, taskID string,
	generation int64, kind EvidenceRecordKind, candidate CandidateKey,
) (EvidenceRecord, bool, error) {
	committed, found, err := reader.CommittedEvidence(ctx, taskID, generation)
	if err != nil {
		return EvidenceRecord{}, false, fmt.Errorf("%w: %w", ErrEvidenceStore, err)
	}
	if !found {
		return EvidenceRecord{}, false, nil
	}
	key := evidenceKey{taskID: taskID, generation: generation}
	memory := s.evidence[key]
	if len(committed) < len(memory) {
		return EvidenceRecord{}, false, fmt.Errorf("%w: committed evidence is shorter than the in-memory chain", ErrStoreCorrupt)
	}
	for i := range memory {
		if committed[i].RecordSHA256 != memory[i].RecordSHA256 || committed[i].Sequence != memory[i].Sequence {
			return EvidenceRecord{}, false, fmt.Errorf("%w: committed evidence diverges from the in-memory chain at sequence %d", ErrStoreCorrupt, i+1)
		}
	}
	if len(committed) == len(memory) {
		return EvidenceRecord{}, false, nil
	}
	previous := ""
	next := int64(1)
	if n := len(memory); n > 0 {
		previous = memory[n-1].RecordSHA256
		next = memory[n-1].Sequence + 1
	}
	missing := committed[len(memory):]
	for _, rec := range missing {
		if rec.TaskID != taskID || rec.Generation != generation || rec.Sequence != next ||
			rec.PrevSHA256 != previous || rec.RecordSHA256 == "" || !rec.Kind.Valid() ||
			rec.RecordedAt == "" || len(rec.Document) == 0 || !json.Valid(rec.Document) {
			return EvidenceRecord{}, false, fmt.Errorf("%w: committed evidence chain is broken at sequence %d", ErrStoreCorrupt, next)
		}
		if err := validateEvidenceRecord(rec); err != nil {
			return EvidenceRecord{}, false, fmt.Errorf("%w: committed evidence at sequence %d: %v", ErrStoreCorrupt, rec.Sequence, err)
		}
		previous = rec.RecordSHA256
		next++
	}
	for _, rec := range missing {
		s.appendEvidenceRecordMemoryLocked(rec)
	}
	last := missing[len(missing)-1]
	if last.Kind == kind && last.Candidate == candidate {
		return cloneEvidenceRecord(last), true, nil
	}
	// The missing committed records were of other attempts; the caller may now
	// append this attempt after the reconciled chain.
	return EvidenceRecord{}, false, nil
}

// evidenceObservedAt returns the deterministic timestamp of one evidence record:
// the result document's own evaluated/finished timestamp when it parses (so a
// retry of the same result after an ambiguous commit rebuilds the identical
// record and digest), otherwise the injected clock.
func evidenceObservedAt(stamp string, fallback time.Time) time.Time {
	if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(stamp)); err == nil && !parsed.IsZero() {
		return parsed.UTC()
	}
	return fallback.UTC()
}

// firstNonEmptyStamp returns the first non-empty timestamp string.
func firstNonEmptyStamp(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// EvidenceRecords returns a copy of the append-only evidence history of the open
// task's current generation, in chain order.
func (s *Service) EvidenceRecords(_ context.Context, taskID string) ([]EvidenceRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil || state.workspaceClosed {
		return nil, ErrTaskNotFound
	}
	list := s.evidence[evidenceKey{taskID: taskID, generation: state.task.Generation}]
	out := make([]EvidenceRecord, len(list))
	for i := range list {
		out[i] = cloneEvidenceRecord(list[i])
	}
	return out, nil
}

// Evidence assembles the bounded five-class evidence read from the live
// candidate and the latest append-only evidence records. It never re-runs the
// precheck, verification or semantic model.
func (s *Service) Evidence(ctx context.Context, taskID string) (EvidenceView, error) {
	task, err := s.Get(ctx, taskID)
	if err != nil {
		return EvidenceView{}, err
	}
	live, liveErr := s.cfg.Workspace.Candidate(ctx, taskID)
	if liveErr != nil && errors.Is(liveErr, m3workspace.ErrTaskClosed) {
		return EvidenceView{}, ErrTaskNotFound
	}
	liveOK := liveErr == nil && live != nil
	s.mu.Lock()
	state := s.tasks[taskID]
	if state == nil || state.task.Generation != task.Generation {
		s.mu.Unlock()
		return EvidenceView{}, ErrTaskNotFound
	}
	key := evidenceKey{taskID: taskID, generation: state.task.Generation}
	latest := s.latest[key]
	precheckRecord, hasPrecheck := latest[EvidencePrecheck]
	verifyRecord, hasVerify := latest[EvidenceVerification]
	s.mu.Unlock()
	var precheck *m3precheck.Result
	if hasPrecheck {
		parsed := &m3precheck.Result{}
		if err := decodeEvidenceDocument(precheckRecord, parsed); err != nil {
			return EvidenceView{}, err
		}
		precheck = parsed
	}
	var verification *m3verify.Result
	if hasVerify {
		parsed := &m3verify.Result{}
		if err := decodeEvidenceDocument(verifyRecord, parsed); err != nil {
			return EvidenceView{}, err
		}
		verification = parsed
	}
	return assembleEvidence(evidenceInput{
		task:         task,
		live:         live,
		liveOK:       liveOK,
		precheck:     precheck,
		verification: verification,
		unresolved:   s.cfg.Verifier.Unresolved(taskID),
		manifest:     s.cfg.VerifyManifest,
	}), nil
}
