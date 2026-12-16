// SPDX-License-Identifier: Apache-2.0

package devhttp

// M3 injected adapters for the runtime ControlledChange module. This file is
// the only place where the module meets the concrete worktree, precheck,
// verification and runflow implementations; it owns process-local live handles
// (the worktree Task and the task-bound run host) and nothing about gate,
// evidence or review policy.

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// Adapter failure classes that keep the previous closed wire kinds: a run seam
// that cannot be assembled is kind m3-run, everything else in open is m3-task.
var (
	errM3RunAssembly     = errors.New("devhttp: M3 task-bound run seam could not be assembled")
	errM3TierDeclaration = errors.New("devhttp: M3 task tier declaration could not be recorded")
)

// m3LiveHandle is the process-local live state of one open task: the worktree
// handle, the optional task-bound run service and the open-time tier snapshot.
type m3LiveHandle struct {
	taskID string
	task   *m3workspace.Task
	run    *m3RunHost
	tiers  execpolicy.Tiers
}

// HandleTaskID implements the module's opaque WorkspaceHandle identity.
func (h *m3LiveHandle) HandleTaskID() string { return h.taskID }

// LocateTask implements controlledchange.TaskLocator: the resolved worktree
// path and the synthetic run session are persisted in task.opened so a new
// owner process can validate and reattach them.
func (h *m3LiveHandle) LocateTask() (string, string) {
	if h == nil || h.task == nil {
		return "", ""
	}
	sessionID := ""
	if h.run != nil {
		sessionID = string(h.run.session)
	}
	return h.task.Worktree(), sessionID
}

// m3Adapters implements controlledchange.Workspace, Prechecker and Verifier over
// the concrete m3 packages and the task-bound runflow host.
type m3Adapters struct {
	h    *handler
	mu   sync.Mutex
	live map[string]*m3LiveHandle
}

func newM3Adapters(h *handler) *m3Adapters {
	return &m3Adapters{h: h, live: make(map[string]*m3LiveHandle)}
}

// OpenTask creates the detached worktree, builds the task-bound run service
// when the model seam is configured, and records the durable tier declaration
// before any task record is published by the module. Any failure cleans up the
// worktree and leaves no live handle behind.
func (a *m3Adapters) OpenTask(ctx context.Context, spec controlledchange.TaskSpec) (controlledchange.WorkspaceHandle, error) {
	a.mu.Lock()
	_, exists := a.live[spec.TaskID]
	a.mu.Unlock()
	if exists {
		return nil, fmt.Errorf("devhttp: M3 live worktree handle already exists for task %q", spec.TaskID)
	}
	taskSpec := m3workspace.TaskSpec{
		TaskID:         spec.TaskID,
		TargetRepo:     spec.TargetRepo,
		BaselineCommit: spec.BaselineCommit,
		WriteSet:       spec.WriteSet,
	}
	task, err := a.h.cfg.M3.Host.Open(ctx, taskSpec)
	if err != nil {
		return nil, err
	}
	tiers := a.h.m3Tiers()
	handle := &m3LiveHandle{taskID: spec.TaskID, task: task, tiers: tiers}
	state := &m3TaskState{task: task, tiers: tiers}
	if a.h.cfg.M3.RunModel != nil {
		var runJournal *m3RunJournal
		if a.h.journalMode() {
			if spec.TraceID == "" {
				_ = m3CleanupUnboundTask(task, ctx)
				return nil, errors.New("devhttp: journal-backed M3 task open requires a trace id")
			}
			jcfg := a.h.cfg.M3.Journal
			taskID := spec.TaskID
			runJournal = &m3RunJournal{
				Journal: jcfg.Journal, Reader: jcfg.RunReader, Fence: jcfg.Fence, TraceID: spec.TraceID,
				EnsureSession: func(callCtx context.Context, callScope sessioninput.Scope, sessionID sessioninput.SessionRef) error {
					if jcfg.EnsureRunSession == nil {
						return nil
					}
					return jcfg.EnsureRunSession(callCtx, string(callScope), string(sessionID))
				},
				CaseRef: func(callCtx context.Context) (journal.StreamRef, error) {
					return a.h.m3TaskCaseStream(callCtx, taskID)
				},
			}
		}
		runHost, runErr := buildM3RunHostWithSession(ctx, task, spec.Scope, "", a.h.cfg.M3.RunModel, a.h.cfg.M3.RunCounters,
			tiers, a.h.m3Audit, a.h.cfg.M3.Shell, runJournal, a.h.cfg.M3.Thinking, a.h.cfg.M3.Capability, a.h.cfg.M3.CapabilityCaller)
		if runErr != nil {
			_ = m3CleanupUnboundTask(task, ctx)
			return nil, fmt.Errorf("%w: %v", errM3RunAssembly, runErr)
		}
		handle.run = runHost
		state.run = runHost
	}
	if !a.h.journalMode() {
		// Legacy non-PG path: the task tier declaration is a separate audit
		// write before the task record is published. On the journal-backed path
		// the task-level policy.tier_declared fact is the first fact of the
		// task case stream, committed atomically with the task row by the
		// ChangeStore task.opened transaction.
		if err := a.h.recordTaskTierDeclaration(ctx, state); err != nil {
			handle.run.close()
			_ = m3CleanupUnboundTask(task, ctx)
			return nil, fmt.Errorf("%w: %v", errM3TierDeclaration, err)
		}
	}
	a.mu.Lock()
	if _, exists := a.live[spec.TaskID]; exists {
		a.mu.Unlock()
		handle.run.close()
		_ = m3CleanupUnboundTask(task, ctx)
		return nil, fmt.Errorf("devhttp: M3 live worktree handle already exists for task %q", spec.TaskID)
	}
	a.live[spec.TaskID] = handle
	a.mu.Unlock()
	return handle, nil
}

// CloseTask stops the task-bound run service and closes the worktree. A missing
// handle is already closed (a retry after a durable append failure, or a
// rollback of an open that failed before the handle was published).
func (a *m3Adapters) CloseTask(ctx context.Context, taskID string, handle controlledchange.WorkspaceHandle) error {
	a.mu.Lock()
	current := a.live[taskID]
	a.mu.Unlock()
	if current == nil {
		return nil
	}
	if handle == nil || current != handle {
		return fmt.Errorf("devhttp: M3 close handle does not match the live handle for task %q", taskID)
	}
	current.run.close()
	if err := current.task.Close(ctx); err != nil {
		return err
	}
	a.mu.Lock()
	if a.live[taskID] == current {
		delete(a.live, taskID)
	}
	a.mu.Unlock()
	return nil
}

// Candidate reads the live candidate of the open worktree.
func (a *m3Adapters) Candidate(ctx context.Context, taskID string) (*m3workspace.Candidate, error) {
	handle := a.handle(taskID)
	if handle == nil {
		return nil, fmt.Errorf("%w: the live worktree handle is not available", m3workspace.ErrTaskClosed)
	}
	return handle.task.Candidate(ctx)
}

// HasTask reports whether this process owns a live worktree handle for taskID.
func (a *m3Adapters) HasTask(taskID string) bool {
	return a.handle(taskID) != nil
}

// LookupTaskHandle reattaches a recovered journal task to a still-live handle
// when one exists in this process.
func (a *m3Adapters) LookupTaskHandle(taskID string) controlledchange.WorkspaceHandle {
	if handle := a.handle(taskID); handle != nil {
		return handle
	}
	return nil
}

// Precheck runs the injected precheck implementation on the supplied candidate
// and the live worktree handle.
func (a *m3Adapters) Precheck(ctx context.Context, taskID string, candidate *m3workspace.Candidate) (*m3precheck.Result, error) {
	handle := a.handle(taskID)
	if handle == nil {
		return nil, fmt.Errorf("%w: the live worktree handle is not available", m3workspace.ErrTaskClosed)
	}
	return m3precheck.Run(ctx, m3precheck.Request{
		Task:      handle.task,
		Candidate: candidate,
		Reviewer:  a.h.cfg.M3.Reviewer,
		Now:       a.h.now,
	})
}

// Verify runs the host-configured fixed verification on the supplied candidate.
func (a *m3Adapters) Verify(ctx context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, owner string) (*m3verify.Result, error) {
	handle := a.handle(taskID)
	if handle == nil {
		return nil, fmt.Errorf("%w: the live worktree handle is not available", m3workspace.ErrTaskClosed)
	}
	return a.h.cfg.M3.Verifier.Verify(ctx, m3verify.Request{
		Task:      handle.task,
		Candidate: candidate,
		Manifest:  a.h.cfg.M3.VerifyManifest,
		AttemptID: attemptID,
		Owner:     owner,
	})
}

// Unresolved lists the task-scoped unresolved cleanup responsibilities.
func (a *m3Adapters) Unresolved(taskID string) []m3verify.Unresolved {
	return a.h.cfg.M3.Verifier.Registry().List(m3verify.Filter{TaskID: taskID})
}

func (a *m3Adapters) handle(taskID string) *m3LiveHandle {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.live[taskID]
}
