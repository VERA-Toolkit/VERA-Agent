// SPDX-License-Identifier: Apache-2.0

package devhttp

// M3 startup recovery pass (C4 minimal run recovery). After the journal owner
// is acquired and the ControlledChange service replayed its durable task facts
// (but before the HTTP handler starts serving), every still-open journal task of
// the current trusted scope is rebuilt in-process:
//
//   - the persisted worktree locator is strictly validated and reattached
//     (m3workspace.Host.Reattach never creates, removes or modifies a worktree);
//   - the task-bound run host is rebuilt with the persisted synthetic run
//     session and the current-epoch continuation trace;
//   - a running gate whose latest run stream is already terminal is reconciled
//     through the same closed EndRun mapping the live watcher uses.
//
// A task that fails any validation is marked with a bounded process-local
// recovery reason. Recovery never calls Abandon, never writes task.closed,
// never invokes the model or a tool, and never re-authorizes old grants.

import (
	"context"
	"errors"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// m3RecoveryTimeout bounds the synchronous startup recovery pass. A task not
// recovered before the deadline stays open with no handle and reports
// recovery_unavailable on every read (it is never abandoned).
const m3RecoveryTimeout = 60 * time.Second

// m3RecoveryError is the bounded recovery failure class of one task.
type m3RecoveryError struct{ reason string }

func (e *m3RecoveryError) Error() string { return "devhttp: M3 recovery unavailable: " + e.reason }

func m3RecoveryFail(reason string) error { return &m3RecoveryError{reason: reason} }

// m3RecoveryReason extracts the bounded reason of a recovery failure.
func m3RecoveryReason(err error) string {
	var target *m3RecoveryError
	if errors.As(err, &target) && target.reason != "" {
		return target.reason
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "recovery_timeout"
	}
	return "recovery_unavailable"
}

// m3RunStreamResolver is the optional run-id lookup of the journal adapter
// (the same extension runflow uses for Stop/Recover).
type m3RunStreamResolver interface {
	RunStream(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID) (journal.StreamRef, error)
}

// recoverM3Handles runs once during handler construction (after replay, before
// routes are served). Failures are isolated per task.
func (h *handler) recoverM3Handles() {
	if !h.journalMode() || h.cfg.M3.RunModel == nil && h.cfg.M3.Host == nil {
		return
	}
	jcfg := h.cfg.M3.Journal
	ctx, cancel := context.WithTimeout(context.Background(), m3RecoveryTimeout)
	defer cancel()
	for _, task := range h.cc.OpenTasks() {
		if !task.Recovered {
			continue
		}
		// Only tasks of the trusted scope of the held access-scope fence are
		// candidates; another scope's task is left untouched.
		if string(task.Scope) != jcfg.Fence.Scope {
			continue
		}
		if err := h.recoverM3Task(ctx, task); err != nil {
			reason := m3RecoveryReason(err)
			h.cc.MarkRecoveryUnavailable(task.TaskID, task.Generation, reason)
			log.Printf("devhttp: M3 recovered task is unavailable (reason=%s)", reason)
		}
	}
}

// recoverM3Task rebuilds the live worktree/run handle of one replayed open task
// without changing its durable task snapshot.
func (h *handler) recoverM3Task(ctx context.Context, task controlledchange.Task) error {
	if strings.TrimSpace(task.WorktreeDir) == "" {
		return m3RecoveryFail("worktree_locator_unavailable")
	}
	if h.cfg.M3.RunModel != nil && strings.TrimSpace(task.RunSessionID) == "" {
		return m3RecoveryFail("run_session_unavailable")
	}
	if !h.m3TargetRepoMatches(task.TargetRepo) {
		return m3RecoveryFail("target_repo_mismatch")
	}
	tiers := h.m3Tiers()
	if tiers.String() != task.Tiers {
		return m3RecoveryFail("tiers_mismatch")
	}
	wsTask, err := h.cfg.M3.Host.Reattach(ctx, m3workspace.TaskSpec{
		TaskID: task.TaskID, TargetRepo: task.TargetRepo, BaselineCommit: task.BaselineCommit,
		WriteSet: task.WriteSet.Clone(), WriteSetDigest: task.WriteSetDigest,
	}, task.WorktreeDir)
	if err != nil {
		return m3RecoveryFail(m3ReattachFailureReason(err))
	}
	handle := &m3LiveHandle{taskID: task.TaskID, task: wsTask, tiers: tiers}
	if h.cfg.M3.RunModel != nil {
		runHost, rerr := h.rebuildM3RunHost(ctx, task, wsTask, tiers)
		if rerr != nil {
			return rerr
		}
		handle.run = runHost
	}
	if !h.installRecoveredHandle(handle) {
		handle.run.close()
		return nil
	}
	if err := h.m3ReconcileRecoveredGate(ctx, task, handle); err != nil {
		h.uninstallRecoveredHandle(handle)
		return err
	}
	if err := h.m3ReconcileRecoveredOrphans(ctx, task, handle); err != nil {
		h.uninstallRecoveredHandle(handle)
		return err
	}
	if _, err := h.cc.AttachRecoveredHandle(task.TaskID, task.Generation, handle); err != nil {
		h.uninstallRecoveredHandle(handle)
		return m3RecoveryFail("handle_attach_failed")
	}
	return nil
}

// m3ReconcileRecoveredOrphans discovers a newer run stream of the task's
// persisted session that was committed by Start but never bound to the task
// (the crash window between Start and BeginTurn). It binds the gate to that
// terminal orphan through the same BeginTurn/EndRun transitions a live watcher
// would have recorded, so the task leaves the gate dead end. It never starts a
// successor automatically and never rewrites the orphan stream.
func (h *handler) m3ReconcileRecoveredOrphans(ctx context.Context, task controlledchange.Task, _ *m3LiveHandle) error {
	if strings.TrimSpace(task.RunSessionID) == "" {
		return nil
	}
	jcfg := h.cfg.M3.Journal
	if jcfg.Journal == nil {
		return m3RecoveryFail("run_list_unavailable")
	}
	newest, err := m3ScanNewestRunStream(ctx, jcfg.Journal, string(task.Scope), task.RunSessionID)
	if err != nil {
		if errors.Is(err, errM3RunScanBound) {
			return m3RecoveryFail("orphan_run_scan_bound")
		}
		return m3RecoveryFail("run_list_unavailable")
	}
	if newest == nil {
		return nil
	}
	baseline, err := h.m3OrphanBaseline(ctx, task, jcfg)
	if err != nil {
		return err
	}
	if baseline != nil && !streamViewNewer(*newest, *baseline) {
		// An older or equal run stream must never replace the bound LatestRunID
		// (or a pre-task stream); only a strictly newer run can be an orphan.
		return nil
	}
	if task.LatestRunID != "" && newest.RunID == task.LatestRunID {
		return nil
	}
	kind, terminal := m3RunEndKindOf(newest.State)
	if !terminal {
		if newest.State.Active() {
			return m3RecoveryFail("orphan_run_active")
		}
		return m3RecoveryFail("orphan_run_state_unknown")
	}
	if newest.RequestOperationID == "" {
		return m3RecoveryFail("orphan_run_operation_unavailable")
	}
	if _, err := h.cc.BeginTurn(ctx, task.TaskID, newest.RunID, newest.RequestOperationID); err != nil {
		if errors.Is(err, controlledchange.ErrTaskNotFound) {
			return nil
		}
		if errors.Is(err, controlledchange.ErrRunInProgress) {
			return m3RecoveryFail("orphan_gate_in_progress")
		}
		return m3RecoveryFail("orphan_gate_bind_failed")
	}
	if _, err := h.cc.EndRun(ctx, task.TaskID, newest.RunID, controlledchange.RunEnd{Kind: kind}); err != nil &&
		!errors.Is(err, controlledchange.ErrTaskNotFound) {
		return m3RecoveryFail("orphan_gate_reconcile_failed")
	}
	return nil
}

const (
	m3OrphanScanPageSize = 100
	m3OrphanScanMaxPages = 64
)

// errM3RunScanBound reports that paging could not establish the newest run
// stream within the configured bound; recovery fails closed instead of guessing.
var errM3RunScanBound = errors.New("devhttp: orphan run scan bound exceeded")

// m3ScanNewestRunStream pages through every run stream of the session in the
// journal's ascending (created_at, stream_id) order and returns the newest run.
// It never treats the first page as complete: a full page advances the cursor
// by (last.CreatedAt, last.StreamID). More than m3OrphanScanMaxPages pages or a
// non-advancing cursor fails with errM3RunScanBound/no-progress errors.
func m3ScanNewestRunStream(ctx context.Context, j journal.Journal, scope, session string) (*journal.StreamView, error) {
	var newest *journal.StreamView
	cursor := journal.Cursor{}
	previous := ""
	for pages := 0; ; pages++ {
		if pages >= m3OrphanScanMaxPages {
			return nil, errM3RunScanBound
		}
		views, err := j.List(ctx, scope, session, cursor, m3OrphanScanPageSize)
		if err != nil {
			return nil, err
		}
		for i := range views {
			view := views[i]
			if view.Kind != journal.KindRun || view.Scope != scope {
				continue
			}
			if newest == nil || streamViewNewer(view, *newest) {
				copied := view
				newest = &copied
			}
		}
		if len(views) < m3OrphanScanPageSize {
			return newest, nil
		}
		last := views[len(views)-1]
		if last.CreatedAt.IsZero() || last.ID == "" {
			return nil, errors.New("devhttp: run list cursor is incomplete")
		}
		key := last.CreatedAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00") + "|" + last.ID
		if key == previous {
			return nil, errors.New("devhttp: run list cursor made no progress")
		}
		previous = key
		cursor = journal.Cursor{CreatedAt: last.CreatedAt, StreamID: last.ID}
	}
}

// streamViewNewer reports whether a is strictly newer than b in the journal's
// (created_at, stream_id) order.
func streamViewNewer(a, b journal.StreamView) bool {
	if a.CreatedAt.After(b.CreatedAt) {
		return true
	}
	return a.CreatedAt.Equal(b.CreatedAt) && a.ID > b.ID
}

// m3OrphanBaseline returns the stream that bounds which runs may be treated as
// orphans: the bound LatestRunID's current stream view, or (when the task has
// no LatestRunID yet) nil with the task's OpenedAt checked by the caller via
// m3OrphanNewerThanTaskOpen.
func (h *handler) m3OrphanBaseline(ctx context.Context, task controlledchange.Task, jcfg *M3JournalConfig) (*journal.StreamView, error) {
	if task.LatestRunID == "" {
		openedAt, err := time.Parse(time.RFC3339Nano, task.OpenedAt)
		if err != nil {
			return nil, m3RecoveryFail("orphan_run_baseline_unavailable")
		}
		return &journal.StreamView{CreatedAt: openedAt, ID: ""}, nil
	}
	resolver, ok := jcfg.Journal.(m3RunStreamResolver)
	if !ok {
		return nil, m3RecoveryFail("run_stream_unavailable")
	}
	ref, err := resolver.RunStream(ctx, task.Scope, runflow.RunID(task.LatestRunID))
	if err != nil {
		return nil, m3RecoveryFail("gate_run_unreadable")
	}
	view, err := jcfg.Journal.Get(ctx, ref)
	if err != nil {
		return nil, m3RecoveryFail("gate_run_unreadable")
	}
	return &view, nil
}

// m3RevalidateWorktree re-runs the full Reattach validation against the
// persisted task locator immediately before a continue may create or activate
// a successor. The startup recovery pass validated the worktree earlier; this
// catches a HEAD move, branch switch, write-set drift or worktree removal that
// happened afterwards. It never modifies the worktree or durable facts.
func (h *handler) m3RevalidateWorktree(ctx context.Context, task controlledchange.Task) error {
	if strings.TrimSpace(task.WorktreeDir) == "" {
		return m3RecoveryFail("worktree_locator_unavailable")
	}
	if !h.m3TargetRepoMatches(task.TargetRepo) {
		return m3RecoveryFail("target_repo_mismatch")
	}
	if h.m3Tiers().String() != task.Tiers {
		return m3RecoveryFail("tiers_mismatch")
	}
	wsTask, err := h.cfg.M3.Host.Reattach(ctx, m3workspace.TaskSpec{
		TaskID: task.TaskID, TargetRepo: task.TargetRepo, BaselineCommit: task.BaselineCommit,
		WriteSet: task.WriteSet.Clone(), WriteSetDigest: task.WriteSetDigest,
	}, task.WorktreeDir)
	if err != nil {
		return m3RecoveryFail(m3ReattachFailureReason(err))
	}
	handle := h.m3live.handle(task.TaskID)
	if handle == nil || handle.task == nil ||
		!strings.EqualFold(filepath.Clean(handle.task.Worktree()), filepath.Clean(wsTask.Worktree())) {
		return m3RecoveryFail("worktree_handle_mismatch")
	}
	return nil
}

// installRecoveredHandle records the rebuilt handle in the process-local live
// map. A handle already present for the task (a same-process rerun of the
// pass) is left untouched and false is returned.
func (h *handler) installRecoveredHandle(handle *m3LiveHandle) bool {
	a := h.m3live
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.live[handle.taskID] != nil {
		return false
	}
	a.live[handle.taskID] = handle
	return true
}

// uninstallRecoveredHandle removes exactly the handle the pass installed and
// closes its run service; it never touches the worktree or durable facts.
func (h *handler) uninstallRecoveredHandle(handle *m3LiveHandle) {
	a := h.m3live
	a.mu.Lock()
	if a.live[handle.taskID] == handle {
		delete(a.live, handle.taskID)
	}
	a.mu.Unlock()
	handle.run.close()
}

// rebuildM3RunHost ensures the current-epoch continuation case stream/trace of
// the task generation and builds the task-bound run host with the persisted run
// session and that current trace (never the initial old-epoch trace).
func (h *handler) rebuildM3RunHost(ctx context.Context, task controlledchange.Task, wsTask *m3workspace.Task, tiers execpolicy.Tiers) (*m3RunHost, error) {
	jcfg := h.cfg.M3.Journal
	if jcfg.EnsureCaseStream == nil {
		return nil, m3RecoveryFail("task_case_stream_unavailable")
	}
	view, err := jcfg.EnsureCaseStream.EnsureTaskCaseStream(ctx, task.TaskID, task.Generation)
	if err != nil {
		return nil, m3RecoveryFail("task_case_stream_unavailable")
	}
	if view.Kind != journal.KindCase || view.OwnerEpoch != jcfg.Fence.Epoch || view.TraceID == "" {
		return nil, m3RecoveryFail("task_case_stream_fenced")
	}
	taskID := task.TaskID
	runJournal := &m3RunJournal{
		Journal: jcfg.Journal, Reader: jcfg.RunReader, Fence: jcfg.Fence, TraceID: view.TraceID,
		EnsureSession: func(callCtx context.Context, callScope sessioninput.Scope, sessionID sessioninput.SessionRef) error {
			if jcfg.EnsureRunSession == nil {
				return nil
			}
			return jcfg.EnsureRunSession(callCtx, string(callScope), string(sessionID))
		},
		CaseRef: func(callCtx context.Context) (journal.StreamRef, error) {
			return h.m3TaskCaseStream(callCtx, taskID)
		},
	}
	runHost, err := buildM3RunHostWithSession(ctx, wsTask, task.Scope, task.RunSessionID,
		h.cfg.M3.RunModel, h.cfg.M3.RunCounters, tiers, h.m3Audit, h.cfg.M3.Shell, runJournal,
		h.cfg.M3.Thinking, h.cfg.M3.Capability, h.cfg.M3.CapabilityCaller)
	if err != nil {
		return nil, m3RecoveryFail("run_host_unavailable")
	}
	return runHost, nil
}

// m3ReconcileRecoveredGate advances a running gate whose latest run stream is
// already terminal (typically unknown(interrupted) written by RecoverOpen) to
// the same closed gate a live watcher would produce. A still-active run stream
// is never marked terminal here. An unreadable/missing latest run marks only
// this task's recovery unavailable.
func (h *handler) m3ReconcileRecoveredGate(ctx context.Context, task controlledchange.Task, handle *m3LiveHandle) error {
	if task.Gate.Status != controlledchange.GateRunning || task.LatestRunID == "" {
		return nil
	}
	jcfg := h.cfg.M3.Journal
	resolver, ok := jcfg.Journal.(m3RunStreamResolver)
	if !ok {
		return m3RecoveryFail("run_stream_unavailable")
	}
	ref, err := resolver.RunStream(ctx, task.Scope, runflow.RunID(task.LatestRunID))
	if err != nil {
		if errors.Is(err, journal.ErrNotFound) {
			return m3RecoveryFail("gate_run_missing")
		}
		return m3RecoveryFail("gate_run_unreadable")
	}
	view, err := jcfg.Journal.Get(ctx, ref)
	if err != nil {
		return m3RecoveryFail("gate_run_unreadable")
	}
	if view.Kind != journal.KindRun || view.Scope != string(task.Scope) || view.RunID != task.LatestRunID {
		return m3RecoveryFail("gate_run_mismatch")
	}
	kind, terminal := m3RunEndKindOf(view.State)
	if !terminal {
		return nil
	}
	if _, err := h.cc.EndRun(ctx, task.TaskID, task.LatestRunID, controlledchange.RunEnd{Kind: kind}); err != nil &&
		!errors.Is(err, controlledchange.ErrTaskNotFound) {
		return m3RecoveryFail("gate_reconcile_failed")
	}
	return nil
}

// m3RunEndKindOf maps one terminal run state onto the closed gate end kind.
func m3RunEndKindOf(state journal.State) (controlledchange.RunEndKind, bool) {
	switch state {
	case journal.StateCompleted:
		return controlledchange.RunEndCompleted, true
	case journal.StateStopped:
		return controlledchange.RunEndStopped, true
	case journal.StateFailed:
		return controlledchange.RunEndFailed, true
	case journal.StateUnknown:
		return controlledchange.RunEndUnknown, true
	default:
		return "", false
	}
}

// m3TargetRepoMatches compares the persisted task target repository with the
// current host configuration by resolved real path.
func (h *handler) m3TargetRepoMatches(taskTarget string) bool {
	cfgTarget := h.cfg.M3.TargetRepo
	if strings.TrimSpace(cfgTarget) == "" || strings.TrimSpace(taskTarget) == "" {
		return false
	}
	configured, err := filepath.EvalSymlinks(cfgTarget)
	if err != nil {
		return false
	}
	persisted, err := filepath.EvalSymlinks(taskTarget)
	if err != nil {
		return false
	}
	return strings.EqualFold(filepath.Clean(configured), filepath.Clean(persisted))
}

// m3ReattachFailureReason maps a Reattach refusal onto a bounded recovery
// failure class. The durable facts are never changed by any of them.
func m3ReattachFailureReason(err error) string {
	switch {
	case errors.Is(err, m3workspace.ErrWorktreeMissing):
		return "worktree_missing"
	case errors.Is(err, m3workspace.ErrWorktreeOutsideBase):
		return "worktree_outside_base"
	case errors.Is(err, m3workspace.ErrWorktreeNotRegistered):
		return "worktree_not_registered"
	case errors.Is(err, m3workspace.ErrWorktreeNotDetached):
		return "worktree_not_detached"
	case errors.Is(err, m3workspace.ErrWorktreeNotLinked):
		return "worktree_not_linked"
	case errors.Is(err, m3workspace.ErrWorktreeHEADChanged):
		return "worktree_head_changed"
	case errors.Is(err, m3workspace.ErrWriteSetMismatch):
		return "write_set_mismatch"
	case errors.Is(err, m3workspace.ErrTargetRepoMismatch):
		return "target_repo_mismatch"
	case errors.Is(err, m3workspace.ErrBaselineInvalid):
		return "baseline_invalid"
	case errors.Is(err, m3workspace.ErrTaskSpecInvalid):
		return "task_spec_invalid"
	case errors.Is(err, m3workspace.ErrWriteSetInvalid):
		return "write_set_invalid"
	default:
		return "worktree_unavailable"
	}
}
