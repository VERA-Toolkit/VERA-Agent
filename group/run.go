// SPDX-License-Identifier: Apache-2.0

package group

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// MaxGoalBytes bounds the caller-supplied group goal on every entry surface
// (Go caller and dev host). It is a Go-side host bound, not a frozen wire value.
const MaxGoalBytes = 4 << 10

// Bounds of one group entry call.
const (
	// defaultWorkerTimeout is the join window when the host does not set one.
	defaultWorkerTimeout = 90 * time.Second
	// maxAggregateBytes bounds the aggregated text the entry call returns.
	maxAggregateBytes = 32 << 10
	// finalizeTimeout bounds the state writes that must still happen after the
	// join window expired (plan status, timeout steps).
	finalizeTimeout = 15 * time.Second
)

// Config is the host-injected configuration of one group runtime. Everything a
// request may never widen lives here: the explicit roster, the workspace root
// the workers can read, the trusted permit scope, the audit sink and the exec
// state store (ADR-053 §二: the roster and the workspace are host policy).
type Config struct {
	// Comm is the optional GroupComm transport. nil makes each run build the
	// in-process implementation from Roster and NewWorker (the production path);
	// a test injects its own implementation. A comm is single-run: Run consumes
	// the transport of one run and closes it before returning, so the in-flight
	// workers have stopped and joined before the plan is finalized.
	Comm CloserComm
	// Roster is the explicit, fixed roster of the group: exactly two members,
	// each reading one workspace file (grill D2).
	Roster []Member
	// NewWorker builds the worker of one roster member. It is required when
	// Comm is nil.
	NewWorker WorkerFactory
	// Signals is the append-only group audit seam. Required: a group run that
	// cannot audit its messages must not run (ADR-053 §四).
	Signals runflow.SignalSink
	// Exec is the exec-layer state seam (doc19 §六/§七). Required: the group
	// keeps progress in task_plans/task_steps, never in memory (ADR-053 §六).
	Exec execstore.Store
	// Scope is the trusted permission scope of every worker tool permit. It is
	// host-injected; a request can never supply or widen it.
	Scope sessioninput.Scope
	// WorkspaceRoot is the absolute M2 read-only root of the workers. A request
	// can never supply or widen it.
	WorkspaceRoot string
	// WorkerTimeout bounds the dispatch -> collect join window.
	WorkerTimeout time.Duration
	// ProjectID / ProjectTaskID / OwnerSubjectID / AssigneeID are the plan
	// identities passed to exec.CreatePlan. During bootstrap the project and
	// subject identities are explicit placeholders (doc19 §六): the middleware
	// tables do not exist in this library yet.
	ProjectID      string
	ProjectTaskID  string
	OwnerSubjectID string
	AssigneeID     string
	// Now is the clock used for audit timestamps. nil means time.Now.
	Now func() time.Time
}

// RunRequest is one caller-supplied group run: the external trace identity, the
// external request signal the group subtree hangs under, and the goal the
// supervisor splits. The group never generates a trace id or a parent link on
// the caller's behalf (ADR-053 §五, grill D4).
type RunRequest struct {
	TraceID        string
	ParentSignalID string
	Goal           string
}

// Outcome is the bounded outcome of one roster member. Text is deliberately not
// part of it: the entry call returns the aggregate summary, and the per-worker
// body is not a wire value.
type Outcome struct {
	TaskID        TaskID
	RunID         string
	Status        string
	ContentLength int
	ContentSHA256 string
}

// RunResult is the synchronous result of one completed (or failed) group run.
type RunResult struct {
	// TraceID and RequestSignalID are the caller-supplied identities, echoed
	// back canonically.
	TraceID         string
	RequestSignalID string
	// PlanID is the exec.task_plans row the supervisor wrote.
	PlanID string
	// StepIDs are the appended exec.task_steps row ids, in step seq (collect)
	// order. A concurrent worker may finish before its lower-numbered peer, so
	// this order is the durable append order, not the roster order.
	StepIDs []string
	// Aggregate is the bounded supervisor aggregate over the collected results.
	Aggregate string
	// Outcomes are the per-member outcomes in roster order.
	Outcomes []Outcome
}

// Runner is the group entry point. It owns no goroutines between calls; one Run
// call is one group run.
type Runner struct {
	cfg Config
	now func() time.Time
}

// NewRunner validates the host configuration and returns the group entry. Every
// configuration defect fails here, at startup, instead of at the first request.
func NewRunner(cfg Config) (*Runner, error) {
	if cfg.Signals == nil {
		return nil, fmt.Errorf("%w: signal sink is required", ErrInvalid)
	}
	if cfg.Exec == nil {
		return nil, fmt.Errorf("%w: exec state store is required", ErrInvalid)
	}
	if cfg.Scope == "" {
		return nil, fmt.Errorf("%w: trusted scope is required", ErrInvalid)
	}
	if len(cfg.Roster) != 2 {
		return nil, fmt.Errorf("%w: the stage-3 roster is exactly two workers, got %d", ErrInvalid, len(cfg.Roster))
	}
	if cfg.Comm == nil && cfg.NewWorker == nil {
		return nil, fmt.Errorf("%w: worker factory is required", ErrInvalid)
	}
	if err := validateRosterFiles(cfg.WorkspaceRoot, cfg.Roster); err != nil {
		return nil, err
	}
	if _, err := storeid.ParseUUID(cfg.ProjectID); err != nil {
		return nil, fmt.Errorf("%w: plan project id is not a uuid", ErrInvalid)
	}
	if cfg.OwnerSubjectID == "" {
		return nil, fmt.Errorf("%w: plan owner subject id is required", ErrInvalid)
	}
	timeout := cfg.WorkerTimeout
	if timeout == 0 {
		timeout = defaultWorkerTimeout
	}
	if timeout < 0 {
		return nil, fmt.Errorf("%w: worker timeout must be positive", ErrInvalid)
	}
	cfg.WorkerTimeout = timeout
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Runner{cfg: cfg, now: func() time.Time { return now().UTC() }}, nil
}

// Run executes one group run synchronously: create the plan, dispatch one
// subtask per roster member, collect both outcomes, append one step per outcome
// and aggregate. A worker failure or timeout is reported as
// ErrWorkerFailed/ErrWorkerTimeout with the RunResult still populated and the
// plan already finalized as failed.
func (r *Runner) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	traceID, err := canonicalUUID("trace id", req.TraceID)
	if err != nil {
		return RunResult{}, err
	}
	parentID, err := canonicalUUID("parent signal id", req.ParentSignalID)
	if err != nil {
		return RunResult{}, err
	}
	if err := validateGoal(req.Goal); err != nil {
		return RunResult{}, err
	}
	comm, err := r.commForRun()
	if err != nil {
		return RunResult{}, err
	}
	// Every transport of a run is owned by the run: close it on every return
	// path, including the plan-creation failures below. Closing cancels and
	// joins the workers, so no worker step append can outlive Run.
	defer func() { _ = comm.Close() }()
	result := RunResult{
		TraceID:         traceID,
		RequestSignalID: parentID,
		StepIDs:         make([]string, 0, len(r.cfg.Roster)),
		Outcomes:        make([]Outcome, 0, len(r.cfg.Roster)),
	}
	plan, err := r.cfg.Exec.CreatePlan(ctx, execstore.CreatePlanParams{
		ProjectID:      r.cfg.ProjectID,
		ProjectTaskID:  r.cfg.ProjectTaskID,
		OwnerSubjectID: r.cfg.OwnerSubjectID,
		AssigneeID:     r.cfg.AssigneeID,
		Goal:           req.Goal,
	})
	if err != nil {
		return result, fmt.Errorf("%w: create plan: %v", ErrStore, err)
	}
	result.PlanID = plan.PlanID
	if _, err := r.cfg.Exec.UpdatePlanStatus(ctx, plan.PlanID, execstore.PlanInProgress); err != nil {
		// The plan exists, so it must not be left in draft: make the single
		// terminal write attempt and report both failures.
		updateErr := fmt.Errorf("%w: mark plan in progress: %v", ErrStore, err)
		if finalErr := r.finalizePlan(ctx, plan.PlanID, false); finalErr != nil {
			return result, errors.Join(updateErr, finalErr)
		}
		return result, updateErr
	}
	return r.supervise(ctx, comm, runflow.TraceID(traceID), runflow.SignalID(parentID), req.Goal, result)
}

// commForRun resolves the transport of one run. The runner builds the in-process
// implementation when the host did not inject one; either way the transport is
// closed by Run.
func (r *Runner) commForRun() (CloserComm, error) {
	if r.cfg.Comm != nil {
		return r.cfg.Comm, nil
	}
	return NewMemoryComm(r.cfg.Roster, r.cfg.NewWorker)
}

// validateRosterFiles resolves the host workspace root and proves every roster
// file is a readable regular file inside it, before any run starts.
func validateRosterFiles(rootDir string, roster []Member) error {
	root, err := toolsRoot(rootDir)
	if err != nil {
		return err
	}
	seenFiles := make(map[string]bool, len(roster))
	seenIDs := make(map[string]bool, len(roster))
	for _, member := range roster {
		if member.ID == "" || member.File == "" {
			return fmt.Errorf("%w: every roster member needs an id and a file", ErrInvalid)
		}
		if seenIDs[member.ID] {
			return fmt.Errorf("%w: duplicate roster member %q", ErrInvalid, member.ID)
		}
		seenIDs[member.ID] = true
		if seenFiles[member.File] {
			return fmt.Errorf("%w: roster members must read different files", ErrInvalid)
		}
		seenFiles[member.File] = true
		if err := validateWorkspaceFile(root, member.File); err != nil {
			return err
		}
	}
	return nil
}

// validateGoal bounds the caller-supplied goal.
func validateGoal(goal string) error {
	if strings.TrimSpace(goal) == "" {
		return fmt.Errorf("%w: goal is required", ErrInvalid)
	}
	if len(goal) > MaxGoalBytes {
		return fmt.Errorf("%w: goal exceeds %d bytes", ErrInvalid, MaxGoalBytes)
	}
	return nil
}

// validateWorkspaceFile proves one workspace relative roster file resolves to a
// readable regular file below root. The host config is the only source of this
// path; a request can never widen it.
func validateWorkspaceFile(root, file string) error {
	cleaned := filepath.Clean(filepath.FromSlash(file))
	if filepath.IsAbs(cleaned) || cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return fmt.Errorf("%w: roster file %q must be a path below the group workspace", ErrInvalid, file)
	}
	full := filepath.Join(root, cleaned)
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: roster file %q is not a readable workspace file", ErrInvalid, file)
	}
	return nil
}

// toolsRoot resolves the workspace root through the same compiled-tool root
// validation the workers use, so a runnable configuration is exactly a readable
// workspace.
func toolsRoot(rootDir string) (string, error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", fmt.Errorf("%w: group workspace root is required", ErrInvalid)
	}
	if !filepath.IsAbs(rootDir) {
		return "", fmt.Errorf("%w: group workspace root must be absolute", ErrInvalid)
	}
	resolved, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", fmt.Errorf("%w: group workspace root cannot be resolved", ErrInvalid)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: group workspace root is not a directory", ErrInvalid)
	}
	return filepath.Clean(resolved), nil
}

// classifyWorkerError maps a worker error onto the bounded outcome word.
func classifyWorkerError(err error) string {
	if errors.Is(err, ErrWorkerTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return OutcomeTimedOut
	}
	return OutcomeFailed
}
