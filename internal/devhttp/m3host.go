// SPDX-License-Identifier: Apache-2.0

package devhttp

// M3 host surface: the additive runtime assembly of the delivered
// internal/m3workspace, internal/m3precheck and internal/m3verify packages into
// the development-only HTTP host. This file owns the /m3 namespace only. It does
// not change those packages' semantics, it does not modify the P00-01 wire
// (/health, /sessions*, /lookup, /runs*, /review-decisions), and it never adds a
// git, shell or network-write tool: the write table stays the compiled
// create_file / patch_file / delete_file triple.
//
// The same /m3 namespace also carries the task-bound run surface (m3run.go) when
// a model seam is configured: each open task owns one runflow service whose tool
// table is the task's 3 read-only tools plus its 3 write tools, and whose run
// routes stay under /m3/tasks/{task_id}/.... The M2 run service, the
// /sessions|/runs routes and the runflow state machine are untouched by it.
//
// Everything here is host configuration plus process-local state. A request can
// never name the target repository, a worktree path, a verification program or
// its cwd/env; it can only carry task_id, baseline_commit, write_set, attempt_id
// and owner. Tasks, their task-bound runs and the last precheck/verification
// results live in memory for the lifetime of this handler: a devhost restart
// loses them, and nothing here pretends otherwise.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// M3HostConfig is the host-only configuration of the /m3 surface. Every value is
// owner-injected startup configuration; none is reachable from a request. The
// deterministic Reviewer exists only so this development host can exercise the
// precheck seam: it is not a production semantic adapter, it never runs candidate
// content and it never calls a provider.
type M3HostConfig struct {
	// Host creates and owns the per-task detached worktree.
	Host *m3workspace.Host
	// TargetRepo is the one target Git work tree root. Request bodies cannot
	// supply or widen it.
	TargetRepo string
	// Verifier runs the task-level fixed verification and owns the in-memory
	// unresolved responsibility registry.
	Verifier *m3verify.Verifier
	// VerifyManifest is the task-level fixed verification configuration.
	VerifyManifest m3verify.Manifest
	// Reviewer is the development-only deterministic semantic seam. nil means
	// reviewer=none: the precheck route answers 503 not_configured while the
	// other /m3 routes stay enabled.
	Reviewer m3precheck.SemanticModel
	// RunModel is the model seam of the task-bound runs. nil leaves the run
	// routes not_configured while the already delivered HTTP write surface stays
	// enabled. The command injects the same process model adapter the M1 service
	// uses; a fail-closed adapter keeps M3 turns fail-closed too.
	RunModel runflow.Model
	// RunCounters exposes the task-bound run model/tool calls through GET
	// /health. They are the same shared counters the M1 service reports.
	RunCounters runflow.Counters
	// Shell is the optional bounded shell-tool grant of the task-bound runs.
	// nil means the shell tool is not exposed at all (the default): the model
	// never sees it and the permit never lists it. A non-nil grant is explicit
	// host authorization for workspace-write plus the sandbox execution; a task
	// whose write domain cannot be resolved fails the open closed. The declared
	// Tiers must also admit an execute effect and the grant write domain must be
	// covered by the task write contract; otherwise every shell call is refused
	// by the execution policy.
	Shell *shelltool.Grant
	// Tiers is the declared execution permission grant of the task-bound runs.
	// nil means the derived default of a task contract: the contract explicitly
	// grants workspace-write with its write domain, network is none and process
	// is shared-host. The generic default without a contract is read-only /
	// none / shared-host. A request or the model can never supply or widen it.
	Tiers *execpolicy.Tiers
	// Audit is the optional durable execution-policy audit sink (deny/suspend/
	// allow decisions and host/task tier declarations). nil falls back to the
	// bounded in-memory sink and the startup declaration says the policy audit
	// is not durable; it is never presented as a signal_log write.
	Audit execpolicy.AuditSink
}

// validate rejects an incomplete M3 configuration. A nil config is the disabled
// (not_configured) surface and is valid; once the surface is enabled its
// mandatory pieces must be present. Reviewer is optional by design.
func (c *M3HostConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.Host == nil {
		return errors.New("devhttp: M3 host is required")
	}
	if strings.TrimSpace(c.TargetRepo) == "" {
		return errors.New("devhttp: M3 target repository is required")
	}
	if !filepath.IsAbs(c.TargetRepo) {
		return errors.New("devhttp: M3 target repository must be an absolute path")
	}
	if c.Verifier == nil {
		return errors.New("devhttp: M3 verifier is required")
	}
	if err := c.VerifyManifest.Validate(); err != nil {
		return fmt.Errorf("devhttp: M3 verification manifest is invalid: %w", err)
	}
	if c.Shell != nil {
		if err := shelltool.ValidateGrant(*c.Shell); err != nil {
			return fmt.Errorf("devhttp: M3 shell grant is invalid: %w", err)
		}
	}
	if c.Tiers != nil {
		if err := c.Tiers.ValidateForHost(); err != nil {
			return fmt.Errorf("devhttp: M3 execution tiers are not usable: %w", err)
		}
	}
	return nil
}

// Fixed reviewer verdicts accepted by NewFixedReviewer. "none" is handled by the
// command as a nil reviewer (precheck disabled), not by this constructor.
const (
	fixedReviewerAccept      = "accept"
	fixedReviewerReject      = "reject"
	fixedReviewerNeedsHuman  = "needs-human"
	fixedReviewerUnavailable = "unavailable"
)

// NewFixedReviewer returns the development/test deterministic semantic seam for
// the M3 precheck. It is explicitly a development-only seam: it returns one
// fixed verdict with the recorded model reference "dev-fixed-<verdict>", never
// reads candidate content and never calls a provider. A production adapter is a
// separate decision and is not implemented here.
//
// The "unavailable" verdict fails the semantic call, so the precheck records the
// semantic half as unknown instead of accepting or rejecting.
func NewFixedReviewer(verdict string) (m3precheck.SemanticModel, error) {
	model := "dev-fixed-" + verdict
	switch verdict {
	case fixedReviewerAccept:
		return fixedReviewer{response: m3precheck.ReviewResponse{Model: model, Verdict: m3precheck.VerdictAccept}}, nil
	case fixedReviewerReject:
		return fixedReviewer{response: m3precheck.ReviewResponse{Model: model, Verdict: m3precheck.VerdictReject}}, nil
	case fixedReviewerNeedsHuman:
		return fixedReviewer{response: m3precheck.ReviewResponse{Model: model, Verdict: m3precheck.VerdictNeedsHuman}}, nil
	case fixedReviewerUnavailable:
		return fixedReviewer{response: m3precheck.ReviewResponse{Model: model}, unavailable: true}, nil
	default:
		return nil, fmt.Errorf("devhttp: unsupported M3 precheck reviewer %q; want accept, reject, needs-human or unavailable", verdict)
	}
}

// fixedReviewer is the deterministic development semantic seam.
type fixedReviewer struct {
	response    m3precheck.ReviewResponse
	unavailable bool
}

// Review implements m3precheck.SemanticModel without reading any candidate
// content or contacting a provider.
func (f fixedReviewer) Review(_ context.Context, _ m3precheck.ReviewRequest) (m3precheck.ReviewResponse, error) {
	if f.unavailable {
		return f.response, errors.New("devhttp: the development fixed reviewer is unavailable")
	}
	return f.response, nil
}

// m3TaskState is the process-local state of one open task: the live workspace
// handle, the host task specification, the optional task-bound run service and
// the most recently recorded precheck and verification results (with their
// capture time). The timestamps are kept for host-side ordering and are
// deliberately not published on the bounded evidence read face.
//
// tiers is the read-only snapshot of the grant in effect when the task opened:
// it is written once at open and never updated by any route. It is an audit
// record of the open-time tiers, not a permanent authorization and not an
// exemption from a later revocation or tightening; this slice has no runtime
// tier-change API and the task table is never persisted.
type m3TaskState struct {
	task           *m3workspace.Task
	spec           m3workspace.TaskSpec
	tiers          execpolicy.Tiers
	run            *m3RunHost
	lastPrecheck   *m3precheck.Result
	lastPrecheckAt time.Time
	lastVerify     *m3verify.Result
	lastVerifyAt   time.Time
}

// m3TaskTable is the in-memory task registry. It is not persisted: a restart
// loses every task and every recorded result.
type m3TaskTable struct {
	mu      sync.Mutex
	tasks   map[string]*m3TaskState
	opening map[string]bool
}

func newM3TaskTable() *m3TaskTable {
	return &m3TaskTable{
		tasks:   make(map[string]*m3TaskState),
		opening: make(map[string]bool),
	}
}

// get returns the open task state for id.
func (t *m3TaskTable) get(id string) (*m3TaskState, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	state, ok := t.tasks[id]
	return state, ok
}

// beginOpen reserves one task id. It reports false when the id is already open
// or currently being opened, which is the 409 conflict case. The reservation is
// released by finishOpen or abortOpen.
func (t *m3TaskTable) beginOpen(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.tasks[id]; exists {
		return false
	}
	if t.opening[id] {
		return false
	}
	t.opening[id] = true
	return true
}

// finishOpen publishes one opened task state.
func (t *m3TaskTable) finishOpen(id string, state *m3TaskState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.opening, id)
	t.tasks[id] = state
}

// abortOpen releases a reservation whose open failed.
func (t *m3TaskTable) abortOpen(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.opening, id)
}

// remove drops one closed task state. It only removes the exact state it is
// given, so a stale close can never drop a newer state with the same id.
func (t *m3TaskTable) remove(id string, state *m3TaskState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tasks[id] == state {
		delete(t.tasks, id)
	}
}

// recordPrecheck stores the most recent precheck result for one task.
func (t *m3TaskTable) recordPrecheck(id string, state *m3TaskState, result *m3precheck.Result, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tasks[id] != state {
		return
	}
	state.lastPrecheck = result
	state.lastPrecheckAt = at
}

// recordVerify stores the most recent verification result for one task.
func (t *m3TaskTable) recordVerify(id string, state *m3TaskState, result *m3verify.Result, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tasks[id] != state {
		return
	}
	state.lastVerify = result
	state.lastVerifyAt = at
}

// results returns the recorded precheck and verification result pointers. The
// results are immutable documents once recorded, so a caller may keep them.
func (t *m3TaskTable) results(id string, state *m3TaskState) (precheck *m3precheck.Result, verify *m3verify.Result) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tasks[id] != state {
		return nil, nil
	}
	return state.lastPrecheck, state.lastVerify
}

// Request body bounds. The M3 wire carries no evidence packet, so the default
// host bound is used for open/precheck/verify; a write-tool body needs headroom
// over the compiled 1 MiB content bound because JSON escaping can expand control
// characters up to six bytes each (create_file 1 MiB, patch_file 2 MiB of text).
const (
	m3MaxToolBodyBytes = 16 << 20
)

// Materialized limit facts reported by the limits_uncovered evidence class. The
// m3 packages keep these bounds compiled and unexported, so this read face
// reports them as literal facts. Shadowing a bound would silently misreport the
// enforced limit, so this mirror must be kept in sync with
// m3workspace.maxCandidateDiffBytes (4 MiB), m3workspace.maxWriteBytes (1 MiB)
// and m3verify.maxEntries (2); the host-wire test pins the reported literals
// 4194304 / 1048576 / 2, and the m3 package tests pin the enforcement side.
const (
	m3CandidateDiffBytesLimit = 4 << 20 // mirrors m3workspace.maxCandidateDiffBytes
	m3WriteContentBytesLimit  = 1 << 20 // mirrors m3workspace.maxWriteBytes
	m3VerifyEntriesLimit      = 2       // mirrors m3verify.maxEntries
)

// Evidence class names. They are the same five-class vocabulary the M3 review
// decision seam uses, re-exported here through that domain package so the two
// M3 surfaces cannot drift apart.
var m3EvidenceClasses = []string{
	string(m3review.EvidenceCandidateBaselineDiff),
	string(m3review.EvidencePrecheck),
	string(m3review.EvidenceVerification),
	string(m3review.EvidenceUnknownCleanupCost),
	string(m3review.EvidenceLimitsUncovered),
}

// Evidence class statuses.
const (
	m3EvidencePresent = "present"
	m3EvidenceStale   = "stale"
	m3EvidenceMissing = "missing"
	m3EvidenceUnknown = "unknown"
)

// registerM3Routes installs the M3 host surface. The canonical paths carry no
// prefix; the same handlers are mirrored under /api, exactly like the review
// decision and turn/run routes. The routes are registered even when the surface
// is disabled, so every /m3 request answers 503 not_configured instead of
// leaking a 404 that could be mistaken for an unknown task. The task-bound run
// routes are installed here as well; they stay inside the same namespace.
func (h *handler) registerM3Routes(mux *http.ServeMux, prefix string) {
	base := prefix + "/m3/tasks"
	mux.HandleFunc("POST "+base, h.m3OpenTask)
	mux.HandleFunc("GET "+base+"/{task_id}", h.m3GetTask)
	mux.HandleFunc("DELETE "+base+"/{task_id}", h.m3CloseTask)
	mux.HandleFunc("POST "+base+"/{task_id}/tools/{tool}", h.m3Tool)
	mux.HandleFunc("GET "+base+"/{task_id}/candidate", h.m3Candidate)
	mux.HandleFunc("POST "+base+"/{task_id}/precheck", h.m3Precheck)
	mux.HandleFunc("POST "+base+"/{task_id}/verify", h.m3Verify)
	mux.HandleFunc("GET "+base+"/{task_id}/evidence", h.m3Evidence)
	h.registerM3RunRoutes(mux, prefix)
}

// m3Configured writes the disabled-surface refusal and reports false when the M3
// host is not configured. Every /m3 handler checks this first.
func (h *handler) m3Configured(w http.ResponseWriter) bool {
	if h.cfg.M3 != nil {
		return true
	}
	writeRefused(w, http.StatusServiceUnavailable, "not_configured", "m3_not_configured")
	return false
}

// m3Tiers is the declared execution grant of the task-bound runs: the host
// configuration when supplied, otherwise the task-contract derived default
// (workspace-write with the task write domain, network none, shared-host). The
// generic no-contract default is read-only / none / shared-host.
func (h *handler) m3Tiers() execpolicy.Tiers {
	if h.cfg.M3 != nil && h.cfg.M3.Tiers != nil {
		return *h.cfg.M3.Tiers
	}
	return execpolicy.TaskContractTiers()
}

// m3TaskState resolves the task named in the path. It writes the malformed-id
// refusal (400), the disabled-surface refusal (503) or the unknown-task gap
// (404 itself).
func (h *handler) m3TaskState(w http.ResponseWriter, r *http.Request) (*m3TaskState, bool) {
	if !h.m3Configured(w) {
		return nil, false
	}
	id := r.PathValue("task_id")
	if !m3workspace.ValidTaskID(id) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_task_id")
		return nil, false
	}
	state, ok := h.m3.get(id)
	if !ok {
		writeM3UnknownTask(w)
		return nil, false
	}
	return state, true
}

// writeM3UnknownTask writes the closed 404 gap branch: the task is not open or
// has already been closed in this process.
func writeM3UnknownTask(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, m3GapResponse{
		Outcome: "gap",
		Gap:     m3GapJSON{Reason: "unknown_task"},
	})
}

// writeM3StorageUnknown writes the 503 unknown/storage branch. It logs only the
// failure class, never the underlying error text.
func (h *handler) writeM3StorageUnknown(w http.ResponseWriter, kind string) {
	log.Print("devhttp: M3 technical failure (class=storage)")
	writeUnknown(w, http.StatusServiceUnavailable, "storage", kind, formatTime(h.now()), nil)
}

// writeM3OpenError maps an Open failure onto the closed error surface. Only the
// request-supplied fields (task id, write set, baseline commit) can make an Open
// fail as a request error; the target repository is host configuration, so an
// unusable target repo past startup is host infrastructure (503
// unknown/storage), never "the client's fault".
func (h *handler) writeM3OpenError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, m3workspace.ErrTaskSpecInvalid):
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_task")
	case errors.Is(err, m3workspace.ErrWriteSetInvalid):
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_write_set")
	case errors.Is(err, m3workspace.ErrBaselineInvalid):
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_baseline")
	default:
		h.writeM3StorageUnknown(w, "m3-task")
	}
}

// m3CandidateFailure classifies a failed live candidate read. The Git commands
// run under the request context, so a client that disconnects mid-read cancels
// them; a request cancellation and a host storage failure must not share an
// error surface (#418). The candidate read wraps its cause into
// m3workspace.ErrCandidateInvalid, so the cancellation is observed through the
// request context instead of errors.Is; when a real storage failure races a
// disconnect the cancellation classification wins, which is acceptable because
// the client is gone and no storage answer could be delivered.
type m3CandidateFailure int

const (
	// m3CandidateReadOK means the read produced a candidate.
	m3CandidateReadOK m3CandidateFailure = iota
	// m3CandidateTaskClosed means the task closed concurrently.
	m3CandidateTaskClosed
	// m3CandidateRequestCancelled means the client cancelled the request while the
	// candidate was being read.
	m3CandidateRequestCancelled
	// m3CandidateStorage means the read failed for a host infrastructure reason.
	m3CandidateStorage
)

// m3LiveCandidate recomputes the live candidate of one task and classifies a
// failed read without writing the response, because the verify route records the
// cancelled attempt before it answers. A task that closed concurrently reads as
// an unknown task; a request the client cancelled reads as itself; every other
// failure is host infrastructure.
func m3LiveCandidate(state *m3TaskState, r *http.Request) (*m3workspace.Candidate, m3CandidateFailure) {
	candidate, err := state.task.Candidate(r.Context())
	if err == nil {
		return candidate, m3CandidateReadOK
	}
	switch {
	case errors.Is(err, m3workspace.ErrTaskClosed):
		return nil, m3CandidateTaskClosed
	case r.Context().Err() != nil:
		return nil, m3CandidateRequestCancelled
	default:
		return nil, m3CandidateStorage
	}
}

// m3StatusClientClosed is the status of a request the client cancelled before the
// host could answer. 499 "Client Closed Request" is the nginx convention and has
// no net/http constant; the /m3 wire is a local development host wire, not a
// frozen public contract, so the host defines it here.
const m3StatusClientClosed = 499

// writeM3Cancelled writes the explicit cancellation branch. It never reports the
// storage failure class: a disconnect is not a storage fault. The route is part
// of the log so a verify cancellation stays distinguishable from a read-only
// route cancellation; the client itself is already gone.
func (h *handler) writeM3Cancelled(w http.ResponseWriter, route string) {
	log.Printf("devhttp: M3 request cancelled during the candidate read (kind=%s)", route)
	writeRefused(w, m3StatusClientClosed, "cancelled", "request_cancelled")
}

// writeM3CandidateFailure writes the branch of a failed candidate read. route
// names the handler for the cancellation log; the wire stage stays
// "m3-candidate", which is the candidate-read stage of every route.
func (h *handler) writeM3CandidateFailure(w http.ResponseWriter, failure m3CandidateFailure, route string) {
	switch failure {
	case m3CandidateTaskClosed:
		writeM3UnknownTask(w)
	case m3CandidateRequestCancelled:
		h.writeM3Cancelled(w, route)
	default:
		h.writeM3StorageUnknown(w, "m3-candidate")
	}
}

// m3TaskViewOf renders the bounded task view. worktree_head is the recorded
// baseline: M3 never commits inside the worktree, so the detached HEAD is the
// baseline by invariant, and any deviation is a host-detected violation surfaced
// by the candidate or close paths rather than a second fact here. repo_ref is the
// target repository basename; the absolute host path never leaves the process.
func m3TaskViewOf(state *m3TaskState) m3TaskView {
	return m3TaskView{
		TaskID:         state.task.ID(),
		BaselineCommit: state.task.BaselineCommit(),
		RepoRef:        filepath.Base(state.task.TargetRepo()),
		WriteSetDigest: state.task.WriteSetDigest(),
		WorktreeHead:   state.task.BaselineCommit(),
		Tiers:          state.tiers.String(),
	}
}

// m3OpenCleanupTimeout bounds the worktree cleanup of an open that failed after
// the worktree was created. It is a local development-host bound, not a wire
// value.
const m3OpenCleanupTimeout = 15 * time.Second

// m3CleanupUnboundTask removes the worktree of a task whose task-bound run seam
// could not be assembled. It never reuses the request context: the client may
// already be gone, and the cleanup must still run. The cleanup runs on a
// detached context with a bounded timeout, so a stuck Git child cannot hold the
// handler open forever either (#354).
func m3CleanupUnboundTask(task *m3workspace.Task, requestCtx context.Context) error {
	if task == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(requestCtx), m3OpenCleanupTimeout)
	defer cancel()
	return task.Close(ctx)
}

// m3OpenTask opens one detached worktree at the requested baseline commit and
// records it under its task id. It creates nothing for a duplicate open and
// keeps no half-open reservation.
func (h *handler) m3OpenTask(w http.ResponseWriter, r *http.Request) {
	if !h.m3Configured(w) {
		return
	}
	var req m3OpenTaskRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	if !m3workspace.ValidTaskID(req.TaskID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_task_id")
		return
	}
	if strings.TrimSpace(req.BaselineCommit) == "" || len(req.BaselineCommit) > 256 {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_baseline")
		return
	}
	if err := req.WriteSet.Validate(); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_write_set")
		return
	}
	if !h.m3.beginOpen(req.TaskID) {
		writeRefused(w, http.StatusConflict, "conflict", "task_id_exists")
		return
	}
	spec := m3workspace.TaskSpec{
		TaskID:         req.TaskID,
		TargetRepo:     h.cfg.M3.TargetRepo,
		BaselineCommit: req.BaselineCommit,
		WriteSet:       req.WriteSet,
	}
	task, err := h.cfg.M3.Host.Open(r.Context(), spec)
	if err != nil {
		h.m3.abortOpen(req.TaskID)
		h.writeM3OpenError(w, err)
		return
	}
	state := &m3TaskState{task: task, spec: spec, tiers: h.m3Tiers()}
	// The task-bound run service is created together with the task: its read
	// root is this task's worktree and its permit is the task-level permission
	// surface. A seam that cannot be assembled fails the open closed instead of
	// leaving a half-bound task behind. It is assembled before any declaration
	// row is appended, so a failed assembly leaves no durable declaration for a
	// task that was never opened.
	if h.cfg.M3.RunModel != nil {
		runHost, runErr := buildM3RunHost(task, h.access(r).GrantedScope, h.cfg.M3.RunModel, h.cfg.M3.RunCounters,
			state.tiers, h.m3Audit, h.cfg.M3.Shell)
		if runErr != nil {
			_ = m3CleanupUnboundTask(task, r.Context())
			h.m3.abortOpen(req.TaskID)
			h.writeM3StorageUnknown(w, "m3-run")
			return
		}
		state.run = runHost
	}
	// The task-bound tier declaration is a durable requirement of the open: it
	// names the same m3-task/<taskID> scope the decisions use, so it lands on the
	// task trace before the first decision. A configured sink that refuses it
	// fails the open closed: the assembled run service is closed, the worktree
	// is cleaned up, no task is published and the id reservation is released.
	// Without PostgreSQL the declaration goes to the declared bounded in-memory
	// sink, which is NOT durable.
	if err := h.recordTaskTierDeclaration(r.Context(), state); err != nil {
		state.run.close()
		_ = m3CleanupUnboundTask(task, r.Context())
		h.m3.abortOpen(req.TaskID)
		h.writeM3StorageUnknown(w, "m3-task")
		return
	}
	h.m3.finishOpen(req.TaskID, state)
	writeJSON(w, http.StatusCreated, m3TaskResponse{Outcome: "opened", Task: m3TaskViewOf(state)})
}

// m3GetTask reads one open task view without touching the worktree.
func (h *handler) m3GetTask(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, m3TaskResponse{Outcome: "found", Task: m3TaskViewOf(state)})
}

// m3CloseTask removes the detached worktree and drops the in-memory task. The
// task-bound run service is stopped first so no in-flight run keeps writing
// while the worktree disappears; a failed cleanup is a 503 unknown/storage and
// the task is kept, so close can be retried instead of silently reported as
// done (the run seam of a task kept that way is already closed and fails
// closed).
func (h *handler) m3CloseTask(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	state.run.close()
	if err := state.task.Close(r.Context()); err != nil {
		h.writeM3StorageUnknown(w, "m3-task")
		return
	}
	h.m3.remove(state.task.ID(), state)
	// When the policy audit is the bounded in-memory fallback, publish its
	// summary at task close: the retention has a real consumer and a dropped
	// event is visible instead of silent. The durable signal_log sink reports
	// through the audit chain instead.
	if memory, ok := h.m3Audit.(*execpolicy.MemoryAudit); ok {
		retained, dropped := memory.Stats()
		log.Printf("devhttp: M3 execution-policy audit (in-memory, NOT durable; process-wide): retained=%d dropped=%d", retained, dropped)
	}
	writeJSON(w, http.StatusOK, m3CloseResponse{Outcome: "closed"})
}

// m3Tool executes exactly one call of the compiled M3 write table. The compiled
// table owns the narrow parameter schema (including unknown-field refusal) and
// the product deny; this handler only bounds and forwards the raw parameters, so
// the three-tool table stays the single source of truth. The transport bound is
// distinct from the domain result: an over-bound body is a 400 refused/invalid
// body_too_large (no write happens), while a within-bound call that violates the
// compiled schema or policy is HTTP 200 with a structured m3workspace.Result.
func (h *handler) m3Tool(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	tool := r.PathValue("tool")
	body, err := readM3Body(w, r, m3MaxToolBodyBytes)
	if err != nil {
		var maxBytes *http.MaxBytesError
		if errors.As(err, &maxBytes) {
			writeRefused(w, http.StatusBadRequest, "invalid", "body_too_large")
			return
		}
		// A body that cannot be read at all is a malformed request, not a domain
		// refusal: nothing was handed to the write table.
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_json")
		return
	}
	writeJSON(w, http.StatusOK, state.task.Tools().Execute(tool, body))
}

// m3Candidate publishes the live candidate view. The diff and its digest come
// from m3workspace's own bounds; an oversized candidate is refused by that
// package, never truncated here.
func (h *handler) m3Candidate(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	candidate, failure := m3LiveCandidate(state, r)
	if failure != m3CandidateReadOK {
		h.writeM3CandidateFailure(w, failure, "m3-candidate")
		return
	}
	manifest, err := candidate.Manifest()
	if err != nil {
		h.writeM3StorageUnknown(w, "m3-candidate")
		return
	}
	writeJSON(w, http.StatusOK, m3CandidateResponse{Outcome: "found", Candidate: m3CandidateViewOf(candidate, manifest)})
}

// m3Precheck runs the same-candidate front check once and records the result as
// the task's latest precheck evidence. The semantic half is the injected
// development-only seam; with reviewer=none the route is not configured.
func (h *handler) m3Precheck(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	var req struct{}
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	reviewer := h.cfg.M3.Reviewer
	if reviewer == nil {
		writeRefused(w, http.StatusServiceUnavailable, "not_configured", "precheck_reviewer_not_configured")
		return
	}
	candidate, failure := m3LiveCandidate(state, r)
	if failure != m3CandidateReadOK {
		h.writeM3CandidateFailure(w, failure, "m3-precheck")
		return
	}
	result, err := m3precheck.Run(r.Context(), m3precheck.Request{
		Task:      state.task,
		Candidate: candidate,
		Reviewer:  reviewer,
		Now:       h.now,
	})
	if err != nil {
		if errors.Is(err, m3precheck.ErrRequestInvalid) {
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_precheck_request")
			return
		}
		h.writeM3StorageUnknown(w, "m3-precheck")
		return
	}
	h.m3.recordPrecheck(state.task.ID(), state, result, h.now())
	writeJSON(w, http.StatusOK, m3PrecheckResponse{Outcome: "checked", Result: result})
}

// m3Verify runs the host-configured fixed verification once against the live
// candidate and records the result as the task's latest verification evidence.
// The request carries only attempt_id and owner; program, cwd, args, env and
// timeout are host configuration.
func (h *handler) m3Verify(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	var req m3VerifyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	if !m3ValidAttemptID(req.AttemptID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_attempt_id")
		return
	}
	if strings.TrimSpace(req.Owner) == "" || len(req.Owner) > 200 {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_owner")
		return
	}
	candidate, failure := m3LiveCandidate(state, r)
	if failure != m3CandidateReadOK {
		if failure == m3CandidateRequestCancelled {
			h.m3RecordCancelledVerify(state, req.AttemptID)
		}
		h.writeM3CandidateFailure(w, failure, "m3-verify")
		return
	}
	result, err := h.cfg.M3.Verifier.Verify(r.Context(), m3verify.Request{
		Task:      state.task,
		Candidate: candidate,
		Manifest:  h.cfg.M3.VerifyManifest,
		AttemptID: req.AttemptID,
		Owner:     req.Owner,
	})
	if err != nil {
		if errors.Is(err, m3verify.ErrRequestInvalid) || errors.Is(err, m3verify.ErrManifestInvalid) {
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_verify_request")
			return
		}
		h.writeM3StorageUnknown(w, "m3-verify")
		return
	}
	h.m3.recordVerify(state.task.ID(), state, result, h.now())
	writeJSON(w, http.StatusOK, m3VerifyResponse{Outcome: "verified", Result: result})
}

// m3CancelledVerifyReason is the verification reason of an attempt the host
// cancelled before it could read a candidate. No entry ran and no candidate
// binding exists; the recorded document is the not_run attempt fact (#418).
const m3CancelledVerifyReason = "cancelled_before_candidate"

// m3RecordCancelledVerify records the cancelled attempt before the response, so
// the attempt is readable through /evidence even though the client is gone. The
// task keeps one latest-verification slot (last-writer-wins), so this not_run
// attempt replaces the previous attempt as the latest fact: the old result's
// termination evidence stops being reported by the evidence read, exactly like
// any later attempt replacing an earlier one.
func (h *handler) m3RecordCancelledVerify(state *m3TaskState, attemptID string) {
	observedAt := h.now()
	log.Printf("devhttp: M3 verify cancellation recorded (attempt_id=%s reason=%s)", attemptID, m3CancelledVerifyReason)
	h.m3.recordVerify(state.task.ID(), state,
		m3verify.NewNotRunResult(state.task.ID(), attemptID, m3CancelledVerifyReason, observedAt), observedAt)
}

// m3Evidence assembles the five evidence classes from the live candidate and the
// recorded results. It is a read-only summary: it never re-runs the precheck,
// re-runs verification or calls the semantic model. The per-class builders below
// share one read view and only touch the values they report.
func (h *handler) m3Evidence(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	input, ok := h.m3EvidenceInput(w, r, state)
	if !ok {
		return
	}
	classes := map[string]m3EvidenceClass{
		string(m3review.EvidenceCandidateBaselineDiff): m3CandidateEvidenceClass(input),
		string(m3review.EvidencePrecheck): m3BoundResultClass(
			input.precheck,
			func(result *m3precheck.Result) string { return result.ResultSHA256 },
			func(result *m3precheck.Result) bool { return result.Binds(input.liveKey) },
			input.liveOK,
		),
		string(m3review.EvidenceVerification):       m3VerificationEvidenceClass(input),
		string(m3review.EvidenceUnknownCleanupCost): h.m3UnknownCleanupEvidenceClass(input),
		string(m3review.EvidenceLimitsUncovered):    h.m3LimitsEvidenceClass(state, input),
	}
	writeJSON(w, http.StatusOK, m3EvidenceResponse{
		Outcome:   "evidence",
		TaskID:    input.taskID,
		Candidate: input.liveKey,
		Classes:   classes,
	})
}

// m3EvidenceInput is the one read view the five evidence class builders share:
// the live candidate facts and the two recorded result documents. It is computed
// exactly once per /evidence read.
type m3EvidenceInput struct {
	taskID       string
	live         *m3workspace.Candidate
	liveOK       bool
	liveKey      m3workspace.CandidateKey
	precheck     *m3precheck.Result
	verification *m3verify.Result
}

// m3EvidenceInput computes the live candidate and the recorded results. A task
// that closed concurrently is the unknown-task gap; any other live-candidate
// failure is carried as liveOK=false so the classes report unknown instead of
// claiming an older candidate is current.
func (h *handler) m3EvidenceInput(w http.ResponseWriter, r *http.Request, state *m3TaskState) (m3EvidenceInput, bool) {
	taskID := state.task.ID()
	live, liveErr := state.task.Candidate(r.Context())
	if liveErr != nil && errors.Is(liveErr, m3workspace.ErrTaskClosed) {
		writeM3UnknownTask(w)
		return m3EvidenceInput{}, false
	}
	input := m3EvidenceInput{taskID: taskID, live: live, liveOK: liveErr == nil}
	if input.liveOK {
		input.liveKey = live.Key()
	}
	input.precheck, input.verification = h.m3.results(taskID, state)
	return input, true
}

// m3CandidateEvidenceClass builds the candidate_baseline_diff class: the live
// candidate is the binding fact, and a failed recompute is unknown — never a
// claim that an older candidate is current.
func m3CandidateEvidenceClass(input m3EvidenceInput) m3EvidenceClass {
	if !input.liveOK {
		return m3EvidenceClass{Status: m3EvidenceUnknown}
	}
	manifest, err := input.live.Manifest()
	if err != nil {
		return m3EvidenceClass{Status: m3EvidenceUnknown}
	}
	return m3EvidenceClass{
		Status: m3EvidencePresent,
		Digest: "sha256:" + input.liveKey.ManifestSHA256,
		Content: m3CandidateEvidence{
			Candidate:  input.liveKey,
			Manifest:   manifest,
			DiffSHA256: input.live.DiffSHA256,
			DiffBytes:  len(input.live.Diff),
			Files:      input.live.Files,
		},
	}
}

// m3BoundResultClass renders one candidate-bound result class (precheck or
// verification). A nil result is missing; when the live candidate cannot be
// recomputed the class is unknown; a result that binds the live key is present
// and any other key is stale.
func m3BoundResultClass[T any](result *T, digestOf func(*T) string, binds func(*T) bool, liveOK bool) m3EvidenceClass {
	class := m3EvidenceClass{Status: m3EvidenceMissing}
	if result == nil {
		return class
	}
	class = m3EvidenceClass{Status: m3EvidenceStale, Digest: digestOf(result), Content: result}
	switch {
	case !liveOK:
		class.Status = m3EvidenceUnknown
	case binds(result):
		class.Status = m3EvidencePresent
	}
	return class
}

// m3VerificationEvidenceClass renders the verification class. A recorded attempt
// that never bound a candidate — the host cancelled the request before the
// candidate could be read — is unknown rather than stale: the attempt is
// readable, but it cannot be compared with the live candidate and must not be
// shown as an older result for a newer candidate (#418).
func m3VerificationEvidenceClass(input m3EvidenceInput) m3EvidenceClass {
	if result := input.verification; result != nil && result.Candidate.Zero() {
		return m3EvidenceClass{Status: m3EvidenceUnknown, Digest: result.ResultSHA256, Content: result}
	}
	return m3BoundResultClass(input.verification,
		func(result *m3verify.Result) string { return result.ResultSHA256 },
		func(result *m3verify.Result) bool { return result.Binds(input.liveKey) },
		input.liveOK,
	)
}

// m3UnknownCleanupEvidenceClass builds the unknown_cleanup_cost class: this
// task's unresolved responsibility objects plus the termination evidence of the
// most recent verification. It is missing only when the task produced neither.
func (h *handler) m3UnknownCleanupEvidenceClass(input m3EvidenceInput) m3EvidenceClass {
	objects := h.cfg.M3.Verifier.Registry().List(m3verify.Filter{TaskID: input.taskID})
	terminations := make([]m3VerificationTermination, 0, m3VerifyEntriesLimit)
	if input.verification != nil {
		for _, entry := range input.verification.Entries {
			if entry.Termination != nil {
				terminations = append(terminations, m3VerificationTermination{
					Entry:       entry.Name,
					Status:      entry.Status,
					Termination: *entry.Termination,
				})
			}
		}
	}
	if len(objects) == 0 && len(terminations) == 0 {
		return m3EvidenceClass{Status: m3EvidenceMissing}
	}
	return m3EvidenceClass{
		Status:  m3EvidencePresent,
		Content: m3UnknownCleanupEvidence{Unresolved: objects, Termination: terminations},
	}
}

// m3LimitsEvidenceClass builds the limits_uncovered class from the configured
// limits and the facts the recorded results leave uncovered. It is present only
// when every input binds the live candidate and nothing is left uncovered;
// stale, missing and unknown keep the class from claiming full coverage. A
// missing input wins over a failed live recompute: a class cannot be unknown
// about results the task never recorded.
func (h *handler) m3LimitsEvidenceClass(state *m3TaskState, input m3EvidenceInput) m3EvidenceClass {
	uncovered := m3UncoveredFacts(input.precheck, input.verification)
	status := m3EvidencePresent
	switch {
	case input.precheck == nil || input.verification == nil:
		status = m3EvidenceMissing
	case !input.liveOK:
		status = m3EvidenceUnknown
	case input.verification.Candidate.Zero():
		// An attempt that never bound a candidate keeps the limits coverage
		// unknown: the recorded attempt is readable but cannot be compared.
		status = m3EvidenceUnknown
	case !input.precheck.Binds(input.liveKey) || !input.verification.Binds(input.liveKey):
		status = m3EvidenceStale
	case len(uncovered) > 0:
		status = m3EvidenceUnknown
	}
	writeSet := state.task.WriteSet()
	return m3EvidenceClass{
		Status: status,
		Content: m3LimitsUncoveredContent{
			Limits: m3LimitsFacts{
				CandidateDiffBytesMax: m3CandidateDiffBytesLimit,
				WriteContentBytesMax:  m3WriteContentBytesLimit,
				VerifyEntriesMax:      m3VerifyEntriesLimit,
				WriteSetDigest:        state.task.WriteSetDigest(),
				WriteSetAllowCount:    len(writeSet.Allow),
				WriteSetExcludeCount:  len(writeSet.Exclude),
				VerifyManifestSHA256:  h.cfg.M3.VerifyManifest.Digest(),
				VerifyEntryCount:      len(h.cfg.M3.VerifyManifest.Entries),
			},
			Uncovered: uncovered,
		},
	}
}

// m3UncoveredFacts derives the uncovered facts from the recorded results. It
// reports exactly the three sources the spec names: failed precheck items, a
// semantic needs_human/unknown half, and verification not_run reasons.
func m3UncoveredFacts(precheck *m3precheck.Result, verification *m3verify.Result) []string {
	uncovered := make([]string, 0, 4)
	if precheck != nil {
		if precheck.Outcome != m3precheck.OutcomePassed {
			for _, reason := range precheck.Reasons {
				if reason != "" {
					uncovered = append(uncovered, "precheck:"+reason)
				}
			}
		}
		if precheck.Semantic.Status == m3precheck.SemanticUnknown {
			uncovered = append(uncovered, "semantic:unknown")
		}
		if precheck.Semantic.Status == m3precheck.SemanticReviewed && precheck.Semantic.Verdict == m3precheck.VerdictNeedsHuman {
			uncovered = append(uncovered, "semantic:needs_human")
		}
	}
	if verification != nil {
		for _, entry := range verification.Entries {
			if entry.Status == m3verify.EntryNotRun {
				reason := entry.Reason
				if reason == "" {
					reason = "not_run"
				}
				uncovered = append(uncovered, "verify:"+entry.Name+":"+reason)
			}
		}
		if verification.Outcome == m3verify.OutcomeNotRun && len(verification.Entries) == 0 {
			for _, reason := range verification.Reasons {
				if reason != "" {
					uncovered = append(uncovered, "verify:"+reason)
				}
			}
		}
	}
	return m3Dedupe(uncovered)
}

// m3Dedupe keeps the first occurrence of every value.
func m3Dedupe(values []string) []string {
	if len(values) < 2 {
		return values
	}
	seen := make(map[string]bool, len(values))
	deduped := make([]string, 0, len(values))
	for _, value := range values {
		if seen[value] {
			continue
		}
		seen[value] = true
		deduped = append(deduped, value)
	}
	return deduped
}

// readM3Body reads one bounded raw request body.
func readM3Body(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return io.ReadAll(r.Body)
}

// m3ValidAttemptID mirrors the compiled m3verify attempt-id token rule so a
// malformed id is a 400 request error instead of reaching the verifier.
func m3ValidAttemptID(value string) bool {
	if value == "" || value == "." || value == ".." || len(value) > 64 {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= '0' && character <= '9':
		case character == '.', character == '_', character == '-':
		default:
			return false
		}
	}
	return true
}

// Wire shapes below are local to this development host and are not a frozen
// public wire.
type m3OpenTaskRequest struct {
	TaskID         string               `json:"task_id"`
	BaselineCommit string               `json:"baseline_commit"`
	WriteSet       m3workspace.WriteSet `json:"write_set"`
}

type m3VerifyRequest struct {
	AttemptID string `json:"attempt_id"`
	Owner     string `json:"owner"`
}

type m3TaskResponse struct {
	Outcome string     `json:"outcome"`
	Task    m3TaskView `json:"task"`
}

type m3TaskView struct {
	TaskID         string `json:"task_id"`
	BaselineCommit string `json:"baseline_commit"`
	RepoRef        string `json:"repo_ref"`
	WriteSetDigest string `json:"write_set_digest"`
	WorktreeHead   string `json:"worktree_head"`
	// Tiers is the canonical token of the read-only open-time snapshot. A
	// request can never supply or change it.
	Tiers string `json:"tiers"`
}

type m3CandidateResponse struct {
	Outcome   string          `json:"outcome"`
	Candidate m3CandidateView `json:"candidate"`
}

// m3CandidateView is the POST-independent /candidate wire shape (§10.2): the
// live candidate with its full diff text. It is deliberately a different struct
// from m3CandidateEvidence below: the evidence class is a bounded self-contained
// document (CandidateKey + manifest + diff digest/bytes + files) that must not
// embed the up-to-4 MiB diff, while this view is the one route that does return
// the diff. The two JSON field sets therefore differ ("key" vs "candidate", and
// diff present only here); merging them would force one of the two wires to
// change.
type m3CandidateView struct {
	Key        m3workspace.CandidateKey      `json:"key"`
	Manifest   m3workspace.CandidateManifest `json:"manifest"`
	Diff       string                        `json:"diff"`
	DiffSHA256 string                        `json:"diff_sha256"`
	DiffBytes  int                           `json:"diff_bytes"`
	Files      []m3workspace.CandidateFile   `json:"files"`
}

type m3PrecheckResponse struct {
	Outcome string             `json:"outcome"`
	Result  *m3precheck.Result `json:"result"`
}

type m3VerifyResponse struct {
	Outcome string           `json:"outcome"`
	Result  *m3verify.Result `json:"result"`
}

type m3CloseResponse struct {
	Outcome string `json:"outcome"`
}

type m3GapResponse struct {
	Outcome string    `json:"outcome"`
	Gap     m3GapJSON `json:"gap"`
}

type m3GapJSON struct {
	Reason string `json:"reason"`
}

// m3EvidenceResponse is the bounded five-class evidence read.
type m3EvidenceResponse struct {
	Outcome   string                     `json:"outcome"`
	TaskID    string                     `json:"task_id"`
	Candidate m3workspace.CandidateKey   `json:"candidate"`
	Classes   map[string]m3EvidenceClass `json:"classes"`
}

type m3EvidenceClass struct {
	Status string `json:"status"`
	// Digest is the recorded document digest for a persisted M3 document. The
	// derived classes carry no canonical document digest.
	Digest  string `json:"digest,omitempty"`
	Content any    `json:"content,omitempty"`
}

// m3CandidateEvidence is the candidate_baseline_diff evidence content (§10.4). It
// intentionally does not reuse m3CandidateView: an evidence class must stay a
// bounded document and must not carry the full diff text, and its key field is
// named "candidate" rather than the /candidate route's "key". See the comment on
// m3CandidateView for the two-wire split.
type m3CandidateEvidence struct {
	Candidate  m3workspace.CandidateKey      `json:"candidate"`
	Manifest   m3workspace.CandidateManifest `json:"manifest"`
	DiffSHA256 string                        `json:"diff_sha256"`
	DiffBytes  int                           `json:"diff_bytes"`
	Files      []m3workspace.CandidateFile   `json:"files"`
}

type m3VerificationTermination struct {
	Entry       string               `json:"entry"`
	Status      m3verify.EntryStatus `json:"status"`
	Termination m3verify.Termination `json:"termination"`
}

type m3UnknownCleanupEvidence struct {
	Unresolved  []m3verify.Unresolved       `json:"unresolved"`
	Termination []m3VerificationTermination `json:"termination"`
}

type m3LimitsFacts struct {
	CandidateDiffBytesMax int    `json:"candidate_diff_bytes_max"`
	WriteContentBytesMax  int    `json:"write_content_bytes_max"`
	VerifyEntriesMax      int    `json:"verify_entries_max"`
	WriteSetDigest        string `json:"write_set_digest"`
	WriteSetAllowCount    int    `json:"write_set_allow_count"`
	WriteSetExcludeCount  int    `json:"write_set_exclude_count"`
	VerifyManifestSHA256  string `json:"verify_manifest_sha256"`
	VerifyEntryCount      int    `json:"verify_entry_count"`
}

type m3LimitsUncoveredContent struct {
	Limits    m3LimitsFacts `json:"limits"`
	Uncovered []string      `json:"uncovered"`
}

// m3CandidateViewOf renders the candidate view without changing the package's
// bounds or synthesizing facts.
func m3CandidateViewOf(candidate *m3workspace.Candidate, manifest m3workspace.CandidateManifest) m3CandidateView {
	return m3CandidateView{
		Key:        candidate.Key(),
		Manifest:   manifest,
		Diff:       candidate.Diff,
		DiffSHA256: candidate.DiffSHA256,
		DiffBytes:  len(candidate.Diff),
		Files:      candidate.Files,
	}
}
