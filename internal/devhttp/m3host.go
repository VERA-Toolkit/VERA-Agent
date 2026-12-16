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
// This adapter is host configuration, wire encoding and trusted access handling
// only. The ControlledChange deep module (runtime/controlledchange) owns the
// Task record, gate transitions, append-only evidence records, durable journal
// and human-review binding; the concrete worktree, precheck, verification and
// task-bound runflow service are injected adapters (m3adapter.go). A request can
// never name the target repository, a worktree path, a verification program or
// its cwd/env; it can only carry task_id, baseline_commit, write_set, attempt_id
// and owner. With no JournalPath configured the module uses its process-local
// MemoryStore, so a devhost restart still loses tasks and evidence; a configured
// journal replays only the ControlledChange domain facts (Task/gate/evidence/
// review binding); runflow still uses its in-memory store, so run facts are not
// durable here. ExecutionJournal remains the single final authority per the
// main repository design docs/specs/execution-journal-design.md (D2); live
// worktree/run handles remain process-local and are not rehydrated).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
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
	// Thinking is the trusted host thinking policy of the task-bound runs
	// (model.replied reasoning capture/binding, SL2-a). The zero value is the
	// contract default disabled; an enabled snapshot requires low/high/max.
	Thinking runflow.ThinkingSnapshot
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
	// JournalPath is the optional durable append-only journal of the
	// ControlledChange module. Empty uses the process-local MemoryStore (the
	// previous no-configuration behaviour); a path makes task lifecycle facts,
	// gates, evidence records and review bindings replay across a restart.
	JournalPath string
	// Journal is the ExecutionJournal-backed (PostgreSQL) M3 assembly (EJ-3).
	// When set, the legacy Audit sink, JournalPath file store and MemoryStore are
	// not used: run facts, policy decisions, tier declarations, ControlledChange
	// domain rows and case facts all commit through the journal fence. Nil keeps
	// the legacy non-PG path (SQLite bootstrap and the in-memory/file journal).
	Journal *M3JournalConfig
	// Capability is the read-only capability authority injected by the
	// composition root. When RunModel is configured it is required: every
	// task-bound run authorizes reads, writes and shell through it. A non-nil
	// Capability also marks capability mode, in which the legacy direct-write
	// m3Tool route is disabled by default (it does not pass the runflow
	// permit/policy/tier chain and must not be presented as governed).
	Capability contracts.CapabilityAuthorizer
	// CapabilityCaller is the host-trusted caller identity (Subject/Roles)
	// paired with Capability; the task scope is filled from the task's trusted
	// access scope per run.
	CapabilityCaller contracts.TrustedCaller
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
	if _, err := c.Thinking.Normalized(); err != nil {
		return fmt.Errorf("devhttp: M3 thinking configuration is invalid: %w", err)
	}
	if c.Shell != nil {
		if err := shelltool.ValidateGrant(*c.Shell); err != nil {
			return fmt.Errorf("devhttp: M3 shell grant is invalid: %w", err)
		}
	}
	callerConfigured := c.CapabilityCaller.Subject != "" || len(c.CapabilityCaller.Roles) > 0
	if c.RunModel != nil || c.Capability != nil || callerConfigured {
		if c.RunModel != nil && c.Capability == nil {
			return fmt.Errorf("devhttp: M3 task-bound runs require a capability authorizer: %w", runflow.ErrCapabilityRequired)
		}
		if c.Capability != nil {
			if strings.TrimSpace(c.CapabilityCaller.Subject) == "" || len(c.CapabilityCaller.Roles) == 0 {
				return fmt.Errorf("devhttp: M3 capability mode requires a trusted caller: %w", runflow.ErrCapabilityRequired)
			}
			for _, role := range c.CapabilityCaller.Roles {
				if strings.TrimSpace(role) == "" {
					return fmt.Errorf("devhttp: M3 capability caller contains an empty role: %w", runflow.ErrCapabilityRequired)
				}
			}
		}
	}
	if c.Tiers != nil {
		if err := c.Tiers.ValidateForHost(); err != nil {
			return fmt.Errorf("devhttp: M3 execution tiers are not usable: %w", err)
		}
	}
	if j := c.Journal; j != nil {
		if j.Journal == nil || j.Store == nil || j.RunReader == nil || j.CaseStreams == nil || j.EnsureCaseStream == nil {
			return errors.New("devhttp: M3 journal assembly is incomplete")
		}
		if j.Fence.Scope == "" || j.Fence.Epoch <= 0 ||
			j.HostFence.Scope != policyHostScope || j.HostFence.Epoch <= 0 {
			return errors.New("devhttp: M3 journal fences are not usable")
		}
		if c.Audit != nil {
			return errors.New("devhttp: M3 journal path must not also inject the legacy audit sink")
		}
		if c.JournalPath != "" {
			return errors.New("devhttp: M3 journal path must not also inject a legacy file journal path")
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

// m3TaskState is the per-request view pairing the ControlledChange module's
// Task snapshot with the injected adapter's process-local live handles. The
// module owns the task record, gate, evidence, review binding and durable
// journal; this struct only lets the existing adapter code reach the worktree
// and task-bound run service.
type m3TaskState struct {
	domain controlledchange.Task
	task   *m3workspace.Task
	run    *m3RunHost
	tiers  execpolicy.Tiers
}

// Request body bounds. The M3 wire carries no evidence packet, so the default
// host bound is used for open/precheck/verify; a write-tool body needs headroom
// over the compiled 1 MiB content bound because JSON escaping can expand control
// characters up to six bytes each (create_file 1 MiB, patch_file 2 MiB of text).
const (
	m3MaxToolBodyBytes = 16 << 20
)

// Materialized limit facts now live with the evidence read in the module; the
// devhttp host-wire tests keep pinning the reported literals 4194304 / 1048576
// / 2 against the compiled m3 bounds.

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

// Evidence class statuses (aliases of the ControlledChange vocabulary).
const (
	m3EvidencePresent = controlledchange.EvidenceStatusPresent
	m3EvidenceStale   = controlledchange.EvidenceStatusStale
	m3EvidenceMissing = controlledchange.EvidenceStatusMissing
	m3EvidenceUnknown = controlledchange.EvidenceStatusUnknown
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

// m3TaskState resolves the task named in the path through the ControlledChange
// module and pairs it with the adapter's live worktree/run handles. It writes
// the malformed-id refusal (400), the disabled-surface refusal (503), the
// storage failure (503) or the unknown-task gap (404 itself).
func (h *handler) m3TaskState(w http.ResponseWriter, r *http.Request) (*m3TaskState, bool) {
	if !h.m3Configured(w) {
		return nil, false
	}
	id := r.PathValue("task_id")
	if !m3workspace.ValidTaskID(id) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_task_id")
		return nil, false
	}
	domain, handle, err := h.cc.LiveTask(r.Context(), id)
	if err != nil {
		if errors.Is(err, controlledchange.ErrTaskNotFound) {
			writeM3UnknownTask(w)
		} else {
			h.writeM3StorageUnknown(w, "m3-task")
		}
		return nil, false
	}
	if handle == nil {
		// A task recovered from a durable journal has no process-local worktree
		// handle when the startup recovery pass could not rebuild it. A read
		// never retires the task: report an explicit recovery_unavailable gap
		// with the bounded process-local reason and leave durable facts intact.
		if domain.Recovered {
			reason, ok := h.cc.RecoveryUnavailable(id)
			if !ok || reason == "" {
				reason = "recovery_unavailable"
			}
			writeM3RecoveryUnavailable(w, reason)
			return nil, false
		}
		writeM3UnknownTask(w)
		return nil, false
	}
	live, ok := handle.(*m3LiveHandle)
	if !ok || live == nil || live.taskID != id || live.task == nil {
		h.writeM3StorageUnknown(w, "m3-task")
		return nil, false
	}
	return &m3TaskState{domain: domain, task: live.task, run: live.run, tiers: live.tiers}, true
}

// writeM3UnknownTask writes the closed 404 gap branch: the task is not open or
// has already been closed in this process.
func writeM3UnknownTask(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, m3GapResponse{
		Outcome: "gap",
		Gap:     m3GapJSON{Reason: "unknown_task"},
	})
}

// writeM3RecoveryUnavailable writes the explicit "open but not rebuilt" gap.
// It is distinct from unknown_task: the task is still open in the durable
// journal and its facts were not changed; the bounded detail names the failed
// recovery validation (worktree_missing, worktree_head_changed, ...).
func writeM3RecoveryUnavailable(w http.ResponseWriter, reason string) {
	if reason == "" {
		reason = "recovery_unavailable"
	}
	writeJSON(w, http.StatusServiceUnavailable, m3GapResponse{
		Outcome: "gap",
		Gap:     m3GapJSON{Reason: "recovery_unavailable", Detail: reason},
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

// m3TaskViewOf renders the bounded task view from the module's durable Task
// record. worktree_head is the recorded baseline: M3 never commits inside the
// worktree, so the detached HEAD is the baseline by invariant. repo_ref is the
// target repository basename; the absolute host path never leaves the process.
func m3TaskViewOf(task controlledchange.Task) m3TaskView {
	return m3TaskView{
		TaskID:         task.TaskID,
		BaselineCommit: task.BaselineCommit,
		RepoRef:        task.RepoRef,
		WriteSetDigest: task.WriteSetDigest,
		WorktreeHead:   task.BaselineCommit,
		Tiers:          task.Tiers,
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
// asks the ControlledChange module to journal the task. It creates nothing for
// a duplicate open and keeps no half-open reservation.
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
	traceID := ""
	if h.journalMode() {
		if h.m3TraceSalt == "" {
			h.writeM3StorageUnknown(w, "m3-task")
			return
		}
		traceID = m3TaskTraceID(h.m3TraceSalt, string(h.access(r).GrantedScope), req.TaskID)
	}
	task, err := h.cc.Open(r.Context(), controlledchange.OpenRequest{
		TaskID:         req.TaskID,
		TargetRepo:     h.cfg.M3.TargetRepo,
		BaselineCommit: req.BaselineCommit,
		WriteSet:       req.WriteSet,
		Scope:          h.access(r).GrantedScope,
		Tiers:          h.m3Tiers().String(),
		TraceID:        traceID,
	})
	if err != nil {
		switch {
		case errors.Is(err, controlledchange.ErrConflict):
			writeRefused(w, http.StatusConflict, "conflict", "task_id_exists")
		case errors.Is(err, errM3RunAssembly):
			h.writeM3StorageUnknown(w, "m3-run")
		case errors.Is(err, m3workspace.ErrTaskSpecInvalid), errors.Is(err, m3workspace.ErrWriteSetInvalid),
			errors.Is(err, m3workspace.ErrBaselineInvalid):
			h.writeM3OpenError(w, err)
		default:
			h.writeM3StorageUnknown(w, "m3-task")
		}
		return
	}
	writeJSON(w, http.StatusCreated, m3TaskResponse{Outcome: "opened", Task: m3TaskViewOf(task)})
}

// m3GetTask reads one open task view without touching the worktree.
func (h *handler) m3GetTask(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, m3TaskResponse{Outcome: "found", Task: m3TaskViewOf(state.domain)})
}

// m3CloseTask closes the detached worktree through the module and its injected
// worktree adapter, then journals task.closed. A failed cleanup is a 503
// unknown/storage and the task is kept retryable, exactly as before.
func (h *handler) m3CloseTask(w http.ResponseWriter, r *http.Request) {
	if !h.m3Configured(w) {
		return
	}
	id := r.PathValue("task_id")
	if !m3workspace.ValidTaskID(id) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_task_id")
		return
	}
	if err := h.cc.Close(r.Context(), id); err != nil {
		if errors.Is(err, controlledchange.ErrTaskNotFound) {
			writeM3UnknownTask(w)
		} else {
			h.writeM3StorageUnknown(w, "m3-task")
		}
		return
	}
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
	// Unconditional trusted-scope precheck: the direct write route never relies
	// on a grant alone. A request access basis whose granted scope differs from
	// the task's trusted scope is refused before any body handling or execution,
	// even when a valid grant exists in the authority.
	if h.access(r).GrantedScope != state.domain.Scope {
		writeRefused(w, http.StatusForbidden, "denied", "scope_mismatch")
		return
	}
	// Capability mode: the legacy direct-write route bypasses ToolPermit,
	// ToolPolicy/tier/execpolicy and runflow, so it is disabled by default. It
	// is never downgraded to a read-only or name-checked allow path.
	if h.cfg.M3.Capability != nil {
		writeRefused(w, http.StatusForbidden, "denied", "direct_tool_route_disabled")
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

// m3Precheck asks the ControlledChange module to run the injected same-candidate
// precheck and append the result as evidence. The handler only decodes the
// empty body, checks the reviewer configuration and maps the closed error
// surface onto the wire.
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
	result, err := h.cc.Precheck(r.Context(), state.domain.TaskID)
	if err != nil {
		switch {
		case errors.Is(err, controlledchange.ErrTaskNotFound):
			writeM3UnknownTask(w)
		case errors.Is(err, controlledchange.ErrRequestCancelled):
			h.writeM3Cancelled(w, "m3-precheck")
		case errors.Is(err, controlledchange.ErrNotConfigured):
			writeRefused(w, http.StatusServiceUnavailable, "not_configured", "precheck_reviewer_not_configured")
		case errors.Is(err, controlledchange.ErrCandidateRead):
			h.writeM3StorageUnknown(w, "m3-candidate")
		case errors.Is(err, m3precheck.ErrRequestInvalid):
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_precheck_request")
		default:
			h.writeM3StorageUnknown(w, "m3-precheck")
		}
		return
	}
	writeJSON(w, http.StatusOK, m3PrecheckResponse{Outcome: "checked", Result: result})
}

// m3Verify asks the ControlledChange module to run the injected fixed
// verification against the live candidate and append the result as evidence.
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
	result, err := h.cc.Verify(r.Context(), state.domain.TaskID, req.AttemptID, req.Owner)
	if err != nil {
		switch {
		case errors.Is(err, controlledchange.ErrRequestCancelled):
			log.Printf("devhttp: M3 verify cancellation recorded (attempt_id=%s reason=%s)",
				req.AttemptID, controlledchange.CancelledBeforeCandidateReason)
			h.writeM3Cancelled(w, "m3-verify")
		case errors.Is(err, controlledchange.ErrTaskNotFound):
			writeM3UnknownTask(w)
		case errors.Is(err, controlledchange.ErrCandidateRead):
			h.writeM3StorageUnknown(w, "m3-candidate")
		case errors.Is(err, m3verify.ErrRequestInvalid), errors.Is(err, m3verify.ErrManifestInvalid):
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_verify_request")
		default:
			h.writeM3StorageUnknown(w, "m3-verify")
		}
		return
	}
	writeJSON(w, http.StatusOK, m3VerifyResponse{Outcome: "verified", Result: result})
}

// m3Evidence asks the ControlledChange module for the bounded five-class
// evidence read assembled from the live candidate and the latest append-only
// evidence records. It is a read-only summary: it never re-runs precheck,
// verification or the semantic model.
func (h *handler) m3Evidence(w http.ResponseWriter, r *http.Request) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return
	}
	view, err := h.cc.Evidence(r.Context(), state.domain.TaskID)
	if err != nil {
		if errors.Is(err, controlledchange.ErrTaskNotFound) {
			writeM3UnknownTask(w)
		} else {
			h.writeM3StorageUnknown(w, "m3-candidate")
		}
		return
	}
	writeJSON(w, http.StatusOK, m3EvidenceResponse{
		Outcome:   "evidence",
		TaskID:    view.TaskID,
		Candidate: view.Candidate,
		Classes:   view.Classes,
	})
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
	// Detail is the optional bounded machine-readable recovery failure class.
	Detail string `json:"detail,omitempty"`
}

// m3EvidenceResponse is the bounded five-class evidence read.
type m3EvidenceResponse struct {
	Outcome   string                                    `json:"outcome"`
	TaskID    string                                    `json:"task_id"`
	Candidate m3workspace.CandidateKey                  `json:"candidate"`
	Classes   map[string]controlledchange.EvidenceClass `json:"classes"`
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
