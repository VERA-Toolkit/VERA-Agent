// SPDX-License-Identifier: Apache-2.0

package devhttp

// M3 task-bound run surface. When the /m3 host is configured with a model seam,
// every open task owns one runflow service instance whose tool table is the
// task's three read-only tools rooted at the detached worktree plus the compiled
// three write tools bound to that task (3 reads + 3 writes), plus the bounded
// shell tool when the host granted it (M3HostConfig.Shell). Its run routes live
// only under /m3/tasks/{task_id}/...; the M2 run service and the /sessions|/runs
// routes are untouched, and the runflow state machine is reused, not modified.
//
// Model write proposals reuse the existing runflow lifecycle: every proposal is
// prechecked against the task-level permit and the validate-only executor before
// its action admission point, then closed by exactly one durable disposition
// record and one paired synthetic result. When the model ends its editing run the
// host automatically runs the same-candidate precheck; a passed candidate moves
// to the host-configured fixed verification and keeps its evidence for the human
// review_decision, a failed one marks the run gate precheck_failed with one of
// the bounded reasons precheck_failed / precheck_needs_human / precheck_unknown.
// The model has no precheck or verification tool, so it cannot skip either step.
//
// The task-bound run facts live in the task service's in-memory store, exactly
// like the tasks themselves: closing the task closes the service, and a restart
// loses both. Nothing here commits, pushes or deploys.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/capabilitybuiltin"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Bounds and fixed values of the task-bound run wire. They are local development
// host values, not frozen contract values.
const (
	// m3RunPermitVersion is the task-level permit version. A task worktree is
	// created at open with an immutable write set and is torn down at close, so
	// one version covers the whole task lifetime.
	m3RunPermitVersion = 1
	// m3MaxTurnInstructionBytes bounds one turn instruction. The instruction is
	// carried verbatim as the admitted input text of the run.
	m3MaxTurnInstructionBytes = 16 << 10
	// m3MaxRunOperationIDBytes bounds one idempotent turn/stop operation id.
	m3MaxRunOperationIDBytes = 200
	// m3AutoVerifyOwner is the owner recorded on the automatic fixed
	// verification attempt. It is host configuration, never model input.
	m3AutoVerifyOwner = controlledchange.AutoVerifyOwner
)

// m3RunGate status vocabulary. The gate is the host-side outcome of the
// automatic precheck -> verification step of the latest task-bound run; it is a
// read-only fact, never a model tool.
const (
	// m3GateRunning means the latest run is still executing or its automatic
	// precheck/verification step is still in progress.
	m3GateRunning = string(controlledchange.GateRunning)
	// m3GatePrecheckFailed means the same-candidate precheck refused the
	// candidate, so it never reached fixed verification or review.
	m3GatePrecheckFailed = string(controlledchange.GatePrecheckFailed)
	// m3GatePrecheckError means the host could not produce a precheck result.
	m3GatePrecheckError = string(controlledchange.GatePrecheckError)
	// m3GateAwaitingReview means the precheck passed and the fixed
	// verification result was recorded; the task is waiting for the existing
	// human review_decision.
	m3GateAwaitingReview = string(controlledchange.GateAwaitingReview)
	// m3GateVerificationError means the precheck passed but the host could not
	// record a fixed-verification result.
	m3GateVerificationError = string(controlledchange.GateVerificationError)
	// m3GateRunStopped, m3GateRunFailed and m3GateRunUnknown mean the run itself
	// ended without an editing completion, so no precheck was run.
	m3GateRunStopped = string(controlledchange.GateRunStopped)
	m3GateRunFailed  = string(controlledchange.GateRunFailed)
	m3GateRunUnknown = string(controlledchange.GateRunUnknown)
)

// m3PrecheckReason* is the closed gate reason vocabulary of a non-passed
// automatic precheck (#354). The three reasons keep the precheck outcome
// dimension: a deterministic or semantic refusal, a candidate a human must sign
// (D4), and an unconfirmed semantic outcome. Failed checklist ids and semantic
// finding text never become the gate reason, so the wire stays bounded and a
// reader can branch on it without walking the evidence document.
const (
	m3PrecheckReasonFailed     = controlledchange.PrecheckReasonFailed
	m3PrecheckReasonNeedsHuman = controlledchange.PrecheckReasonNeedsHuman
	m3PrecheckReasonUnknown    = controlledchange.PrecheckReasonUnknown
)

// m3RunGate verification vocabulary. Every gate carries exactly one of these
// values, so a reader can tell a failed verification from a host error or from a
// run that never reached verification without checking whether a key exists
// (#369). Passed and failed reuse the m3verify outcome spelling.
const (
	// m3VerificationNotRun means fixed verification was not reached.
	m3VerificationNotRun = controlledchange.VerificationNotRun
	// m3VerificationError means the host could not run fixed verification.
	m3VerificationError = controlledchange.VerificationError
)

// m3RunHost is the task-bound runflow service adapter. The service is created at
// task open and destroyed at task close; it is shared by every route under
// /m3/tasks/{task_id}/runs and is safe for concurrent use. The gate of the
// latest run and the run binding live in the ControlledChange module, not here.
type m3RunHost struct {
	svc   *runflow.Service
	scope sessioninput.Scope
	// session is the synthetic session of the task's runs. It is generated at
	// task open and never exposed as a real P00-01 session.
	session sessioninput.SessionRef
	// shellCancel cancels the task-lifetime context the shell tool executes
	// under, so closing a task also cancels an in-flight shell command (the
	// sandbox then kills and removes its container). nil when the shell tool was
	// not granted.
	shellCancel context.CancelFunc

	mu     sync.Mutex
	closed bool

	// watchMu guards watched: at most one gate watcher goroutine is registered
	// per run id for the lifetime of this run host. A replay or duplicate
	// continue request never spawns a second watcher; m3WatchTaskRun/EndRun are
	// themselves idempotent.
	watchMu sync.Mutex
	watched map[runflow.RunID]bool
}

// close stops every in-flight task-bound run and releases the service. It is
// called when the task closes, before the detached worktree is removed. A later
// turn start is refused instead of creating a run on a closed service.
func (r *m3RunHost) close() {
	if r == nil || r.svc == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.mu.Unlock()
	if r.shellCancel != nil {
		r.shellCancel()
	}
	r.svc.Close()
}

// watchRunOnce starts the gate watcher of runID only if this run host has not
// already registered one for that run. It reports whether a new goroutine was
// started.
func (r *m3RunHost) watchRunOnce(h *handler, state *m3TaskState, runID runflow.RunID) bool {
	r.watchMu.Lock()
	if r.watched == nil {
		r.watched = make(map[runflow.RunID]bool)
	}
	if r.watched[runID] {
		r.watchMu.Unlock()
		return false
	}
	r.watched[runID] = true
	r.watchMu.Unlock()
	go h.m3WatchTaskRun(state, r, runID)
	return true
}

// watcherCount reports how many distinct runs of this host have a registered
// watcher (test/diagnostic read).
func (r *m3RunHost) watcherCount() int {
	r.watchMu.Lock()
	defer r.watchMu.Unlock()
	return len(r.watched)
}

// buildM3RunHost assembles the task-bound run service: the compiled read-only
// table rooted at the task worktree plus the task's compiled write table and,
// when the host granted it, the bounded shell tool (one more tool name behind
// the same lifecycle), the task-level permit covering exactly the exposed
// names, the provider-ready declarations projected from the same compiled
// tables, and the single execution-policy decision face. The read root is the
// write root: the detached worktree is the only workspace this service can see.
//
// The declared tiers are an upper bound enforced (and explained) at the decision
// face, not an exposure filter: the task contract's tool face stays visible so a
// tier crossing produces one of the eight closed machine refusals with an audit
// event (APPROVAL_REQUIRED for a write under a read-only tier, FORBIDDEN_TOOL for
// the shell there), never a generic lifecycle denial that would fall outside the
// documented refusal set. A read-only tier therefore keeps fail-closed behaviour
// while the refusal is decided at the policy face.
func buildM3RunHost(ctx context.Context, task *m3workspace.Task, scope sessioninput.Scope, model runflow.Model, counters runflow.Counters, tiers execpolicy.Tiers, audit execpolicy.AuditSink, shellGrant *shelltool.Grant, runJournal *m3RunJournal, capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller) (*m3RunHost, error) {
	return buildM3RunHostWithSession(ctx, task, scope, "", model, counters, tiers, audit, shellGrant, runJournal, runflow.ThinkingSnapshot{}, capability, caller)
}

// buildM3RunHostWithSession is buildM3RunHost with an optional explicit synthetic
// run session: empty allocates a fresh session for a new task open; recovery
// passes the persisted task.RunSessionID so the rebuilt host reads and writes
// the same session's run streams.
func buildM3RunHostWithSession(ctx context.Context, task *m3workspace.Task, scope sessioninput.Scope, sessionID string, model runflow.Model, counters runflow.Counters, tiers execpolicy.Tiers, audit execpolicy.AuditSink, shellGrant *shelltool.Grant, runJournal *m3RunJournal, thinking runflow.ThinkingSnapshot, capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller) (*m3RunHost, error) {
	if err := validateM3RunHostInputs(task, model, scope, capability, caller); err != nil {
		return nil, err
	}
	root, err := tools.NewRoot(task.Worktree())
	if err != nil {
		return nil, fmt.Errorf("devhttp: M3 task worktree is not a readable root: %w", err)
	}
	readTable, err := tools.New(root)
	if err != nil {
		return nil, fmt.Errorf("devhttp: build the M3 task read-only tool table: %w", err)
	}
	writeSpecs := m3workspace.WriteToolSpecs()
	if len(writeSpecs) == 0 {
		return nil, errors.New("devhttp: the compiled M3 write table is empty")
	}
	readDefinitions, writeDefinitions, err := m3RunDefinitions(readTable, writeSpecs)
	if err != nil {
		return nil, err
	}
	definitions := make([]runflow.ToolDefinition, 0, len(readDefinitions)+len(writeDefinitions)+1)
	definitions = append(definitions, readDefinitions...)
	definitions = append(definitions, writeDefinitions...)
	shellTool, shellCtx, shellCancel, shellDefinition, err := buildM3ShellTool(task, shellGrant)
	if err != nil {
		return nil, err
	}
	if shellDefinition != nil {
		definitions = append(definitions, *shellDefinition)
	}
	executor := newM3RunExecutorWithShell(readTable, task.Tools(), writeSpecs, shellTool, shellCtx)
	shellName := ""
	if shellTool != nil {
		shellName = shellTool.Name()
	}
	policy := m3PolicyForTask(task, tiers, audit, shellTool, readDefinitions, writeDefinitions, runJournal)
	sessionRef, err := m3RunSessionOf(sessionID)
	if err != nil {
		if shellCancel != nil {
			shellCancel()
		}
		return nil, err
	}
	if runJournal != nil && runJournal.EnsureSession != nil {
		if err := runJournal.EnsureSession(ctx, scope, sessionRef); err != nil {
			if shellCancel != nil {
				shellCancel()
			}
			return nil, fmt.Errorf("devhttp: register the M3 run session mirror row: %w", err)
		}
	}
	runConfig := m3RunConfig(model, counters, executor, policy,
		m3RunPermit(task, scope, readDefinitions, writeDefinitions, shellName), definitions, runJournal,
		capability, caller, thinking)
	svc, err := runflow.NewService(runConfig)
	if err != nil {
		if shellCancel != nil {
			shellCancel()
		}
		return nil, fmt.Errorf("devhttp: build the M3 task-bound run service: %w", err)
	}
	return &m3RunHost{svc: svc, scope: scope, session: sessionRef, shellCancel: shellCancel}, nil
}

// m3RunSessionOf returns the existing validated run session id or allocates a
// fresh synthetic one for a new task open.
func m3RunSessionOf(sessionID string) (sessioninput.SessionRef, error) {
	if sessionID == "" {
		return newM3RunSession()
	}
	if _, err := storeid.ParseSessionID(sessioninput.SessionRef(sessionID)); err != nil {
		return "", fmt.Errorf("devhttp: persisted M3 run session id is invalid: %v", err)
	}
	return sessioninput.SessionRef(sessionID), nil
}

// validateM3RunHostInputs checks the mandatory host-side inputs of a
// task-bound run host, including the capability authority/caller gate.
func validateM3RunHostInputs(task *m3workspace.Task, model runflow.Model, scope sessioninput.Scope, capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller) error {
	if task == nil {
		return errors.New("devhttp: M3 task is required")
	}
	if model == nil {
		return errors.New("devhttp: M3 run model is required")
	}
	if scope == "" {
		return errors.New("devhttp: M3 run permit needs the trusted access scope")
	}
	if capability == nil {
		return fmt.Errorf("devhttp: M3 task-bound runs require a capability authorizer: %w", runflow.ErrCapabilityRequired)
	}
	if strings.TrimSpace(caller.Subject) == "" || len(caller.Roles) == 0 {
		return fmt.Errorf("devhttp: M3 task-bound runs require a trusted caller: %w", runflow.ErrCapabilityRequired)
	}
	return nil
}

// m3RunDefinitions projects the read and write tool declarations of one task
// run from the same compiled tables the executor validates and executes.
func m3RunDefinitions(readTable *tools.Table, writeSpecs []m3workspace.WriteToolSpec) (readDefinitions, writeDefinitions []runflow.ToolDefinition, err error) {
	readDefinitions, err = runflow.ToolDefinitions(readTable.Tools())
	if err != nil {
		return nil, nil, fmt.Errorf("devhttp: project the M3 task read-only declarations: %w", err)
	}
	writeDefinitions, err = runflow.ToolDefinitionsFromSpecs(m3RunToolSpecs(writeSpecs))
	if err != nil {
		return nil, nil, fmt.Errorf("devhttp: project the M3 task write declarations: %w", err)
	}
	return readDefinitions, writeDefinitions, nil
}

// m3PolicyForTask builds the single policy decision face of one task-bound run:
// the journal-backed RecordedToolPolicy on the journal path, or the legacy
// audit-sink policy for the non-PG/SQLite path.
func m3PolicyForTask(task *m3workspace.Task, tiers execpolicy.Tiers, audit execpolicy.AuditSink,
	shellTool *shelltool.Tool, readDefinitions, writeDefinitions []runflow.ToolDefinition,
	runJournal *m3RunJournal,
) runflow.ToolPolicy {
	contract := m3WriteContract{set: task.WriteSet()}
	reads, writes := toolDefinitionNames(readDefinitions), toolDefinitionNames(writeDefinitions)
	if runJournal != nil {
		return newM3JournalToolPolicy(tiers, contract, m3RunRootRef(task.ID()), shellTool,
			reads, writes, runJournal.Journal, runJournal.Fence, runJournal.CaseRef)
	}
	return newM3ToolPolicy(tiers, contract, m3RunRootRef(task.ID()), audit, shellTool, reads, writes)
}

// m3RunConfig builds the runflow configuration of one task-bound run. The
// journal-backed path (EJ-3) commits every run fact/terminal through the shared
// ExecutionJournal fence and joins the task case-stream trace (one task, one
// trace) with no MemoryStore; the legacy path keeps the in-memory store.
func m3RunConfig(model runflow.Model, counters runflow.Counters, executor runflow.ToolExecutor,
	policy runflow.ToolPolicy, permit *runflow.ToolPermit, definitions []runflow.ToolDefinition,
	runJournal *m3RunJournal, capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller,
	thinking runflow.ThinkingSnapshot,
) runflow.Config {
	cfg := runflow.Config{
		Model: model, Counters: counters, ToolExecutor: executor, ToolPolicy: policy,
		ToolPermit: permit, ToolDefinitions: definitions,
		Capability: capability, CapabilityCaller: caller,
		Thinking: thinking,
	}
	if runJournal != nil {
		cfg.Journal = runJournal.Journal
		cfg.Fence = runJournal.Fence
		cfg.Reader = runJournal.Reader
		cfg.TraceID = runJournal.TraceID
	} else {
		cfg.Store = runflow.NewMemoryStore()
	}
	return cfg
}

// m3RunJournal is the ExecutionJournal assembly of one task-bound run host.
// TraceID is the task trace allocated before the task opens; CaseRef resolves
// the task case stream for policy.decision facts.
type m3RunJournal struct {
	Journal journal.Journal
	Reader  runflow.TurnReader
	Fence   journal.OwnerFence
	TraceID string
	CaseRef func(context.Context) (journal.StreamRef, error)
	// EnsureSession is the optional compatibility-mirror hook for the synthetic
	// run session row (agent.turns FK).
	EnsureSession func(context.Context, sessioninput.Scope, sessioninput.SessionRef) error
}

// toolDefinitionNames returns the declared tool names of one projected table.
func toolDefinitionNames(definitions []runflow.ToolDefinition) []string {
	names := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		names = append(names, definition.Name)
	}
	return names
}

// buildM3ShellTool assembles the optional bounded shell tool of one task. A nil
// grant is the default: no shell tool, no declaration and no permit entry, so
// the model cannot even propose one. A non-nil grant is host authorization; the
// write domain is resolved against this task's worktree, and the host binds a
// non-secret task label for sweeps.
//
// The shrink-write domain is the host grant's directory, not the task's
// pattern-based WriteSet: a pattern manifest cannot be a bind-mount domain, so
// S3 keeps the explicit host grant as the shell write authority (a documented
// partial; S4's workspace-write tier unifies the two). The task worktree itself
// stays read-only outside that directory.
func buildM3ShellTool(task *m3workspace.Task, shellGrant *shelltool.Grant) (*shelltool.Tool, context.Context, context.CancelFunc, *runflow.ToolDefinition, error) {
	if shellGrant == nil {
		return nil, nil, nil, nil, nil
	}
	grant := shellGrant.Clone()
	grant.Labels = m3ShellLabels(grant.Labels, task.ID())
	tool, err := shelltool.NewTool(context.Background(), task.Worktree(), grant)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("devhttp: build the M3 task shell tool: %w", err)
	}
	definitions, err := runflow.ToolDefinitionsFromSpecs([]runflow.ToolSpec{{
		Name:        tool.Name(),
		Description: tool.Description(),
		Parameters:  tool.Parameters(),
	}})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("devhttp: project the M3 task shell declaration: %w", err)
	}
	shellCtx, cancel := context.WithCancel(context.Background())
	return tool, shellCtx, cancel, &definitions[0], nil
}

// m3ShellLabels binds the non-secret task reference to the shell containers of
// one task without mutating the host grant.
func m3ShellLabels(labels map[string]string, taskID string) map[string]string {
	merged := make(map[string]string, len(labels)+1)
	for key, value := range labels {
		merged[key] = value
	}
	merged["vera.task_id"] = taskID
	return merged
}

// hostShellSweepTimeout bounds the one host-startup residue sweep. The sandbox
// backend already bounds each podman call; this only caps the whole sweep.
const hostShellSweepTimeout = 30 * time.Second

// sweepShellResidue performs the one host-startup sweep of label-owned shell
// containers left behind by an earlier crashed host process (spike §5.3-8:
// startup sweep for crash residue, best-effort cleanup is partial). It is
// deliberately not part of a task open: a per-task sweep would remove another
// task's live container, and the host can have several open tasks. A failed
// sweep is logged and never blocks startup; every task still fails closed at
// the sandbox boundary if the backend is unusable.
func sweepShellResidue(cfg *M3HostConfig) {
	if cfg == nil || cfg.Shell == nil || cfg.Shell.Backend == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), hostShellSweepTimeout)
	defer cancel()
	report, err := cfg.Shell.Backend.Sweep(ctx)
	if err != nil {
		log.Printf("devhttp: M3 shell residue sweep failed (best-effort): %v", err)
		return
	}
	if report.Removed > 0 || report.SkippedActive > 0 {
		log.Printf("devhttp: M3 shell residue sweep removed=%d skipped_active=%d notes=%v",
			report.Removed, report.SkippedActive, report.Notes)
	}
}

// m3RunPermit is the task-level permission surface of one task-bound run: the
// trusted scope, one fixed permit version, the non-secret task reference and
// exactly the compiled tool names (3 reads + 3 writes, plus the shell tool only
// when the host granted it) in declaration order. A request or the model can
// never supply, replace or widen it.
func m3RunPermit(task *m3workspace.Task, scope sessioninput.Scope, readDefinitions, writeDefinitions []runflow.ToolDefinition, shellName string) *runflow.ToolPermit {
	names := make([]string, 0, len(readDefinitions)+len(writeDefinitions)+1)
	for _, definition := range readDefinitions {
		names = append(names, definition.Name)
	}
	for _, definition := range writeDefinitions {
		names = append(names, definition.Name)
	}
	if shellName != "" {
		names = append(names, shellName)
	}
	return &runflow.ToolPermit{
		Scope:   scope,
		Version: m3RunPermitVersion,
		RootRef: m3RunRootRef(task.ID()),
		Tools:   names,
	}
}

// m3RunRootRef is the opaque, non-secret task reference carried in the proposal
// fingerprint. A reopen of the same task id is a new permit binding.
func m3RunRootRef(taskID string) string { return "m3-task/" + taskID }

// m3RunToolSpecs converts the compiled write-tool specifications into the
// generic runflow projection input. It performs a field-by-field copy so the
// declaration path stays independent of the m3workspace types.
func m3RunToolSpecs(specs []m3workspace.WriteToolSpec) []runflow.ToolSpec {
	out := make([]runflow.ToolSpec, 0, len(specs))
	for _, spec := range specs {
		out = append(out, runflow.ToolSpec{
			Name:        spec.Name,
			Description: spec.Description,
			Parameters:  spec.Parameters,
		})
	}
	return out
}

// newM3RunSession generates the synthetic session reference of one task's runs.
// The M3 run has no P00-01 session input; the reference only groups the task's
// runs inside its private service store.
func newM3RunSession() (sessioninput.SessionRef, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", fmt.Errorf("devhttp: generate the M3 run session: %w", err)
	}
	return sessioninput.SessionRef(storeid.FormatUUID(raw)), nil
}

// m3RunExecutor implements runflow.ToolExecutor for one task-bound M3 run: the
// compiled read-only table rooted at the detached worktree plus the compiled
// three-tool write table bound to the same task, plus the optional bounded shell
// tool. Lookup and Validate cover every exposed half; Execute dispatches to the
// owning table. The shell tool is only reachable through this executor, which is
// the single decision surface of the run.
type m3RunExecutor struct {
	read          *tools.Table
	write         *m3workspace.WriteTable
	writeVersions map[string]int
	shell         *shelltool.Tool
	shellCtx      context.Context
}

// The task-bound executor is the cancellation-aware seam: a turn Stop must reach
// an in-flight shell command (#477).
var _ runflow.ContextToolExecutor = (*m3RunExecutor)(nil)

// newM3RunExecutor binds one task's read table, write table and compiled write
// specifications without the shell tool (the default). The write version map
// only names tools the compiled table already exposes; there is no registration
// path.
func newM3RunExecutor(read *tools.Table, write *m3workspace.WriteTable, writeSpecs []m3workspace.WriteToolSpec) *m3RunExecutor {
	return newM3RunExecutorWithShell(read, write, writeSpecs, nil, nil)
}

// newM3RunExecutorWithShell adds the optional bounded shell tool. shellCtx is
// the task-lifetime context of a shell execution; nil means a background
// context (the per-command sandbox timeout still bounds the run).
func newM3RunExecutorWithShell(read *tools.Table, write *m3workspace.WriteTable, writeSpecs []m3workspace.WriteToolSpec, shell *shelltool.Tool, shellCtx context.Context) *m3RunExecutor {
	versions := make(map[string]int, len(writeSpecs))
	for _, spec := range writeSpecs {
		versions[spec.Name] = spec.Version
	}
	return &m3RunExecutor{read: read, write: write, writeVersions: versions, shell: shell, shellCtx: shellCtx}
}

// Lookup reports the compiled version of a registered read, write or shell tool.
func (e *m3RunExecutor) Lookup(tool string) (int, bool) {
	if e.shell != nil && tool == e.shell.Name() {
		return e.shell.Version(), true
	}
	if info, found := e.read.Tool(tool); found {
		return info.Version, true
	}
	if version, found := e.writeVersions[tool]; found {
		return version, true
	}
	return 0, false
}

// Validate checks the raw arguments against the tool's narrow schema without
// executing anything. The read-only half uses the compiled schema validator; the
// write half uses m3workspace's validate-only entrance, which decodes the closed
// parameter object and touches no file. The shell half only checks the closed
// argument shape: the structural command decision keeps its structured refusal
// code in Execute.
func (e *m3RunExecutor) Validate(tool string, arguments json.RawMessage) bool {
	if e.shell != nil && tool == e.shell.Name() {
		return e.shell.Valid(arguments)
	}
	if info, found := e.read.Tool(tool); found {
		return info.Params.ValidateRaw(arguments) == nil
	}
	if _, found := e.writeVersions[tool]; found {
		return m3workspace.ValidateTool(tool, arguments)
	}
	return false
}

// Execute runs one already-validated call through the owning table. It is the
// cancellation-agnostic entry: a shell call keeps using only the task-lifetime
// context, exactly as before, and every read/write call is unchanged.
func (e *m3RunExecutor) Execute(tool string, arguments json.RawMessage) runflow.ToolExecution {
	return e.ExecuteContext(context.Background(), tool, arguments)
}

// ExecuteContext is the cancellation-aware execution seam the runflow turn Stop
// uses (#477). A shell call runs under the intersection of the run context (the
// turn's cancellation) and the task-lifetime context (closing the task), so
// either one aborts the container while the other keeps working; the tool still
// performs the single structural/policy decision it already made. Read and write
// tools have no long-running side effect and keep their previous path.
func (e *m3RunExecutor) ExecuteContext(ctx context.Context, tool string, arguments json.RawMessage) runflow.ToolExecution {
	if e.shell != nil && tool == e.shell.Name() {
		shellCtx, cancel := e.shellRunContext(ctx)
		defer cancel()
		return m3ShellToolExecution(e.shell.Run(shellCtx, arguments))
	}
	if _, isWrite := e.writeVersions[tool]; isWrite {
		return m3WriteToolExecution(e.write.Execute(tool, arguments))
	}
	return m3ReadToolExecution(e.read.Execute(tool, arguments))
}

// ResolveCapability maps an exact compiled read/write/shell tool name onto the
// same static builtin ref and sub_key the static adapter projects. A tool the
// executor does not register is still refused by Lookup before this resolver is
// called; the resolver itself never invents an identity for an unknown name.
func (e *m3RunExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	return capabilitybuiltin.Compiled().ResolveCapability(tool)
}

// shellRunContext intersects the run context with the task-lifetime context. A
// nil run context keeps the previous background default, and a missing task
// context means the run context is the only cancellation source.
func (e *m3RunExecutor) shellRunContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if e.shellCtx == nil {
		return ctx, func() {}
	}
	merged, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(e.shellCtx, cancel)
	return merged, func() {
		stop()
		cancel()
	}
}

// m3ShellToolExecution maps one shell-tool result onto the runflow execution
// envelope. An executed command (zero or non-zero exit, timeout, cancellation,
// truncation) is a known execution with its canonical output; a structural or
// availability refusal is a known non-execution whose code and hint are carried
// as the synthetic error. The formatter never turns the client's own text into a
// code.
func m3ShellToolExecution(result shelltool.Result) runflow.ToolExecution {
	execution := runflow.ToolExecution{Tool: result.Tool, ToolVersion: result.ToolVersion, OK: result.OK}
	if result.OK {
		execution.Output = result.Output
		return execution
	}
	if result.Error == nil {
		execution.Unknown = true
		return execution
	}
	execution.ErrorCode = result.Error.Code
	execution.ErrorMessage = m3ShellErrorMessage(result.Error)
	return execution
}

// m3ShellErrorMessage folds the machine-readable hint into the bounded human
// message so a model can act on a refusal even before S4 carries the hint as its
// own reason field.
func m3ShellErrorMessage(toolErr *shelltool.ToolError) string {
	if toolErr.Hint == "" {
		return toolErr.Message
	}
	return toolErr.Message + " (hint: " + toolErr.Hint + ")"
}

// m3ReadToolExecution maps one read-only table result onto the runflow execution
// envelope. A read failure is a known non-execution because a read has no
// external side effect.
func m3ReadToolExecution(result tools.Result) runflow.ToolExecution {
	execution := runflow.ToolExecution{Tool: result.Tool, ToolVersion: result.ToolVersion, OK: result.OK}
	if result.OK {
		execution.Output = result.Output
		return execution
	}
	if result.Error != nil {
		execution.ErrorCode = string(result.Error.Code)
		execution.ErrorMessage = result.Error.Message
	}
	return execution
}

// m3WriteToolExecution maps one M3 write-table result onto the runflow execution
// envelope field by field. Every m3workspace policy refusal proves that the file
// was not modified, so it is a known failure. A write_failed result is the one
// outcome whose disk state cannot be confirmed: the write path is not atomic, so
// a partial write may have happened. It is reported as Unknown, which the run
// lifecycle closes as ToolUnknown/result_unknown; a failed write is never
// disguised as a known non-execution.
func m3WriteToolExecution(result m3workspace.Result) runflow.ToolExecution {
	execution := runflow.ToolExecution{Tool: result.Tool, ToolVersion: result.ToolVersion, OK: result.OK}
	if result.OK {
		execution.Output = result.Output
		return execution
	}
	if result.Error == nil {
		// A failed result without a structured error cannot be classified; it is
		// unknown, never a fabricated known failure.
		execution.Unknown = true
		return execution
	}
	execution.ErrorCode = string(result.Error.Code)
	execution.ErrorMessage = result.Error.Message
	if result.Error.Code == m3workspace.CodeWriteFailed {
		execution.Unknown = true
	}
	return execution
}

// registerM3RunRoutes installs the task-bound run routes. They stay inside the
// /m3 namespace: the M2 run service and the /sessions|/runs routes are untouched.
func (h *handler) registerM3RunRoutes(mux *http.ServeMux, prefix string) {
	base := prefix + "/m3/tasks"
	mux.HandleFunc("POST "+base+"/{task_id}/turns", h.m3StartTaskTurn)
	mux.HandleFunc("GET "+base+"/{task_id}/runs/{run_id}", h.m3GetTaskRun)
	mux.HandleFunc("GET "+base+"/{task_id}/runs/{run_id}/events", h.m3StreamTaskRunEvents)
	mux.HandleFunc("POST "+base+"/{task_id}/runs/{run_id}/stop", h.m3StopTaskRun)
	mux.HandleFunc("POST "+base+"/{task_id}/runs/{run_id}/continue", h.m3ContinueTaskRun)
}

// m3ContinueRequest is the only body accepted by the explicit successor-run
// route: a caller-supplied idempotency key. Model, tools, permissions and the
// worktree are never accepted from the request.
type m3ContinueRequest struct {
	OperationID string `json:"operation_id"`
}

// m3ContinueTaskRun creates an explicit successor run of the task's latest
// terminal unknown(interrupted) run or retryable failed run (closed transport
// failure reason, clean checkpoint). The old stream is never modified; the
// successor is a new run stream of the current epoch in the same task session.
// No model is called and no tool runs here: the resumed execution loop is the
// same runflow loop the regular turn path uses. Nothing in this handler (or the
// recovery pass) continues a failed run automatically.
func (h *handler) m3ContinueTaskRun(w http.ResponseWriter, r *http.Request) {
	state, run, ok := h.m3TaskRunSeam(w, r)
	if !ok {
		return
	}
	if h.cfg.M3.Reviewer == nil {
		writeRefused(w, http.StatusServiceUnavailable, "not_configured", "precheck_reviewer_not_configured")
		return
	}
	runID := r.PathValue("run_id")
	if !validUUID(runID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
		return
	}
	var req m3ContinueRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	if !m3ValidRunOperationID(req.OperationID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_operation_id")
		return
	}
	inputOperationID := m3RunInputOperationID(req.OperationID)
	run.mu.Lock()
	if run.closed {
		run.mu.Unlock()
		writeRefused(w, http.StatusServiceUnavailable, "not_configured", "m3_task_closed")
		return
	}
	task, err := h.cc.Get(r.Context(), state.domain.TaskID)
	if err != nil {
		run.mu.Unlock()
		h.writeM3StorageUnknown(w, "m3-run")
		return
	}
	started, foundReplay, ok := h.m3ResolveContinue(w, r, task, run, runID, req, inputOperationID)
	if !ok {
		run.mu.Unlock()
		return
	}
	gate, ok := h.m3BindContinuedRun(w, r, task, started, req.OperationID, runflow.RunID(runID))
	run.mu.Unlock()
	if !ok {
		return
	}
	if _, err := run.svc.ActivateContinuedRun(r.Context(), run.scope, started.Turn.RunID); err != nil {
		h.writeM3ContinueError(w, err)
		return
	}
	run.watchRunOnce(h, state, started.Turn.RunID)
	view, err := run.svc.GetRun(r.Context(), run.scope, started.Turn.RunID)
	if err != nil {
		h.writeM3RunError(w, err)
		return
	}
	status, outcome := http.StatusCreated, "started"
	if foundReplay || started.Replayed {
		status, outcome = http.StatusOK, "replayed"
	}
	writeJSON(w, status, m3RunStartResponse{Outcome: outcome, Run: m3RunViewOf(state.task.ID(), view, gate)})
}

// m3ResolveContinue runs the replay lookup, fresh-run preconditions, worktree
// revalidation and ContinueTurn call while the caller holds run.mu. It writes
// refusals itself and reports false when no successor is ready to bind.
func (h *handler) m3ResolveContinue(w http.ResponseWriter, r *http.Request, task controlledchange.Task, run *m3RunHost, runID string, req m3ContinueRequest, inputOperationID string) (runflow.StartResult, bool, bool) {
	replayed, foundReplay, err := run.svc.LookupContinueReplay(r.Context(), run.scope, run.session,
		req.OperationID, inputOperationID, runflow.RunID(runID))
	if err != nil {
		h.writeM3ContinueError(w, err)
		return runflow.StartResult{}, false, false
	}
	started := replayed
	if !foundReplay {
		preView, verr := run.svc.GetRun(r.Context(), run.scope, runflow.RunID(runID))
		if verr != nil {
			if errors.Is(verr, runflow.ErrNotFound) {
				writeRefused(w, http.StatusConflict, "conflict", "not_continuable")
			} else {
				h.writeM3ContinueError(w, verr)
			}
			return runflow.StartResult{}, false, false
		}
		if !m3ContinuePreconditions(w, task, runID, req.OperationID, preView.Turn.State) {
			return runflow.StartResult{}, false, false
		}
	}
	// A new successor or a committed-but-not-yet-activated successor must pass
	// the full worktree validation again; a startup pass does not freeze HEAD,
	// the write set or the branch state.
	needsWorktreeCheck := !foundReplay || started.Turn.State == runflow.StateTurnStarted
	if needsWorktreeCheck {
		if err := h.m3RevalidateWorktree(r.Context(), task); err != nil {
			writeM3RecoveryUnavailable(w, m3RecoveryReason(err))
			return runflow.StartResult{}, false, false
		}
	}
	if !foundReplay {
		started, err = run.svc.ContinueTurn(r.Context(), run.scope, run.session, req.OperationID,
			inputOperationID, runflow.RunID(runID))
		if err != nil {
			h.writeM3ContinueError(w, err)
			return runflow.StartResult{}, false, false
		}
	}
	return started, foundReplay, true
}

// m3ContinuePreconditions checks the task-bound latest-run and gate checks that
// must pass before a successor is committed. It writes the refusal itself.
// latest-only is an M3 devhttp admission invariant, not a kernel ContinueTurn
// invariant: the kernel does not receive the task or its LatestRunID.
//
// For a terminal failed predecessor the task gate must be run_failed. While
// the watcher has not yet recorded EndRun(failed) the gate is still running;
// a fresh operation is refused with the bounded run_in_progress conflict and
// is never continued or reconciled by writing facts here. Other gate states
// (awaiting_review, run_unknown, run_stopped, ...) refuse not_continuable.
// The existing unknown(interrupted) gate behaviour is unchanged.
func m3ContinuePreconditions(w http.ResponseWriter, task controlledchange.Task, runID, operationID string, predecessorState runflow.State) bool {
	if task.LatestRunID == "" || task.LatestRunID != runID {
		writeRefused(w, http.StatusConflict, "conflict", "not_latest_run")
		return false
	}
	if predecessorState == runflow.StateFailed {
		switch task.Gate.Status {
		case controlledchange.GateRunFailed:
			return true
		case controlledchange.GateRunning:
			writeRefused(w, http.StatusConflict, "conflict", "run_in_progress")
			return false
		default:
			writeRefused(w, http.StatusConflict, "conflict", "not_continuable")
			return false
		}
	}
	if task.Gate.Status == controlledchange.GateRunning && task.LatestOperationID != operationID {
		writeRefused(w, http.StatusConflict, "conflict", "run_in_progress")
		return false
	}
	return true
}

// m3BindContinuedRun records the in-flight gate fact for the successor run and
// returns the gate of the run view. It runs while the run host lock is held and
// before the successor execution is activated. A replay after a crash between
// Start and BeginTurn binds the gate now; a replay after BeginTurn reuses the
// running gate or the terminal gate of the same successor.
func (h *handler) m3BindContinuedRun(w http.ResponseWriter, r *http.Request, task controlledchange.Task, started runflow.StartResult, operationID string, fromRunID runflow.RunID) (controlledchange.Gate, bool) {
	var gate controlledchange.Gate
	var err error
	successorID := string(started.Turn.RunID)
	if task.LatestRunID == successorID {
		if task.Gate.Status == controlledchange.GateRunning {
			if task.LatestOperationID != operationID {
				writeRefused(w, http.StatusConflict, "conflict", "run_in_progress")
				return controlledchange.Gate{}, false
			}
			gate = task.Gate
		} else {
			gate, err = h.cc.RunGate(task.TaskID, successorID)
		}
	} else if task.LatestRunID == string(fromRunID) || task.LatestRunID == "" {
		gate, err = h.cc.BeginTurn(r.Context(), task.TaskID, string(started.Turn.RunID), operationID)
	} else {
		writeRefused(w, http.StatusConflict, "conflict", "not_latest_run")
		return controlledchange.Gate{}, false
	}
	if err == nil {
		return gate, true
	}
	if errors.Is(err, controlledchange.ErrRunInProgress) {
		writeRefused(w, http.StatusConflict, "conflict", "run_in_progress")
	} else if errors.Is(err, controlledchange.ErrTaskNotFound) {
		writeM3UnknownTask(w)
	} else {
		h.writeM3StorageUnknown(w, "m3-run")
	}
	return controlledchange.Gate{}, false
}

// writeM3ContinueError maps the closed continue rejection classes onto the
// bounded conflict reasons of the dev-only M3 wire.
func (h *handler) writeM3ContinueError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, runflow.ErrBindingMismatch):
		writeRefused(w, http.StatusConflict, "conflict", "binding_mismatch")
	case errors.Is(err, runflow.ErrLegacyHistoryUnavailable):
		writeRefused(w, http.StatusConflict, "conflict", "legacy_history_unavailable")
	case errors.Is(err, runflow.ErrUncleanCheckpoint):
		writeRefused(w, http.StatusConflict, "conflict", "unclean_checkpoint")
	case errors.Is(err, runflow.ErrNotContinuable):
		writeRefused(w, http.StatusConflict, "conflict", "not_continuable")
	case errors.Is(err, runflow.ErrLineageMismatch):
		writeRefused(w, http.StatusConflict, "conflict", "history_corrupt")
	case errors.Is(err, runflow.ErrRecoveryBound):
		writeRefused(w, http.StatusConflict, "conflict", "history_bounds_exceeded")
	case errors.Is(err, runflow.ErrConflict):
		writeRefused(w, http.StatusConflict, "conflict", "operation_mismatch")
	case errors.Is(err, runflow.ErrInvalid):
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_continue_request")
	default:
		h.writeM3RunReadError(w, err)
	}
}

// m3TaskRunSeam resolves the open task and its task-bound run service. It writes
// the not_configured refusal when the M3 host was assembled without a model seam
// and the denied/scope_mismatch refusal when the current access basis no longer
// covers the scope the task was opened under.
func (h *handler) m3TaskRunSeam(w http.ResponseWriter, r *http.Request) (*m3TaskState, *m3RunHost, bool) {
	state, ok := h.m3TaskState(w, r)
	if !ok {
		return nil, nil, false
	}
	if state.run == nil {
		writeRefused(w, http.StatusServiceUnavailable, "not_configured", "m3_runs_not_configured")
		return nil, nil, false
	}
	if scope := h.access(r).GrantedScope; scope != state.run.scope {
		writeRefused(w, http.StatusForbidden, "denied", "scope_mismatch")
		return nil, nil, false
	}
	return state, state.run, true
}

// m3StartTaskTurn starts one turn on the task-bound run service. The model
// instruction is the admitted input text of the run; the write window, worktree,
// permit and tool declarations are host-bound and cannot be supplied here.
func (h *handler) m3StartTaskTurn(w http.ResponseWriter, r *http.Request) {
	state, run, ok := h.m3TaskRunSeam(w, r)
	if !ok {
		return
	}
	if h.cfg.M3.Reviewer == nil {
		writeRefused(w, http.StatusServiceUnavailable, "not_configured", "precheck_reviewer_not_configured")
		return
	}
	req, content, ok := m3DecodeTurnRequest(w, r)
	if !ok {
		return
	}
	started, replayed, gate, ok := h.m3LaunchTaskTurn(w, r, state, run, req, content)
	if !ok {
		return
	}
	run.watchRunOnce(h, state, started.Turn.RunID)
	view, err := run.svc.GetRun(r.Context(), run.scope, started.Turn.RunID)
	if err != nil {
		h.writeM3RunError(w, err)
		return
	}
	status := http.StatusCreated
	outcome := "started"
	if replayed {
		status = http.StatusOK
		outcome = "replayed"
	}
	writeJSON(w, status, m3RunStartResponse{
		Outcome: outcome,
		Run:     m3RunViewOf(state.task.ID(), view, gate),
	})
}

// m3DecodeTurnRequest validates one turn-start body and turns its instruction
// into the admitted input content. The body is decoded once here; the run never
// re-parses or re-encodes the instruction.
func m3DecodeTurnRequest(w http.ResponseWriter, r *http.Request) (m3TurnRequest, sessioninput.Content, bool) {
	var req m3TurnRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return m3TurnRequest{}, sessioninput.Content{}, false
	}
	if !m3ValidRunOperationID(req.OperationID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_operation_id")
		return m3TurnRequest{}, sessioninput.Content{}, false
	}
	if strings.TrimSpace(req.Instruction) == "" || len(req.Instruction) > m3MaxTurnInstructionBytes {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_instruction")
		return m3TurnRequest{}, sessioninput.Content{}, false
	}
	content, err := sessioninput.BodyContent(req.Instruction)
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_instruction")
		return m3TurnRequest{}, sessioninput.Content{}, false
	}
	return req, content, true
}

// m3LaunchTaskTurn starts one turn through the task-bound run service and
// records the in-flight gate fact. It refuses a closed service and a second
// concurrent turn itself. A replayed turn returns the original run and its gate
// without starting a second watcher.
func (h *handler) m3LaunchTaskTurn(w http.ResponseWriter, r *http.Request, state *m3TaskState, run *m3RunHost, req m3TurnRequest, content sessioninput.Content) (runflow.StartResult, bool, controlledchange.Gate, bool) {
	run.mu.Lock()
	if run.closed {
		run.mu.Unlock()
		writeRefused(w, http.StatusServiceUnavailable, "not_configured", "m3_task_closed")
		return runflow.StartResult{}, false, controlledchange.Gate{}, false
	}
	task, err := h.cc.Get(r.Context(), state.domain.TaskID)
	if err != nil {
		run.mu.Unlock()
		h.writeM3StorageUnknown(w, "m3-run")
		return runflow.StartResult{}, false, controlledchange.Gate{}, false
	}
	if task.LatestRunID != "" && task.Gate.Status == controlledchange.GateRunning && task.LatestOperationID != req.OperationID {
		run.mu.Unlock()
		writeRefused(w, http.StatusConflict, "conflict", "run_in_progress")
		return runflow.StartResult{}, false, controlledchange.Gate{}, false
	}
	started, err := run.svc.StartTurn(r.Context(), run.scope, run.session, req.OperationID, runflow.AdmittedInput{
		OperationID: m3RunInputOperationID(req.OperationID),
		Scope:       run.scope,
		Session:     run.session,
		Content:     content,
	})
	if err != nil {
		run.mu.Unlock()
		h.writeM3RunError(w, err)
		return runflow.StartResult{}, false, controlledchange.Gate{}, false
	}
	var gate controlledchange.Gate
	if !started.Replayed {
		gate, err = h.cc.BeginTurn(r.Context(), state.domain.TaskID, string(started.Turn.RunID), req.OperationID)
		if err != nil {
			run.mu.Unlock()
			if errors.Is(err, controlledchange.ErrRunInProgress) {
				writeRefused(w, http.StatusConflict, "conflict", "run_in_progress")
			} else {
				h.writeM3StorageUnknown(w, "m3-run")
			}
			return runflow.StartResult{}, false, controlledchange.Gate{}, false
		}
	} else {
		gate, err = h.cc.RunGate(state.domain.TaskID, string(started.Turn.RunID))
		if err != nil {
			run.mu.Unlock()
			if errors.Is(err, controlledchange.ErrTaskNotFound) {
				writeM3UnknownTask(w)
			} else {
				h.writeM3StorageUnknown(w, "m3-run")
			}
			return runflow.StartResult{}, false, controlledchange.Gate{}, false
		}
	}
	run.mu.Unlock()
	return started, started.Replayed, gate, true
}

// m3GetTaskRun reads the durable facts of one task-bound run plus the gate of the
// latest run. It never triggers execution, precheck or verification.
func (h *handler) m3GetTaskRun(w http.ResponseWriter, r *http.Request) {
	state, run, ok := h.m3TaskRunSeam(w, r)
	if !ok {
		return
	}
	runID := r.PathValue("run_id")
	if !validUUID(runID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
		return
	}
	view, err := run.svc.GetRun(r.Context(), run.scope, runflow.RunID(runID))
	if err != nil {
		h.writeM3RunReadError(w, err)
		return
	}
	gate, gateErr := h.cc.RunGate(state.domain.TaskID, runID)
	if gateErr != nil {
		if errors.Is(gateErr, controlledchange.ErrTaskNotFound) {
			writeM3UnknownTask(w)
		} else {
			h.writeM3StorageUnknown(w, "m3-run")
		}
		return
	}
	writeJSON(w, http.StatusOK, m3RunGetResponse{
		Outcome:  "found",
		Run:      m3RunViewOf(state.task.ID(), view, gate),
		Messages: messagesFrom(view.Messages),
	})
}

// m3StreamTaskRunEvents serves the per-run SSE stream of one task-bound run. The
// replay window, resume semantics and terminal-event rule are the runflow ones;
// the route only lives under the task's /m3 namespace.
func (h *handler) m3StreamTaskRunEvents(w http.ResponseWriter, r *http.Request) {
	_, run, ok := h.m3TaskRunSeam(w, r)
	if !ok {
		return
	}
	runID := r.PathValue("run_id")
	if !validUUID(runID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
		return
	}
	if unknown := forbiddenQueryField(r.URL.Query()); unknown != "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
		return
	}
	afterSeq, resume, ok := resumePoint(w, r)
	if !ok {
		return
	}
	stream, err := run.svc.OpenStream(r.Context(), run.scope, runflow.RunID(runID), afterSeq, resume)
	if err != nil {
		switch {
		case errors.Is(err, runflow.ErrResumeUnavailable):
			writeJSON(w, http.StatusConflict, resumeUnavailableResponse{Outcome: "resume_unavailable", SnapshotRequired: true, AfterSeq: afterSeq})
		case errors.Is(err, runflow.ErrNotFound):
			writeRunGap(w)
		case errors.Is(err, runflow.ErrInvalid):
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_resume_point")
		default:
			h.writeM3StorageUnknown(w, "m3-run")
		}
		return
	}
	defer stream.Cancel()
	h.serveRunEventStream(w, r, stream)
}

// m3StopTaskRun records one idempotent Stop for a task-bound run. It reuses the
// same Stop precheck, error vocabulary and receipt rendering as the M2 run stop
// route, so the two cannot drift; the route itself stays under /m3 and keeps its
// shape.
func (h *handler) m3StopTaskRun(w http.ResponseWriter, r *http.Request) {
	_, run, ok := h.m3TaskRunSeam(w, r)
	if !ok {
		return
	}
	runID := r.PathValue("run_id")
	if !validUUID(runID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
		return
	}
	operationID, ok := decodeStopRequest(w, r, m3ValidRunOperationID)
	if !ok {
		return
	}
	receipt, err := run.svc.Stop(r.Context(), run.scope, runflow.RunID(runID), operationID)
	if err != nil {
		h.writeStopError(w, err)
		return
	}
	writeStopReceipt(w, r, run.svc, run.scope, runflow.RunID(runID), receipt)
}

// writeM3RunReadError maps a run read failure onto the closed branch set. An
// unknown run is the normal gap; a malformed request is a 400 and everything
// else is host storage unavailability. The Stop route uses the shared Stop
// vocabulary instead.
func (h *handler) writeM3RunReadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, runflow.ErrNotFound):
		writeRunGap(w)
	case errors.Is(err, runflow.ErrInvalid):
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_request")
	default:
		h.writeM3StorageUnknown(w, "m3-run")
	}
}

// writeM3RunError maps a turn-start or run read failure onto the closed branch
// set. It never reflects internal error text.
func (h *handler) writeM3RunError(w http.ResponseWriter, err error) {
	if errors.Is(err, runflow.ErrConflict) {
		writeRefused(w, http.StatusConflict, "conflict", "operation_mismatch")
		return
	}
	h.writeM3RunReadError(w, err)
}

// m3WatchTaskRun waits for one task-bound run to reach its terminal event and
// hands the bounded terminal fact to the ControlledChange module. The module
// owns the gate transition and, only for an editing completion, the automatic
// precheck -> fixed verification pipeline. The watcher owns no request context:
// the client may already be gone and the gate fact must still be recorded.
func (h *handler) m3WatchTaskRun(state *m3TaskState, run *m3RunHost, runID runflow.RunID) {
	ctx := context.Background()
	if stream, err := run.svc.OpenStream(ctx, run.scope, runID, 0, false); err == nil {
		if stream.C != nil {
			for range stream.C {
				// Drain to the terminal event; the durable facts are read back
				// from the store below.
			}
			stream.Cancel()
		}
	}
	view, err := run.svc.GetRun(ctx, run.scope, runID)
	if err != nil {
		h.m3EndRun(state, runID, controlledchange.RunEnd{Kind: controlledchange.RunEndReadFailed})
		return
	}
	kind := controlledchange.RunEndNotTerminal
	switch view.Turn.State {
	case runflow.StateCompleted:
		kind = controlledchange.RunEndCompleted
	case runflow.StateStopped:
		kind = controlledchange.RunEndStopped
	case runflow.StateFailed:
		kind = controlledchange.RunEndFailed
	case runflow.StateUnknown:
		kind = controlledchange.RunEndUnknown
	}
	h.m3EndRun(state, runID, controlledchange.RunEnd{Kind: kind})
}

// m3EndRun reports one bounded run end to the ControlledChange module. A task
// that already closed (a service close can release its run before a terminal
// state) is not an error: its gate is simply gone with the task.
func (h *handler) m3EndRun(state *m3TaskState, runID runflow.RunID, end controlledchange.RunEnd) {
	if _, err := h.cc.EndRun(context.Background(), state.domain.TaskID, string(runID), end); err != nil &&
		!errors.Is(err, controlledchange.ErrTaskNotFound) {
		log.Printf("devhttp: M3 run gate could not be recorded (kind=%s)", end.Kind)
	}
}

// m3VerificationOf keeps the previous test-facing name as a thin call into the
// module's gate vocabulary.
func m3VerificationOf(result *m3verify.Result) string {
	return controlledchange.VerificationOf(result)
}

// m3RunPrecheckReason keeps the previous test-facing name as a thin call into
// the module's gate vocabulary.
func m3RunPrecheckReason(result *m3precheck.Result) string {
	return controlledchange.PrecheckFailedReason(result)
}

// m3AutoAttemptID keeps the previous helper name available to tests.
func m3AutoAttemptID(runID runflow.RunID) string {
	return controlledchange.AutoAttemptID(string(runID))
}

// m3RunInputOperationID derives the admitted-input operation id of one turn from
// its idempotent turn operation id. A retry of the same operation therefore
// replays the same run instead of creating a second one.
func m3RunInputOperationID(operationID string) string { return "m3-turn/" + operationID }

// m3ValidRunOperationID reports whether a caller-supplied turn/stop operation id
// is present, bounded and printable enough to become a durable pairing key.
func m3ValidRunOperationID(value string) bool {
	if value == "" || len(value) > m3MaxRunOperationIDBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return false
		}
	}
	return true
}

// m3RunViewOf renders the bounded run view. Only the latest run carries a gate.
func m3RunViewOf(taskID string, view runflow.TurnView, gate controlledchange.Gate) m3RunView {
	doc := m3RunView{
		RunID:     string(view.Turn.RunID),
		TaskID:    taskID,
		State:     string(view.Turn.State),
		CreatedAt: formatTime(view.Turn.CreatedAt),
		StartedAt: formatTime(view.Turn.StartedAt),
	}
	if gate.Status != "" {
		verification := gate.Verification
		if verification == "" {
			verification = m3VerificationNotRun
		}
		doc.Gate = &m3RunGateView{Status: string(gate.Status), Reason: gate.Reason, Verification: verification}
	}
	if !view.Turn.EndedAt.IsZero() {
		endedAt := formatTime(view.Turn.EndedAt)
		doc.EndedAt = &endedAt
	}
	return doc
}

// Wire shapes of the task-bound run surface. They are local to this development
// host and are not a frozen public wire.
type m3TurnRequest struct {
	OperationID string `json:"operation_id"`
	Instruction string `json:"instruction"`
}

type m3RunStartResponse struct {
	Outcome string    `json:"outcome"`
	Run     m3RunView `json:"run"`
}

type m3RunGetResponse struct {
	Outcome  string           `json:"outcome"`
	Run      m3RunView        `json:"run"`
	Messages []messageDocJSON `json:"messages"`
}

type m3RunView struct {
	RunID     string         `json:"run_id"`
	TaskID    string         `json:"task_id"`
	State     string         `json:"state"`
	Gate      *m3RunGateView `json:"gate,omitempty"`
	CreatedAt string         `json:"created_at"`
	StartedAt string         `json:"started_at"`
	EndedAt   *string        `json:"ended_at"`
}

// m3RunGateView is the wire shape of the automatic gate. Verification is always
// present and carries the closed enum (passed, failed, error, not_run) so a
// reader never has to check whether a key exists. Reason stays optional and is a
// bounded machine-readable code, never model or provider text.
type m3RunGateView struct {
	Status       string `json:"status"`
	Reason       string `json:"reason,omitempty"`
	Verification string `json:"verification"`
}
