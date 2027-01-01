// SPDX-License-Identifier: Apache-2.0

// Command vera-agent-dev runs the loopback-only, access-file-scoped development
// HTTP host for the session directory, session-input admission and the M1
// turn/run routes. Turn execution uses the managed-call adapter over the Router
// (#262) when its environment configuration is complete and fails closed
// otherwise; the host never falls back to a deterministic fake model.
//
// The M2 read-only tool seam (list_files/search_text/read_file) is injected by
// host configuration only: --workspace-root binds the fixed root and the same
// startup assembles the range permit for the trusted access scope. Without it
// the seam is disabled and every tool proposal is closed as unavailable; the M1
// text path is unchanged.
//
// The M3 human review decision seam (#287) is backed by the selected persistence
// backend: PostgreSQL is the authority and the SQLite bootstrap backend exposes
// the same durable seam. Recording or reading a decision never calls a model,
// tool, Git command or deploy path; a decision grants no commit or push.
//
// The M3 controlled-change host surface is injected only from host flags
// (--m3-worktree-base/--m3-target-repo/--m3-verify-manifest/--m3-precheck-reviewer):
// it opens one detached worktree per task under the host worktree base, exposes
// the compiled create_file/patch_file/delete_file write table, the live
// candidate, the front check, fixed verification and the five-class evidence
// read under /m3. Each open task also owns a task-bound run service whose model
// tool table is that task's 3 read-only tools plus its 3 write tools; a turn
// started under /m3/tasks/{id}/turns reuses the runflow state machine, every
// write proposal passes the host precheck before execution, and a completed run
// is automatically front-checked and, when the candidate passes, verified. Tasks
// and their recorded evidence are process-local and are lost on restart. The
// deterministic precheck reviewer is a development-only seam; with an incomplete
// configuration the whole /m3 namespace answers 503 not_configured and the
// P00-01 wire is unchanged.
//
// The per-turn signal trace is assembled here, at the composition root, and only
// on the PostgreSQL path: M1/M2 turns commit their run facts and audit outbox
// through the ExecutionJournal, and the background dispatcher projects the
// committed outbox into the append-only signal_log through the same pool's
// writer. The legacy synchronous SignalSink stays for the group surface only
// (M3/group are not migrated in EJ-2); the SQLite bootstrap path injects no
// journal and no sink (no trace id, no signal), and startup never migrates or
// creates signal partitions on either path.
//
// It is not a production entry point. It starts only with an explicit
// --dev-unauthenticated flag, binds only to loopback, reads its trusted access
// basis from --access-file on every request, and never isolates callers.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/components/compaction"
	"github.com/VERA-Toolkit/VERA-Agent/group"
	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/journalaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runsignals"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
	"github.com/VERA-Toolkit/VERA-Agent/internal/titlegen"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	dsnEnv        = "VERA_AGENT_PG_DSN"
	sqlitePathEnv = "VERA_AGENT_SQLITE_PATH"
	// sqliteBootstrapTimeoutEnv bounds the SQLite bootstrap DDL on the dev host.
	// It is named after the existing store-selection variables (VERA_AGENT_*)
	// because the acceptance runner configures the store through the environment,
	// not through host flags; a duration string such as "30s" or "2m" is accepted
	// and an unset variable keeps sqlitestore.DefaultBootstrapTimeout.
	sqliteBootstrapTimeoutEnv = "VERA_AGENT_SQLITE_BOOTSTRAP_TIMEOUT"
)

// Bootstrap exec-plan identities (doc19 §六): the middleware projects/subjects
// tables do not exist in this library yet, so a group plan carries explicit
// placeholders and never a fabricated business identity.
const (
	bootstrapPlanProjectID    = "00000000-0000-4000-8000-000000000389"
	bootstrapPlanOwnerSubject = "vera-agent-dev-supervisor"
	groupWorkerTimeout        = 90 * time.Second
)

// The development host runs one whole group run synchronously inside
// POST /group/runs, so the HTTP response write deadline must outlive the group
// worker window. The deadline is derived from groupWorkerTimeout (never an
// independent number) plus a bounded margin that covers the group's worst-case
// post-join writes: the bounded worker Stop (5s) plus the supervisor's step
// append and the settle/validate/finalize phases (15s each), ~65s in total.
// The 90s margin keeps headroom for the response write. A deadline at or below
// the worker timeout would cut the client connection while the run is still
// settling (#398).
const (
	groupWriteTimeoutMargin = 90 * time.Second
	devWriteTimeout         = groupWorkerTimeout + groupWriteTimeoutMargin
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// devFlags holds the pointers to every command-line flag of the development
// host. Registration, parsing and startup validation are separated from the run
// orchestration so the CLI surface is one small, test-pinnable function.
type devFlags struct {
	devUnauthenticated  *bool
	addr                *string
	agentInstance       *string
	accessPath          *string
	workspaceRoot       *string
	toolPermitVersion   *int
	toolRootRef         *string
	m3WorktreeBase      *string
	m3TargetRepo        *string
	m3VerifyManifest    *string
	m3PrecheckReviewer  *string
	m3FileTier          *string
	m3NetworkTier       *string
	m3ShellWriteDomain  *string
	m3ShellBackend      *string
	groupWorkspaceRoot  *string
	groupFileA          *string
	groupFileB          *string
	titleLLM            *bool
	compaction          *string
	compactionThreshold *int64
	skills              *string
	skillAssetRoot      *string
	skillApply          *skillApplyList
	mcp                 *string
	mcpConfig           *string
	mcpQuarantineRoot   *string
	version             *bool
}

// registerDevFlags registers every flag of the development host on fs. The
// names, defaults and usage strings are the CLI contract; run only consumes the
// returned pointers. Keeping registration separate lets a test pin the whole
// flag set without starting the host.
func registerDevFlags(fs *flag.FlagSet) *devFlags {
	f := &devFlags{}
	f.devUnauthenticated = fs.Bool("dev-unauthenticated", false,
		"enable the development-only host (required)")
	f.addr = fs.String("addr", "127.0.0.1:0", "loopback listen address")
	f.agentInstance = fs.String("agent-instance", "",
		"agent instance id reported by GET /health; generated and logged when empty")
	f.accessPath = fs.String("access-file", "",
		"path to the owner-injected access file: {\"subject\",\"scope\",\"expires_at\"}")
	f.workspaceRoot = fs.String("workspace-root", "",
		"absolute workspace directory for the M2 read-only tool seam; empty disables the tool seam")
	f.toolPermitVersion = fs.Int("tool-permit-version", 0,
		"read-only range permit version; zero means 1 when --workspace-root is set")
	f.toolRootRef = fs.String("tool-root-ref", "",
		"opaque, non-secret root reference for the tool permit; empty means dev-workspace")
	f.m3WorktreeBase = fs.String("m3-worktree-base", "",
		"absolute directory below which the M3 host creates one detached worktree per task; empty leaves the /m3 surface not configured")
	f.m3TargetRepo = fs.String("m3-target-repo", "",
		"absolute root of the one target Git work tree the M3 host may use; a request can never supply or widen it")
	f.m3VerifyManifest = fs.String("m3-verify-manifest", "",
		"path to the task-level fixed-verification manifest JSON; empty leaves the /m3 surface not configured")
	f.m3PrecheckReviewer = fs.String("m3-precheck-reviewer", "none",
		"development-only deterministic M3 precheck reviewer: none|accept|reject|needs-human|unavailable")
	f.m3FileTier = fs.String("m3-file-tier", "",
		"declared M3 execution file tier: read-only|workspace-write; empty derives workspace-write from the task contract (the generic default without a contract is read-only)")
	f.m3NetworkTier = fs.String("m3-network-tier", "",
		"declared M3 execution network tier: none (allowlist stays in the closed vocabulary but is rejected at startup because this phase has no egress enforcement); empty keeps the task-contract baseline none")
	f.m3ShellWriteDomain = fs.String("m3-shell-write-domain", "",
		"task-worktree-relative directory granted to the bounded M3 shell tool (must exist in --m3-target-repo); empty leaves the shell tool unexposed")
	f.m3ShellBackend = fs.String("m3-shell-backend", m3ShellBackendNone,
		"sandbox backend of the bounded M3 shell tool: none|podman; podman is the only implemented backend and its availability is probed at startup")
	f.groupWorkspaceRoot = fs.String("group-workspace-root", "",
		"absolute directory of the group workers' fixed M2 read-only root; empty leaves the /group run surface not configured")
	f.groupFileA = fs.String("group-file-a", "",
		"group workspace relative file read by roster worker 1; empty leaves the /group run surface not configured")
	f.groupFileB = fs.String("group-file-b", "",
		"group workspace relative file read by roster worker 2; empty leaves the /group run surface not configured")
	f.titleLLM = fs.Bool("title-llm", false,
		"generate an LLM session title after the first input (uses the configured Router; default off keeps model_calls at 0)")
	f.compaction = fs.String("compaction", "off",
		"automatic context compaction after an over-threshold turn: off|llm-summary-v0|noop (uses the configured Router for llm-summary-v0; default off adds no model calls)")
	f.skills = fs.String("skills", skillsModeOff,
		"skill subsystem: off|on (default off registers no skill route, no loader and no skill block)")
	f.skillAssetRoot = fs.String("skill-asset-root", "",
		"absolute root directory of the content-addressed skill asset store (required with --skills=on)")
	f.skillApply = &skillApplyList{}
	fs.Var(f.skillApply, "skill-apply",
		"repeatable skill applied to every model round: <id>@<version>#sha256:<64 hex> (exact identity; requires --skills=on)")
	f.mcp = fs.String("mcp", mcpModeOff,
		"MCP subsystem: off|on (default off exposes no MCP tools and leaves tool/skill behavior unchanged)")
	f.mcpConfig = fs.String("mcp-config", "",
		"absolute path to the MCP server config JSON (required with --mcp=on)")
	f.mcpQuarantineRoot = fs.String("mcp-quarantine-root", "",
		"absolute quarantine staging directory for high-risk MCP metadata/results (required with --mcp=on)")
	f.compactionThreshold = fs.Int64("compaction-threshold-bytes", 0,
		"model-visible snapshot size in bytes above which automatic compaction triggers once per session; required when --compaction is not off")
	f.version = fs.Bool("version", false,
		"print build identity and exit without starting the host")
	return f
}

// parseDevFlags parses args through the development host's own flag set. A
// parse error (including --help) keeps the flag package's stderr output and
// returns status 2, exactly as the original inline parse did.
func parseDevFlags(args []string) (*devFlags, int) {
	fs := flag.NewFlagSet("vera-agent-dev", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	f := registerDevFlags(fs)
	if err := fs.Parse(args); err != nil {
		return nil, 2
	}
	return f, 0
}

// validateDevFlags applies the host's startup admission checks: the explicit
// development opt-in, a loopback listen address and a usable access file. Every
// refusal keeps its original stderr message and exits with status 2.
func validateDevFlags(f *devFlags) (*devhttp.AccessFile, int) {
	if !*f.devUnauthenticated {
		fmt.Fprintln(os.Stderr, "refusing to start: --dev-unauthenticated is required")
		fmt.Fprintln(os.Stderr, "this host is development-only, loopback-only and access-file-scoped")
		return nil, 2
	}
	if err := devhttp.ValidateListenAddr(*f.addr); err != nil {
		fmt.Fprintf(os.Stderr, "invalid listen address: %v\n", err)
		return nil, 2
	}
	if *f.accessPath == "" {
		fmt.Fprintln(os.Stderr, "refusing to start: --access-file is required")
		return nil, 2
	}

	// The access file must yield a current access basis at startup; otherwise
	// the host would serve nothing but denials.
	accessFile, err := devhttp.LoadAccessFile(*f.accessPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "access file is not usable: %v\n", err)
		return nil, 2
	}
	return accessFile, 0
}

// devHost owns every resource the development host assembles in run. close()
// releases the acquired resources in the original reverse order (run service,
// title service, backend); run defers it once so a partial assembly failure
// releases exactly what had already been acquired.
type devHost struct {
	backend        store.Backend
	signalDB       signallog.DB
	source         string
	statusLine     string
	instanceID     string
	accessPath     string
	gate           *sessioninput.Gate
	startupGrant   devhttp.AccessGrant
	toolSeam       devhttp.ToolSeam
	model          runflow.Model
	modelLine      string
	signalSink     runflow.SignalSink
	signalLine     string
	titleLine      string
	titleScheduler devhttp.TitleScheduler
	titleService   *titlegen.Service
	compactionLine string
	runService     *runflow.Service
	m3Config       *devhttp.M3HostConfig
	m3Line         string
	groupConfig    *devhttp.GroupHostConfig
	groupLine      string
	skills         *devSkillHost
	skillsLine     string
	mcp            *devMCPHost
	groupWriteLine string
	hostAllowlist  []string
	listener       net.Listener
	handlerConfig  devhttp.Config
	server         *http.Server
	modelCalls     atomic.Int64
	toolCalls      atomic.Int64
	// journalStore is the ExecutionJournal PostgreSQL adapter of the M2/M1
	// journal-backed path (nil on the SQLite bootstrap path). journalFence is
	// the scope ownership acquired at startup; the dispatcher projects the
	// committed outbox into signal_log in the background without holding
	// journal locks.
	journalStore  *pgstore.JournalStore
	journalPool   *pgstore.Pool
	journalFence  journal.OwnerFence
	journalCancel context.CancelFunc
	journalDone   chan struct{}
	// Capability mode state. capabilityStore is non-nil only when the host is
	// governed (mode required + PostgreSQL authority). capabilityAuthorizer is
	// the injected read-only authority (or a construction-only deny-all while a
	// not-governed host is still being validated before its startup refusal).
	capabilityStore      *capability.Store
	capabilityAuthorizer contracts.CapabilityAuthorizer
	capabilityCaller     contracts.TrustedCaller
	capabilityLine       string
	capabilityRefusal    error
}

// close releases the owned resources in the same LIFO order the original
// per-resource defers used: run service, then title service, then backend.
func (h *devHost) close() {
	if h.mcp != nil && h.mcp.module != nil {
		_ = h.mcp.module.Close()
		h.mcp = nil
	}
	if h.runService != nil {
		h.runService.Close()
	}
	if h.journalCancel != nil {
		h.journalCancel()
	}
	if h.journalDone != nil {
		<-h.journalDone
	}
	if h.journalStore != nil {
		_ = h.journalStore.Close()
		h.journalStore = nil
	}
	if h.titleService != nil {
		h.titleService.Close()
	}
	if h.capabilityStore != nil {
		h.capabilityStore.Close()
		h.capabilityStore = nil
	}
	if h.backend != nil {
		_ = h.backend.Close()
	}
}

// runCounters returns the shared model/tool counters every assembled seam
// observes. The counters live on the host so the title service, the run
// service, the M3 surface and the group host all report into the same pair.
func (h *devHost) runCounters() runflow.Counters {
	return runflow.Counters{ModelCalls: &h.modelCalls, ToolCalls: &h.toolCalls}
}

// run is the composition root of the development host: parse and validate the
// flags, open the selected store, assemble the runtime and optional surfaces,
// listen, build the handler and serve. Each step lives in its own small helper
// so the orchestration itself stays within the function-length standard.
func run(args []string) int {
	opts, code := parseDevFlags(args)
	if code != 0 {
		return code
	}
	if *opts.version {
		if err := writeVersion(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "version: %v\n", err)
			return 1
		}
		return 0
	}
	accessFile, code := validateDevFlags(opts)
	if code != 0 {
		return code
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	h := &devHost{accessPath: *opts.accessPath}
	defer h.close()

	if code := h.openStore(ctx); code != 0 {
		return code
	}
	if err := h.initCapability(ctx, opts); err != nil {
		fmt.Fprintf(os.Stderr, "capability: %v\n", err)
		return 1
	}
	if code := h.initRuntime(accessFile, opts); code != 0 {
		return code
	}
	if code := h.initMCP(ctx, opts); code != 0 {
		return code
	}
	if code := h.buildRunService(ctx, opts); code != 0 {
		return code
	}
	if code := h.selectSurfaces(ctx, opts); code != 0 {
		return code
	}
	// A requested tool surface without required capability mode fails closed
	// before any listener opens. Surface-specific shell/tier errors above keep
	// their original precedence.
	if h.capabilityRefusal != nil {
		fmt.Fprintf(os.Stderr, "capability: %v\n", h.capabilityRefusal)
		return 1
	}
	if code := h.listen(*opts.addr); code != 0 {
		return code
	}
	if code := h.buildHandler(accessFile); code != 0 {
		return code
	}
	return h.serve(ctx)
}

// openStore selects the persistence backend and records its signal-log
// transaction seam, origin label and startup status line on the host.
func (h *devHost) openStore(ctx context.Context) int {
	// Store selection: an explicit PostgreSQL DSN is the authoritative path.
	// Without one, the host falls back to the single-user SQLite bootstrap
	// store so that one device can run with zero external services. The SQLite
	// path is never an acceptance anchor.
	backend, signalDB, source, statusLine, err := openBackend(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "store: %s\n", failureClass(err))
		return 1
	}
	h.backend, h.signalDB, h.source, h.statusLine = backend, signalDB, source, statusLine
	return 0
}

// initRuntime builds the request-independent runtime seams after the store is
// open: the instance id, the input gate, the startup access read and the
// read-only tool seam bound to its trusted scope.
func (h *devHost) initRuntime(accessFile *devhttp.AccessFile, opts *devFlags) int {
	var err error
	h.instanceID = *opts.agentInstance
	if h.instanceID == "" {
		h.instanceID, err = devhttp.NewInstanceID()
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate instance id: %v\n", err)
			return 1
		}
	}

	h.gate = sessioninput.NewGate(h.backend, nil, devhttp.AccessBasisVerifier)

	// The startup access read binds the tool permit to the trusted scope. The
	// HTTP host re-reads the file on every request, so a rotated/expired basis
	// still fails closed at request time rather than widening the permit.
	startupGrant, err := accessFile.Read()
	if err != nil {
		fmt.Fprintf(os.Stderr, "access file is not usable: %v\n", err)
		return 2
	}
	h.startupGrant = startupGrant
	toolSeam, err := devhttp.BuildToolSeam(devhttp.ToolHostConfig{
		WorkspaceRoot:    *opts.workspaceRoot,
		PermitVersion:    *opts.toolPermitVersion,
		RootRef:          *opts.toolRootRef,
		Capability:       h.capabilityAuthorizer,
		CapabilityCaller: h.capabilityCaller,
	}, startupGrant.Scope)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tool seam: %v\n", err)
		return 2
	}
	h.toolSeam = toolSeam
	return 0
}

// buildRunService selects the fail-closed model path, the optional signal sink
// and the optional LLM title service, then builds and recovers the turn/run
// service. Every failure keeps the original stderr text and exit status.
func (h *devHost) buildRunService(ctx context.Context, opts *devFlags) int {
	// M1-A2: the managed call adapter is the only model path. It is configured
	// exclusively from environment variables and fails closed when the Router
	// connection configuration is absent; there is no silent fake-model fallback
	// in the development host. Turn/run facts go to the durable PostgreSQL
	// authority whenever that backend is the selected one; on the SQLite
	// bootstrap path they are process-local.
	h.model, h.modelLine = selectModel()
	// The turn signal trace is an optional audit seam. It is enabled only on
	// the PostgreSQL path: the SQLite bootstrap store has no signal schema and
	// startup never migrates or creates partitions, so the bootstrap path emits
	// no signal at all.
	h.signalSink, h.signalLine = selectSignalSink(h.signalDB)
	titleGen, titleLine, err := selectTitleGenerator(*opts.titleLLM)
	if err != nil {
		fmt.Fprintf(os.Stderr, "title LLM: %v\n", err)
		return 2
	}
	h.titleLine = titleLine
	titleScheduler, code := h.assembleTitleService(titleGen)
	if code != 0 {
		return code
	}
	h.titleScheduler = titleScheduler
	compactionConfig, compactionLine, err := selectCompaction(*opts.compaction, *opts.compactionThreshold, func() { h.modelCalls.Add(1) })
	if err != nil {
		fmt.Fprintf(os.Stderr, "compaction: %v\n", err)
		return 2
	}
	h.compactionLine = compactionLine
	// Thinking is trusted host configuration: the default is disabled and an
	// enabled mode requires a valid effort from the closed low/high/max set.
	// Invalid values fail startup before any run can reach a provider; the run
	// service binds the normalized snapshot immutably for every round.
	thinking, thinkErr := runflow.LoadThinkingSnapshot(os.Getenv)
	if thinkErr != nil {
		fmt.Fprintf(os.Stderr, "thinking configuration: %v\n", thinkErr)
		return 2
	}
	runConfig := runflow.Config{
		Model:            h.model,
		Counters:         h.runCounters(),
		ToolExecutor:     h.toolSeam.Executor,
		ToolPermit:       h.toolSeam.Permit,
		ToolDefinitions:  h.toolSeam.Definitions,
		Capability:       h.toolSeam.Capability,
		CapabilityCaller: h.toolSeam.CapabilityCaller,
		Compaction:       compactionConfig,
		Thinking:         thinking,
	}
	if code := h.wireSkills(ctx, opts, &runConfig); code != 0 {
		return code
	}
	if code := h.applyMCP(&runConfig); code != 0 {
		return code
	}
	if err := h.applyRunBackend(&runConfig); err != nil {
		fmt.Fprintf(os.Stderr, "build turn/run service: %v\n", err)
		return 1
	}
	runService, err := runflow.NewService(runConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build turn/run service: %v\n", err)
		return 1
	}
	h.runService = runService
	if recovered, err := h.runService.Recover(ctx, h.startupGrant.Scope); err != nil {
		fmt.Fprintf(os.Stderr, "recover open runs: %v\n", err)
		return 1
	} else if recovered > 0 {
		log.Printf("recovered %d open run(s) as unknown after restart", recovered)
	}
	if h.journalStore != nil {
		h.startJournalDispatcher()
	}
	return 0
}

// applyRunBackend selects the durable journal run backend on the PostgreSQL
// path (ExecutionJournal owns run facts and the audit outbox; the legacy
// synchronous SignalSink is not injected) or the legacy store path otherwise.
func (h *devHost) applyRunBackend(cfg *runflow.Config) error {
	if pool, ok := h.signalDB.(*pgstore.Pool); ok && pool != nil {
		return h.buildJournalRunConfig(pool, cfg)
	}
	cfg.Store = h.backend
	cfg.Signals = h.signalSink
	return nil
}

// assembleTitleService builds the optional automatic-title service. The close
// order stays: run service first, then the title service, then the backend.
func (h *devHost) assembleTitleService(titleGen titlegen.Generator) (devhttp.TitleScheduler, int) {
	if titleGen == nil {
		return nil, 0
	}
	titleService, err := titlegen.NewService(h.backend, titleGen, titlegen.Config{
		OnModelCall: func() { h.modelCalls.Add(1) },
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "title LLM: %v\n", err)
		return nil, 1
	}
	h.titleService = titleService
	return titleService, 0
}

// buildJournalRunConfig assembles the journal-backed M2/M1 run configuration:
// an owned JournalStore with the outbox projector and the same-transaction
// legacy mirror, the scope owner fence acquired at startup, and the legacy
// mirror read model. The synchronous SignalSink is deliberately not set.
func (h *devHost) buildJournalRunConfig(pool *pgstore.Pool, cfg *runflow.Config) error {
	js := pgstore.NewJournal(pool,
		pgstore.WithProjector(journalaudit.New(signallog.NewWriter(pool))),
		pgstore.WithLegacyMirror(),
	)
	// Owner acquisition is bounded: a stuck ownership lock fails startup
	// closed instead of hanging the host forever.
	ownerCtx, cancel := context.WithTimeout(context.Background(), journalStartupTimeout)
	defer cancel()
	fence, err := js.AcquireOwner(ownerCtx, string(h.startupGrant.Scope))
	if err != nil {
		_ = js.Close()
		return fmt.Errorf("acquire journal owner: %w", err)
	}
	reader, ok := h.backend.(runflow.TurnReader)
	if !ok {
		_ = js.Close()
		return errors.New("the PostgreSQL backend does not expose the run reader")
	}
	h.journalStore = js
	h.journalPool = pool
	h.journalFence = fence
	cfg.Journal = js
	cfg.Fence = fence
	cfg.Reader = reader
	h.signalLine = "signal audit: enabled (M2 turns commit ExecutionJournal facts and an audit outbox; the background dispatcher projects one trace per turn into signal.signal_log; partitions come from vera-agent-maintain)"
	return nil
}

// journalDispatchInterval is the outbox dispatcher cadence of the dev host.
const journalDispatchInterval = 100 * time.Millisecond

// journalStartupTimeout bounds the startup owner acquisition and the
// dispatcher's per-round drain so neither can hang the host.
const (
	journalStartupTimeout     = 15 * time.Second
	journalDispatchTimeout    = 30 * time.Second
	journalFailureLogInterval = 30 * time.Second
)

// startJournalDispatcher runs the outbox projector in the background. The
// dispatcher never holds journal stream/trace locks: it reads due outbox rows,
// appends the committed Signal through the signallog writer, and updates only
// the outbox delivery metadata. A projection failure grows the visible gap and
// never blocks a journal commit or changes a committed terminal outcome.
func (h *devHost) startJournalDispatcher() {
	ctx, cancel := context.WithCancel(context.Background())
	h.journalCancel = cancel
	h.journalDone = make(chan struct{})
	go func() {
		defer close(h.journalDone)
		ticker := time.NewTicker(journalDispatchInterval)
		defer ticker.Stop()
		var lastFailureLog time.Time
		for {
			drainCtx, drainCancel := context.WithTimeout(ctx, journalDispatchTimeout)
			_, err := h.journalStore.Drain(drainCtx, 64)
			drainCancel()
			// A projection gap can persist for many rounds; rate-limit the log
			// line so a broken projection cannot flood the host output while
			// the outbox gap/attempt counters remain the visible truth.
			if err != nil && ctx.Err() == nil && time.Since(lastFailureLog) >= journalFailureLogInterval {
				lastFailureLog = time.Now()
				log.Printf("journal dispatcher: outbox projection interrupted (class=gap); the gap stays visible")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// selectSurfaces assembles the optional M3 controlled-change surface and the
// optional stage-3 group-run surface from host-only flags. A failed M3 shell
// selection keeps its classified exit status (m3ShellExitCode).
func (h *devHost) selectSurfaces(ctx context.Context, opts *devFlags) int {
	var m3Journal *devhttp.M3JournalConfig
	if h.journalStore != nil {
		built, err := h.buildM3JournalConfig()
		if err != nil {
			fmt.Fprintf(os.Stderr, "build M3 journal assembly: %v\n", err)
			return 1
		}
		m3Journal = built
	}
	// M3 host surface: host-only configuration of the controlled-change
	// worktree lifecycle, the task-bound run seams, the declared execution tiers,
	// the policy audit sink and the optional bounded shell grant. A request can
	// never name or widen any of it; an incomplete M3 flag set keeps the whole
	// /m3 namespace not configured and a shell flag that cannot be enabled fails
	// startup explicitly (selectM3Surface owns the validation and the startup
	// line).
	m3Config, m3Line, m3Err := selectM3SurfaceForHost(ctx, m3SurfaceFlags{
		worktreeBase:     *opts.m3WorktreeBase,
		targetRepo:       *opts.m3TargetRepo,
		manifestPath:     *opts.m3VerifyManifest,
		reviewerVerdict:  *opts.m3PrecheckReviewer,
		fileTier:         *opts.m3FileTier,
		networkTier:      *opts.m3NetworkTier,
		shellWriteDomain: *opts.m3ShellWriteDomain,
		shellBackend:     *opts.m3ShellBackend,
	}, h.model, h.runCounters(), h.signalDB, m3Journal)
	if m3Err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", m3Err)
		return m3ShellExitCode(m3Err)
	}
	// The host-scope journal owner (vera-agent-host) is acquired lazily ONLY
	// when the M3 journal surface is actually enabled. An M2-only PostgreSQL
	// devhost never takes that process-global scope, so it cannot be blocked by
	// another host's M3 surface.
	if err := h.attachM3HostOwner(ctx, m3Config); err != nil {
		fmt.Fprintf(os.Stderr, "acquire M3 host journal owner: %v\n", err)
		return 1
	}
	if m3Config != nil {
		m3Config.Capability = h.capabilityAuthorizer
		m3Config.CapabilityCaller = h.capabilityCaller
		thinking, thinkErr := runflow.LoadThinkingSnapshot(os.Getenv)
		if thinkErr != nil {
			fmt.Fprintf(os.Stderr, "thinking configuration: %v\n", thinkErr)
			return 2
		}
		m3Config.Thinking = thinking
	}
	h.m3Config, h.m3Line = m3Config, m3Line

	// Stage-3 group run surface: the dev-only POST /group/runs entry. Everything
	// a request must not widen (workspace, roster files, permit scope, model) is
	// host configuration selected here. The surface requires the PostgreSQL
	// backend twice: the group audit chain needs the signal_log writer and the
	// progress state needs the exec layer, which the SQLite bootstrap backend
	// explicitly does not have. An incomplete configuration leaves the route in
	// the explicit 503 not_configured state instead of a half-enabled surface.
	h.groupConfig, h.groupLine, h.groupWriteLine = selectGroupHost(*opts.groupWorkspaceRoot, *opts.groupFileA, *opts.groupFileB,
		h.backend, h.signalSink, h.model, h.startupGrant.Scope, h.capabilityAuthorizer, h.capabilityCaller)
	return 0
}

// buildM3JournalConfig assembles the ExecutionJournal-backed M3 surface pieces
// owned by the composition root: the same JournalStore/access-scope fence the
// M2 run path uses, a ControlledChange ChangeStore that commits domain rows and
// case facts in one PostgreSQL transaction, and the run reader. The host-scope
// fence is attached later by attachM3HostOwner only when the M3 surface is
// actually enabled.
func (h *devHost) buildM3JournalConfig() (*devhttp.M3JournalConfig, error) {
	if h.journalStore == nil || h.journalPool == nil {
		return nil, errors.New("the journal host is not assembled")
	}
	reader, ok := h.backend.(runflow.TurnReader)
	if !ok {
		return nil, errors.New("the PostgreSQL backend does not expose the run reader")
	}
	store, err := pgstore.NewChangeStore(h.journalPool, h.journalStore, h.journalFence)
	if err != nil {
		return nil, fmt.Errorf("build controlled-change journal store: %w", err)
	}
	return &devhttp.M3JournalConfig{
		Journal: h.journalStore, Store: store,
		RunReader: reader, CaseStreams: h.journalStore,
		EnsureCaseStream: store,
		Fence:            h.journalFence,
		EnsureRunSession: store.EnsureRunSession,
	}, nil
}

// attachM3HostOwner acquires the process-global vera-agent-host scope owner
// fence for an enabled M3 journal surface and attaches it to the surface
// config. It is a no-op when the M3 surface is disabled (nil config) or uses a
// non-journal legacy path, so an M2-only devhost is never blocked on that
// scope. Multiple M3 hosts in one PostgreSQL database are intentionally
// mutually exclusive on the host scope (D8 single-writer host declaration).
func (h *devHost) attachM3HostOwner(ctx context.Context, cfg *devhttp.M3HostConfig) error {
	if cfg == nil || cfg.Journal == nil {
		return nil
	}
	if h.journalStore == nil {
		return errors.New("the journal-backed M3 surface requires the journal host")
	}
	ownerCtx, cancel := context.WithTimeout(ctx, journalStartupTimeout)
	defer cancel()
	fence, err := h.journalStore.AcquireOwner(ownerCtx, devhttp.M3PolicyHostScope)
	if err != nil {
		return fmt.Errorf("acquire M3 host journal owner: %w", err)
	}
	cfg.Journal.HostFence = fence
	return nil
}

// listen opens the loopback listener and derives its Host allowlist. A
// non-loopback listener or an empty allowlist closes the listener and fails
// startup instead of serving.
func (h *devHost) listen(addr string) int {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		return 1
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.IsLoopback() {
		_ = listener.Close()
		fmt.Fprintf(os.Stderr, "refusing non-loopback listener %q\n", listener.Addr())
		return 1
	}
	hostAllowlist := devhttp.HostAllowlistFromAddr(listener.Addr())
	if len(hostAllowlist) == 0 {
		_ = listener.Close()
		fmt.Fprintln(os.Stderr, "refusing start: listener address yielded no Host allowlist")
		return 1
	}
	h.listener = listener
	h.hostAllowlist = hostAllowlist
	return 0
}

// buildHandler completes the wire-facing configuration and builds the HTTP
// handler. A handler refusal closes the listener and exits 1.
func (h *devHost) buildHandler(accessFile *devhttp.AccessFile) int {
	handlerConfig := hostWireConfig(devhttp.Config{
		Enabled:       true,
		Gate:          h.gate,
		Titles:        h.titleScheduler,
		Skills:        h.skillHostConfig(),
		Runs:          h.runService,
		Reviews:       h.backend,
		M3:            h.m3Config,
		Group:         h.groupConfig,
		InstanceID:    h.instanceID,
		HostAllowlist: h.hostAllowlist,
		Access:        accessFile,
		Counters:      devhttp.Counters{ModelCalls: &h.modelCalls, ToolCalls: &h.toolCalls},
	}, h.source, h.backend)
	h.handlerConfig = handlerConfig
	handler, err := devhttp.NewHandler(handlerConfig)
	if err != nil {
		_ = h.listener.Close()
		fmt.Fprintf(os.Stderr, "build handler: %v\n", err)
		return 1
	}
	if h.mcp != nil {
		handler = h.mcp.refreshBeforeHandler(handler)
	}
	h.server = newDevHTTPServer(handler)
	return 0
}

// serve wires graceful shutdown, logs every startup line in the original order
// and serves the listener until shutdown or a serve failure.
func (h *devHost) serve(ctx context.Context) int {
	srv := h.server
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	h.logStartup()
	if err := srv.Serve(h.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "serve failed")
		return 1
	}
	return 0
}

// logStartup prints the assembled host's startup lines. Their text and order
// are the startup contract: existing acceptance checks and operators read them.
func (h *devHost) logStartup() {
	log.Printf("!!! DEVELOPMENT ONLY: loopback-only, access-file-scoped, no isolation !!!")
	log.Printf("agent instance id: %s", h.instanceID)
	log.Printf("access file: %s", h.accessPath)
	// The status line is decided once, together with the backend, by
	// openBackend. It is never inferred from the schema version: a bootstrap
	// schema that happened to reach the PostgreSQL version number must not be
	// logged as PostgreSQL.
	log.Printf("store: %s (internal schema version %d; wire schema_version %d)",
		h.statusLine, h.backend.SchemaVersion(), h.handlerConfig.SchemaVersion)
	capabilities := h.backend.Capabilities()
	if capabilities.DurableRuns {
		log.Printf("turn/run facts: durable (PostgreSQL authority)")
	} else {
		log.Printf("turn/run facts: process-local in-memory (durable PostgreSQL is the acceptance authority)")
	}
	if capabilities.DurableReviews {
		log.Printf("review decisions: durable (%s)", h.source)
	} else {
		log.Printf("review decisions: process-local in-memory")
	}
	if capabilities.ExecLayer {
		log.Printf("exec layer: task plans and append-only steps (%s)", h.source)
	} else {
		log.Printf("exec layer: unavailable (%s); the agent group requires PostgreSQL", h.source)
	}
	log.Printf("%s", h.modelLine)
	log.Printf("%s", h.titleLine)
	log.Printf("%s", h.compactionLine)
	log.Printf("%s", h.signalLine)
	log.Printf("%s", h.toolSeam.StatusLine())
	log.Printf("%s", h.capabilityStatusLine())
	log.Printf("%s", h.m3Line)
	logGroupStartup(h.groupLine, h.groupWriteLine)
	if h.skillsLine != "" {
		log.Printf("%s", h.skillsLine)
	}
	if h.mcp != nil && h.mcp.line != "" {
		log.Printf("%s", h.mcp.line)
	}
	log.Printf("listening on http://%s", h.listener.Addr().String())
}

// logGroupStartup prints the bounded group startup lines from the assembled
// host's startup logging.
func logGroupStartup(line, writeLine string) {
	log.Printf("%s", line)
	if writeLine != "" {
		log.Printf("%s", writeLine)
	}
}

// newDevHTTPServer assembles the development HTTP server. Its write deadline is
// derived from the group worker timeout (devWriteTimeout): a synchronous
// /group/runs request must still be able to deliver its result after the group
// run settles. The read deadlines bound request intake only and are unrelated
// to the group window.
func newDevHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      devWriteTimeout,
		IdleTimeout:       60 * time.Second,
	}
}

// selectModel returns the one model path of the development host. With a
// complete Router connection configuration it returns the managed call adapter;
// otherwise it returns a fail-closed model that performs no I/O. The returned
// log line names the selected path and never a configured value.
func selectModel() (runflow.Model, string) {
	cfg, err := managedcall.LoadConfig(os.Getenv)
	if err != nil {
		// The error names only missing/invalid environment variables. A turn on
		// this path fails closed before any Router request is sent.
		return managedcall.NewUnavailable(err), fmt.Sprintf(
			"M1-A2 model: fail-closed, Router configuration unavailable (%v); managed turns fail without contacting a Router", err)
	}
	adapter, err := managedcall.NewAdapter(cfg)
	if err != nil {
		// NewAdapter repeats the same value-free validation; reaching this branch
		// would mean a configuration bug, so fail closed as well.
		return managedcall.NewUnavailable(err), fmt.Sprintf(
			"M1-A2 model: fail-closed, Router configuration unusable (%v)", err)
	}
	return adapter, "M1-A2 model: managed call adapter over the configured Router (Router URL and credential values are not logged)"
}

// selectTitleGenerator builds the optional LLM title generator. It is off by
// default: the first-input title stays deterministic and the M1/acceptance
// evidence that asserts model_calls=0 remains valid. The explicit --title-llm
// opt-in requires a complete Router configuration and fails startup closed
// without one instead of silently disabling the requested behaviour. The
// generator reuses the same Router configuration as a turn and introduces no
// second provider credential; the log line names no configured value.
func selectTitleGenerator(enabled bool) (titlegen.Generator, string, error) {
	if !enabled {
		return nil, "title LLM: disabled (default; the first-input title stays deterministic and model_calls stays 0)", nil
	}
	cfg, err := managedcall.LoadConfig(os.Getenv)
	if err != nil {
		return nil, "", fmt.Errorf("Router configuration unavailable: %w", err)
	}
	adapter, err := managedcall.NewAdapter(cfg)
	if err != nil {
		return nil, "", fmt.Errorf("Router configuration unusable: %w", err)
	}
	gen, err := titlegen.NewRouterGenerator(adapter)
	if err != nil {
		return nil, "", err
	}
	return gen, "title LLM: enabled (first-input title only; failures keep the deterministic title)", nil
}

// compactionGovernanceVersion names the context governance version of this
// development assembly. It enters the snapshot prefix hash and the stable
// derived-segment id; it is a fixed host constant, not request data.
const compactionGovernanceVersion = "dev-context-v1"

// selectCompaction builds the optional auto-compaction policy at the assembly
// layer. "off" (the default) injects no Compaction config at all, so the run
// service builds no snapshot and invokes no Compactor (zero compaction model
// calls). "llm-summary-v0" requires the configured Router and an explicit
// positive threshold; "noop" requires an explicit positive threshold and never
// calls a model. There is no invented default threshold.
func selectCompaction(mode string, thresholdBytes int64, onModelCall func()) (*runflow.CompactionConfig, string, error) {
	if mode == "" || mode == "off" {
		return nil, "compaction: disabled (default; no automatic compaction and no extra model calls)", nil
	}
	if mode != compaction.NameNoop && mode != compaction.NameLLMSummaryV0 {
		return nil, "", fmt.Errorf("unknown compaction mode %q (want off, %s or %s)", mode, compaction.NameLLMSummaryV0, compaction.NameNoop)
	}
	if thresholdBytes <= 0 {
		return nil, "", fmt.Errorf("compaction %q requires --compaction-threshold-bytes > 0", mode)
	}
	config := &runflow.CompactionConfig{ThresholdBytes: thresholdBytes, GovernanceVersion: compactionGovernanceVersion}
	switch mode {
	case compaction.NameNoop:
		config.Compactor = compaction.Noop{}
	case compaction.NameLLMSummaryV0:
		routerCfg, err := managedcall.LoadConfig(os.Getenv)
		if err != nil {
			return nil, "", fmt.Errorf("Router configuration unavailable: %w", err)
		}
		adapter, err := managedcall.NewAdapter(routerCfg)
		if err != nil {
			return nil, "", fmt.Errorf("Router configuration unusable: %w", err)
		}
		component, err := compaction.NewLLMSummaryV0(adapter, compaction.LLMSummaryConfig{OnModelCall: onModelCall})
		if err != nil {
			return nil, "", err
		}
		config.Compactor = component
	}
	line, err := compactionAssemblyLine(config)
	if err != nil {
		return nil, "", err
	}
	return config, line, nil
}

// compactionAssemblyLine builds the startup record from the selected
// component's own Descriptor (doc34 §2: component version + capability
// declaration + target environment). It never hardcodes a component's name,
// version or capabilities; a component without a descriptor is refused rather
// than logged with invented metadata.
func compactionAssemblyLine(config *runflow.CompactionConfig) (string, error) {
	if config == nil || config.Compactor == nil {
		return "", fmt.Errorf("compaction assembly needs a compactor")
	}
	descriptor, ok := compaction.Describe(config.Compactor)
	if !ok {
		return "", fmt.Errorf("compaction component %T has no descriptor (name/version/capabilities cannot be recorded)", config.Compactor)
	}
	return fmt.Sprintf("compaction: enabled compactor=%s version=%s env=dev-host derives_segment=%t managed_model_call=%t threshold_bytes=%d",
		descriptor.Name, descriptor.Version, descriptor.DerivesSegment, descriptor.ManagedModelCall, config.ThresholdBytes), nil
}

// selectM3Host assembles the optional M3 controlled-change host surface. Every
// item is host configuration: a missing or unusable item leaves the whole /m3
// namespace explicitly not configured (one startup log line names the missing
// flag or the unusable item), never a half-enabled surface. Startup validates
// everything the first request would otherwise discover: the target repository
// must be the real Git work tree root, the worktree base must be outside it, and
// the fixed-verification manifest must contain the mandatory check_script entry.
// Absolute host paths are never echoed into the log line.
func selectM3Host(worktreeBase, targetRepo, manifestPath, reviewerVerdict string) (*devhttp.M3HostConfig, string) {
	reviewer, err := selectM3Reviewer(reviewerVerdict)
	if err != nil {
		return nil, "M3 host surface: not configured (" + err.Error() + ")"
	}
	var missing []string
	if strings.TrimSpace(worktreeBase) == "" {
		missing = append(missing, "--m3-worktree-base")
	}
	if strings.TrimSpace(targetRepo) == "" {
		missing = append(missing, "--m3-target-repo")
	}
	if strings.TrimSpace(manifestPath) == "" {
		missing = append(missing, "--m3-verify-manifest")
	}
	if len(missing) > 0 {
		return nil, "M3 host surface: not configured (missing " + strings.Join(missing, ", ") + ")"
	}
	// The target repository is host configuration, so an unusable one must fail
	// at startup as not_configured instead of turning every open into an error.
	resolvedRepo, err := validateM3TargetRepo(targetRepo)
	if err != nil {
		return nil, "M3 host surface: not configured (" + err.Error() + ")"
	}
	host, err := m3workspace.NewHost(worktreeBase)
	if err != nil {
		return nil, "M3 host surface: not configured (worktree base is unusable)"
	}
	resolvedBase, err := filepath.EvalSymlinks(worktreeBase)
	if err != nil {
		return nil, "M3 host surface: not configured (worktree base is unusable)"
	}
	if m3PathWithin(resolvedRepo, resolvedBase) {
		return nil, "M3 host surface: not configured (worktree base must not be inside the target repository)"
	}
	manifest, err := loadM3VerifyManifest(manifestPath)
	if err != nil {
		return nil, "M3 host surface: not configured (" + err.Error() + ")"
	}
	// m3verify tolerates a manifest without a check_script entry, but a task can
	// then only ever record not_run; that is an unusable host configuration, not
	// an enabled surface.
	if _, ok := manifest.CheckEntry(); !ok {
		return nil, "M3 host surface: not configured (verification manifest must contain a check_script entry)"
	}
	line := "M3 host surface: enabled (development-only, process-local; tasks and evidence are lost on restart)"
	if reviewer == nil {
		line += "; precheck semantic reviewer: none (the precheck route answers 503 not_configured)"
	} else {
		line += "; precheck semantic reviewer: dev-fixed-" + reviewerVerdict + " (development-only test seam)"
	}
	return &devhttp.M3HostConfig{
		Host:           host,
		TargetRepo:     targetRepo,
		Verifier:       m3verify.New(nil),
		VerifyManifest: manifest,
		Reviewer:       reviewer,
	}, line
}

// selectM3Tiers applies the declared execution permission tiers of the
// task-bound runs on top of the task-contract derived baseline. Empty flags keep
// the baseline axis (the task contract explicitly grants its write domain,
// network none and shared-host), so declaring one axis never silently resets
// another to the generic default. shellExposed marks a configured shell grant;
// the file axis is partial only when that mount can actually execute under the
// resulting grant (workspace-write + enforceable network), never merely because
// the grant exists. The generic no-contract default (execpolicy.DefaultTiers) is
// read-only / none / shared-host. A value outside the closed set, or one this
// phase cannot enforce, fails the M3 surface closed at startup instead of being
// silently narrowed.
func selectM3Tiers(fileValue, networkValue string, shellExposed bool) (*execpolicy.Tiers, string, error) {
	tiers, err := execpolicy.OverrideTiers(execpolicy.TaskContractTiers(), fileValue, networkValue, "")
	if err != nil {
		return nil, "", fmt.Errorf("execution tier flags are not in the closed set: %w", err)
	}
	if err := tiers.ValidateForHost(); err != nil {
		return nil, "", fmt.Errorf("execution tier flags are not usable: %w", err)
	}
	derivation := "derived: the task contract grants workspace-write; empty flags keep the contract baseline"
	if strings.TrimSpace(fileValue) != "" || strings.TrimSpace(networkValue) != "" {
		derivation = "declared: empty axes keep the task-contract baseline"
	}
	filePartial := execpolicy.FileMountPartial(tiers, shellExposed)
	return &tiers, "execution policy: tiers " + tiers.String() + " (" + derivation + "); enforcement " + execpolicy.EnforcementStatement(tiers, filePartial), nil
}

// groupExecBackend is the minimal persistence surface the group host needs: the
// exec-layer store plus the capability flag that says whether the backend really
// supports it. *pgstore.Store satisfies it through store.Backend; a test can
// build a small fake without a database.
type groupExecBackend interface {
	execstore.Store
	Capabilities() store.Capabilities
}

// selectGroupHost assembles the optional stage-3 group-run surface. Every item is
// host configuration: the workspace root, the two roster files, the permit scope,
// the model and the PostgreSQL exec/audit seams. A missing or unusable item
// leaves the whole /group surface explicitly not configured (one startup log line
// names the reason), never a half-enabled one: the group must never run without
// its audit root or without durable progress state.
func selectGroupHost(workspaceRoot, fileA, fileB string, backend groupExecBackend,
	signals runflow.SignalSink, model runflow.Model, scope sessioninput.Scope,
	capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller) (*devhttp.GroupHostConfig, string, string) {
	var missing []string
	if strings.TrimSpace(workspaceRoot) == "" {
		missing = append(missing, "--group-workspace-root")
	}
	if strings.TrimSpace(fileA) == "" {
		missing = append(missing, "--group-file-a")
	}
	if strings.TrimSpace(fileB) == "" {
		missing = append(missing, "--group-file-b")
	}
	if len(missing) > 0 {
		return nil, "group run: not configured (missing " + strings.Join(missing, ", ") + ")", ""
	}
	if signals == nil {
		return nil, "group run: not configured (no PostgreSQL signal_log writer; the group audit chain requires PostgreSQL)", ""
	}
	if backend == nil || !backend.Capabilities().ExecLayer {
		return nil, "group run: not configured (the exec layer requires PostgreSQL; the SQLite bootstrap backend has none)", ""
	}
	roster := []group.Member{
		{ID: groupWorkerOne, File: fileA},
		{ID: groupWorkerTwo, File: fileB},
	}
	// The group and the host share one counting wrapper: the host writes the
	// external request root through it and the group writes its subtree through
	// the same instance, so after a failed run the host can tell whether the
	// trace holds anything beyond that root (#398).
	groupSignals := devhttp.NewGroupSignalSink(signals)
	runner, err := group.NewRunner(group.Config{
		Roster:         roster,
		NewWorker:      groupWorkerFactory(model, scope, workspaceRoot, backend, capability, caller),
		Signals:        groupSignals,
		Exec:           backend,
		Scope:          scope,
		WorkspaceRoot:  workspaceRoot,
		WorkerTimeout:  groupWorkerTimeout,
		ProjectID:      bootstrapPlanProjectID,
		OwnerSubjectID: bootstrapPlanOwnerSubject,
	})
	if err != nil {
		return nil, "group run: not configured (group configuration is unusable: " + err.Error() + ")", ""
	}
	line := "group run: enabled (development-only, synchronous; workers=2, worker_timeout=" +
		groupWorkerTimeout.String() + "; PostgreSQL exec layer and signal audit)"
	return &devhttp.GroupHostConfig{Runner: runner, Signals: groupSignals}, line, groupWriteTimeoutLine()
}

// groupWriteTimeoutLine reports the dev server write deadline and the group
// worker window it is derived from. It is a separate bounded startup line on
// purpose: the long-standing "group run: enabled" line is the S3 acceptance
// substring in the main repository (scripts/acceptance/real_group.py
// GROUP_STARTUP) and stays byte-identical.
func groupWriteTimeoutLine() string {
	return "group write timeout: " + devWriteTimeout.String() +
		" (derived from worker_timeout=" + groupWorkerTimeout.String() + ")"
}

// groupWorkerFactory builds the runflow-backed worker of one roster member. The
// model, permit scope, workspace and exec store are host-bound; a request can
// never name or widen them. The worker deliberately runs without a signal sink so
// its turn cannot open a second trace.
func groupWorkerFactory(model runflow.Model, scope sessioninput.Scope, workspaceRoot string, steps execstore.Store,
	capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller) group.WorkerFactory {
	return func(group.Member) (group.Worker, error) {
		return group.NewRunflowWorker(model, scope, workspaceRoot, steps, capability, caller)
	}
}

// groupWorkerOne and groupWorkerTwo are the fixed stage-3 roster ids.
const (
	groupWorkerOne = "worker-1"
	groupWorkerTwo = "worker-2"
)

// validateM3TargetRepo validates that targetRepo is the root of a real Git work
// tree and returns its resolved real path. The comparison mirrors
// m3workspace.resolveTargetRepo: the resolved configured path must equal the
// resolved `git rev-parse --show-toplevel` path (case-insensitively, because the
// same directory can be spelled with different case on Windows). A plain
// directory, a repository subdirectory and a broken path are all unusable. The
// error text never contains the configured path.
func validateM3TargetRepo(targetRepo string) (string, error) {
	if strings.TrimSpace(targetRepo) == "" {
		return "", errors.New("target repository is required")
	}
	if !filepath.IsAbs(targetRepo) {
		return "", errors.New("target repository must be an absolute path")
	}
	resolved, err := filepath.EvalSymlinks(targetRepo)
	if err != nil {
		return "", errors.New("target repository cannot be resolved")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", errors.New("target repository is not a directory")
	}
	command := exec.Command("git", "-C", resolved, "rev-parse", "--show-toplevel")
	command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "PAGER=cat", "LC_ALL=C")
	out, err := command.Output()
	if err != nil {
		return "", errors.New("target repository is not a Git work tree root")
	}
	top, err := filepath.EvalSymlinks(filepath.Clean(filepath.FromSlash(strings.TrimSpace(string(out)))))
	if err != nil {
		return "", errors.New("target repository work tree root cannot be resolved")
	}
	if !strings.EqualFold(filepath.Clean(top), filepath.Clean(resolved)) {
		return "", errors.New("target repository must be the Git work tree root itself")
	}
	return filepath.Clean(resolved), nil
}

// m3PathWithin reports whether candidate is root itself or below it.
func m3PathWithin(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// selectM3Reviewer maps the flag value onto the development-only deterministic
// semantic seam. "none" means no reviewer (the precheck route is not configured),
// never a fake acceptance.
func selectM3Reviewer(verdict string) (m3precheck.SemanticModel, error) {
	if verdict == "none" {
		return nil, nil
	}
	reviewer, err := devhttp.NewFixedReviewer(verdict)
	if err != nil {
		return nil, err
	}
	return reviewer, nil
}

// loadM3VerifyManifest reads and validates one fixed-verification manifest file.
// Its error text never contains the configured path.
func loadM3VerifyManifest(path string) (m3verify.Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return m3verify.Manifest{}, errors.New("verification manifest file cannot be read")
	}
	var manifest m3verify.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return m3verify.Manifest{}, errors.New("verification manifest file is not valid JSON")
	}
	if err := manifest.Validate(); err != nil {
		return m3verify.Manifest{}, errors.New("verification manifest content is invalid")
	}
	return manifest, nil
}

// selectSignalSink assembles the optional turn signal trace seam. signalDB is
// non-nil only on the PostgreSQL backend (openBackend owns that decision), so
// the SQLite bootstrap path returns a nil sink and the run service generates no
// trace id and writes no signal. The returned log line never names a DSN.
func selectSignalSink(signalDB signallog.DB) (runflow.SignalSink, string) {
	if signalDB == nil {
		return nil, "signal audit: disabled (no PostgreSQL signal_log writer; the SQLite bootstrap path emits no signals)"
	}
	return runsignals.New(signallog.NewWriter(signalDB)),
		"signal audit: enabled (one trace per turn into signal.signal_log; partitions come from vera-agent-maintain)"
}

// openBackend selects the persistence backend and returns it together with the
// signal-log transaction seam (nil on the SQLite/bootstrap path), the origin
// label its receipts must carry and the startup status line that names it. With
// VERA_AGENT_PG_DSN set, the PostgreSQL backend is connected and
// readiness-checked exactly as before. With it unset, the single-user SQLite
// bootstrap store is opened (creating the file and schema on first use), so the
// Agent runs with no external service. The SQLite bootstrap deadline comes from
// sqlitestore.DefaultBootstrapTimeout unless
// VERA_AGENT_SQLITE_BOOTSTRAP_TIMEOUT selects another bounded window, and the
// bootstrap is bound to ctx so SIGINT cancels it instead of waiting out the
// deadline.
func openBackend(ctx context.Context) (store.Backend, signallog.DB, string, string, error) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		path := os.Getenv(sqlitePathEnv)
		if path == "" {
			path = sqlitestore.DefaultFileName
		}
		timeout, err := selectBootstrapTimeout(os.Getenv)
		if err != nil {
			return nil, nil, "", "", err
		}
		b, err := sqlitestore.OpenContext(ctx, path, timeout)
		if err != nil {
			return nil, nil, "", "", err
		}
		log.Printf("%s", sqlitestore.StatusLine)
		log.Printf("bootstrap store file: %s; bootstrap deadline: %s", b.Path(), timeout)
		return b, nil, sqlitestore.SourceLabel, sqlitestore.StatusLine, nil
	}

	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		return nil, nil, "", "", err
	}
	if err := pool.Connect(ctx); err != nil {
		pool.Close()
		return nil, nil, "", "", err
	}
	if err := pool.Check(ctx); err != nil {
		pool.Close()
		return nil, nil, "", "", fmt.Errorf("%w (run the explicit maintenance command with -migrate before starting this host)", err)
	}
	return pool.NewStore(), pool, pgstore.SourceLabel, "PostgreSQL", nil
}

// selectBootstrapTimeout resolves the SQLite bootstrap deadline from the dev
// host's environment. An empty value keeps sqlitestore.DefaultBootstrapTimeout.
// A non-empty value must be a positive Go duration no larger than
// sqlitestore.MaxBootstrapTimeout: an unusable value is an explicit startup
// error naming the variable, never a silent clamp or a silently ignored typo,
// because the knob exists to bound startup failures (and an unbounded deadline
// would make a stuck open look like a hang). The two failure classes stay
// distinguishable: an unparsable value reports the time.ParseDuration cause, an
// out-of-range value reports the allowed window. Both echo the variable and the
// rejected value; the value is a duration, so echoing it carries no secret.
func selectBootstrapTimeout(getenv func(string) string) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(sqliteBootstrapTimeoutEnv))
	if raw == "" {
		return sqlitestore.DefaultBootstrapTimeout, nil
	}
	timeout, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s is not a Go duration (for example 30s or 2m), got %q: %w",
			sqliteBootstrapTimeoutEnv, raw, err)
	}
	if timeout <= 0 || timeout > sqlitestore.MaxBootstrapTimeout {
		return 0, fmt.Errorf("%s is outside the allowed window (0, %s], got %q",
			sqliteBootstrapTimeoutEnv, sqlitestore.MaxBootstrapTimeout, raw)
	}
	return timeout, nil
}

// hostWireConfig completes the wire-facing configuration of the development
// host from the selected backend and its decided source label. The host derives
// these two P00-01 fields here rather than inline in run, so the wiring itself is
// one small seam a default test can pin: Config.SchemaVersion must go through
// reportedSchemaVersion, never carry the backend's internal migration version.
// Each backend maps its internal version to its frozen contract value
// (PostgreSQL reports 4, the single-user SQLite bootstrap reports 1), so a
// migration cannot leak onto the wire; a source without a decided wire value
// yields 0, which devhttp.NewHandler refuses instead of publishing a guess.
func hostWireConfig(cfg devhttp.Config, source string, backend store.Backend) devhttp.Config {
	cfg.SchemaVersion = reportedSchemaVersion(source, backend.SchemaVersion())
	cfg.Source = source
	return cfg
}

// reportedSchemaVersion maps the selected backend's internal schema version to
// the schema_version the P00-01 wire reports. Both wire values are frozen
// contract values and deliberately do not follow internal migrations:
// agent-postgres reports 4 and agent-sqlite-bootstrap reports 1 (contract
// §5.1). An internal migration must never be reported as a wire value; a
// backend without a decided wire value returns 0, which the handler validation
// refuses instead of publishing a guessed value.
func reportedSchemaVersion(source string, internal int) int {
	switch source {
	case pgstore.SourceLabel:
		return pgstore.WireSchemaVersionFor(internal)
	case sqlitestore.SourceLabel:
		return sqlitestore.WireSchemaVersionFor(internal)
	default:
		return 0
	}
}

// failureClass renders a store error with its PostgreSQL failure class when one
// applies, and as a plain error otherwise.
func failureClass(err error) string {
	if class := pgstore.FailureClass(err); class != "error" {
		return class
	}
	return err.Error()
}
