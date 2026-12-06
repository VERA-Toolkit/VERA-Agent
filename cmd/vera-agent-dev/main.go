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
// It is not a production entry point. It starts only with an explicit
// --dev-unauthenticated flag, binds only to loopback, reads its trusted access
// basis from --access-file on every request, and never isolates callers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
)

const (
	dsnEnv        = "VERA_AGENT_PG_DSN"
	sqlitePathEnv = "VERA_AGENT_SQLITE_PATH"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("vera-agent-dev", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	devUnauthenticated := fs.Bool("dev-unauthenticated", false,
		"enable the development-only host (required)")
	addr := fs.String("addr", "127.0.0.1:0", "loopback listen address")
	agentInstance := fs.String("agent-instance", "",
		"agent instance id reported by GET /health; generated and logged when empty")
	accessPath := fs.String("access-file", "",
		"path to the owner-injected access file: {\"subject\",\"scope\",\"expires_at\"}")
	workspaceRoot := fs.String("workspace-root", "",
		"absolute workspace directory for the M2 read-only tool seam; empty disables the tool seam")
	toolPermitVersion := fs.Int("tool-permit-version", 0,
		"read-only range permit version; zero means 1 when --workspace-root is set")
	toolRootRef := fs.String("tool-root-ref", "",
		"opaque, non-secret root reference for the tool permit; empty means dev-workspace")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*devUnauthenticated {
		fmt.Fprintln(os.Stderr, "refusing to start: --dev-unauthenticated is required")
		fmt.Fprintln(os.Stderr, "this host is development-only, loopback-only and access-file-scoped")
		return 2
	}
	if err := devhttp.ValidateListenAddr(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "invalid listen address: %v\n", err)
		return 2
	}
	if *accessPath == "" {
		fmt.Fprintln(os.Stderr, "refusing to start: --access-file is required")
		return 2
	}

	// The access file must yield a current access basis at startup; otherwise
	// the host would serve nothing but denials.
	accessFile, err := devhttp.LoadAccessFile(*accessPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "access file is not usable: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Store selection: an explicit PostgreSQL DSN is the authoritative path.
	// Without one, the host falls back to the single-user SQLite bootstrap
	// store so that one device can run with zero external services. The SQLite
	// path is never an acceptance anchor.
	backend, source, statusLine, err := openBackend(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "store: %s\n", failureClass(err))
		return 1
	}
	defer func() { _ = backend.Close() }()
	reviewStore := openReviewStore(backend)

	instanceID := *agentInstance
	if instanceID == "" {
		instanceID, err = devhttp.NewInstanceID()
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate instance id: %v\n", err)
			return 1
		}
	}

	gate := sessioninput.NewGate(backend, nil, devhttp.AccessBasisVerifier)

	// The startup access read binds the tool permit to the trusted scope. The
	// HTTP host re-reads the file on every request, so a rotated/expired basis
	// still fails closed at request time rather than widening the permit.
	startupGrant, err := accessFile.Read()
	if err != nil {
		fmt.Fprintf(os.Stderr, "access file is not usable: %v\n", err)
		return 2
	}
	toolSeam, err := devhttp.BuildToolSeam(devhttp.ToolHostConfig{
		WorkspaceRoot: *workspaceRoot,
		PermitVersion: *toolPermitVersion,
		RootRef:       *toolRootRef,
	}, startupGrant.Scope)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tool seam: %v\n", err)
		return 2
	}

	// M1-A2: the managed call adapter is the only model path. It is configured
	// exclusively from environment variables and fails closed when the Router
	// connection configuration is absent; there is no silent fake-model fallback
	// in the development host. Turn/run facts go to the durable PostgreSQL
	// authority whenever that backend is the selected one; on the SQLite
	// bootstrap path they are process-local.
	model, modelLine := selectModel()
	runStore, durableRuns := openRunFlowStore(backend)
	var modelCalls, toolCalls atomic.Int64
	runService, err := runflow.NewService(runflow.Config{
		Store:           runStore,
		Model:           model,
		Counters:        runflow.Counters{ModelCalls: &modelCalls, ToolCalls: &toolCalls},
		ToolExecutor:    toolSeam.Executor,
		ToolPermit:      toolSeam.Permit,
		ToolDefinitions: toolSeam.Definitions,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "build turn/run service: %v\n", err)
		return 1
	}
	defer runService.Close()
	if recovered, err := runService.Recover(ctx, startupGrant.Scope); err != nil {
		fmt.Fprintf(os.Stderr, "recover open runs: %v\n", err)
		return 1
	} else if recovered > 0 {
		log.Printf("recovered %d open run(s) as unknown after restart", recovered)
	}

	listener, err := net.Listen("tcp", *addr)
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

	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          gate,
		Runs:          runService,
		Reviews:       reviewStore,
		InstanceID:    instanceID,
		HostAllowlist: hostAllowlist,
		Access:        accessFile,
		Counters:      devhttp.Counters{ModelCalls: &modelCalls, ToolCalls: &toolCalls},
		// The wire schema_version is not the internal migration version: each
		// connected backend reports its frozen P00-01 contract value (see
		// reportedSchemaVersion). Internal versions stay on the diagnostics log.
		SchemaVersion: reportedSchemaVersion(source, backend.SchemaVersion()),
		Source:        source,
	})
	if err != nil {
		_ = listener.Close()
		fmt.Fprintf(os.Stderr, "build handler: %v\n", err)
		return 1
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("!!! DEVELOPMENT ONLY: loopback-only, access-file-scoped, no isolation !!!")
	log.Printf("agent instance id: %s", instanceID)
	log.Printf("access file: %s", *accessPath)
	// The status line is decided once, together with the backend, by
	// openBackend. It is never inferred from the schema version: a bootstrap
	// schema that happened to reach the PostgreSQL version number must not be
	// logged as PostgreSQL.
	log.Printf("store: %s (internal schema version %d; wire schema_version %d)",
		statusLine, backend.SchemaVersion(), reportedSchemaVersion(source, backend.SchemaVersion()))
	if durableRuns {
		log.Printf("turn/run facts: durable (PostgreSQL authority)")
	} else {
		log.Printf("turn/run facts: process-local in-memory (durable PostgreSQL is the acceptance authority)")
	}
	if reviewStore != nil {
		log.Printf("review decisions: durable (%s)", source)
	} else {
		log.Printf("review decisions: unavailable (the selected backend does not implement the review seam)")
	}
	log.Printf("%s", modelLine)
	log.Printf("%s", toolSeam.StatusLine())
	log.Printf("listening on http://%s", listener.Addr().String())
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "serve failed")
		return 1
	}
	return 0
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

// openBackend selects the persistence backend and returns it together with the
// origin label its receipts must carry and the startup status line that names
// it. With VERA_AGENT_PG_DSN set, the PostgreSQL backend is connected and
// readiness-checked exactly as before. With it unset, the single-user SQLite
// bootstrap store is opened (creating the file and schema on first use), so the
// Agent runs with no external service.
func openBackend(ctx context.Context) (store.Backend, string, string, error) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		path := os.Getenv(sqlitePathEnv)
		if path == "" {
			path = sqlitestore.DefaultFileName
		}
		b, err := sqlitestore.Open(path)
		if err != nil {
			return nil, "", "", err
		}
		log.Printf("%s", sqlitestore.StatusLine)
		log.Printf("bootstrap store file: %s", b.Path())
		return b, sqlitestore.SourceLabel, sqlitestore.StatusLine, nil
	}

	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		return nil, "", "", err
	}
	if err := pool.Connect(ctx); err != nil {
		pool.Close()
		return nil, "", "", err
	}
	if err := pool.Check(ctx); err != nil {
		pool.Close()
		return nil, "", "", fmt.Errorf("%w (run the explicit maintenance command with -migrate before starting this host)", err)
	}
	return pool.NewStore(), pgstore.SourceLabel, "PostgreSQL", nil
}

// openRunFlowStore selects the runflow.Store for the chosen persistence backend.
// PostgreSQL is the durable authority and implements the seam directly; any other
// backend (the single-user SQLite bootstrap) gets a process-local store, and the
// caller logs that the facts do not survive a restart.
func openRunFlowStore(backend store.Backend) (runflow.Store, bool) {
	if durable, ok := backend.(runflow.Store); ok {
		return durable, true
	}
	return runflow.NewMemoryStore(), false
}

// openReviewStore selects the M3 human review decision seam for the chosen
// backend. PostgreSQL is the authority and the single-user SQLite bootstrap
// backend implements the same durable seam, so either connected backend records
// decisions that survive a restart. A backend without the seam leaves the review
// routes unavailable instead of silently keeping decisions in process memory.
func openReviewStore(backend store.Backend) m3review.Store {
	if reviews, ok := backend.(m3review.Store); ok {
		return reviews
	}
	return nil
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
