// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpagent"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
	routerMCP "github.com/VERA-Toolkit/VERA-Router/mcp"
)

// MCP host modes of the --mcp flag.
const (
	mcpModeOff = "off"
	mcpModeOn  = "on"
)

const maxMCPConfigBytes = 1 << 20

// mcpFlagOn reports whether the operator opted in to the MCP subsystem with
// --mcp=on (the default is off).
func mcpFlagOn(opts *devFlags) bool {
	if opts == nil || opts.mcp == nil {
		return false
	}
	return strings.TrimSpace(*opts.mcp) == mcpModeOn
}

// mcpFlagIgnoredWarning reports explicit MCP companion flags ignored while the
// subsystem is off.
func mcpFlagsIgnoredWarning(opts *devFlags) string {
	if opts == nil {
		return ""
	}
	if opts.mcpConfig != nil && strings.TrimSpace(*opts.mcpConfig) != "" {
		return "mcp: --mcp-config is ignored while --mcp is off"
	}
	return ""
}

// devMCPConfig is the operator-provided MCP server inventory. It carries only
// non-secret references (credential_ref names are environment variable names),
// approved origins and transport configuration. Secret values stay in the
// router-side resolver (environment) and are never written to this file.
type devMCPConfig struct {
	TLSRootCAFile          string         `json:"tls_root_ca_file,omitempty"`
	AllowLoopbackPlaintext bool           `json:"allow_loopback_plaintext,omitempty"`
	Servers                []devMCPServer `json:"servers"`
}

type devMCPServer struct {
	ServerID           string            `json:"server_id"`
	Version            string            `json:"version"`
	Transport          string            `json:"transport"`
	Command            string            `json:"command,omitempty"`
	Args               []string          `json:"args,omitempty"`
	CredentialEnv      map[string]string `json:"credential_env,omitempty"`
	Endpoint           string            `json:"endpoint,omitempty"`
	TokenCredentialRef string            `json:"token_credential_ref,omitempty"`
	ApprovedOrigins    []string          `json:"approved_origins,omitempty"`
}

func loadDevMCPConfig(path string) (devMCPConfig, error) {
	var cfg devMCPConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read mcp config: %w", err)
	}
	if len(raw) == 0 || len(raw) > maxMCPConfigBytes {
		return cfg, fmt.Errorf("mcp config must be 1..%d bytes", maxMCPConfigBytes)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse mcp config: %w", err)
	}
	if len(cfg.Servers) == 0 {
		return cfg, fmt.Errorf("mcp config must list at least one server")
	}
	return cfg, nil
}

func buildMCPTargets(cfg devMCPConfig) ([]routerMCP.ServerTarget, []mcpagent.ServerSpec, error) {
	targets := make([]routerMCP.ServerTarget, 0, len(cfg.Servers))
	specs := make([]mcpagent.ServerSpec, 0, len(cfg.Servers))
	for _, server := range cfg.Servers {
		var transport contracts.MCPTransportKind
		switch strings.TrimSpace(server.Transport) {
		case string(contracts.MCPTransportStdio):
			transport = contracts.MCPTransportStdio
		case string(contracts.MCPTransportStreamableHTTP):
			transport = contracts.MCPTransportStreamableHTTP
		default:
			return nil, nil, fmt.Errorf("mcp server %q/%q has unknown transport %q", server.ServerID, server.Version, server.Transport)
		}
		targets = append(targets, routerMCP.ServerTarget{
			ServerID: server.ServerID, Version: server.Version, Transport: transport,
			Command: server.Command, Args: append([]string(nil), server.Args...),
			CredentialEnv: server.CredentialEnv, Endpoint: server.Endpoint,
			TokenCredentialRef: server.TokenCredentialRef,
		})
		specs = append(specs, mcpagent.ServerSpec{
			ServerID: server.ServerID, Version: server.Version,
			ApprovedOrigins: append([]string(nil), server.ApprovedOrigins...),
		})
	}
	return targets, specs, nil
}

func loadMCPRootCAs(path string) (*x509.CertPool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("tls_root_ca_file must be an absolute path")
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tls_root_ca_file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("tls_root_ca_file contains no usable certificate")
	}
	return pool, nil
}

// envMCPSecrets resolves a non-secret credential reference to the environment
// variable of the same name. Only references named in the operator config are
// ever consulted; the value never leaves the router-side transport injection
// path and is never logged.
func envMCPSecrets(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", false
	}
	return os.LookupEnv(ref)
}

type devMCPHost struct {
	module   *routerMCP.Module
	catalog  *mcpagent.Catalog
	executor *mcpagent.Executor
	audit    *mcpaudit.Sink
	caller   string
	specs    []runflow.ToolSpec
	names    []string
	line     string

	refreshMu   sync.Mutex
	lastRefresh time.Time
	now         func() time.Time
	refreshTTL  time.Duration
}

// toolSpecs returns the provider-ready declarations of the currently live
// catalog. The startup snapshot is only a fallback for hosts assembled without
// a catalog (unit fixtures).
func (h *devMCPHost) toolSpecs() []runflow.ToolSpec {
	if h.catalog != nil {
		return h.catalog.ToolSpecs()
	}
	return append([]runflow.ToolSpec(nil), h.specs...)
}

// toolNames returns the canonical qualified names of the currently live
// catalog in deterministic order.
func (h *devMCPHost) toolNames() []string {
	if h.catalog != nil {
		return h.catalog.Names()
	}
	return append([]string(nil), h.names...)
}

// toolDefinitions returns the base (non-MCP) declarations followed by the
// declarations of the tools currently live in the catalog. A projection error
// fails closed: no MCP declaration is exposed.
func (h *devMCPHost) toolDefinitions(base []runflow.ToolDefinition) []runflow.ToolDefinition {
	definitions := append([]runflow.ToolDefinition(nil), base...)
	projected, err := runflow.ToolDefinitionsFromSpecs(h.toolSpecs())
	if err != nil {
		return definitions
	}
	return append(definitions, projected...)
}

// mcpToolDeclarationModel rebuilds the MCP tool declarations from the live
// catalog before every model round. After a catalog refresh removes a revoked
// or otherwise non-live server/tool, the next provider request no longer
// declares its wire alias. The live-authority precheck stays the authorization
// gate; this refresh only keeps the advisory declaration set aligned.
type mcpToolDeclarationModel struct {
	next runflow.Model
	host *devMCPHost
	base []runflow.ToolDefinition
}

func (m *mcpToolDeclarationModel) Generate(ctx context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	req.ToolDefinitions = m.host.toolDefinitions(m.base)
	return m.next.Generate(ctx, req, emit)
}

// ModelIdentity forwards the wrapped model's transport identity so the run
// binding built at service construction stays unchanged.
func (m *mcpToolDeclarationModel) ModelIdentity() runflow.ModelIdentity {
	if source, ok := m.next.(runflow.ModelIdentitySource); ok {
		return source.ModelIdentity()
	}
	return runflow.ModelIdentity{}
}

// mcpRefreshTTL bounds how often the live catalog re-reads committed authority
// facts and re-runs discovery across served requests.
const mcpRefreshTTL = time.Second

// initMCP assembles the optional MCP subsystem from the flags, the governed
// capability authority, the signal_log audit sink and the router MCP gateway.
// It returns a process exit code (0 = ok or off, 2 = invalid configuration,
// 1 = runtime assembly error).
func (h *devHost) initMCP(ctx context.Context, opts *devFlags) int {
	if opts == nil || opts.mcp == nil {
		return 0
	}
	switch mode := strings.TrimSpace(*opts.mcp); mode {
	case "", mcpModeOff:
		if warning := mcpFlagsIgnoredWarning(opts); warning != "" {
			fmt.Fprintln(os.Stderr, warning)
		}
		return 0
	case mcpModeOn:
	default:
		fmt.Fprintf(os.Stderr, "mcp: --mcp must be %q or %q (got %q)\n", mcpModeOff, mcpModeOn, mode)
		return 2
	}
	if h.capabilityStore == nil {
		fmt.Fprintln(os.Stderr, "mcp: --mcp=on requires governed capability mode (VERA_AGENT_CAPABILITY_MODE=required and a PostgreSQL capability authority)")
		return 2
	}
	audit := mcpaudit.NewSink(h.signalDB)
	if audit == nil {
		fmt.Fprintln(os.Stderr, "mcp: --mcp=on requires a PostgreSQL signal_log audit sink")
		return 2
	}
	configPath := mcpConfigPath(opts)
	if configPath == "" || !filepath.IsAbs(configPath) {
		fmt.Fprintln(os.Stderr, "mcp: --mcp=on requires --mcp-config with an absolute path")
		return 2
	}
	cfg, err := loadDevMCPConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp: %v\n", err)
		return 2
	}
	module, specs, exit := buildMCPHome(cfg)
	if exit != 0 {
		return exit
	}
	catalog, exit := h.buildMCPCatalog(ctx, opts, module, specs, audit)
	if exit != 0 {
		return exit
	}
	h.installMCP(module, catalog, audit, specs)
	return 0
}

// mcpConfigPath returns the trimmed --mcp-config flag value, if set.
func mcpConfigPath(opts *devFlags) string {
	if opts.mcpConfig == nil {
		return ""
	}
	return strings.TrimSpace(*opts.mcpConfig)
}

// buildMCPHome parses the gateway targets and TLS roots and constructs the
// router MCP gateway. A non-zero exit code is a configuration error.
func buildMCPHome(cfg devMCPConfig) (*routerMCP.Module, []mcpagent.ServerSpec, int) {
	targets, specs, err := buildMCPTargets(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp: %v\n", err)
		return nil, nil, 2
	}
	roots, err := loadMCPRootCAs(cfg.TLSRootCAFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp: %v\n", err)
		return nil, nil, 2
	}
	module, err := routerMCP.New(routerMCP.Config{
		Enabled: true, Targets: targets, Secrets: routerMCP.SecretResolverFunc(envMCPSecrets),
		TLSRootCAs: roots, AllowLoopbackPlaintext: cfg.AllowLoopbackPlaintext,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp: gateway config: %v\n", err)
		return nil, nil, 2
	}
	return module, specs, 0
}

// buildMCPCatalog opens the quarantine store, assembles the catalog and runs
// discovery. It closes the gateway module when assembly or discovery fails.
func (h *devHost) buildMCPCatalog(ctx context.Context, opts *devFlags, module *routerMCP.Module, specs []mcpagent.ServerSpec, audit *mcpaudit.Sink) (*mcpagent.Catalog, int) {
	quarantineRoot := ""
	if opts.mcpQuarantineRoot != nil {
		quarantineRoot = strings.TrimSpace(*opts.mcpQuarantineRoot)
	}
	if quarantineRoot == "" || !filepath.IsAbs(quarantineRoot) {
		_ = module.Close()
		fmt.Fprintln(os.Stderr, "mcp: --mcp=on requires --mcp-quarantine-root with an absolute path")
		return nil, 2
	}
	quarantine, err := skillasset.NewQuarantineStore(quarantineRoot)
	if err != nil {
		_ = module.Close()
		fmt.Fprintf(os.Stderr, "mcp: quarantine root: %v\n", err)
		return nil, 2
	}
	catalog, err := mcpagent.NewCatalog(mcpagent.CatalogConfig{
		Gateway: module, Releases: capabilityMCPReleaseLister{store: h.capabilityStore},
		Servers: specs, Audit: audit, Caller: capabilityCallerSubject, Quarantine: quarantine,
	})
	if err != nil {
		_ = module.Close()
		fmt.Fprintf(os.Stderr, "mcp: catalog config: %v\n", err)
		return nil, 2
	}
	if err := catalog.Refresh(ctx); err != nil {
		_ = module.Close()
		fmt.Fprintf(os.Stderr, "mcp: discovery: %v\n", err)
		return nil, 1
	}
	return catalog, 0
}

// installMCP wires the assembled gateway, catalog and executor onto the host.
func (h *devHost) installMCP(module *routerMCP.Module, catalog *mcpagent.Catalog, audit *mcpaudit.Sink, specs []mcpagent.ServerSpec) {
	executor := mcpagent.NewExecutor(catalog, h.toolSeam.Executor, audit, capabilityCallerSubject)
	h.mcp = &devMCPHost{
		module: module, catalog: catalog, executor: executor, audit: audit, caller: capabilityCallerSubject,
		specs: catalog.ToolSpecs(), names: catalog.Names(), lastRefresh: time.Now(),
		line: fmt.Sprintf("mcp: enabled (servers=%d, tools=%d)", len(specs), len(catalog.Names())),
	}
}

// applyMCP injects the MCP tool definitions, composite executor and permit
// names into the run configuration. It is a no-op when MCP is off.
func (h *devHost) applyMCP(runConfig *runflow.Config) int {
	if h.mcp == nil {
		return 0
	}
	definitions, err := runflow.ToolDefinitionsFromSpecs(h.mcp.toolSpecs())
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp: project tool definitions: %v\n", err)
		return 1
	}
	baseDefinitions := append([]runflow.ToolDefinition(nil), runConfig.ToolDefinitions...)
	runConfig.ToolDefinitions = append(baseDefinitions, definitions...)
	if runConfig.Model != nil {
		runConfig.Model = &mcpToolDeclarationModel{next: runConfig.Model, host: h.mcp, base: baseDefinitions}
	}
	runConfig.ToolExecutor = h.mcp.executor
	var permit runflow.ToolPermit
	if runConfig.ToolPermit != nil {
		permit = *runConfig.ToolPermit
	}
	permit.Tools = append([]string(nil), permit.Tools...)
	if permit.Version == 0 {
		permit.Version = 1
	}
	if permit.RootRef == "" {
		permit.RootRef = "mcp"
	}
	if permit.Scope == "" {
		permit.Scope = h.startupGrant.Scope
	}
	names := h.mcp.toolNames()
	seen := make(map[string]struct{}, len(permit.Tools)+len(names))
	for _, name := range permit.Tools {
		seen[name] = struct{}{}
	}
	for _, name := range names {
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		permit.Tools = append(permit.Tools, name)
	}
	runConfig.ToolPermit = &permit
	if runConfig.Capability == nil {
		runConfig.Capability = h.capabilityAuthorizer
		runConfig.CapabilityCaller = h.capabilityCaller
	}
	if h.mcp.audit != nil {
		audit := h.mcp.audit
		caller := h.mcp.caller
		previous := runConfig.MCPDenialAudit
		runConfig.MCPDenialAudit = func(ctx context.Context, ref contracts.CapabilityToolRef, subKey string, reason contracts.AuthorizationReason) {
			if previous != nil {
				previous(ctx, ref, subKey, reason)
			}
			if !strings.HasPrefix(subKey, contracts.MCPSubKeyPrefix) {
				return
			}
			_ = audit.Emit(ctx, mcpaudit.Event{
				Event: mcpaudit.EventCallDenied, Status: mcpaudit.StatusDenied, Decision: mcpaudit.DecisionDenied, Reason: string(reason),
				ServerID: ref.ServerID, ServerVersion: ref.Version, Tool: ref.ToolName, Caller: caller,
			})
		}
	}
	return 0
}

// refreshBeforeHandler re-reads committed capability state before serving each
// request so a runtime revocation deterministically exits the catalog and
// emits mcp_revoke_effect on the next interaction. Other available servers
// stay exposed; a refused server never reaches gateway discovery.
func (h *devMCPHost) refreshBeforeHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		err := h.refreshCatalog(ctx)
		cancel()
		if err != nil {
			log.Printf("mcp: catalog refresh: %v", err)
		}
		next.ServeHTTP(w, r)
	})
}

// refreshCatalog serializes refreshes and skips discovery within the short TTL,
// so concurrent or rapid requests merge into at most one refresh. Authority
// read failures clear the catalog fail-closed and are retried after the TTL.
func (h *devMCPHost) refreshCatalog(ctx context.Context) error {
	h.refreshMu.Lock()
	defer h.refreshMu.Unlock()
	now := time.Now
	if h.now != nil {
		now = h.now
	}
	ttl := h.refreshTTL
	if ttl <= 0 {
		ttl = mcpRefreshTTL
	}
	if !h.lastRefresh.IsZero() && now().Sub(h.lastRefresh) < ttl {
		return nil
	}
	err := h.catalog.Refresh(ctx)
	if !errors.Is(err, mcpagent.ErrAuthorityUnavailable) {
		h.lastRefresh = now()
	}
	return err
}
