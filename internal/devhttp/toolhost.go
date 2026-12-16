// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/capabilitybuiltin"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// DefaultToolRootRef is the opaque, non-secret root reference used when the
// host does not inject one. It identifies the permitted root to the proposal
// fingerprint without copying an absolute filesystem path into a durable
// approval binding.
const DefaultToolRootRef = "dev-workspace"

// ToolHostConfig is the M2 read-only tool configuration injected by the
// development host at startup. Every field is host configuration: a request,
// the model or a tool call can never supply, replace or widen it.
//
// A zero config disables the tool seam (no ToolExecutor and no ToolPermit), so
// the run service closes every tool proposal as unavailable and the M1 text
// path is byte-for-byte unchanged. A partial config is a startup error instead
// of a silent half-enabled seam.
type ToolHostConfig struct {
	// WorkspaceRoot is the absolute workspace directory the compiled read-only
	// table is bound to. Empty disables the tool seam.
	WorkspaceRoot string
	// PermitVersion versions the read-only range permit. Zero means 1 when the
	// seam is enabled; a changed version invalidates every approval bound to the
	// old one.
	PermitVersion int
	// RootRef is the opaque, non-secret host reference of the permitted root. It
	// is part of the proposal fingerprint, so an injected root change invalidates
	// old approvals. Empty means DefaultToolRootRef.
	RootRef string
	// Capability is the host-injected read-only capability authority of the
	// tool surface. A configured tool seam requires it (and the trusted caller
	// identity) at construction: there is no ungoverned default.
	Capability contracts.CapabilityAuthorizer
	// CapabilityCaller is the host-trusted caller identity (Subject/Roles); the
	// per-run scope comes from the trusted access scope. Required when the seam
	// is enabled.
	CapabilityCaller contracts.TrustedCaller
}

// Enabled reports whether the config asks for the tool seam at all. A config
// with any field set is enabled and must be complete; nil/zero means disabled.
func (c ToolHostConfig) Enabled() bool {
	return c.WorkspaceRoot != "" || c.PermitVersion != 0 || c.RootRef != ""
}

// ToolSeam is the assembled host tool seam: one compiled read-only tool table
// behind the runflow lifecycle executor, the range permit that admits
// permit-covered read-only calls for the trusted scope, and the provider-ready
// declarations of the same table's tools.
type ToolSeam struct {
	// Executor is the read-only execution seam injected into runflow.Config.
	// It has no write path because the underlying table has none.
	Executor runflow.ToolExecutor
	// Permit is the host range permit injected into runflow.Config.
	Permit *runflow.ToolPermit
	// Definitions are the provider-ready declarations projected from the same
	// compiled table, injected into runflow.Config so a continued tool round
	// can replay the Chat tool declarations with the paired tool results. They
	// are built from the table, never from request input.
	Definitions []runflow.ToolDefinition
	// Capability and CapabilityCaller are the same host-injected gate the
	// executor is authorized under, carried so the composition root injects one
	// gate into runflow.Config.
	Capability       contracts.CapabilityAuthorizer
	CapabilityCaller contracts.TrustedCaller
}

// Enabled reports whether the seam is fully assembled.
func (s ToolSeam) Enabled() bool { return s.Executor != nil && s.Permit != nil }

// StatusLine describes the seam state for the startup log without copying the
// absolute workspace path into the log. A disabled seam still names the
// fail-closed behaviour, not a silent fallback.
func (s ToolSeam) StatusLine() string {
	if !s.Enabled() {
		return "M2 tools: disabled; tool proposals are closed as unavailable and the M1 text path is unchanged"
	}
	return fmt.Sprintf("M2 tools: read-only tool seam enabled (permit_version=%d, root_ref=%s, tools=%s)",
		s.Permit.Version, s.Permit.RootRef, strings.Join(s.Permit.Tools, ","))
}

// BuildToolSeam validates the host-injected tool configuration and assembles
// the M2 read-only tool seam for the trusted scope.
//
// The M2-A table owns the fixed workspace root and the hard-exclude policy; the
// permit owns the scope, its version, the non-secret root reference and the
// exact read-only tool set. The permit only ever lists the tools present in the
// compiled table, so it can never widen the table. An empty config means the
// seam is disabled, which the run service treats as fail-closed (every tool
// proposal is unavailable); it never means "no approval required".
func BuildToolSeam(cfg ToolHostConfig, scope sessioninput.Scope) (ToolSeam, error) {
	if !cfg.Enabled() {
		return ToolSeam{}, nil
	}
	if strings.TrimSpace(cfg.WorkspaceRoot) == "" {
		return ToolSeam{}, fmt.Errorf("devhttp: a workspace root is required when the tool seam is configured")
	}
	if cfg.PermitVersion < 0 {
		return ToolSeam{}, fmt.Errorf("devhttp: tool permit version must not be negative")
	}
	if scope == "" {
		return ToolSeam{}, fmt.Errorf("devhttp: tool permit needs the trusted access scope")
	}
	permitVersion := cfg.PermitVersion
	if permitVersion == 0 {
		permitVersion = 1
	}
	rootRef := strings.TrimSpace(cfg.RootRef)
	if rootRef == "" {
		rootRef = DefaultToolRootRef
	}

	root, err := tools.NewRoot(strings.TrimSpace(cfg.WorkspaceRoot))
	if err != nil {
		return ToolSeam{}, fmt.Errorf("devhttp: workspace root is unusable: %w", err)
	}
	table, err := tools.New(root)
	if err != nil {
		return ToolSeam{}, fmt.Errorf("devhttp: build the read-only tool table: %w", err)
	}
	compiled := table.Tools()
	names := make([]string, 0, len(compiled))
	for _, info := range compiled {
		names = append(names, info.Name)
	}
	permit := &runflow.ToolPermit{
		Scope:   scope,
		Version: permitVersion,
		RootRef: rootRef,
		Tools:   names,
	}
	definitions, err := runflow.ToolDefinitions(compiled)
	if err != nil {
		return ToolSeam{}, fmt.Errorf("devhttp: project the read-only tool declarations: %w", err)
	}
	if cfg.Capability == nil {
		return ToolSeam{}, fmt.Errorf("devhttp: tool seam requires a capability authorizer: %w", runflow.ErrCapabilityRequired)
	}
	if strings.TrimSpace(cfg.CapabilityCaller.Subject) == "" || len(cfg.CapabilityCaller.Roles) == 0 {
		return ToolSeam{}, fmt.Errorf("devhttp: tool seam requires a trusted capability caller: %w", runflow.ErrCapabilityRequired)
	}
	resolver := capabilitybuiltin.Compiled()
	return ToolSeam{
		Executor:         runflow.NewToolsExecutorWithResolver(table, resolver),
		Permit:           permit,
		Definitions:      definitions,
		Capability:       cfg.Capability,
		CapabilityCaller: cfg.CapabilityCaller,
	}, nil
}
