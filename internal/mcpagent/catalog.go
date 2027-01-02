// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpwire"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// ErrAuthorityUnavailable reports that committed capability facts could not be
// read; the catalog has been cleared fail-closed.
var ErrAuthorityUnavailable = errors.New("mcpagent: authority unavailable")

// Release lifecycle and latest-review states derive from the closed vocabulary
// owned by contracts; the capability authority remains the only fact writer.
const (
	LifecycleActive  = string(contracts.LifecycleActive)
	LifecycleRevoked = string(contracts.LifecycleRevoked)

	ReviewStateMissing    = string(contracts.MCPReviewStateMissing)
	ReviewStateRejected   = string(contracts.MCPReviewStateRejected)
	ReviewStateMismatched = string(contracts.MCPReviewStateMismatched)
	ReviewStateExpired    = string(contracts.MCPReviewStateExpired)
	ReviewStateMalformed  = string(contracts.MCPReviewStateMalformed)
	ReviewStateApproved   = string(contracts.MCPReviewStateApproved)
)

// Closed discovery/revoke reason vocabulary emitted by the catalog, aliasing
// the single closed set owned by mcpaudit.
const (
	ReasonReleaseUnknown      = mcpaudit.ReasonReleaseUnknown
	ReasonReleaseRevoked      = mcpaudit.ReasonReleaseRevoked
	ReasonReviewMissing       = mcpaudit.ReasonReviewMissing
	ReasonReviewRejected      = mcpaudit.ReasonReviewRejected
	ReasonReviewExpired       = mcpaudit.ReasonReviewExpired
	ReasonReviewMismatched    = mcpaudit.ReasonReviewMismatched
	ReasonReviewMalformed     = mcpaudit.ReasonReviewMalformed
	ReasonDigestMismatch      = mcpaudit.ReasonDigestMismatch
	ReasonNotDiscovered       = mcpaudit.ReasonNotDiscovered
	ReasonInjectionQuarantine = mcpaudit.ReasonInjectionQuarantine
	ReasonGatewayError        = mcpaudit.ReasonGatewayError
	ReasonProtocolError       = mcpaudit.ReasonProtocolError
	ReasonAuthorityError      = mcpaudit.ReasonAuthorityError
	ReasonDescriptorInvalid   = mcpaudit.ReasonDescriptorInvalid
	ReasonIdentityInvalid     = mcpaudit.ReasonIdentityInvalid
	ReasonDuplicateTool       = mcpaudit.ReasonDuplicateTool
)

// ReleaseRecord is one reviewed MCP per-tool release fact read from the
// capability authority (read-only projection).
type ReleaseRecord struct {
	ServerID      string
	Version       string
	ToolName      string
	ToolDigest    string
	ReleaseDigest string
	Lifecycle     string
	ReviewState   string
}

// ReleaseLister reads the current MCP release facts. Implementations are
// injected by the composition root; this package never writes authority facts.
type ReleaseLister interface {
	ListMCPReleases(ctx context.Context) ([]ReleaseRecord, error)
}

// ServerSpec is one configured MCP server release the host wants to discover,
// with the caller-side approved origins passed through to the router gateway.
type ServerSpec struct {
	ServerID        string
	Version         string
	ApprovedOrigins []string
}

// Tool is one discovered, reviewed and currently active MCP tool.
// QualifiedName is the canonical identity mcp:<server_id>:<tool_name>;
// WireName is the provider-safe model-visible alias
// mcp__<server_id>__<tool_name> built deterministically from the same parts.
type Tool struct {
	QualifiedName   string
	WireName        string
	ServerID        string
	Version         string
	ToolName        string
	ToolDigest      string
	Description     string
	InputSchema     json.RawMessage
	ApprovedOrigins []string
	// LowTrust marks metadata that hit an ordinary injection rule; the tool is
	// still exposed with a session-level low-trust annotation (not persisted).
	LowTrust   bool
	ScanReason string
}

// CatalogConfig configures a Catalog.
type CatalogConfig struct {
	Gateway    contracts.MCPGateway
	Releases   ReleaseLister
	Servers    []ServerSpec
	Audit      *mcpaudit.Sink
	Caller     string
	Quarantine *skillasset.QuarantineStore
}

// Catalog holds the discovered tool metadata. Refresh replaces the catalog
// atomically after all configured servers discover successfully.
type Catalog struct {
	gateway    contracts.MCPGateway
	releases   ReleaseLister
	servers    []ServerSpec
	audit      *mcpaudit.Sink
	caller     string
	quarantine *skillasset.QuarantineStore

	refreshMu sync.Mutex
	mu        sync.RWMutex
	tools     map[string]Tool
	names     []string
	// wire maps an exposed tool's exact model-visible wire alias to its
	// canonical qualified name. It is built only from known tools (never by
	// parsing an alias), and Refresh refuses colliding aliases fail-closed.
	wire map[string]string
}

// NewCatalog validates the server specs and builds an empty catalog.
func NewCatalog(cfg CatalogConfig) (*Catalog, error) {
	if cfg.Gateway == nil {
		return nil, errors.New("mcpagent: gateway is required")
	}
	if cfg.Releases == nil {
		return nil, errors.New("mcpagent: release lister is required")
	}
	seen := make(map[string]struct{}, len(cfg.Servers))
	servers := make([]ServerSpec, 0, len(cfg.Servers))
	for _, spec := range cfg.Servers {
		if strings.TrimSpace(spec.ServerID) == "" || strings.TrimSpace(spec.Version) == "" {
			return nil, errors.New("mcpagent: server_id and version are required")
		}
		key := spec.ServerID + "\x00" + spec.Version
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("mcpagent: duplicate server spec %q/%q", spec.ServerID, spec.Version)
		}
		seen[key] = struct{}{}
		constraints := contracts.MCPRoutingConstraints{ApprovedOrigins: append([]string(nil), spec.ApprovedOrigins...)}
		if err := constraints.Validate(); err != nil {
			return nil, fmt.Errorf("mcpagent: server %q/%q constraints: %w", spec.ServerID, spec.Version, err)
		}
		spec.ApprovedOrigins = append([]string(nil), spec.ApprovedOrigins...)
		servers = append(servers, spec)
	}
	return &Catalog{
		gateway: cfg.Gateway, releases: cfg.Releases, servers: servers,
		audit: cfg.Audit, caller: cfg.Caller, quarantine: cfg.Quarantine,
		tools: map[string]Tool{}, wire: map[string]string{},
	}, nil
}

func validateIdentity(serverID, toolName string) (string, error) {
	err := contracts.ValidateMCPToolIdentity(serverID, toolName)
	if err == nil {
		return contracts.MCPQualifiedToolName(serverID, toolName), nil
	}
	var verr *contracts.ValidationError
	if errors.As(err, &verr) {
		switch verr.Field {
		case "server_id":
			return "", errors.New("mcpagent: invalid server_id")
		case "tool_name":
			return "", errors.New("mcpagent: invalid tool_name")
		case "qualified_tool_name":
			return "", errors.New("mcpagent: qualified tool name exceeds bound")
		}
	}
	return "", err
}

func (c *Catalog) emit(ctx context.Context, event mcpaudit.Event) {
	if c == nil || c.audit == nil {
		return
	}
	if event.Caller == "" {
		event.Caller = c.caller
	}
	_ = c.audit.Emit(ctx, event)
}

type serverVersion struct{ serverID, version string }

func groupReleaseRows(records []ReleaseRecord) (map[serverVersion][]ReleaseRecord, map[serverVersion]map[string]string) {
	rowsByServer := make(map[serverVersion][]ReleaseRecord, len(records))
	for _, rec := range records {
		key := serverVersion{rec.ServerID, rec.Version}
		rowsByServer[key] = append(rowsByServer[key], rec)
	}
	eligible := make(map[serverVersion]map[string]string)
	for key, rows := range rowsByServer {
		active := make(map[string]string)
		for _, rec := range rows {
			if rec.Lifecycle == LifecycleActive && rec.ReviewState == ReviewStateApproved && strings.TrimSpace(rec.ToolDigest) != "" {
				active[rec.ToolName] = rec.ToolDigest
			}
		}
		if len(active) > 0 {
			eligible[key] = active
		}
	}
	return rowsByServer, eligible
}

func serverRefusalReason(rows []ReleaseRecord) string {
	allRevoked := true
	states := make(map[string]bool, len(rows))
	for _, rec := range rows {
		if rec.Lifecycle != LifecycleActive {
			continue
		}
		allRevoked = false
		states[rec.ReviewState] = true
	}
	if allRevoked {
		return ReasonReleaseRevoked
	}
	switch {
	case states[ReviewStateRejected]:
		return ReasonReviewRejected
	case states[ReviewStateExpired]:
		return ReasonReviewExpired
	case states[ReviewStateMismatched]:
		return ReasonReviewMismatched
	case states[ReviewStateMalformed]:
		return ReasonReviewMalformed
	default:
		return ReasonReviewMissing
	}
}

// Refresh discovers every configured server through the gateway and rebuilds
// the catalog from the intersection of active, latest-review-approved release
// rows and discovered tools. Refusals are per-server: a refused server is
// removed from the rebuilt catalog, its previously exposed tools emit
// mcp_revoke_effect, and other servers stay available.
func (c *Catalog) Refresh(ctx context.Context) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	records, err := c.releases.ListMCPReleases(ctx)
	if err != nil {
		c.clearOnAuthorityError(ctx)
		return fmt.Errorf("%w: list releases: %v", ErrAuthorityUnavailable, err)
	}
	rowsByServer, eligible := groupReleaseRows(records)
	tools := make(map[string]Tool)
	// wireOwners tracks the canonical qualified name each model-visible wire
	// alias was built from. Two distinct canonical tools whose parts contain
	// "__" can spell the same alias (mcp__a__b__c); the colliding server is
	// refused fail-closed so an ambiguous alias is never exposed.
	wireOwners := make(map[string]string)
	serverRefusals := make(map[serverVersion]string)
	toolRemovals := make(map[string]string)
	refusals := make([]error, 0)
	for _, spec := range c.servers {
		key := serverVersion{spec.ServerID, spec.Version}
		rows := rowsByServer[key]
		if len(rows) == 0 {
			serverRefusals[key] = ReasonReleaseUnknown
			refusals = append(refusals, c.refuseServer(ctx, spec, ReasonReleaseUnknown))
			continue
		}
		if len(eligible[key]) == 0 {
			reason := serverRefusalReason(rows)
			serverRefusals[key] = reason
			refusals = append(refusals, c.refuseServer(ctx, spec, reason))
			continue
		}
		snapshotDigest, ok := serverSnapshotDigest(rows)
		if !ok {
			serverRefusals[key] = ReasonDigestMismatch
			refusals = append(refusals, c.refuseServer(ctx, spec, ReasonDigestMismatch))
			continue
		}
		discovered, removals, errs, refused := c.discoverServer(ctx, spec, eligible[key], snapshotDigest)
		refusals = append(refusals, errs...)
		if refused != "" {
			serverRefusals[key] = refused
			continue
		}
		collision := false
		for _, name := range sortedToolNames(discovered) {
			tool := discovered[name]
			if owner, taken := wireOwners[tool.WireName]; taken && owner != name {
				c.emit(ctx, mcpaudit.Event{
					Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: ReasonDuplicateTool,
					ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: tool.ToolName,
				})
				collision = true
				break
			}
		}
		if collision {
			serverRefusals[key] = ReasonDuplicateTool
			refusals = append(refusals, serverRefuseErr(spec, ReasonDuplicateTool))
			continue
		}
		for name, reason := range removals {
			toolRemovals[name] = reason
		}
		for name, tool := range discovered {
			wireOwners[tool.WireName] = name
			tools[name] = tool
		}
	}
	c.removeStaleTools(ctx, tools, rowsByServer, serverRefusals, toolRemovals)
	c.replaceTools(tools)
	if len(refusals) > 0 {
		return errors.Join(refusals...)
	}
	return nil
}

func serverSnapshotDigest(rows []ReleaseRecord) (string, bool) {
	digest := ""
	for _, rec := range rows {
		value := strings.TrimSpace(rec.ReleaseDigest)
		if value == "" {
			return "", false
		}
		if digest == "" {
			digest = value
			continue
		}
		if value != digest {
			return "", false
		}
	}
	return digest, digest != ""
}

// clearOnAuthorityError fails closed when committed authority facts cannot be
// read: every exposed tool is removed and audited once as a revoke transition.
func (c *Catalog) clearOnAuthorityError(ctx context.Context) {
	c.mu.RLock()
	oldTools := make(map[string]Tool, len(c.tools))
	for name, tool := range c.tools {
		oldTools[name] = tool
	}
	c.mu.RUnlock()
	for _, oldTool := range oldTools {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventRevokeEffect, Status: mcpaudit.StatusRevoked, Reason: ReasonAuthorityError,
			ServerID: oldTool.ServerID, ServerVersion: oldTool.Version, Tool: oldTool.ToolName,
		})
	}
	if len(oldTools) > 0 {
		c.replaceTools(map[string]Tool{})
	}
}

func (c *Catalog) refuseServer(ctx context.Context, spec ServerSpec, reason string) error {
	c.emit(ctx, mcpaudit.Event{
		Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: reason,
		ServerID: spec.ServerID, ServerVersion: spec.Version,
	})
	return fmt.Errorf("mcpagent: discovery %q/%q refused: %s", spec.ServerID, spec.Version, reason)
}

func sortedToolNames(tools map[string]Tool) []string {
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Catalog) replaceTools(tools map[string]Tool) {
	names := sortedToolNames(tools)
	wire := make(map[string]string, len(tools))
	for _, name := range names {
		wire[tools[name].WireName] = name
	}
	c.mu.Lock()
	c.tools = tools
	c.wire = wire
	c.names = names
	c.mu.Unlock()
}

func (c *Catalog) discoverServer(ctx context.Context, spec ServerSpec, serverEligible map[string]string, expectedSnapshot string) (map[string]Tool, map[string]string, []error, string) {
	c.emit(ctx, mcpaudit.Event{
		Event: mcpaudit.EventDiscoveryStarted, Status: mcpaudit.StatusStarted,
		ServerID: spec.ServerID, ServerVersion: spec.Version,
	})
	resp, err := c.gateway.Discover(ctx, contracts.MCPDiscoveryRequest{
		ServerID: spec.ServerID, Version: spec.Version,
		Constraints: contracts.MCPRoutingConstraints{ApprovedOrigins: append([]string(nil), spec.ApprovedOrigins...)},
	})
	if err != nil {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusError, Reason: ReasonGatewayError,
			ServerID: spec.ServerID, ServerVersion: spec.Version,
		})
		return nil, nil, []error{fmt.Errorf("mcpagent: discovery %q/%q: %w", spec.ServerID, spec.Version, err)}, ReasonGatewayError
	}
	if resp.Status != contracts.MCPStatusOK {
		reason := string(resp.ErrorCode)
		return nil, nil, []error{c.refuseServer(ctx, spec, reason)}, reason
	}
	if resp.ProtocolVersion != contracts.MCPProtocolVersion || len(resp.Tools) > contracts.MCPMaxTools {
		reason := ReasonProtocolError
		return nil, nil, []error{c.refuseServer(ctx, spec, reason)}, reason
	}
	seenTools := make(map[string]bool, len(resp.Tools))
	for _, desc := range resp.Tools {
		if seenTools[desc.Name] {
			c.emit(ctx, mcpaudit.Event{
				Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: ReasonDuplicateTool,
				ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: desc.Name,
			})
			return nil, nil, []error{serverRefuseErr(spec, ReasonDuplicateTool)}, ReasonDuplicateTool
		}
		seenTools[desc.Name] = true
	}
	actualSnapshot, err := ComputeServerSnapshotDigest(resp.Instructions, resp.Tools)
	if err != nil {
		return nil, nil, []error{c.refuseServer(ctx, spec, ReasonDescriptorInvalid)}, ReasonDescriptorInvalid
	}
	if expectedSnapshot == "" || actualSnapshot != expectedSnapshot {
		return nil, nil, []error{c.refuseServer(ctx, spec, ReasonDigestMismatch)}, ReasonDigestMismatch
	}
	serverLowTrust, serverScanReason, err := c.scanServerInstructions(ctx, spec, resp.Instructions)
	if err != nil {
		return nil, nil, []error{err}, ReasonInjectionQuarantine
	}
	tools, removals, errs, refused := c.discoverTools(ctx, spec, resp.Tools, serverEligible, serverLowTrust, serverScanReason)
	if refused != "" {
		return nil, nil, errs, refused
	}
	c.emit(ctx, mcpaudit.Event{
		Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusOK,
		ServerID: spec.ServerID, ServerVersion: spec.Version,
	})
	return tools, removals, errs, ""
}

func (c *Catalog) scanServerInstructions(ctx context.Context, spec ServerSpec, instructions string) (bool, string, error) {
	outcome := scanInstructions(instructions)
	if !outcome.quarantined() {
		if outcome.Verdict == scanVerdictAnnotated {
			return true, outcome.Reason, nil
		}
		return false, "", nil
	}
	c.emit(ctx, mcpaudit.Event{
		Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusQuarantined, Reason: ReasonInjectionQuarantine,
		ServerID: spec.ServerID, ServerVersion: spec.Version,
	})
	recordErr := c.recordQuarantine(spec.ServerID, "", spec.Version, outcome)
	err := fmt.Errorf("mcpagent: discovery %q/%q refused: %s", spec.ServerID, spec.Version, ReasonInjectionQuarantine)
	if recordErr != nil {
		return false, "", errors.Join(err, recordErr)
	}
	return false, "", err
}

func (c *Catalog) discoverTools(ctx context.Context, spec ServerSpec, descriptors []contracts.MCPToolDescriptor, eligible map[string]string, serverLowTrust bool, serverScanReason string) (map[string]Tool, map[string]string, []error, string) {
	tools := make(map[string]Tool)
	removals := make(map[string]string)
	refusals := make([]error, 0)
	for _, desc := range descriptors {
		digest, ok := eligible[desc.Name]
		if !ok {
			continue
		}
		tool, removal, refused, errs := c.discoverOneTool(ctx, spec, desc, digest, serverLowTrust, serverScanReason)
		refusals = append(refusals, errs...)
		if refused != "" {
			return nil, nil, refusals, refused
		}
		if removal != "" {
			removals[tool.QualifiedName] = removal
			continue
		}
		if _, dup := tools[tool.QualifiedName]; dup {
			c.emit(ctx, mcpaudit.Event{
				Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: ReasonDuplicateTool,
				ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: desc.Name,
			})
			refusals = append(refusals, serverRefuseErr(spec, ReasonDuplicateTool))
			return nil, nil, refusals, ReasonDuplicateTool
		}
		tools[tool.QualifiedName] = tool
	}
	return tools, removals, refusals, ""
}

func (c *Catalog) discoverOneTool(ctx context.Context, spec ServerSpec, desc contracts.MCPToolDescriptor, digest string, serverLowTrust bool, serverScanReason string) (Tool, string, string, []error) {
	if err := validateDescriptor(desc); err != nil {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: ReasonDescriptorInvalid,
			ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: desc.Name,
		})
		return Tool{}, "", ReasonDescriptorInvalid, []error{serverRefuseErr(spec, ReasonDescriptorInvalid)}
	}
	qualified, err := validateIdentity(spec.ServerID, desc.Name)
	if err != nil {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: ReasonIdentityInvalid,
			ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: desc.Name,
		})
		return Tool{}, "", ReasonIdentityInvalid, []error{serverRefuseErr(spec, ReasonIdentityInvalid)}
	}
	// The provider-safe wire alias is built deterministically from the same
	// parts. A canonical-legal part outside [A-Za-z0-9_-] (e.g. ".") or an
	// alias over 64 bytes refuses the server fail-closed: the tool is never
	// exposed, truncated or rewritten.
	wire, ok := mcpwire.Alias(spec.ServerID, desc.Name)
	if !ok {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: ReasonIdentityInvalid,
			ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: desc.Name,
		})
		return Tool{}, "", ReasonIdentityInvalid, []error{serverRefuseErr(spec, ReasonIdentityInvalid)}
	}
	computed, err := ComputeToolDigest(desc)
	if err != nil || computed != digest {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusRefused, Reason: ReasonDigestMismatch,
			ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: desc.Name,
		})
		return Tool{QualifiedName: qualified, WireName: wire}, "", ReasonDigestMismatch, []error{serverRefuseErr(spec, ReasonDigestMismatch)}
	}
	outcome := scanToolMetadata(desc)
	if outcome.quarantined() {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryCompleted, Status: mcpaudit.StatusQuarantined, Reason: ReasonInjectionQuarantine,
			ServerID: spec.ServerID, ServerVersion: spec.Version, Tool: desc.Name,
		})
		recordErr := c.recordQuarantine(spec.ServerID, desc.Name, spec.Version, outcome)
		errs := []error{fmt.Errorf("mcpagent: discovery %q/%q tool %q quarantined: %s", spec.ServerID, spec.Version, desc.Name, ReasonInjectionQuarantine)}
		if recordErr != nil {
			errs = append(errs, recordErr)
		}
		return Tool{QualifiedName: qualified, WireName: wire}, ReasonInjectionQuarantine, "", errs
	}
	lowTrust, scanReason := serverLowTrust, serverScanReason
	if outcome.Verdict == scanVerdictAnnotated {
		lowTrust, scanReason = true, outcome.Reason
	}
	return Tool{
		QualifiedName: qualified, WireName: wire, ServerID: spec.ServerID, Version: spec.Version,
		ToolName: desc.Name, ToolDigest: digest, Description: desc.Description,
		InputSchema:     append(json.RawMessage(nil), desc.InputSchema...),
		ApprovedOrigins: append([]string(nil), spec.ApprovedOrigins...),
		LowTrust:        lowTrust, ScanReason: scanReason,
	}, "", "", nil
}

func serverRefuseErr(spec ServerSpec, reason string) error {
	return fmt.Errorf("mcpagent: discovery %q/%q server refused: %s", spec.ServerID, spec.Version, reason)
}

func (c *Catalog) recordQuarantine(serverID, toolName, version string, outcome scanOutcome) error {
	name := contracts.MCPSubKeyPrefix + serverID
	if toolName != "" {
		name = contracts.MCPQualifiedToolName(serverID, toolName)
	}
	return c.recordQuarantineNamed(name, version, outcome)
}

func (c *Catalog) recordQuarantineNamed(name, version string, outcome scanOutcome) error {
	if c.quarantine == nil {
		return errors.New("mcpagent: quarantine store unavailable")
	}
	reasons := append([]string(nil), outcome.Reasons...)
	ruleVersion := outcome.RuleVersion
	if ruleVersion == "" {
		ruleVersion = "skill-injection-v1"
	}
	if len(reasons) == 0 {
		reasons = []string{"injection_high"}
	}
	_, err := c.quarantine.Record(skillasset.QuarantineRecord{
		Digest: outcome.Digest, Name: name, Version: version,
		SourceLevel: scanSourceLevelExternal, RuleVersion: ruleVersion, Reasons: reasons,
	})
	if err != nil {
		return fmt.Errorf("mcpagent: record quarantine %q: %w", name, err)
	}
	return nil
}

func (c *Catalog) removeStaleTools(ctx context.Context, tools map[string]Tool, rowsByServer map[serverVersion][]ReleaseRecord, serverRefusals map[serverVersion]string, toolRemovals map[string]string) {
	c.mu.RLock()
	oldTools := make(map[string]Tool, len(c.tools))
	for name, tool := range c.tools {
		oldTools[name] = tool
	}
	c.mu.RUnlock()
	for oldName, oldTool := range oldTools {
		if _, stillExposed := tools[oldName]; stillExposed {
			continue
		}
		reason := removalReason(oldName, oldTool, rowsByServer, serverRefusals, toolRemovals)
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventRevokeEffect, Status: mcpaudit.StatusRevoked, Reason: reason,
			ServerID: oldTool.ServerID, ServerVersion: oldTool.Version, Tool: oldTool.ToolName,
		})
	}
}

func removalReason(qualified string, oldTool Tool, rowsByServer map[serverVersion][]ReleaseRecord, serverRefusals map[serverVersion]string, toolRemovals map[string]string) string {
	if reason := toolRemovals[qualified]; reason != "" {
		return reason
	}
	key := serverVersion{oldTool.ServerID, oldTool.Version}
	if reason := serverRefusals[key]; reason != "" {
		return reason
	}
	for _, rec := range rowsByServer[key] {
		if rec.ToolName != oldTool.ToolName {
			continue
		}
		if rec.Lifecycle != LifecycleActive {
			return ReasonReleaseRevoked
		}
		switch rec.ReviewState {
		case ReviewStateApproved:
			if strings.TrimSpace(rec.ToolDigest) == "" {
				return ReasonReviewMissing
			}
		case ReviewStateRejected:
			return ReasonReviewRejected
		case ReviewStateExpired:
			return ReasonReviewExpired
		case ReviewStateMismatched:
			return ReasonReviewMismatched
		case ReviewStateMalformed:
			return ReasonReviewMalformed
		default:
			return ReasonReviewMissing
		}
	}
	return ReasonNotDiscovered
}

func validateDescriptor(desc contracts.MCPToolDescriptor) error {
	if err := desc.Validate(); err != nil {
		return err
	}
	if !utf8.ValidString(desc.Description) {
		return errors.New("mcpagent: invalid description")
	}
	return nil
}

// Tools returns the exposed tools in deterministic qualified-name order.
func (c *Catalog) Tools() []Tool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Tool, 0, len(c.names))
	for _, name := range c.names {
		out = append(out, c.tools[name])
	}
	return out
}

// Names returns the exposed canonical qualified tool names
// (mcp:<server_id>:<tool_name>) in deterministic order. These are the
// authorization, whitelist and audit identities; the model-visible tool
// declaration name is the wire alias in Tool.WireName (see ToolSpecs).
func (c *Catalog) Names() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.names...)
}

// Tool looks up one exposed tool by its canonical qualified name.
func (c *Catalog) Tool(name string) (Tool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	tool, ok := c.tools[name]
	return tool, ok
}

// ToolByWire looks up one exposed tool by its exact model-visible wire
// alias. The alias table is built only from known tools and is never derived
// by parsing a string; canonical qualified names are not wire aliases and are
// not found here.
func (c *Catalog) ToolByWire(alias string) (Tool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	name, ok := c.wire[alias]
	if !ok {
		return Tool{}, false
	}
	tool, ok := c.tools[name]
	return tool, ok
}

// ToolSpecs projects exposed tools into provider-ready tool specs. The model
// sees the provider-safe wire alias (Tool.WireName) as the tool name; the
// canonical qualified name never leaves the host. The schema is omitted from
// the call path and only materialized for exposure; a tool with no discovered
// schema exposes the empty object schema.
func (c *Catalog) ToolSpecs() []runflow.ToolSpec {
	tools := c.Tools()
	specs := make([]runflow.ToolSpec, 0, len(tools))
	for _, tool := range tools {
		schema := tool.InputSchema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		spec := runflow.ToolSpec{
			Name: tool.WireName, Description: tool.Description, Parameters: schema,
		}
		if tool.LowTrust {
			spec.SourceTrust = runflow.ToolSourceTrustLow
			spec.ScanReason = tool.ScanReason
		}
		specs = append(specs, spec)
	}
	return specs
}
