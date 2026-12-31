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
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// LifecycleActive is the only release lifecycle whose tools may be exposed.
const LifecycleActive = "active"

// ReleaseRecord is one reviewed MCP per-tool release fact read from the
// capability authority (read-only projection).
type ReleaseRecord struct {
	ServerID   string
	Version    string
	ToolName   string
	ToolDigest string
	Lifecycle  string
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
type Tool struct {
	QualifiedName   string
	ServerID        string
	Version         string
	ToolName        string
	ToolDigest      string
	Description     string
	InputSchema     json.RawMessage
	ApprovedOrigins []string
}

// CatalogConfig configures a Catalog.
type CatalogConfig struct {
	Gateway  contracts.MCPGateway
	Releases ReleaseLister
	Servers  []ServerSpec
	Audit    *mcpaudit.Sink
	Caller   string
}

// Catalog holds the discovered tool metadata. Refresh replaces the catalog
// atomically after all configured servers discover successfully.
type Catalog struct {
	gateway  contracts.MCPGateway
	releases ReleaseLister
	servers  []ServerSpec
	audit    *mcpaudit.Sink
	caller   string

	mu    sync.RWMutex
	tools map[string]Tool
	names []string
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
		audit: cfg.Audit, caller: cfg.Caller, tools: map[string]Tool{},
	}, nil
}

func validMCPNamePart(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter && !isDigit {
				return false
			}
			continue
		}
		if !isLetter && !isDigit && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func qualifiedToolName(serverID, toolName string) string {
	return "mcp:" + serverID + ":" + toolName
}

func validateIdentity(serverID, toolName string) (string, error) {
	if !validMCPNamePart(serverID) {
		return "", errors.New("mcpagent: invalid server_id")
	}
	if !validMCPNamePart(toolName) {
		return "", errors.New("mcpagent: invalid tool_name")
	}
	qualified := qualifiedToolName(serverID, toolName)
	if len(qualified) > contracts.MCPMaxToolNameBytes {
		return "", errors.New("mcpagent: qualified tool name exceeds bound")
	}
	return qualified, nil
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

// Refresh discovers every configured server through the gateways and rebuilds
// the catalog from the intersection of active reviewed release rows and
// discovered tools. A discovery refusal fails the refresh closed.
func (c *Catalog) Refresh(ctx context.Context) error {
	records, err := c.releases.ListMCPReleases(ctx)
	if err != nil {
		return fmt.Errorf("mcpagent: list releases: %w", err)
	}
	active := make(map[string]string, len(records))
	for _, rec := range records {
		if rec.Lifecycle != LifecycleActive {
			continue
		}
		if strings.TrimSpace(rec.ToolDigest) == "" {
			continue
		}
		active[rec.ServerID+"\x00"+rec.Version+"\x00"+rec.ToolName] = rec.ToolDigest
	}

	tools := make(map[string]Tool)
	for _, spec := range c.servers {
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryStarted, Status: "started",
			ServerID: spec.ServerID, ServerVersion: spec.Version,
		})
		resp, err := c.gateway.Discover(ctx, contracts.MCPDiscoveryRequest{
			ServerID: spec.ServerID, Version: spec.Version,
			Constraints: contracts.MCPRoutingConstraints{ApprovedOrigins: append([]string(nil), spec.ApprovedOrigins...)},
		})
		if err != nil {
			c.emit(ctx, mcpaudit.Event{
				Event: mcpaudit.EventDiscoveryCompleted, Status: "error", Reason: "gateway_error",
				ServerID: spec.ServerID, ServerVersion: spec.Version,
			})
			return fmt.Errorf("mcpagent: discovery %q/%q: %w", spec.ServerID, spec.Version, err)
		}
		if resp.Status != contracts.MCPStatusOK {
			c.emit(ctx, mcpaudit.Event{
				Event: mcpaudit.EventDiscoveryCompleted, Status: "refused", Reason: string(resp.ErrorCode),
				ServerID: spec.ServerID, ServerVersion: spec.Version,
			})
			return fmt.Errorf("mcpagent: discovery %q/%q refused: %s", spec.ServerID, spec.Version, resp.ErrorCode)
		}
		if err := resp.Validate(); err != nil {
			return fmt.Errorf("mcpagent: discovery %q/%q response invalid: %w", spec.ServerID, spec.Version, err)
		}
		for _, desc := range resp.Tools {
			if err := validateDescriptor(desc); err != nil {
				return fmt.Errorf("mcpagent: discovery %q/%q tool descriptor: %w", spec.ServerID, spec.Version, err)
			}
			qualified, err := validateIdentity(spec.ServerID, desc.Name)
			if err != nil {
				return fmt.Errorf("mcpagent: discovery %q/%q: %w", spec.ServerID, spec.Version, err)
			}
			digest, ok := active[spec.ServerID+"\x00"+spec.Version+"\x00"+desc.Name]
			if !ok {
				// Discovered but not present in an active reviewed release:
				// not loadable, never exposed.
				continue
			}
			if _, dup := tools[qualified]; dup {
				return fmt.Errorf("mcpagent: duplicate discovered tool %q", qualified)
			}
			tools[qualified] = Tool{
				QualifiedName: qualified, ServerID: spec.ServerID, Version: spec.Version,
				ToolName: desc.Name, ToolDigest: digest, Description: desc.Description,
				InputSchema:     append(json.RawMessage(nil), desc.InputSchema...),
				ApprovedOrigins: append([]string(nil), spec.ApprovedOrigins...),
			}
		}
		c.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventDiscoveryCompleted, Status: "ok",
			ServerID: spec.ServerID, ServerVersion: spec.Version,
		})
	}

	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	sort.Strings(names)
	c.mu.Lock()
	c.tools = tools
	c.names = names
	c.mu.Unlock()
	return nil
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

// Names returns the exposed qualified tool names in deterministic order.
func (c *Catalog) Names() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.names...)
}

// Tool looks up one exposed tool by qualified name.
func (c *Catalog) Tool(name string) (Tool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	tool, ok := c.tools[name]
	return tool, ok
}

// ToolSpecs projects exposed tools into provider-ready tool specs. The schema
// is omitted from the call path and only materialized for exposure; a tool
// with no discovered schema exposes the empty object schema.
func (c *Catalog) ToolSpecs() []runflow.ToolSpec {
	tools := c.Tools()
	specs := make([]runflow.ToolSpec, 0, len(tools))
	for _, tool := range tools {
		schema := tool.InputSchema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		specs = append(specs, runflow.ToolSpec{
			Name: tool.QualifiedName, Description: tool.Description, Parameters: schema,
		})
	}
	return specs
}
