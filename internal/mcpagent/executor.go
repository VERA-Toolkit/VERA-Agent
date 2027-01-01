// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Executor routes mcp:<server_id>:<tool_name> calls to the router MCP gateway
// and delegates every other tool name to the wrapped base executor. It
// implements runflow.ToolExecutor, runflow.ContextToolExecutor and
// runflow.ToolCapabilityResolver.
type Executor struct {
	catalog *Catalog
	base    runflow.ToolExecutor
	audit   *mcpaudit.Sink
	caller  string
}

var (
	_ runflow.ToolExecutor           = (*Executor)(nil)
	_ runflow.ContextToolExecutor    = (*Executor)(nil)
	_ runflow.ToolCapabilityResolver = (*Executor)(nil)
)

// NewExecutor builds the composite executor. base may be nil (MCP-only).
func NewExecutor(catalog *Catalog, base runflow.ToolExecutor, audit *mcpaudit.Sink, caller string) *Executor {
	return &Executor{catalog: catalog, base: base, audit: audit, caller: caller}
}

func isMCPTool(tool string) bool { return strings.HasPrefix(tool, "mcp:") }

func validArguments(arguments json.RawMessage) bool {
	if len(arguments) == 0 {
		return true
	}
	if len(arguments) > contracts.MCPMaxMessageBytes {
		return false
	}
	trimmed := strings.TrimSpace(string(arguments))
	return strings.HasPrefix(trimmed, "{") && json.Valid(arguments)
}

// Lookup reports the compiled version of a registered tool.
func (e *Executor) Lookup(tool string) (int, bool) {
	if isMCPTool(tool) {
		if e.catalog == nil {
			return 0, false
		}
		if _, ok := e.catalog.Tool(tool); ok {
			return 1, true
		}
		return 0, false
	}
	if e.base == nil {
		return 0, false
	}
	return e.base.Lookup(tool)
}

// Validate checks raw arguments against the tool's narrow parameter schema.
func (e *Executor) Validate(tool string, arguments json.RawMessage) bool {
	if isMCPTool(tool) {
		if e.catalog == nil {
			return false
		}
		if _, ok := e.catalog.Tool(tool); !ok {
			return false
		}
		return validArguments(arguments)
	}
	if e.base == nil {
		return false
	}
	return e.base.Validate(tool, arguments)
}

// Execute runs one already-validated call (background context).
func (e *Executor) Execute(tool string, arguments json.RawMessage) runflow.ToolExecution {
	return e.ExecuteContext(context.Background(), tool, arguments)
}

// ExecuteContext runs one already-validated call under the run context.
func (e *Executor) ExecuteContext(ctx context.Context, tool string, arguments json.RawMessage) runflow.ToolExecution {
	if !isMCPTool(tool) {
		if contextExecutor, ok := e.base.(runflow.ContextToolExecutor); ok {
			return contextExecutor.ExecuteContext(ctx, tool, arguments)
		}
		if e.base == nil {
			return runflow.ToolExecution{Tool: tool, ErrorCode: "unknown_tool"}
		}
		return e.base.Execute(tool, arguments)
	}
	if e.catalog == nil {
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "server_unknown"}
	}
	target, ok := e.catalog.Tool(tool)
	if !ok {
		// An unknown MCP tool has no server identity to attach to an audit
		// event; do not emit an invalid/dropped event.
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "unknown_tool"}
	}
	if !validArguments(arguments) {
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallDenied, Status: "refused", Decision: "denied", Reason: "invalid_request",
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "invalid_request", ErrorMessage: "mcp arguments must be a JSON object"}
	}
	e.emit(ctx, mcpaudit.Event{
		Event: mcpaudit.EventCallStarted, Status: "started",
		ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
	})
	resp, err := e.catalog.gateway.Call(ctx, contracts.MCPCallRequest{
		ServerID: target.ServerID, Version: target.Version, ToolName: target.ToolName,
		Arguments:   arguments,
		Constraints: contracts.MCPRoutingConstraints{ApprovedOrigins: append([]string(nil), target.ApprovedOrigins...)},
	})
	if err != nil {
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallError, Status: "unknown", Reason: "gateway_error",
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: "disconnected", ErrorMessage: "mcp gateway unavailable"}
	}
	if err := resp.Validate(); err != nil {
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallError, Status: "unknown", Reason: "protocol_error",
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: "protocol_error", ErrorMessage: "mcp gateway response invalid"}
	}
	switch resp.Status {
	case contracts.MCPStatusOK:
		outcome := scanResult(resp.Result)
		if outcome.quarantined() {
			_ = e.catalog.recordQuarantineNamed("mcp-result:"+target.ServerID+":"+target.ToolName, target.Version, outcome)
			e.emit(ctx, mcpaudit.Event{
				Event: mcpaudit.EventCallResult, Status: "quarantined", Reason: ReasonInjectionQuarantine,
				ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
			})
			return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: ReasonInjectionQuarantine, ErrorMessage: "mcp result quarantined"}
		}
		reason := ""
		if resp.IsError {
			reason = "is_error"
		}
		if reason == "" && outcome.Verdict == scanVerdictAnnotated {
			reason = "injection_ordinary"
		}
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallResult, Status: "ok", Reason: reason,
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		trust, scanReason := scanSourceTrustTrusted, ""
		if target.LowTrust {
			trust, scanReason = scanSourceTrustLow, target.ScanReason
		}
		if outcome.Verdict == scanVerdictAnnotated {
			trust = scanSourceTrustLow
			if scanReason == "" {
				scanReason = outcome.Reason
			}
		}
		return runflow.ToolExecution{
			Tool: tool, ToolVersion: 1, OK: true, Output: resp.Result,
			SourceTrust: trust, ScanReason: scanReason,
		}
	case contracts.MCPStatusRefused:
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallDenied, Status: "refused", Decision: "denied", Reason: string(resp.ErrorCode),
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: string(resp.ErrorCode), ErrorMessage: "mcp call refused"}
	case contracts.MCPStatusUnknown:
		event := mcpaudit.EventCallError
		if resp.ErrorCode == contracts.MCPErrorTimeout {
			event = mcpaudit.EventCallTimeout
		}
		e.emit(ctx, mcpaudit.Event{
			Event: event, Status: "unknown", Reason: string(resp.ErrorCode),
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: string(resp.ErrorCode), ErrorMessage: "mcp outcome unknown"}
	case contracts.MCPStatusCancelled:
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallCancelled, Status: "cancelled", Reason: "cancelled",
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "cancelled", ErrorMessage: "mcp call cancelled"}
	default:
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallError, Status: "unknown", Reason: "protocol_error",
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: "protocol_error", ErrorMessage: "mcp status invalid"}
	}
}

// ResolveCapability binds a model tool name to its exact capability reference
// and sub_key. MCP tools keep the bare tool_name in the ref and mcp:<tool_name>
// as the sub_key; the qualified model name is validated by the CapabilityGate.
func (e *Executor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if isMCPTool(tool) {
		if e.catalog == nil {
			return contracts.CapabilityToolRef{}, "", false
		}
		target, ok := e.catalog.Tool(tool)
		if !ok {
			return contracts.CapabilityToolRef{}, "", false
		}
		return contracts.CapabilityToolRef{
			ServerID: target.ServerID, Version: target.Version,
			ToolName: target.ToolName, Digest: target.ToolDigest,
		}, "mcp:" + target.ToolName, true
	}
	if resolver, ok := e.base.(runflow.ToolCapabilityResolver); ok {
		return resolver.ResolveCapability(tool)
	}
	return contracts.CapabilityToolRef{}, "", false
}

func (e *Executor) emit(ctx context.Context, event mcpaudit.Event) {
	if e == nil || e.audit == nil {
		return
	}
	if event.Caller == "" {
		event.Caller = e.caller
	}
	// Timeout/cancellation outcomes must still be audited after the call
	// context is cancelled: persist with a bounded context detached from
	// cancellation while preserving context values.
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = e.audit.Emit(emitCtx, event)
}
