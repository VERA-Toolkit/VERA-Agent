// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpwire"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Executor routes MCP tool calls to the router MCP gateway and delegates every
// other tool name to the wrapped base executor. The model-visible MCP tool
// name is the provider-safe wire alias mcp__<server_id>__<tool_name>; the
// executor maps it through the catalog's explicit alias table back to the
// canonical mcp:<server_id>:<tool_name> identity, which carries every audit,
// capability, gateway and result record. It implements runflow.ToolExecutor,
// runflow.ContextToolExecutor, runflow.ToolCapabilityResolver and
// runflow.ModelToolResolver.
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
	_ runflow.ModelToolResolver      = (*Executor)(nil)
)

// NewExecutor builds the composite executor. base may be nil (MCP-only).
func NewExecutor(catalog *Catalog, base runflow.ToolExecutor, audit *mcpaudit.Sink, caller string) *Executor {
	return &Executor{catalog: catalog, base: base, audit: audit, caller: caller}
}

// isMCPName reports whether tool is in the MCP tool namespace: either the
// canonical mcp:<server_id>:<tool_name> identity used by host paths or the
// model-visible wire alias mcp__<server_id>__<tool_name>.
func isMCPName(tool string) bool {
	return strings.HasPrefix(tool, mcpwire.CanonicalPrefix) || strings.HasPrefix(tool, mcpwire.Prefix)
}

// resolveCatalogTool resolves a model-visible wire alias or a canonical
// qualified name to the exact catalog tool. Aliases go through the catalog's
// explicit alias table (never by splitting the name); canonical names go
// through their canonical key. Anything else fails closed.
func (e *Executor) resolveCatalogTool(name string) (Tool, bool) {
	if e.catalog == nil {
		return Tool{}, false
	}
	if tool, ok := e.catalog.ToolByWire(name); ok {
		return tool, true
	}
	if strings.HasPrefix(name, mcpwire.CanonicalPrefix) {
		return e.catalog.Tool(name)
	}
	return Tool{}, false
}

// CanonicalToolName implements runflow.ModelToolResolver. It maps the exact
// model-visible MCP wire alias to its canonical mcp:<server_id>:<tool_name>
// identity through the catalog's explicit alias table. Canonical colon names
// and unknown wire aliases are not valid model tool names and fail closed
// (ok=false); names outside the MCP namespace are delegated unchanged so the
// wrapped base executor keeps its own compiled table.
func (e *Executor) CanonicalToolName(modelTool string) (string, bool) {
	if strings.HasPrefix(modelTool, mcpwire.CanonicalPrefix) {
		return "", false
	}
	if target, ok := e.resolveCatalogTool(modelTool); ok {
		return target.QualifiedName, true
	}
	if strings.HasPrefix(modelTool, mcpwire.Prefix) {
		return "", false
	}
	if e.base != nil {
		return modelTool, true
	}
	return "", false
}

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

// Lookup reports the compiled version of a registered tool. An MCP tool is
// found by its model-visible wire alias or its canonical qualified name.
func (e *Executor) Lookup(tool string) (int, bool) {
	if isMCPName(tool) {
		if _, ok := e.resolveCatalogTool(tool); ok {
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
	if isMCPName(tool) {
		if _, ok := e.resolveCatalogTool(tool); !ok {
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
	if !isMCPName(tool) {
		return e.executeDelegated(ctx, tool, arguments)
	}
	if e.catalog == nil {
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "server_unknown"}
	}
	target, ok := e.resolveCatalogTool(tool)
	if !ok {
		// An unknown MCP tool has no server identity to attach to an audit
		// event; do not emit an invalid/dropped event.
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "unknown_tool"}
	}
	// Every downstream audit, gateway request and result record uses the
	// canonical identity, whether the model named the wire alias or a host
	// path named the canonical qualified name.
	canonical := target.QualifiedName
	resp, refusal, ok := e.callMCPTool(ctx, canonical, target, arguments)
	if !ok {
		return refusal
	}
	return e.mapMCPResponse(ctx, canonical, target, resp)
}

// executeDelegated forwards non-MCP tools to the wrapped base executor.
func (e *Executor) executeDelegated(ctx context.Context, tool string, arguments json.RawMessage) runflow.ToolExecution {
	if contextExecutor, ok := e.base.(runflow.ContextToolExecutor); ok {
		return contextExecutor.ExecuteContext(ctx, tool, arguments)
	}
	if e.base == nil {
		return runflow.ToolExecution{Tool: tool, ErrorCode: "unknown_tool"}
	}
	return e.base.Execute(tool, arguments)
}

// callMCPTool validates arguments, emits the started event and invokes the
// gateway. ok=false means refusal is the final execution result.
func (e *Executor) callMCPTool(ctx context.Context, tool string, target Tool, arguments json.RawMessage) (contracts.MCPCallResponse, runflow.ToolExecution, bool) {
	if !validArguments(arguments) {
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallDenied, Status: mcpaudit.StatusRefused, Decision: mcpaudit.DecisionDenied, Reason: mcpaudit.ReasonInvalidRequest,
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return contracts.MCPCallResponse{}, runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "invalid_request", ErrorMessage: "mcp arguments must be a JSON object"}, false
	}
	e.emit(ctx, mcpaudit.Event{
		Event: mcpaudit.EventCallStarted, Status: mcpaudit.StatusStarted,
		ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
	})
	resp, err := e.catalog.gateway.Call(ctx, contracts.MCPCallRequest{
		ServerID: target.ServerID, Version: target.Version, ToolName: target.ToolName,
		Arguments:   arguments,
		Constraints: contracts.MCPRoutingConstraints{ApprovedOrigins: append([]string(nil), target.ApprovedOrigins...)},
	})
	if err != nil {
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallError, Status: mcpaudit.StatusUnknown, Reason: mcpaudit.ReasonGatewayError,
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return contracts.MCPCallResponse{}, runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: "disconnected", ErrorMessage: "mcp gateway unavailable"}, false
	}
	if err := resp.Validate(); err != nil {
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallError, Status: mcpaudit.StatusUnknown, Reason: mcpaudit.ReasonProtocolError,
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return contracts.MCPCallResponse{}, runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: "protocol_error", ErrorMessage: "mcp gateway response invalid"}, false
	}
	return resp, runflow.ToolExecution{}, true
}

// mapMCPResponse maps a validated gateway response to an execution result and
// emits the terminal audit event for its status.
func (e *Executor) mapMCPResponse(ctx context.Context, tool string, target Tool, resp contracts.MCPCallResponse) runflow.ToolExecution {
	switch resp.Status {
	case contracts.MCPStatusOK:
		return e.mapMCPResult(ctx, tool, target, resp)
	case contracts.MCPStatusRefused:
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallDenied, Status: mcpaudit.StatusRefused, Decision: mcpaudit.DecisionDenied, Reason: string(resp.ErrorCode),
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: string(resp.ErrorCode), ErrorMessage: "mcp call refused"}
	case contracts.MCPStatusUnknown:
		event := mcpaudit.EventCallError
		if resp.ErrorCode == contracts.MCPErrorTimeout {
			event = mcpaudit.EventCallTimeout
		}
		e.emit(ctx, mcpaudit.Event{
			Event: event, Status: mcpaudit.StatusUnknown, Reason: string(resp.ErrorCode),
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: string(resp.ErrorCode), ErrorMessage: "mcp outcome unknown"}
	case contracts.MCPStatusCancelled:
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallCancelled, Status: mcpaudit.StatusCancelled, Reason: mcpaudit.ReasonCancelled,
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "cancelled", ErrorMessage: "mcp call cancelled"}
	default:
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallError, Status: mcpaudit.StatusUnknown, Reason: mcpaudit.ReasonProtocolError,
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, Unknown: true, ErrorCode: "protocol_error", ErrorMessage: "mcp status invalid"}
	}
}

// mapMCPResult maps a successful gateway response, including injection scan
// outcome and source-trust annotations.
func (e *Executor) mapMCPResult(ctx context.Context, tool string, target Tool, resp contracts.MCPCallResponse) runflow.ToolExecution {
	outcome := scanResult(resp.Result)
	if outcome.quarantined() {
		_ = e.catalog.recordQuarantineNamed("mcp-result:"+target.ServerID+":"+target.ToolName, target.Version, outcome)
		e.emit(ctx, mcpaudit.Event{
			Event: mcpaudit.EventCallResult, Status: mcpaudit.StatusQuarantined, Reason: ReasonInjectionQuarantine,
			ServerID: target.ServerID, ServerVersion: target.Version, Tool: target.ToolName,
		})
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: ReasonInjectionQuarantine, ErrorMessage: "mcp result quarantined"}
	}
	reason := ""
	if resp.IsError {
		reason = mcpaudit.ReasonIsError
	}
	if reason == "" && outcome.Verdict == scanVerdictAnnotated {
		reason = mcpaudit.ReasonInjectionOrdinary
	}
	e.emit(ctx, mcpaudit.Event{
		Event: mcpaudit.EventCallResult, Status: mcpaudit.StatusOK, Reason: reason,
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
}

// ResolveCapability binds a model tool name to its exact capability reference
// and sub_key. MCP tools keep the bare tool_name in the ref and mcp:<tool_name>
// as the sub_key; the qualified model name is validated by the CapabilityGate.
func (e *Executor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if isMCPName(tool) {
		target, ok := e.resolveCatalogTool(tool)
		if !ok {
			return contracts.CapabilityToolRef{}, "", false
		}
		return contracts.CapabilityToolRef{
			ServerID: target.ServerID, Version: target.Version,
			ToolName: target.ToolName, Digest: target.ToolDigest,
		}, contracts.MCPSubKey(target.ToolName), true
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
	_ = e.audit.Emit(ctx, event)
}
