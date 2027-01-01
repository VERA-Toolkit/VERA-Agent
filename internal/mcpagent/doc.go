// SPDX-License-Identifier: Apache-2.0

// Package mcpagent is the runtime-side MCP capability seam: a progressive
// discovery catalog projected into model tool definitions, an executor that
// maps MCP gateway outcomes into runflow tool executions, and the capability
// resolver that binds the canonical mcp:<server_id>:<tool_name> identity to the
// exact reviewed (server_id, version, tool_name) capability reference and
// mcp:<tool_name> sub_key. The model sees the provider-safe wire alias
// mcp__<server_id>__<tool_name> as the tool name; the catalog maps it back to
// the canonical name through an explicit alias table, and the runflow
// CapabilityGate binds the model tool name to the canonical identity's wire
// alias exactly. Visibility of a discovered tool does not imply it is loadable
// or callable: only tools present in both an active reviewed release and a
// successful discovery are exposed, and every call is authorized by the
// runflow CapabilityGate against the current committed authority facts.
package mcpagent
