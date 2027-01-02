// SPDX-License-Identifier: Apache-2.0

// Package mcpwire is the single authority for the MCP provider-safe wire tool
// name. The model-visible tool name is the deterministic wire alias
// mcp__<server_id>__<tool_name> over the provider-safe character set
// [A-Za-z0-9_-], at most 64 bytes, never truncated. The canonical qualified
// name mcp:<server_id>:<tool_name> is unchanged and remains the only
// authorization, sub_key, capability-library and audit identity.
//
// This package builds and validates the two names only. It deliberately offers
// no reverse parser (never split on "__"): the reverse mapping is an explicit
// alias -> canonical lookup table built by the catalog from known tools, with
// collision detection. An alias that cannot be built safely is rejected, never
// rewritten or truncated.
package mcpwire

import "github.com/VERA-Toolkit/VERA-Core/contracts"

const (
	// CanonicalPrefix is the prefix of the canonical qualified tool name,
	// owned by the neutral contracts vocabulary.
	CanonicalPrefix = contracts.MCPSubKeyPrefix
	// Prefix is the prefix of the model-visible wire alias.
	Prefix = "mcp__"
	// Separator separates server_id and tool_name in the wire alias.
	Separator = "__"
	// MaxBytes bounds the wire alias in bytes (provider function-name bound,
	// the same 64-byte bound as the canonical qualified name).
	MaxBytes = 64
)

// Canonical returns the canonical qualified tool name
// mcp:<server_id>:<tool_name>.
func Canonical(serverID, toolName string) string {
	return contracts.MCPQualifiedToolName(serverID, toolName)
}

// Alias builds the provider-safe wire alias mcp__<server_id>__<tool_name>.
// ok is false when either part is empty, when the alias contains a byte
// outside [A-Za-z0-9_-] (for example the canonical-legal "."), or when the
// alias exceeds 64 bytes. The alias is never truncated, escaped or rewritten.
func Alias(serverID, toolName string) (string, bool) {
	if serverID == "" || toolName == "" {
		return "", false
	}
	alias := Prefix + serverID + Separator + toolName
	if !Valid(alias) {
		return "", false
	}
	return alias, true
}

// Valid reports whether name is a well-formed wire alias: non-empty, at most
// 64 bytes, and every byte in [A-Za-z0-9_-].
func Valid(name string) bool {
	if name == "" || len(name) > MaxBytes {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !validByte(name[i]) {
			return false
		}
	}
	return true
}

func validByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '-'
}
