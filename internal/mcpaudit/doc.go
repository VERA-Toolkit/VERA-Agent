// SPDX-License-Identifier: Apache-2.0

// Package mcpaudit writes bounded MCP capability audit events to the
// append-only signal_log chain. It uses one closed event-name set and flat
// scalar metadata only: server release identity, tool name, outcome and code,
// caller/actor, tool-call id and duration. It never writes arguments, results,
// instructions, tokens or secrets.
package mcpaudit
