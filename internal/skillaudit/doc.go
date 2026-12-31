// SPDX-License-Identifier: Apache-2.0

// Package skillaudit writes skill capability audit events and asset refusal
// records to the append-only signal_log through the existing closed-payload
// writer.
//
// The sink is metadata only: event classification, asset type and identity
// (id, version, digest), trusted caller and actor, allow/deny decision, closed
// reason code, scope and lengths. It never carries skill text, matched
// content, prompts, tool output or credentials, so every payload passes the
// signal_log payload guard (closed key whitelist, scalar values, secret-shape
// refusal).
package skillaudit
