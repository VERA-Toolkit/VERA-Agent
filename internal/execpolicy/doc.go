// SPDX-License-Identifier: Apache-2.0

// Package execpolicy is the SL1-b execution permission policy face (#468): the
// closed permission-tier vocabulary, the single decision function every exposed
// tool passes through, the closed machine-readable refusal set, the audit-event
// vocabulary shared with the later input/output fences (#93/#94), and the
// per-axis guarantee statement of the design.
//
// The policy is deliberately a pure vocabulary plus one decision function. It
// decides; it never executes a tool, never rewrites a proposal (ADR-059 Q6) and
// never reaches a backend. The host adapter maps one compiled tool call onto a
// Request (tool name, effect, target, write domain), the sandbox only enforces
// and reports facts, and the runflow lifecycle carries the refusal into the
// recorded call record (the host decides durability; the M3 task-bound run keeps
// it in its process-local in-memory store, while the durable audit fact is the
// PostgreSQL signal_log row).
//
// Tiers are a closed set of three independent axes (file effect, network,
// process visibility), never one enum:
//
//	file:    read-only | workspace-write | danger-full-access (never dispatched)
//	network: none | allowlist (closed-set value refused at host startup) | full (refused)
//	process: shared-host | isolated (Phase 2 is always shared-host)
//
// Without an explicit task contract the effective tiers are read-only / none /
// shared-host; workspace-write is granted only by a task contract and always
// carries a write domain. A combination this phase cannot enforce is refused
// explicitly (fail-closed), never mapped silently onto a weaker promise.
//
// The refusal set is closed: FORBIDDEN_WRITE_DOMAIN, FORBIDDEN_TOOL,
// NETWORK_DENIED, SANDBOX_UNAVAILABLE, APPROVAL_REQUIRED, INVALID_REQUEST,
// POLICY_UNAVAILABLE, REFUSED_UNKNOWN. Every refusal carries code/axis/action/
// target/scope/message/hint/escalation/audit_event_id; the hint is a
// deterministic machine-readable rewrite suggestion. Unknown input or an
// unreadable policy is refused fail-closed (POLICY_UNAVAILABLE /
// REFUSED_UNKNOWN), and a decision that cannot be audited is never allowed.
//
// Scope honesty: the policy is the decision face, not an isolation mechanism.
// Process enforcement is always partial in Phase 2 (one shared host), cleanup
// is best-effort and reported as partial when unconfirmed, and the shell
// sandbox's bind-mount write domain is a directory granularity boundary: the
// per-file write-set exclusions are not enforceable inside a mounted domain.
package execpolicy
