// SPDX-License-Identifier: Apache-2.0

// Package managedcall is the Agent-side adapter for the Router's
// development-only minimal real model chain (#262). It is the only code path in
// this module that speaks HTTP to the Router, and it speaks only the
// managed-call surface:
//
//   - POST /vera/managed/v1/calls admits one logical call (P1 admission);
//   - POST /vera/managed/v1/calls/dispatch re-submits that exact start envelope
//     and streams the VERA-owned projection call.started -> content.delta* ->
//     tool_call.delta* -> one terminal event. Tool-call fragments are aggregated
//     by index into GenerateResult.ToolCalls only when the completed stream proves
//     a complete proposal; a partial, truncated or interrupted stream is reported
//     as an unconfirmed outcome instead;
//   - POST /vera/managed/v1/calls/stop cancels an in-flight upstream dispatch.
//
// There is no /chat/completions bypass and no provider credential in the Agent:
// the Router owns the provider call. The adapter builds the provider protocol
// request once from the already-admitted session input, reuses the same start
// envelope bytes for admission and dispatch, and projects the SSE text deltas
// into the runflow model seam. Provider SSE frames, usage facts and provider
// error envelopes are never forwarded to the Client.
//
// The connection configuration is read from environment variables only and is
// fail-closed: a missing or invalid base URL, credential identifier or model
// rejects the affected turn before any Router request is sent. Configured values
// never appear in an error, a response or a log line.
//
// Auxiliary calls reuse this same managed surface with dedicated system
// prompts and no tools: GenerateTitle for session titles and GenerateSummary
// for the llm-summary-v0 compaction component. GenerateSummary preserves
// unknown usage/cost as nil/unknown (never zero-filled) and returns no summary
// on failure or an unconfirmed stream.
package managedcall
