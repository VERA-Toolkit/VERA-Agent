// SPDX-License-Identifier: Apache-2.0

// Package runflow implements the M1 turn/run lifecycle for the VERA Agent: an
// explicit turn start that references an already-admitted session input, a
// deterministic run state machine, a per-run monotonic SSE event stream, an
// idempotent Stop, and durable turn/message facts that history reads never
// depend on an in-memory replay to see.
//
// The package is deliberately independent of HTTP and of any model provider.
// The development host consumes it through the Service interface; the
// PostgreSQL adapter in internal/pgstore implements Store for durable facts.
// Model is the provider seam: M1-A1 tests use deterministic fakes and M1-A2
// supplies the managed-call adapter (internal/managedcall).
//
// Invariants owned here:
//   - one turn per (session, admitted input operation); a replay never starts a
//     second turn and never calls the model again;
//   - a run's events have strictly increasing seq starting at 1 and at most one
//     terminal event, which is always the last one;
//   - a terminal event and its terminal run state are persisted in one commit,
//     so they cannot disagree;
//   - reads (run, history, event replay) never call a model or a tool;
//   - Stop only reports what is known: a reliably accepted request is
//     stop-requested, never "stopped"; an already terminal run is reported as
//     already-finished and its history is not rewritten;
//   - Close is terminal for starting work: Close marks the service closed
//     before it cancels and waits, so StartTurn, ContinueTurn and
//     ActivateContinuedRun that observe the closed state return ErrClosed
//     before any durable write, while a launch that registered before Close
//     began is waited for. No run goroutine can start after Close returns and
//     no wg.Add races with Close's wait;
//   - a failed or timed-out journal terminal commit is logged with its class
//     (conflict, fenced or storage), is never silently dropped, and leaves
//     the stream non-terminal for a later fenced Recover to mark unknown; the
//     run goroutine still exits and releases its live run and subscribers.
//
// M2-B tool lifecycle (model tool calls, approval, disposition, supplementary
// input fence and Stop ordering) lives here too, on top of the tool execution
// seam:
//
//   - GenerateResult may carry complete tool proposals; a result with no tool
//     calls keeps the M1 text path unchanged;
//   - the host injects a ToolExecutor and a ToolPermit. A permit-covered call
//     inside the fixed root is admitted automatically; a call outside the root
//     is unavailable, never an interactive approval. The M2 host's executor
//     exposes the compiled read-only table; the M3 task-bound host exposes a
//     table that also carries its compiled write tools, and this package's
//     lifecycle is identical for both;
//   - every proposal carries a version and a content fingerprint covering the
//     tool, its compiled version, canonical arguments, permit version/root and
//     input epoch. An approval is bound to the fingerprint and version, so a
//     changed proposal or a new input invalidates it instead of riding an old
//     "approved" boolean;
//   - the whole proposal set is prechecked first, then each admitted call is
//     executed serially at its own action admission point. Stop before that
//     point cancels without executing; a Stop accepted while a call is in
//     flight lets the call settle honestly (a completed read stays executed,
//     never a fake stopped/cancelled);
//   - a new admitted input for the same session fences every prechecked but not
//     yet executed proposal (expired/input_superseded); the model must
//     re-propose against the new input epoch;
//   - every proposal is closed by exactly one tool_call.settled event carrying
//     tool_call_id/tool/fingerprint/tool_disposition/reason/output reference and
//     the paired synthetic result, plus one tool_batch.settled event carrying
//     the batch-level partial fact. Denied/cancelled/unavailable/expired/unknown
//     results never carry a success field; partial is never a per-call
//     disposition.
//
// Turn signal trace (optional, doc19 §六 bootstrap signal_log carry):
//
//   - when a Signals sink is injected, one trace id (UUID) is generated per
//     started turn and every signal of that turn shares it; the chain is linear
//     (client_input_accepted, turn_started, one router_dispatch/provider_reply
//     pair per model round, optionally one context_compacted or
//     context_compaction_failed signal after the model rounds, then exactly one
//     terminal signal) and each signal's parent is the previously appended one.
//     The optional compaction signal carries only bounded metadata (session_id,
//     turn_id, kind/model, content digest/length, reported token counts,
//     duration and a bounded reason), never the summary text;
//   - the sink owns the signal id, the per-trace sequence and the chain hash;
//     the run only supplies the bounded envelope vocabulary and flat audit
//     metadata (event, status, reason, attempt, duration_ms, content length and
//     digest). Prompt, completion and tool body text never enter a payload, and
//     the append-only writer's closed whitelist remains the fail-closed guard;
//   - a signal write that must precede completion fails the turn with the
//     bounded reason audit_write_failed instead of reporting an untraced
//     success; a failed/interrupted/unknown terminal signal that cannot be
//     written is an explicit audit gap and never rewrites the terminal fact;
//   - compaction signals follow the same committed-first audit rule, but a
//     compaction signal that cannot be written after its durable event is an
//     explicit audit gap (logged) and never rewrites the completed turn or the
//     appended derived segment; the compaction failure event itself is
//     best-effort after a storage error and is logged as a gap if unwritable;
//   - a nil sink means the feature is not configured: no trace id is generated
//     and no signal is written (the SQLite bootstrap path).
//
// Context compaction (optional, off unless the host injects Compaction):
//
//   - Compactor is the replaceable seam. A frozen ContextSnapshot carries the
//     pair-validated model-visible sequence of the turn, its governance version
//     and canonical prefix hash/size; a compactor derives at most one
//     DerivedSegment anchored to that prefix with a stable id. The kernel checks
//     the segment and appends it as context.compacted after message.completed
//     and before the terminal event; original events and prefix stay intact.
//   - The trigger gate lives here (not the compaction policy): the snapshot
//     size must exceed the configured threshold and the session must have no
//     persisted context.compacted or context.compaction_failed event on any of
//     its turns. That persistent fact check, under the in-process serialization
//     mutex, is the authority for "once per session"; it survives a new Service
//     over the same Store and is not an evictable in-memory latch. A failed
//     attempt records context.compaction_failed (bounded reason, no segment) and
//     is not retried; the turn itself keeps its own outcome.
//   - Before a run's first model round, the service restores the session's
//     persisted derived segments in history order from context.compacted events
//     and passes them as GenerateRequest.DerivedSegments. The model adapter
//     renders them as clearly labelled, non-authoritative compaction notes after
//     the baseline system message; they are never system instructions or
//     authorization, and the original admitted input and tool batches remain.
//     When a session has no derived segments the request is unchanged.
//   - Strategy (summary prompt text, transcript rendering/truncation, model
//     choice, usage/cost mapping and the llm-summary-v0/noop implementations)
//     lives in components/compaction; summary calls go through the existing
//     managed-call adapter and reject truncated or tool-call completions.
package runflow
