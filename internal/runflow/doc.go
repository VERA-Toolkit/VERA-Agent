// SPDX-License-Identifier: Apache-2.0

// Package runflow implements the M1 turn/run lifecycle for the VERA Agent: an
// explicit turn start that references an already-admitted session input, a
// deterministic run state machine, a per-run monotonic SSE event stream, an
// idempotent Stop, and durable turn/message facts that history reads never
// depend on an in-memory replay to see.
//
// The package is deliberately independent of HTTP and of any model or Router
// provider. The development host consumes it through the Service interface; the
// PostgreSQL adapter in internal/pgstore implements Store for durable facts.
// Model is the provider seam: M1-A1 tests use deterministic fakes and M1-A2
// supplies the managed-call adapter (internal/managedcall). Router is the
// optional M1-A1 start/finish seam and is not used by the real managed path.
//
// Invariants owned here:
//   - one turn per (session, admitted input operation); a replay never starts a
//     second turn and never calls the model again;
//   - a run's events have strictly increasing seq starting at 1 and at most one
//     terminal event, which is always the last one;
//   - a terminal event and its terminal run state are persisted in one commit,
//     so they cannot disagree;
//   - reads (run, history, event replay) never call a model, a Router or a tool;
//   - Stop only reports what is known: a reliably accepted request is
//     stop-requested, never "stopped"; an already terminal run is reported as
//     already-finished and its history is not rewritten.
//
// M2-B tool lifecycle (model tool calls, approval, disposition, supplementary
// input fence and Stop ordering) lives here too, on top of the M2-A read-only
// execution seam (internal/tools):
//
//   - GenerateResult may carry complete tool proposals; a result with no tool
//     calls keeps the M1 text path unchanged;
//   - the host injects a ToolExecutor and a ToolPermit. A permit-covered
//     read-only call inside the fixed root is admitted automatically; a call
//     outside the root is unavailable, never an interactive approval;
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
package runflow
