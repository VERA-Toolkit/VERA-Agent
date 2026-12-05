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
package runflow
