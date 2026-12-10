// SPDX-License-Identifier: Apache-2.0

// Package group is the stage-3 agent-group runtime of ADR-053: the group-internal
// semantic communication interface (GroupComm), a deterministic supervisor and
// one real worker per roster member.
//
// # Boundaries (ADR-053)
//
//   - The group speaks one semantic interface: dispatch / collect / progress /
//     broadcast (ADR-053 §一). The stage-3 implementation is in-process, but the
//     interface exposes no channel, goroutine or callback, so stage 4 can swap a
//     middleware-backed implementation in without touching a caller (§一/§七).
//   - The supervisor is policy and the framework is mechanism (§二). The roster
//     is an explicit host list; the split is deterministic (exactly two subtasks,
//     each reading one host-configured workspace file). No model decides who runs
//     what in this stage.
//   - Every group message is audited (§四): the supervisor writes dispatch,
//     progress and collect signals through the injected runflow.SignalSink; a nil
//     sink is a configuration error, never a silently unaudited run.
//   - Progress state lives in the exec layer, never in group memory (§六):
//     the supervisor creates one exec.task_plans row and is the only writer of
//     its status; the executing agent appends its own exec.task_steps row when
//     it delivers an outcome, and the supervisor appends exactly one honest
//     failed step only when the worker has no row of its own (join timeout,
//     cancellation or a failed worker step write). The supervisor closes and
//     joins the transport before it settles, validates and finalizes, so every
//     plan ends with exactly one step row per roster member and a terminal
//     status, and no step is appended after Run returned. A committed step is
//     never rewritten.
//
// # Trace semantics (ADR-053 §五, grill D4)
//
// A group run NEVER opens a trace of its own. The caller supplies the external
// trace id and the id of the external request signal the group subtree hangs
// under. Every group message shares that trace id; both dispatches are parented
// on the external request signal (siblings, not a chain), and each subtask's
// progress/collect messages are parented on that subtask's dispatch message:
//
//	external request signal (caller, parent NULL)
//	├── task_dispatched (worker-1)
//	│     ├── task_progress (worker-1)
//	│     └── task_collected (worker-1)
//	└── task_dispatched (worker-2)
//	      ├── task_progress (worker-2)
//	      └── task_collected (worker-2)
//
// A missing or malformed trace/parent identity fails closed (ErrInvalid): the
// group never generates one on the caller's behalf and never adds a second trace
// root. trace_seq is assigned by the append-only signallog writer, never by this
// package.
//
// # Payload boundary
//
// Group payloads stay within the closed audit-metadata whitelist of the
// signal.signal_log writer (event/status/reason/duration_ms/content_length/
// content_sha256). A group message never carries a task, plan or step identity
// (the parent chain and the exec tables carry that association), and never the
// file body, the worker answer or the model completion. The collect message of a
// completed subtask carries only the content digest and length.
//
// # Worker boundary
//
// A worker is one runflow service over an in-memory turn store, the compiled M2
// read-only tool table rooted at the host-configured group workspace, and the
// injected model. Its runflow.Config deliberately has NO signal sink: a sink
// would make every worker turn open its own trace and split the group's single
// trace subtree. Worker turn facts are process-local; the durable acceptance
// anchors of a group run are signal_log and the exec tables.
//
// # Dependency direction
//
// This package imports internal/runflow, internal/tools, internal/execstore,
// internal/sessioninput and internal/storeid. It never imports internal/pgstore,
// internal/signallog, internal/devhttp or cmd: the host assembles the PostgreSQL
// writer and the exec store, and the dev-only HTTP surface (internal/devhttp)
// imports this package, never the other way round.
package group
