// SPDX-License-Identifier: Apache-2.0

// Package controlledchange is the M3 controlled-change deep module. It owns the
// lifecycle facts of one task: the durable Task record, the CandidateKey
// vocabulary, the gate transition state machine, the append-only EvidenceRecord
// log, the binding of human review decisions to agent-produced evidence, and the
// durable Store that replays all of them.
//
// Durable boundary: the Store (MemoryStore or the JSONL FileStore) is a
// domain-log adapter for Task/gate/evidence/review binding. It is not the
// runflow ExecutionJournal: task-bound runs still use runflow's in-memory store,
// so run facts and the end-to-end loop are not durable. Per the main repository
// ExecutionJournal design (docs/specs/execution-journal-design.md, D2),
// ExecutionJournal is the single final authority; this domain log must not
// claim to be a second authority and is replaceable through the TxJournal seam.
//
// The process-bound pieces are injected adapters: the git worktree (Workspace),
// the same-candidate precheck (Prechecker), fixed verification (Verifier), the
// runflow turn executor, and the review-decision store. The HTTP surface in
// internal/devhttp is only an adapter: it authenticates the trusted access
// grant, decodes the local wire, calls this module, and encodes the response.
//
// Invariants owned here, not by any handler:
//   - one open task per task id; reopening after close starts a new generation,
//     and evidence from an older generation never binds the new task;
//   - the gate only advances for the latest run and never leaves a terminal
//     status; a late completion of an old run cannot relabel the current one;
//   - evidence is append-only and hash-chained per task generation; the latest
//     precheck and verification are derived from the last records, never by
//     overwriting an earlier document;
//   - a human acceptance of a controlled-change task binds the module-produced
//     evidence for that exact candidate key; caller-supplied evidence cannot
//     substitute for it, and stale or incomplete evidence refuses the decision.
package controlledchange
