// SPDX-License-Identifier: Apache-2.0

// Package journal is the ExecutionJournal deep module: the single durable
// authority for run/case lifecycle facts, evidence references and the audit
// outbox.
//
// The package owns the data types, the closed fact registry, the run state
// machine, payload validation, canonical request digests, audit projection
// payload construction and the outbox dispatcher. It deliberately contains no
// SQL and imports no internal package: the PostgreSQL adapter lives in
// internal/pgstore and the signallog projector adapter lives in
// internal/journalaudit.
//
// Every write carries an OwnerFence acquired through AcquireOwner. A stream is
// stamped with the owner epoch that opened it and may only be advanced by that
// epoch; a stale fence is refused before any row is written. Audit projection
// consumes only committed outbox rows; a projector failure never rewrites a
// terminal state or a policy decision, it only leaves a visible gap.
package journal
