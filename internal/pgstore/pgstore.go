// SPDX-License-Identifier: Apache-2.0

// Package pgstore assembles the minimal PostgreSQL hosting for VERA-Agent
// session persistence.
//
// It is deliberately split into an explicit maintenance step (Migrate) and a
// readiness check (Check). Normal startup must call Check and refuse to admit
// sessions when it fails; it must not migrate, create databases, or fall back
// to an in-memory store. NewPool performs no external I/O, so constructing a
// pool never dials the database.
package pgstore

import "errors"

// SchemaVersion is the only schema version this package can operate against.
// Migrate applies every migration up to SchemaVersion; Check refuses any other
// version.
//
// Version 1 created agent.sessions. Version 2 adds agent.inputs for session
// input admission (intent, content binding, result association, acceptance
// time and the recoverable original receipt). Version 3 adds the session scope
// column and its directory index; rows created before v3 keep a NULL scope and
// are not included in development directory queries. Version 4 adds the
// server-generated session title (backfilled, NOT NULL, with a non-empty title
// CHECK) and the agent.inputs.expired_at tombstone column used by maintenance
// expire. Version 5 adds the M1 turn/run facts: agent.turns, agent.messages,
// agent.run_events and agent.run_stops. Version 6 adds the M3 human review
// decision facts in agent.review_decisions. Version 7 adds the bootstrap
// signal.signal_log parent partitioned table and its shared schema (doc19 §六).
// Version 8 adds the bootstrap exec layer (doc19 §六): the shared exec schema
// with exec.task_plans and exec.task_steps (doc19 §七 shapes; cross-schema
// references intentionally unenforced during bootstrap). Version 9 makes
// session titles mutable: it adds title_source, title_version and
// title_updated_at, backfills existing rows as server/0, and enforces the
// source vocabulary and the 1-80 character title bound. Version 10 adds the
// ExecutionJournal EJ-1 tables agent.journal_owners, journal_traces,
// journal_streams, journal_facts, journal_ops and journal_outbox, including the
// DDL terminal-fact uniqueness constraints (pure addition; no existing table
// is altered). Version 11 adds the ExecutionJournal EJ-3 ControlledChange M3
// domain rows agent.cc_tasks, cc_evidence and cc_review_bindings, written in the
// same transaction as the task case-stream facts via AppendCaseTx (pure
// addition; no existing table is altered).
const SchemaVersion = 11

// WireSchemaVersion is the schema_version the P00-01 HTTP contract reserves for
// the agent-postgres backend. It is frozen by docs/contracts/p00-01 (receipts and
// /health carry 4) and is deliberately independent of SchemaVersion: internal
// migrations may keep advancing while the wire value stays put. Never pass
// SchemaVersion itself to a wire field.
const WireSchemaVersion = 4

// WireSchemaVersionFor maps an internal migration version to the value the
// P00-01 wire reports. This is the single mapping point: every internal version
// reports the frozen contract value, so an internal migration cannot leak into a
// receipt, a lookup finding or /health and force a contract/fixture change. A
// contract revision is the only reason to edit it.
func WireSchemaVersionFor(_ int) int { return WireSchemaVersion }

// SourceLabel is the persistence origin reported in receipts and lookup evidence
// produced by this backend. It mirrors sqlitestore.SourceLabel so that every
// backend names its own origin and the development host never has to guess one.
const SourceLabel = "agent-postgres"

// Error identities returned by this package. Callers must classify failures
// with errors.Is rather than by matching error text.
var (
	ErrConnect               = errors.New("pgstore: connect failed")
	ErrNotConnected          = errors.New("pgstore: not connected")
	ErrInvalidConfig         = errors.New("pgstore: invalid config")
	ErrNotMigrated           = errors.New("pgstore: schema not migrated")
	ErrSchemaVersionMismatch = errors.New("pgstore: schema version mismatch")
	ErrPermissionDenied      = errors.New("pgstore: permission denied")
)

// FailureClass names a failure class using this package's sentinels. Startup
// diagnostics print only this class, never the raw driver error (which can
// carry connection-string detail).
func FailureClass(err error) string {
	switch {
	case errors.Is(err, ErrSchemaVersionMismatch):
		return "schema-version-mismatch"
	case errors.Is(err, ErrPermissionDenied):
		return "permission-denied"
	case errors.Is(err, ErrNotMigrated):
		return "not-migrated"
	case errors.Is(err, ErrConnect):
		return "connect-failed"
	case errors.Is(err, ErrInvalidConfig):
		return "invalid-config"
	default:
		return "error"
	}
}
