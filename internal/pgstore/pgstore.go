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
// are not included in development directory queries.
const SchemaVersion = 3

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
