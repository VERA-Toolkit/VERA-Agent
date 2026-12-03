// SPDX-License-Identifier: Apache-2.0

// Package store defines the dialect-neutral persistence seam for session input.
//
// The seam is deliberately free of PostgreSQL (jackc/pgx) types so that an
// alternative single-user backend can implement it without importing the
// production driver. Consumers (internal/devhttp, internal/sessioninput) depend
// only on sessioninput.Store and never on a concrete backend.
//
// PostgreSQL remains the authority for any acceptance claim. The SQLite backend
// (internal/sqlitestore) exists only for the zero-dependency bootstrap path: one
// device, one user, never production, never an acceptance anchor.
package store

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// Backend is one connected session-input persistence backend. It combines the
// admission/lookup contract with the maintenance and lifecycle operations every
// concrete backend must offer.
//
// ExpireInputs marks admission facts older than olderThan as expired; it never
// deletes a fact. A non-empty scope limits the sweep to facts admitted in that
// scope. Check verifies readiness without migrating. Close releases the
// resources owned by the backend.
type Backend interface {
	sessioninput.Store

	// ExpireInputs tombstones admission facts accepted before now-olderThan
	// and returns the number of rows newly marked. An empty scope is the
	// store-wide maintenance sweep; a non-empty scope only touches facts whose
	// session belongs to that scope, so a shared database can be maintained
	// without expiring another tenant's or another test's rows.
	ExpireInputs(ctx context.Context, olderThan time.Duration, scope sessioninput.Scope) (int64, error)

	// Check verifies the backend is ready to serve without migrating it.
	Check(ctx context.Context) error

	// SchemaVersion reports the persistence schema version this backend
	// implements. It is reported for diagnostics only; it is not a wire value.
	SchemaVersion() int

	// Close releases the backend's resources.
	Close() error
}
