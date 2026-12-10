// SPDX-License-Identifier: Apache-2.0

// Package store defines the unified, dialect-neutral persistence seam of the
// Agent host .
//
// One Backend combines the three domain persistence contracts (session input,
// turn/run facts, human review decisions) plus the maintenance and lifecycle
// operations every concrete backend must offer. The seam is deliberately free
// of PostgreSQL (jackc/pgx) driver types so an alternative single-user backend
// can implement it without importing the production driver. The concrete
// backends live in internal/pgstore and internal/sqlitestore and differ only
// behind this interface: Capabilities reports which facts a backend stores
// durably, so the host never infers durability from the backend type.
//
// PostgreSQL remains the authority for any acceptance claim. The SQLite backend
// exists only for the zero-dependency bootstrap path: one device, one user,
// never production, never an acceptance anchor; it keeps turn/run facts in a
// process-local memory store.
package store

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// Capabilities reports which persistence domains a backend stores durably or
// supports. The zero value is "nothing durable and no exec layer", so a backend
// must opt in explicitly.
type Capabilities struct {
	// DurableRuns reports whether turn/run facts survive a process restart.
	DurableRuns bool
	// DurableReviews reports whether human review decisions survive a process
	// restart.
	DurableReviews bool
	// ExecLayer reports whether the backend implements the bootstrap exec layer
	// (task plans and append-only steps at all). Unlike the two durability flags
	// this is a support capability: the single-user SQLite bootstrap backend has
	// no exec layer and refuses every exec call with execstore.ErrUnsupported,
	// so a caller that checks this flag never sees a silent success. The exec
	// family is deliberately outside the shared storecontract.Run contract:
	// the two backends do not have equivalent semantics (PostgreSQL really
	// supports it, SQLite explicitly refuses), so that suite does not cover it.
	ExecLayer bool
}

// Backend is one connected persistence backend. It combines the session-input,
// turn/run, review decision and exec-layer contracts with the maintenance and
// lifecycle operations every concrete backend must offer. Consumers depend on
// this interface only and never on a concrete backend.
//
// ExpireInputs marks admission facts older than olderThan as expired; it never
// deletes a fact. A non-empty scope limits the sweep to facts admitted in that
// scope. Check verifies readiness without migrating. Capabilities reports which
// domains are durable and supported; Close releases the resources owned by the
// backend.
type Backend interface {
	sessioninput.Store
	runflow.Store
	m3review.Store
	execstore.Store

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

	// Capabilities reports the durability of the composed domains. The host
	// logs and labels the bootstrap path from this value, never from the
	// concrete backend type.
	Capabilities() Capabilities

	// Close releases the backend's resources.
	Close() error
}
