// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"time"
)

// Store is the persistence contract for session input admission and lookup.
//
// Transaction ownership and commit point: the Store opens the transaction,
// invokes fn, and commits exactly when fn returns nil. It rolls back when fn
// returns a non-nil error. No caller code opens or commits a transaction; the
// Tx handle is valid only inside fn.
//
// Failure semantics:
//   - A non-nil error returned by fn, or a deterministic failure detected
//     before commit (constraint violation, dead connection detected before the
//     commit point), means the admission was not accepted and no partial
//     effect is visible.
//   - A commit whose outcome cannot be determined (connection lost during
//     commit, no acknowledgement) must be reported by wrapping ErrIndeterminate.
//     Callers treat that as "outcome unknown", never as accepted or refused.
//
// The production Store implementation lives in internal/pgstore; this
// package's tests exercise the contract with an in-memory fake.
type Store interface {
	// Tx runs fn in a single transaction with the semantics above.
	Tx(ctx context.Context, fn func(Tx) error) error

	// Lookup reads the persisted admission fact for id as a plain, read-only
	// snapshot. It returns found=false when no fact exists. It must never
	// create a session, resend input or start any execution.
	Lookup(ctx context.Context, id Identity) (found bool, receipt Receipt, err error)
}

// Tx is a transaction handle valid only inside Store.Tx.
type Tx interface {
	// FindBinding returns the persisted admission receipt for id, or
	// found=false when none exists.
	FindBinding(ctx context.Context, id Identity) (found bool, receipt Receipt, err error)

	// CreateSession persists a new session bound to id and returns the receipt
	// with the store-assigned session reference and the given acceptance time.
	// It must return ErrIdentityExists if a record for id already exists.
	CreateSession(ctx context.Context, id Identity, binding ContentBinding, acceptedAt time.Time) (Receipt, error)

	// BindSession persists the binding of id to an existing session that has
	// already been verified to exist and belong to the request's scope, and
	// returns the receipt. It must return ErrIdentityExists if a record for id
	// already exists.
	BindSession(ctx context.Context, id Identity, session SessionRef, binding ContentBinding, acceptedAt time.Time) (Receipt, error)

	// SessionExists reports whether session exists and belongs to scope. It
	// returns a single boolean so an unauthorized caller cannot distinguish
	// "does not exist" from "exists but belongs to another scope".
	SessionExists(ctx context.Context, session SessionRef, scope Scope) (bool, error)
}
