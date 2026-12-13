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
	// snapshot. It returns found=false when no fact exists. A fact marked
	// expired by maintenance is still returned with found=true (the caller
	// reads Receipt.Expired); it is never deleted. It must never create a
	// session, resend input or start any execution.
	Lookup(ctx context.Context, id Identity) (found bool, receipt Receipt, err error)

	// CreateEmptySession persists an independent empty session for id. It is
	// idempotent for the same identity: an existing row returns the original
	// session entry (including its server-generated title) with replayed=true.
	// It does not write an input and must not start any execution.
	//
	// Retained only for the shared store contract tests: no production entry
	// point calls it and the HTTP host cannot reach it. The host creates a
	// session only together with its first input (Tx.CreateSession).
	CreateEmptySession(ctx context.Context, id Identity) (entry SessionEntry, replayed bool, err error)

	// FindSessionByOperation reads the session owned by a creation identity.
	// found=false when no such session exists in the identity's scope.
	FindSessionByOperation(ctx context.Context, id Identity) (found bool, entry SessionEntry, err error)

	// ListSessions reads one bounded page in scope. after is nil for the first
	// page. Ordering is (created_at DESC, session_id DESC); limit must be in
	// [1, MaxSessionListLimit]. hasMore reports whether at least one more row
	// exists beyond the returned page.
	ListSessions(ctx context.Context, scope Scope, after *SessionCursor, limit int) (entries []SessionEntry, hasMore bool, err error)

	// GetSession reads one session by id, but only when it belongs to scope. A
	// session owned by another scope is reported exactly like a missing one.
	GetSession(ctx context.Context, ref SessionRef, scope Scope) (found bool, entry SessionEntry, err error)

	// SetSessionTitle replaces the title of one session owned by scope and
	// records source as the new title_source. The title_version is incremented
	// atomically by the backend; TitleUpdatedAt is set to the write time.
	//
	// expectedVersion is an optional compare-and-swap precondition. When it is
	// non-nil and differs from the stored title_version, nothing is written and
	// VersionMismatch is true. A session owned by another scope is reported
	// exactly like a missing one (Found=false), so a caller can never learn
	// whether it exists. Callers must pass a value in [0, MaxTitleVersion];
	// the Gate enforces that bound before calling, and an out-of-range value
	// must never become a backend-specific error (both adapters keep it
	// non-matching).
	//
	// The method stores the title it is given; structure/authorization checks
	// belong to the Gate, not to the backend.
	SetSessionTitle(ctx context.Context, ref SessionRef, scope Scope, title string, source TitleSource, expectedVersion *int) (TitleUpdateResult, error)

	// ListSessionInputs reads up to limit live admitted inputs of session in
	// scope, ordered by acceptance time ascending (tie-broken by the stored
	// identity so a page is deterministic); hasMore reports whether at least
	// one further input exists beyond the returned page. limit must be in
	// [1, MaxSessionInputListLimit].
	//
	// Expired admission facts are not listed: their content is no longer
	// available to a read surface. A session that does not exist, a session
	// owned by another scope and a malformed reference all yield an empty page;
	// the caller establishes existence in the requested scope first, via
	// GetSession, so this method can never disclose another scope's input count.
	//
	// It is strictly read-only: it never resolves a content reference, creates
	// a session, writes a row or starts work.
	ListSessionInputs(ctx context.Context, session SessionRef, scope Scope, limit int) (entries []InputEntry, hasMore bool, err error)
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
