// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Gate admits session inputs and reads them back. It owns no resources; the
// Store, ReferenceResolver and AccessVerifier are owned by the caller. The
// Gate only consumes an Access after the injected AccessVerifier approves it;
// a self-reported scope is never an authorization.
type Gate struct {
	store    Store
	resolver ReferenceResolver
	access   AccessVerifier
}

// NewGate returns a Gate backed by store. resolver may be nil only when no
// content references are used; Admit and Lookup return a technical error if a
// reference is encountered without a resolver. access must be non-nil; Admit
// and Lookup return a technical error when it is missing.
func NewGate(store Store, resolver ReferenceResolver, access AccessVerifier) *Gate {
	return &Gate{store: store, resolver: resolver, access: access}
}

// Admit admits one session input. It re-verifies the current access basis on
// every call. The result is exactly one branch: Accepted or Refused; a
// technical error (including IndeterminateError) is returned only when the
// domain cannot give a definite answer.
//
// The check order is an implementation suggestion, not a frozen contract:
// structure first, then access, then reference availability, then identity
// conflict determination inside one transaction, then a deterministic storage
// error or an indeterminate commit.
func (g *Gate) Admit(ctx context.Context, access Access, req Request) (AdmitResult, error) {
	if reason, bad := req.refusalForStructure(); bad {
		return Refused{Reason: reason}, nil
	}
	ok, err := g.verifyAccess(ctx, access, req.Identity.Scope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}
	if req.Binding.Content.Kind == ContentKindReference {
		available, err := g.referenceAvailable(ctx, req.Binding.Content.Ref)
		if err != nil {
			return nil, err
		}
		if !available {
			return Refused{Reason: RefusalUnavailable}, nil
		}
	}

	var (
		receipt              Receipt
		refusal              *Refused
		replayed             bool
		targetUnattributable bool
	)
	err = g.store.Tx(ctx, func(tx Tx) error {
		found, existing, err := tx.FindBinding(ctx, req.Identity)
		if err != nil {
			return err
		}
		if found {
			refusal = conflictFor(existing, req)
			if refusal != nil {
				return nil
			}
			receipt = existing
			replayed = true
			return nil
		}

		if req.Binding.Target.New {
			receipt, err = tx.CreateSession(ctx, req.Identity, req.Binding, time.Now())
			return err
		}

		ok, err := tx.SessionExists(ctx, req.Binding.Target.Session, access.GrantedScope)
		if err != nil {
			return err
		}
		if !ok {
			targetUnattributable = true
			return nil
		}
		receipt, err = tx.BindSession(ctx, req.Identity, req.Binding.Target.Session, req.Binding, time.Now())
		return err
	})
	if err != nil {
		if errors.Is(err, ErrIndeterminate) {
			return nil, &IndeterminateError{Identity: req.Identity, Stage: StageCommit, Cause: err}
		}
		if errors.Is(err, ErrIdentityExists) {
			return g.resolveIdentityRace(ctx, req)
		}
		return nil, fmt.Errorf("sessioninput: admit: %w", err)
	}

	switch {
	case refusal != nil:
		return *refusal, nil
	case targetUnattributable:
		return Refused{Reason: RefusalDenied}, nil
	default:
		return Accepted{Receipt: receipt, Replayed: replayed}, nil
	}
}

// conflictFor reports the refusal for an existing admission fact of the same
// identity, or nil when the request is an exact replay. An expired identity is
// always a conflict with reason identity_expired: the old fact is preserved and
// no new fact is created, so an expired identity can never be re-admitted under
// the same operation ID.
func conflictFor(existing Receipt, req Request) *Refused {
	if existing.Expired() {
		return &Refused{Reason: RefusalConflict, Detail: RefusalDetailIdentityExpired}
	}
	if existing.Identity == req.Identity && existing.Binding == req.Binding {
		return nil
	}
	return &Refused{Reason: RefusalConflict, Detail: bindingConflictDetail(existing.Binding, req.Binding)}
}

// bindingConflictDetail names the first differing part of a changed binding.
// The order is an implementation choice, not a frozen contract; a request that
// changed several parts is still a conflict either way.
func bindingConflictDetail(recorded, requested ContentBinding) RefusalDetail {
	switch {
	case recorded.Target != requested.Target:
		return RefusalDetailTargetMismatch
	case recorded.Premise != requested.Premise:
		return RefusalDetailPremiseMismatch
	case recorded.Content != requested.Content:
		return RefusalDetailContentMismatch
	default:
		return RefusalDetailContentMismatch
	}
}

// resolveIdentityRace resolves a sessioninput.ErrIdentityExists returned by the
// write transaction. That error means a concurrent admission for the same
// identity won between our in-transaction FindBinding and our create/bind. The
// write transaction has already rolled back (Store.Tx rolls back on a non-nil
// callback error), so this is a fresh read-only Lookup under READ COMMITTED: it
// sees the winner's committed row, never the loser's aborted partial state.
//
// The access basis was already verified at the top of Admit and the identity
// (including its scope) is unchanged, so no new authorization check is needed:
// a match returns the winner's receipt (idempotent, no new side effect) and a
// mismatch is a conflict without revealing any other scope's data.
func (g *Gate) resolveIdentityRace(ctx context.Context, req Request) (AdmitResult, error) {
	found, existing, err := g.store.Lookup(ctx, req.Identity)
	if err != nil {
		return nil, fmt.Errorf("sessioninput: admit: reread after identity race: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("sessioninput: admit: %w: identity already admitted but not visible on reread", ErrIdentityExists)
	}
	if existing.Expired() {
		return Refused{Reason: RefusalConflict, Detail: RefusalDetailIdentityExpired}, nil
	}
	if existing.Identity == req.Identity && existing.Binding == req.Binding {
		return Accepted{Receipt: existing, Replayed: true}, nil
	}
	return Refused{Reason: RefusalConflict, Detail: bindingConflictDetail(existing.Binding, req.Binding)}, nil
}

// Lookup reads back a session input by its original identity. It re-verifies
// the current access basis on every call and is strictly read-only: it never
// creates a session, resends input or starts any execution. The result is
// exactly one branch: Found, Gap or Refused; a technical error is returned
// only when the read itself fails.
func (g *Gate) Lookup(ctx context.Context, access Access, q Query) (LookupResult, error) {
	if reason, bad := identityRefusal(q.Identity); bad {
		return Refused{Reason: reason}, nil
	}
	ok, err := g.verifyAccess(ctx, access, q.Identity.Scope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}

	found, receipt, err := g.store.Lookup(ctx, q.Identity)
	if err != nil {
		return nil, err
	}
	if !found {
		return Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}, nil
	}
	if receipt.Expired() {
		return Gap{Reason: GapReasonExpired, Scope: GapScopeRecord}, nil
	}
	if receipt.Binding.Content.Kind == ContentKindReference {
		available, err := g.referenceAvailable(ctx, receipt.Binding.Content.Ref)
		if err != nil {
			return nil, err
		}
		if !available {
			return Gap{Reason: GapReasonUnavailable, Scope: GapScopeContent}, nil
		}
	}
	return Found{Receipt: receipt}, nil
}

// CreateSession creates an independent empty session for id. It re-verifies
// the current access basis, requires the creation operation kind, and is
// idempotent for the same identity. It never writes a session input and never
// starts work.
//
// Retained only for the shared store contract tests: no production entry point
// calls it and the HTTP host cannot reach it. The host forms a session only
// together with its first input (Admit with a new-session target).
func (g *Gate) CreateSession(ctx context.Context, access Access, id Identity) (CreateResult, error) {
	if reason, bad := creationIdentityRefusal(id); bad {
		return Refused{Reason: reason}, nil
	}
	ok, err := g.verifyAccess(ctx, access, id.Scope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}

	session, replayed, err := g.store.CreateEmptySession(ctx, id)
	if err != nil {
		if errors.Is(err, ErrIndeterminate) {
			return nil, &IndeterminateError{Identity: id, Stage: StageCommit, Cause: err}
		}
		return nil, fmt.Errorf("sessioninput: create session: %w", err)
	}
	return SessionCreated{Identity: id, Entry: session, Replayed: replayed}, nil
}

// ListSessions reads one bounded page of sessions in the access basis's scope.
// The caller cannot choose a scope; the query carries no scope field. An empty
// page is a normal result, not a gap.
func (g *Gate) ListSessions(ctx context.Context, access Access, q SessionListQuery) (SessionListResult, error) {
	limit := q.Limit
	if limit == 0 {
		limit = DefaultSessionListLimit
	}
	if limit < 1 || limit > MaxSessionListLimit {
		return Refused{Reason: RefusalInvalid}, nil
	}
	if q.After != nil && (q.After.Session == "" || q.After.CreatedAt.IsZero()) {
		return Refused{Reason: RefusalInvalid}, nil
	}
	if access.GrantedScope == "" {
		return Refused{Reason: RefusalDenied}, nil
	}
	ok, err := g.verifyAccess(ctx, access, access.GrantedScope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}

	entries, hasMore, err := g.store.ListSessions(ctx, access.GrantedScope, q.After, limit)
	if err != nil {
		return nil, fmt.Errorf("sessioninput: list sessions: %w", err)
	}
	list := SessionList{Entries: entries}
	if hasMore && len(entries) > 0 {
		last := entries[len(entries)-1]
		list.Next = &SessionCursor{CreatedAt: last.CreatedAt, Session: last.Session}
	}
	return list, nil
}

// GetSession reads one session by reference in the access basis's scope. A
// session owned by another scope is reported as an unknown record, exactly like
// a missing one, so the caller cannot distinguish the two.
func (g *Gate) GetSession(ctx context.Context, access Access, ref SessionRef) (SessionReadResult, error) {
	if ref == "" {
		return Refused{Reason: RefusalInvalid}, nil
	}
	if access.GrantedScope == "" {
		return Refused{Reason: RefusalDenied}, nil
	}
	ok, err := g.verifyAccess(ctx, access, access.GrantedScope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}

	found, entry, err := g.store.GetSession(ctx, ref, access.GrantedScope)
	if err != nil {
		return nil, fmt.Errorf("sessioninput: get session: %w", err)
	}
	if !found {
		return Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}, nil
	}
	return SessionFound{Entry: entry}, nil
}

// RenameSession replaces one session's title with an explicit user-authored
// value in the access basis's scope. It re-verifies the current access basis on
// every call and never lets the caller name a scope. The title is validated
// before any store access (1-80 code points, no control character); an invalid
// title is Refused{invalid}. A session owned by another scope is reported as an
// unknown record, exactly like a missing one, so existence is never disclosed.
//
// The update is a user rename: the store records TitleSourceUser and increments
// TitleVersion atomically. An optional expected version is a compare-and-swap
// precondition; a mismatch is Refused{conflict, title_version_mismatch} and
// nothing is written. A value outside [0, MaxTitleVersion] is Refused{invalid,
// invalid_expected_version} before any store access, because the persisted
// column is 32-bit and a wider value must not become a backend-specific error.
func (g *Gate) RenameSession(ctx context.Context, access Access, ref SessionRef, q RenameTitleQuery) (SessionReadResult, error) {
	if ref == "" {
		return Refused{Reason: RefusalInvalid}, nil
	}
	title, ok := NormalizeTitle(q.Title)
	if !ok {
		return Refused{Reason: RefusalInvalid}, nil
	}
	if q.ExpectedVersion != nil && (*q.ExpectedVersion < 0 || *q.ExpectedVersion > MaxTitleVersion) {
		return Refused{Reason: RefusalInvalid, Detail: RefusalDetailInvalidExpectedVersion}, nil
	}
	if access.GrantedScope == "" {
		return Refused{Reason: RefusalDenied}, nil
	}
	ok, err := g.verifyAccess(ctx, access, access.GrantedScope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}

	update, err := g.store.SetSessionTitle(ctx, ref, access.GrantedScope, title, TitleSourceUser, q.ExpectedVersion)
	if err != nil {
		return nil, fmt.Errorf("sessioninput: rename session: %w", err)
	}
	if update.VersionMismatch {
		return Refused{Reason: RefusalConflict, Detail: RefusalDetailTitleVersionMismatch}, nil
	}
	if !update.Found {
		return Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}, nil
	}
	return SessionFound{Entry: update.Entry}, nil
}

// ListInputs reads one bounded page of the admitted input history of one
// session in the access basis's scope. The scope comes only from the trusted
// access basis; the query cannot name one. It establishes that the session
// exists in that scope first, so an unknown session and a session owned by
// another scope are both reported as the same unknown-record Gap and their
// inputs are never read.
//
// ListInputs is strictly read-only: it never resolves a content reference,
// creates a session, admits an input or starts any execution.
func (g *Gate) ListInputs(ctx context.Context, access Access, q SessionInputListQuery) (SessionInputListResult, error) {
	if q.Session == "" {
		return Refused{Reason: RefusalInvalid}, nil
	}
	limit := q.Limit
	if limit == 0 {
		limit = DefaultSessionInputListLimit
	}
	if limit < 1 || limit > MaxSessionInputListLimit {
		return Refused{Reason: RefusalInvalid}, nil
	}
	if access.GrantedScope == "" {
		return Refused{Reason: RefusalDenied}, nil
	}
	ok, err := g.verifyAccess(ctx, access, access.GrantedScope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}

	found, _, err := g.store.GetSession(ctx, q.Session, access.GrantedScope)
	if err != nil {
		return nil, fmt.Errorf("sessioninput: list inputs: %w", err)
	}
	if !found {
		return Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}, nil
	}
	entries, hasMore, err := g.store.ListSessionInputs(ctx, q.Session, access.GrantedScope, limit)
	if err != nil {
		return nil, fmt.Errorf("sessioninput: list inputs: %w", err)
	}
	if entries == nil {
		entries = []InputEntry{}
	}
	return SessionInputList{Inputs: entries, HasMore: hasMore}, nil
}

// LookupSessionCreation reads a session by its original creation identity. It
// is strictly read-only: it never creates a session or resends input. A
// missing fact is a Gap and never authorizes a new create with another
// identity.
func (g *Gate) LookupSessionCreation(ctx context.Context, access Access, q Query) (SessionReadResult, error) {
	if reason, bad := creationIdentityRefusal(q.Identity); bad {
		return Refused{Reason: reason}, nil
	}
	ok, err := g.verifyAccess(ctx, access, q.Identity.Scope)
	if err != nil {
		return nil, err
	}
	if !ok {
		return Refused{Reason: RefusalDenied}, nil
	}

	found, entry, err := g.store.FindSessionByOperation(ctx, q.Identity)
	if err != nil {
		return nil, fmt.Errorf("sessioninput: lookup session creation: %w", err)
	}
	if !found {
		return Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}, nil
	}
	return SessionFound{Entry: entry}, nil
}

// verifyAccess asks the injected verifier whether access currently authorizes
// scope. A nil verifier is a configuration error. A verifier error means the
// access basis is denied: the Gate refuses without touching the store, so it
// never leaks target existence.
func (g *Gate) verifyAccess(ctx context.Context, access Access, scope Scope) (bool, error) {
	if g.access == nil {
		return false, errors.New("sessioninput: no access verifier configured")
	}
	return g.access(ctx, access, scope) == nil, nil
}

// referenceAvailable reports whether ref is currently recoverable. A nil
// resolver is a configuration error, distinct from "reference unavailable".
func (g *Gate) referenceAvailable(ctx context.Context, ref ContentRef) (bool, error) {
	if g.resolver == nil {
		return false, errors.New("sessioninput: content reference requires a reference resolver")
	}
	return g.resolver(ctx, ref) == nil, nil
}
