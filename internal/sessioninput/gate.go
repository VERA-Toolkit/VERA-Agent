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
		conflict             bool
		targetUnattributable bool
	)
	err = g.store.Tx(ctx, func(tx Tx) error {
		found, existing, err := tx.FindBinding(ctx, req.Identity)
		if err != nil {
			return err
		}
		if found {
			if existing.Identity == req.Identity && existing.Binding == req.Binding {
				receipt = existing
				return nil
			}
			conflict = true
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
	case conflict:
		return Refused{Reason: RefusalConflict}, nil
	case targetUnattributable:
		return Refused{Reason: RefusalDenied}, nil
	default:
		return Accepted{Receipt: receipt}, nil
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
	if existing.Identity == req.Identity && existing.Binding == req.Binding {
		return Accepted{Receipt: existing}, nil
	}
	return Refused{Reason: RefusalConflict}, nil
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
