// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// UndecidedAccessVerifier is an explicit, clearly-marked stand-in for the
// still-undecided trusted access supplier. It authorizes nothing: every call
// returns an error, so a Gate wired with it refuses (Refused{denied}) before
// touching the store. It is NOT an authorization and MUST be replaced with the
// real trusted access basis supplier before any session input is admitted.
var UndecidedAccessVerifier sessioninput.AccessVerifier = func(ctx context.Context, access sessioninput.Access, scope sessioninput.Scope) error {
	return errors.New("sessioninput: trusted access verifier supplier is not decided; access refused")
}

// NewSessionInputGate is the real construction entry for the session-input
// write path: it news a pgstore.Store from p and hands it to a
// sessioninput.Gate together with the caller-supplied reference resolver and
// access verifier. The pool must be connected before the returned Gate is used.
//
// access is required. Until the trusted access supplier is decided, pass
// UndecidedAccessVerifier so the Gate refuses deterministically instead of
// inventing an authorization. This is the composition point a future runtime
// entry (the process that owns Pool.Connect/Check and then admits inputs) calls;
// it is not itself an HTTP or authentication surface.
func NewSessionInputGate(p *Pool, resolver sessioninput.ReferenceResolver, access sessioninput.AccessVerifier) (*sessioninput.Gate, error) {
	if p == nil {
		return nil, errors.New("pgstore: nil pool")
	}
	if access == nil {
		return nil, errors.New("pgstore: access verifier is required (use UndecidedAccessVerifier until the supplier is decided)")
	}
	return sessioninput.NewGate(p.NewStore(), resolver, access), nil
}
