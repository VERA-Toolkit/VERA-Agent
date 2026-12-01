// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"errors"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	// DevSubject is the fixed development label returned in responses and
	// startup logs. It is not an authenticated principal and must not be
	// treated as one.
	DevSubject = "dev:local"

	// DevScope is the only scope the development host constructs. It is a
	// Go-side value of the existing sessioninput.Scope type, not a new identity
	// or credential mechanism.
	DevScope sessioninput.Scope = "dev:local"
)

// DevAccessVerifier approves exactly the fixed development scope. It is not an
// authentication or authorization supplier: the host constructs the Access
// basis itself, and this verifier only refuses anything outside the fixed
// development scope.
func DevAccessVerifier(scope sessioninput.Scope) sessioninput.AccessVerifier {
	return func(ctx context.Context, access sessioninput.Access, requested sessioninput.Scope) error {
		if scope == "" {
			return errors.New("devhttp: development scope is empty")
		}
		if access.GrantedScope != scope || requested != scope {
			return errors.New("devhttp: development access does not cover the requested scope")
		}
		return nil
	}
}
