// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// cmdFixtureAuthorizer is the explicit test fake used by composition-root unit
// tests that exercise group host assembly. It always allows with matched IDs and
// is never installed by the production composition root.
type cmdFixtureAuthorizer struct{}

func (cmdFixtureAuthorizer) Authorize(_ context.Context, _ contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	return contracts.AuthorizationDecision{
		Allowed:    true,
		Reason:     contracts.AuthorizationReasonAllowed,
		GrantID:    "fixture-grant",
		ReleaseID:  "fixture-release",
		ReviewID:   "fixture-review",
		ObservedAt: time.Now().UTC(),
		Ref:        ref,
		SubKey:     subKey,
	}, nil
}

var cmdFixtureAuthorizerInstance contracts.CapabilityAuthorizer = cmdFixtureAuthorizer{}

var cmdFixtureCaller = contracts.TrustedCaller{Subject: "service:fixture-host", Roles: []string{"agent-runtime"}}
