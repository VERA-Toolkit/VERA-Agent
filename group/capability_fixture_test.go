// SPDX-License-Identifier: Apache-2.0

package group_test

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// groupFixtureAuthorizer is the explicit cross-package test fake of the
// capability read contract. Tests that pin the legacy worker behavior inject
// it together with a host-trusted caller, so the production gate always runs.
type groupFixtureAuthorizer struct{}

func (groupFixtureAuthorizer) Authorize(_ context.Context, _ contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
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

var groupFixtureAuthorizerInstance contracts.CapabilityAuthorizer = groupFixtureAuthorizer{}

var groupFixtureCaller = contracts.TrustedCaller{Subject: "service:fixture-group", Roles: []string{"agent-runtime"}}
