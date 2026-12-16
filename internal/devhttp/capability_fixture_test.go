// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// fixtureCapabilityAuthorizer is a cross-package test fake for the neutral
// read-side authority contract. It is an explicit fixture, not a production
// shortcut: tests that exercise the legacy tool lifecycle inject it together
// with the host-trusted caller so the real runflow capability gate runs.
type fixtureCapabilityAuthorizer struct {
	mu   sync.Mutex
	call int
	fn   func(caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error)
}

func (f *fixtureCapabilityAuthorizer) Authorize(_ context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	f.mu.Lock()
	f.call++
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(caller, ref, subKey)
	}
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

func (f *fixtureCapabilityAuthorizer) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.call
}

func testTrustedCaller() contracts.TrustedCaller {
	return contracts.TrustedCaller{Subject: "service:fixture-agent", Roles: []string{"agent-runtime"}}
}

func allowCapabilityGate() runflow.CapabilityGate {
	return runflow.CapabilityGate{Authorizer: &fixtureCapabilityAuthorizer{}, Caller: testTrustedCaller()}
}

func fixtureToolHostCapability() (contracts.CapabilityAuthorizer, contracts.TrustedCaller) {
	return &fixtureCapabilityAuthorizer{}, testTrustedCaller()
}
