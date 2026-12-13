// SPDX-License-Identifier: Apache-2.0

// Package titlegen is the optional LLM session-title service. It generates one
// title asynchronously after a session is created together with its first input
// and refreshes that title after a future compaction.
//
// It owns the policy this repository can make testable without a provider:
// single-flight per session, a status check that a user rename wins, a
// compare-and-swap write that never overwrites a concurrent rename, a minimum
// interval between compaction refreshes, and bounded, content-free audit lines.
// It never contacts a provider itself: a Generator seam does the model call, and
// the production implementation is the managed-call adapter over the configured
// Router. There is no retry: a failed attempt leaves the existing title in place.
//
// The service is development-host wiring. It is off unless the host starts with
// its explicit opt-in, so the default M1/acceptance path keeps model_calls at 0.
package titlegen
