// SPDX-License-Identifier: Apache-2.0

// Package sessioninput implements the domain logic for VERA-Agent dedicated
// session facts: session-input admission (Admit) and read-back (Lookup), a
// bounded session directory (ListSessions, GetSession) and creation-identity
// lookup (LookupSessionCreation), all with an explicit trusted access basis.
//
// An independent empty-session creation API (Gate.CreateSession and
// Store.CreateEmptySession) is retained only for the shared store contract
// tests: no production entry point calls it and the HTTP host cannot reach it.
// The host creates a session only together with its first input.
//
// It deliberately contains no PostgreSQL code and no wire encoding. The
// persistence contract is the Store interface in this package; the production
// Store implementation lives in internal/pgstore. This package's tests exercise
// the contract with an in-memory fake.
//
// Contract vocabulary (see the main-repo specs, not repeated here):
//   - a logical identity is contract format version + trusted scope +
//     operation kind + operation ID;
//   - session-input and session-create use distinct operation kinds. The
//     session-create path is retained only for the shared store contract tests;
//     it is not reachable from a production entry point and the HTTP host
//     writes no empty session;
//   - the target intent is exactly one of "new session" or "existing session
//     S1", never guessed from empty values;
//   - a content binding is the target intent + semantic premise + body or a
//     legal content reference;
//   - a premise is supported only as a frozen basis; any other shape is
//     unsupported and is refused, never silently accepted;
//   - Admit returns exactly one branch: Accepted or Refused, plus a technical
//     error for failures the domain cannot turn into a definite answer;
//   - Lookup is read-only and returns exactly one branch: Found, Gap or
//     Refused;
//   - CreateSession (contract-test-only) returns SessionCreated or Refused;
//     ListSessions returns a bounded page or Refused; GetSession and
//     LookupSessionCreation return SessionFound, Gap or Refused; RenameSession
//     returns SessionFound, Gap or Refused;
//   - every session entry carries its current title plus the title source,
//     version and update time. A title is either a caller-supplied rename, the
//     deterministic first-input auto title, or the server-generated fallback;
//   - an admission fact marked expired by maintenance is preserved: Lookup
//     returns Gap{expired, record} and a repeated admission is
//     Refused{conflict, identity_expired}, never a new fact.
//
// Unverified and deferred (do not treat "re-verifies access on every call" as
// proof of these):
//   - Scope origin: the trusted source from which Access.GrantedScope is
//     derived is not verified here. The Gate only consumes the verdict of the
//     injected AccessVerifier.
//   - Processing facts on Found/Receipt and the acceptance position domain are
//     deferred to the PostgreSQL/wire segment; this package does not add those
//     fields yet.
package sessioninput
