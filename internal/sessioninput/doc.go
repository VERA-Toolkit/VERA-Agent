// SPDX-License-Identifier: Apache-2.0

// Package sessioninput implements the domain logic for VERA-Agent dedicated
// session input: admission (Admit) and read-back (Lookup) with an explicit
// trusted access basis.
//
// It deliberately contains no PostgreSQL code and no wire encoding. The
// persistence contract is the Store interface in this package; this iteration
// ships only the in-memory FakeStore, which implements the same transaction
// contract a PostgreSQL adapter must implement in a later iteration.
//
// Contract vocabulary (see the main-repo specs, not repeated here):
//   - a logical identity is contract format version + trusted scope +
//     operation kind + operation ID;
//   - the target intent is exactly one of "new session" or "existing session
//     S1", never guessed from empty values;
//   - a content binding is the target intent + semantic premise + body or a
//     legal content reference;
//   - a premise is supported only as a frozen basis; any other shape is
//     unsupported and is refused, never silently accepted;
//   - Admit returns exactly one branch: Accepted or Refused, plus a technical
//     error for failures the domain cannot turn into a definite answer;
//   - Lookup is read-only and returns exactly one branch: Found, Gap or
//     Refused, plus a technical error.
package sessioninput
