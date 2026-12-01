// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func testCreateIdentity(scope Scope, id string) Identity {
	return Identity{
		Version: SupportedContractVersion,
		Scope:   scope,
		Kind:    OperationKindSessionCreate,
		ID:      OperationID(id),
	}
}

func testCreateAccess(scope Scope) Access { return Access{GrantedScope: scope} }

func mustCreated(t *testing.T, result CreateResult) SessionCreated {
	t.Helper()
	created, ok := result.(SessionCreated)
	if !ok {
		t.Fatalf("CreateSession = %T; want SessionCreated", result)
	}
	return created
}

func mustList(t *testing.T, result SessionListResult) SessionList {
	t.Helper()
	list, ok := result.(SessionList)
	if !ok {
		t.Fatalf("ListSessions = %T; want SessionList", result)
	}
	return list
}

func mustSessionFound(t *testing.T, result SessionReadResult) SessionFound {
	t.Helper()
	found, ok := result.(SessionFound)
	if !ok {
		t.Fatalf("session read = %T; want SessionFound", result)
	}
	return found
}

// Independent empty creation is idempotent for the same identity, returns the
// original session/time on replay, and does not write a session input.
func TestCreateSessionIdempotentAndEmpty(t *testing.T) {
	store := NewFakeStore()
	fixed := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	store.SetNow(func() time.Time { return fixed })
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()
	id := testCreateIdentity(testScope, "create-1")

	first := mustCreated(t, mustCreate(t, g, ctx, testCreateAccess(testScope), id))
	if first.Replayed {
		t.Fatal("first create Replayed = true; want false")
	}
	if first.CreatedAt != fixed {
		t.Fatalf("first CreatedAt = %v; want %v", first.CreatedAt, fixed)
	}
	if store.SessionCount() != 1 {
		t.Fatalf("SessionCount = %d; want 1", store.SessionCount())
	}
	if _, ok := store.Receipt(id); ok {
		t.Fatal("empty creation wrote a session-input receipt")
	}

	second := mustCreated(t, mustCreate(t, g, ctx, testCreateAccess(testScope), id))
	if !second.Replayed {
		t.Fatal("second create Replayed = false; want true")
	}
	if second.Session != first.Session || !second.CreatedAt.Equal(first.CreatedAt) {
		t.Fatalf("replay = %+v; want original %+v", second, first)
	}
	if store.SessionCount() != 1 {
		t.Fatalf("SessionCount after replay = %d; want 1", store.SessionCount())
	}
}

func mustCreate(t *testing.T, g *Gate, ctx context.Context, access Access, id Identity) CreateResult {
	t.Helper()
	result, err := g.CreateSession(ctx, access, id)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return result
}

// A creation identity whose scope is not covered is refused without touching
// the store.
func TestCreateSessionDeniedNoStore(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())
	id := testCreateIdentity(testScope, "create-1")

	result, err := g.CreateSession(context.Background(), testCreateAccess("scope-other"), id)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if result != (Refused{Reason: RefusalDenied}) {
		t.Fatalf("CreateSession = %+v; want Refused{denied}", result)
	}
	if store.EmptyCreateCalls() != 0 {
		t.Fatalf("EmptyCreateCalls = %d; want 0", store.EmptyCreateCalls())
	}
}

func TestCreateSessionRejectsInputKind(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())
	id := testCreateIdentity(testScope, "create-1")
	id.Kind = OperationKindSessionInput

	result, err := g.CreateSession(context.Background(), testCreateAccess(testScope), id)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if result != (Refused{Reason: RefusalUnsupported}) {
		t.Fatalf("CreateSession = %+v; want Refused{unsupported}", result)
	}
	if store.EmptyCreateCalls() != 0 {
		t.Fatalf("EmptyCreateCalls = %d; want 0", store.EmptyCreateCalls())
	}
}

func TestCreateSessionIndeterminate(t *testing.T) {
	store := NewFakeStore()
	store.SetEmptyCreateErr(fmt.Errorf("%w: connection lost", ErrIndeterminate))
	g := NewGate(store, nil, testAccessVerifier())
	id := testCreateIdentity(testScope, "create-1")

	result, err := g.CreateSession(context.Background(), testCreateAccess(testScope), id)
	if result != nil {
		t.Fatalf("CreateSession result = %+v; want nil on technical error", result)
	}
	var indeterminate *IndeterminateError
	if !errors.As(err, &indeterminate) {
		t.Fatalf("CreateSession error = %v; want *IndeterminateError", err)
	}
	if indeterminate.Identity != id {
		t.Fatalf("IndeterminateError.Identity = %v; want %v", indeterminate.Identity, id)
	}
	if indeterminate.Stage != StageCommit {
		t.Fatalf("IndeterminateError.Stage = %v; want commit", indeterminate.Stage)
	}
	if !errors.Is(err, ErrIndeterminate) {
		t.Fatalf("CreateSession error does not wrap ErrIndeterminate: %v", err)
	}
}

// The directory page is scoped, bounded and ordered by the unique key
// (created_at DESC, session_id DESC); the cursor resumes without gaps or
// duplicates even when every entry shares one timestamp.
func TestListSessionsScopedPaginationUniqueKey(t *testing.T) {
	store := NewFakeStore()
	fixed := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	store.SetNow(func() time.Time { return fixed })
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()

	for i := 1; i <= 3; i++ {
		mustCreate(t, g, ctx, testCreateAccess(testScope), testCreateIdentity(testScope, fmt.Sprintf("create-%d", i)))
	}
	mustCreate(t, g, ctx, testCreateAccess("scope-other"), testCreateIdentity("scope-other", "create-other"))

	first := mustList(t, mustListSessions(t, g, ctx, testCreateAccess(testScope), SessionListQuery{Limit: 2}))
	if len(first.Entries) != 2 {
		t.Fatalf("first page entries = %d; want 2", len(first.Entries))
	}
	if first.Next == nil {
		t.Fatal("first page Next = nil; want a cursor")
	}
	if first.Entries[0].Session != "session-3" || first.Entries[1].Session != "session-2" {
		t.Fatalf("first page = %v; want session-3, session-2 (DESC)", first.Entries)
	}

	second := mustList(t, mustListSessions(t, g, ctx, testCreateAccess(testScope), SessionListQuery{Limit: 2, After: first.Next}))
	if len(second.Entries) != 1 || second.Entries[0].Session != "session-1" {
		t.Fatalf("second page = %v; want [session-1]", second.Entries)
	}
	if second.Next != nil {
		t.Fatalf("second page Next = %+v; want nil", second.Next)
	}
}

func mustListSessions(t *testing.T, g *Gate, ctx context.Context, access Access, q SessionListQuery) SessionListResult {
	t.Helper()
	result, err := g.ListSessions(ctx, access, q)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	return result
}

func TestListSessionsInvalidLimit(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())

	result, err := g.ListSessions(context.Background(), testCreateAccess(testScope), SessionListQuery{Limit: MaxSessionListLimit + 1})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if result != (Refused{Reason: RefusalInvalid}) {
		t.Fatalf("ListSessions = %+v; want Refused{invalid}", result)
	}
}

func TestListSessionsEmptyIsNotGap(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())

	result, err := g.ListSessions(context.Background(), testCreateAccess(testScope), SessionListQuery{})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	list := mustList(t, result)
	if len(list.Entries) != 0 || list.Next != nil {
		t.Fatalf("empty page = %+v; want no entries and no cursor", list)
	}
}

func TestGetSessionUnknownAndOtherScope(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()
	created := mustCreated(t, mustCreate(t, g, ctx, testCreateAccess(testScope), testCreateIdentity(testScope, "create-1")))

	found := mustSessionFound(t, mustGetSession(t, g, ctx, testCreateAccess(testScope), created.Session))
	if found.Entry.Session != created.Session {
		t.Fatalf("GetSession entry = %+v; want %s", found.Entry, created.Session)
	}

	for _, tc := range []struct {
		name   string
		access Access
		ref    SessionRef
	}{
		{name: "other scope", access: testCreateAccess("scope-other"), ref: created.Session},
		{name: "missing", access: testCreateAccess(testScope), ref: "session-999"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := mustGetSession(t, g, ctx, tc.access, tc.ref)
			if result != (Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}) {
				t.Fatalf("GetSession = %+v; want Gap{unknown, record}", result)
			}
		})
	}
}

func mustGetSession(t *testing.T, g *Gate, ctx context.Context, access Access, ref SessionRef) SessionReadResult {
	t.Helper()
	result, err := g.GetSession(ctx, access, ref)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	return result
}

func TestLookupSessionCreation(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()
	id := testCreateIdentity(testScope, "create-1")
	created := mustCreated(t, mustCreate(t, g, ctx, testCreateAccess(testScope), id))

	found := mustSessionFound(t, mustLookupCreation(t, g, ctx, testCreateAccess(testScope), id))
	if found.Entry.Session != created.Session || !found.Entry.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("LookupSessionCreation = %+v; want %+v", found.Entry, created)
	}

	missing := id
	missing.ID = "create-2"
	result := mustLookupCreation(t, g, ctx, testCreateAccess(testScope), missing)
	if result != (Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}) {
		t.Fatalf("missing lookup = %+v; want Gap{unknown, record}", result)
	}

	inputKind := id
	inputKind.Kind = OperationKindSessionInput
	result = mustLookupCreation(t, g, ctx, testCreateAccess(testScope), inputKind)
	if result != (Refused{Reason: RefusalUnsupported}) {
		t.Fatalf("input-kind lookup = %+v; want Refused{unsupported}", result)
	}
}

func mustLookupCreation(t *testing.T, g *Gate, ctx context.Context, access Access, id Identity) SessionReadResult {
	t.Helper()
	result, err := g.LookupSessionCreation(ctx, access, Query{Identity: id})
	if err != nil {
		t.Fatalf("LookupSessionCreation: %v", err)
	}
	return result
}
