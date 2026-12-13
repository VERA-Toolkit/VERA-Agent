// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"testing"
	"time"
)

// raceStore simulates the concurrent-admission race: inside the write
// transaction the identity looks absent (FindBinding=false) but the write loses
// (CreateSession/BindSession return ErrIdentityExists), while a follow-up
// read-only Lookup sees the winner's committed receipt.
//
// This is a sequential fake: it only proves the Gate's branch logic for a race
// (idempotent match vs conflict). It does not exercise real PostgreSQL
// concurrency, visibility, or commit behavior — those are covered only by the
// SKIP-gated integration test (internal/pgstore/store_integration_test.go) and
// remain unverified unless VERA_TEST_PG_DSN is set.
type raceStore struct {
	winner Receipt
}

func (s *raceStore) Tx(ctx context.Context, fn func(Tx) error) error {
	return fn(&raceTx{})
}

func (s *raceStore) Lookup(ctx context.Context, id Identity) (bool, Receipt, error) {
	return true, s.winner, nil
}

func (s *raceStore) CreateEmptySession(ctx context.Context, id Identity) (SessionEntry, bool, error) {
	return SessionEntry{}, false, ErrIdentityExists
}

func (s *raceStore) FindSessionByOperation(ctx context.Context, id Identity) (bool, SessionEntry, error) {
	return false, SessionEntry{}, nil
}

func (s *raceStore) ListSessions(ctx context.Context, scope Scope, after *SessionCursor, limit int) ([]SessionEntry, bool, error) {
	return nil, false, nil
}

func (s *raceStore) GetSession(ctx context.Context, ref SessionRef, scope Scope) (bool, SessionEntry, error) {
	return false, SessionEntry{}, nil
}

func (s *raceStore) SetSessionTitle(ctx context.Context, ref SessionRef, scope Scope, title string, source TitleSource, expectedVersion *int) (TitleUpdateResult, error) {
	return TitleUpdateResult{}, nil
}

func (s *raceStore) ListSessionInputs(ctx context.Context, session SessionRef, scope Scope, limit int) ([]InputEntry, bool, error) {
	return nil, false, nil
}

type raceTx struct{}

func (t *raceTx) FindBinding(ctx context.Context, id Identity) (bool, Receipt, error) {
	return false, Receipt{}, nil
}

func (t *raceTx) CreateSession(ctx context.Context, id Identity, binding ContentBinding, acceptedAt time.Time) (Receipt, error) {
	return Receipt{}, ErrIdentityExists
}

func (t *raceTx) BindSession(ctx context.Context, id Identity, session SessionRef, binding ContentBinding, acceptedAt time.Time) (Receipt, error) {
	return Receipt{}, ErrIdentityExists
}

func (t *raceTx) SessionExists(ctx context.Context, session SessionRef, scope Scope) (bool, error) {
	return false, nil
}

// A concurrent loser with the same binding must get the winner's original
// receipt (idempotent), not a technical error and not a new side effect.
func TestAdmitIdentityRaceReturnsWinnerReceipt(t *testing.T) {
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))
	winner := Receipt{Identity: req.Identity, Binding: req.Binding, Session: "session-1", AcceptedAt: time.Now()}
	g := NewGate(&raceStore{winner: winner}, nil, testAccessVerifier())

	res, err := g.Admit(context.Background(), testAccess(), req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	accepted, ok := res.(Accepted)
	if !ok {
		t.Fatalf("Admit = %T; want Accepted", res)
	}
	if accepted.Receipt != winner {
		t.Fatalf("receipt = %+v; want winner %+v", accepted.Receipt, winner)
	}
}

// A concurrent loser with a different binding must get a conflict, and the old
// binding is never updated.
func TestAdmitIdentityRaceReturnsConflict(t *testing.T) {
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))
	otherBinding := ContentBinding{
		Target:  req.Binding.Target,
		Premise: mustPremise(t, "basis-2"),
		Content: mustBody(t, "world"),
	}
	winner := Receipt{Identity: req.Identity, Binding: otherBinding, Session: "session-1", AcceptedAt: time.Now()}
	g := NewGate(&raceStore{winner: winner}, nil, testAccessVerifier())

	res, err := g.Admit(context.Background(), testAccess(), req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if res != (Refused{Reason: RefusalConflict, Detail: RefusalDetailPremiseMismatch}) {
		t.Fatalf("Admit = %+v; want Refused{conflict,premise_mismatch}", res)
	}
}
