// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// These tests exercise the real PostgreSQL Store. They are skipped with a
// prominent message unless VERA_TEST_PG_DSN is set; a green run without that
// variable proves nothing about PostgreSQL behavior.

func testIdentity(id string) sessioninput.Identity {
	return sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   "scope-a",
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      sessioninput.OperationID(id),
	}
}

func testBindingNew(t *testing.T) sessioninput.ContentBinding {
	t.Helper()
	premise, err := sessioninput.FrozenBasisPremise("basis-1")
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	return sessioninput.ContentBinding{Target: sessioninput.NewSessionTarget(), Premise: premise, Content: content}
}

func testBindingExisting(t *testing.T, target sessioninput.Target) sessioninput.ContentBinding {
	t.Helper()
	premise, err := sessioninput.FrozenBasisPremise("basis-2")
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	content, err := sessioninput.ReferenceContent("content-9")
	if err != nil {
		t.Fatalf("ReferenceContent: %v", err)
	}
	return sessioninput.ContentBinding{Target: target, Premise: premise, Content: content}
}

func testAccessVerifier() sessioninput.AccessVerifier {
	return func(ctx context.Context, access sessioninput.Access, scope sessioninput.Scope) error {
		if access.GrantedScope == "" || access.GrantedScope != scope {
			return errors.New("access does not cover scope")
		}
		return nil
	}
}

func receiptsEqual(a, b sessioninput.Receipt) bool {
	return a.Identity == b.Identity &&
		a.Binding == b.Binding &&
		a.Session == b.Session &&
		a.SessionTitle == b.SessionTitle &&
		a.SessionCreatedAt.Equal(b.SessionCreatedAt) &&
		a.AcceptedAt.Equal(b.AcceptedAt) &&
		a.ExpiredAt.Equal(b.ExpiredAt)
}

func runCreate(t *testing.T, store sessioninput.Store, id sessioninput.Identity, binding sessioninput.ContentBinding) sessioninput.Receipt {
	t.Helper()
	var r sessioninput.Receipt
	err := store.Tx(context.Background(), func(tx sessioninput.Tx) error {
		var err error
		r, err = tx.CreateSession(context.Background(), id, binding, time.Now())
		return err
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return r
}

func runBind(t *testing.T, store sessioninput.Store, id sessioninput.Identity, session sessioninput.SessionRef, binding sessioninput.ContentBinding) sessioninput.Receipt {
	t.Helper()
	var r sessioninput.Receipt
	err := store.Tx(context.Background(), func(tx sessioninput.Tx) error {
		var err error
		r, err = tx.BindSession(context.Background(), id, session, binding, time.Now())
		return err
	})
	if err != nil {
		t.Fatalf("BindSession: %v", err)
	}
	return r
}

func runFind(t *testing.T, store sessioninput.Store, id sessioninput.Identity) (bool, sessioninput.Receipt) {
	t.Helper()
	var found bool
	var r sessioninput.Receipt
	err := store.Tx(context.Background(), func(tx sessioninput.Tx) error {
		var err error
		found, r, err = tx.FindBinding(context.Background(), id)
		return err
	})
	if err != nil {
		t.Fatalf("FindBinding: %v", err)
	}
	return found, r
}

func runSessionExists(t *testing.T, store sessioninput.Store, session sessioninput.SessionRef, scope sessioninput.Scope) bool {
	t.Helper()
	var ok bool
	err := store.Tx(context.Background(), func(tx sessioninput.Tx) error {
		var err error
		ok, err = tx.SessionExists(context.Background(), session, scope)
		return err
	})
	if err != nil {
		t.Fatalf("SessionExists: %v", err)
	}
	return ok
}

func TestStoreCreateFindLookupRoundTrip(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()
	ctx := context.Background()

	id := testIdentity("op-create")
	binding := testBindingNew(t)
	created := runCreate(t, store, id, binding)

	found, got := runFind(t, store, id)
	if !found {
		t.Fatal("FindBinding: not found")
	}
	if !receiptsEqual(created, got) {
		t.Fatalf("FindBinding receipt mismatch:\ncreate=%+v\nfind  =%+v", created, got)
	}

	found, looked, err := store.Lookup(ctx, id)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !found {
		t.Fatal("Lookup: not found")
	}
	if !receiptsEqual(created, looked) {
		t.Fatalf("Lookup receipt mismatch:\ncreate=%+v\nlookup=%+v", created, looked)
	}

	// Duplicate create for the same identity is a deterministic defensive error,
	// not an orphan write and not an indeterminate outcome.
	err = store.Tx(ctx, func(tx sessioninput.Tx) error {
		_, err := tx.CreateSession(ctx, id, binding, time.Now())
		return err
	})
	if !errors.Is(err, sessioninput.ErrIdentityExists) {
		t.Fatalf("duplicate CreateSession = %v; want ErrIdentityExists", err)
	}
}

func TestStoreBindSessionExisting(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()

	// Create S1 through the new branch.
	createdA := runCreate(t, store, testIdentity("op-a"), testBindingNew(t))

	// Bind a second identity to the existing S1.
	idB := testIdentity("op-b")
	target, err := sessioninput.ExistingSessionTarget(createdA.Session)
	if err != nil {
		t.Fatalf("ExistingSessionTarget: %v", err)
	}
	bound := runBind(t, store, idB, createdA.Session, testBindingExisting(t, target))
	if bound.Session != createdA.Session {
		t.Fatalf("bound.Session = %q; want %q", bound.Session, createdA.Session)
	}

	if !runSessionExists(t, store, createdA.Session, "scope-a") {
		t.Fatal("SessionExists(owner scope) = false; want true")
	}
	if runSessionExists(t, store, createdA.Session, "scope-other") {
		t.Fatal("SessionExists(other scope) = true; want false")
	}
	if runSessionExists(t, store, "00000000-0000-0000-0000-000000000000", "scope-a") {
		t.Fatal("SessionExists(missing) = true; want false")
	}

	found, got := runFind(t, store, idB)
	if !found {
		t.Fatal("bound identity not found")
	}
	if !receiptsEqual(bound, got) {
		t.Fatalf("bound receipt mismatch:\nbind=%+v\nfind=%+v", bound, got)
	}
}

func TestStoreTxRollsBackOnError(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()
	ctx := context.Background()

	id := testIdentity("op-rollback")
	binding := testBindingNew(t)

	err := store.Tx(ctx, func(tx sessioninput.Tx) error {
		if _, err := tx.CreateSession(ctx, id, binding, time.Now()); err != nil {
			return err
		}
		return errors.New("later failure")
	})
	if err == nil {
		t.Fatal("Tx = nil; want injected failure")
	}

	var sessions, inputs int
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM agent.sessions WHERE original_operation_id = $1", encodeIdentity(id)).Scan(&sessions); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM agent.inputs WHERE original_operation_id = $1", encodeIdentity(id)).Scan(&inputs); err != nil {
		t.Fatalf("count inputs: %v", err)
	}
	if sessions != 0 || inputs != 0 {
		t.Fatalf("orphans after rollback: sessions=%d inputs=%d; want 0 and 0", sessions, inputs)
	}
}

func TestGateConcurrentAdmitSameIdentityIsIdempotent(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	ctx := context.Background()

	gate, err := NewSessionInputGate(p, nil, testAccessVerifier())
	if err != nil {
		t.Fatalf("NewSessionInputGate: %v", err)
	}
	access := sessioninput.Access{GrantedScope: "scope-a"}
	req := sessioninput.Request{
		Identity: testIdentity("op-race"),
		Binding:  testBindingNew(t),
	}

	const n = 8
	start := make(chan struct{})
	type outcome struct {
		receipt sessioninput.Receipt
		err     error
	}
	results := make(chan outcome, n)
	for i := 0; i < n; i++ {
		go func() {
			<-start
			res, err := gate.Admit(ctx, access, req)
			if err != nil {
				results <- outcome{err: err}
				return
			}
			accepted, ok := res.(sessioninput.Accepted)
			if !ok {
				results <- outcome{err: fmt.Errorf("Admit = %T; want Accepted", res)}
				return
			}
			results <- outcome{receipt: accepted.Receipt}
		}()
	}
	close(start)

	var first sessioninput.Receipt
	haveFirst := false
	for i := 0; i < n; i++ {
		o := <-results
		if o.err != nil {
			t.Fatalf("concurrent Admit error: %v", o.err)
		}
		if !haveFirst {
			first = o.receipt
			haveFirst = true
			continue
		}
		if !receiptsEqual(first, o.receipt) {
			t.Fatalf("concurrent loser receipt differs:\nfirst=%+v\nother=%+v", first, o.receipt)
		}
	}

	var sessions, inputs int
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM agent.sessions WHERE original_operation_id = $1", encodeIdentity(req.Identity)).Scan(&sessions); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM agent.inputs WHERE original_operation_id = $1", encodeIdentity(req.Identity)).Scan(&inputs); err != nil {
		t.Fatalf("count inputs: %v", err)
	}
	if sessions != 1 || inputs != 1 {
		t.Fatalf("orphans after race: sessions=%d inputs=%d; want 1 and 1", sessions, inputs)
	}
}

func TestStorePermissionDenied(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	admin := connectPool(t, dsn)
	ctx := context.Background()

	dropRestrictedRole(t, admin, ctx, dsn)
	password := createRestrictedRole(t, admin, ctx, dsn)
	t.Cleanup(func() { dropRestrictedRole(t, admin, context.Background(), dsn) })

	p := connectPool(t, restrictedDSN(t, dsn, restrictedRole, password))
	store := p.NewStore()

	if _, _, err := store.Lookup(ctx, testIdentity("op-x")); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("Lookup with restricted role = %v; want ErrPermissionDenied", err)
	}
}

func TestGateAdmitLookupRoundTrip(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)

	gate, err := NewSessionInputGate(p, nil, testAccessVerifier())
	if err != nil {
		t.Fatalf("NewSessionInputGate: %v", err)
	}

	ctx := context.Background()
	access := sessioninput.Access{GrantedScope: "scope-a"}
	req := testValidRequest(t)

	res, err := gate.Admit(ctx, access, req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	accepted, ok := res.(sessioninput.Accepted)
	if !ok {
		t.Fatalf("Admit = %T; want Accepted", res)
	}

	lookup, err := gate.Lookup(ctx, access, sessioninput.Query{Identity: req.Identity})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	found, ok := lookup.(sessioninput.Found)
	if !ok {
		t.Fatalf("Lookup = %T; want Found", lookup)
	}
	if !receiptsEqual(accepted.Receipt, found.Receipt) {
		t.Fatalf("receipt mismatch:\nadmit=%+v\nlookup=%+v", accepted.Receipt, found.Receipt)
	}

	// Idempotent resend returns the same receipt without creating a new session.
	again, err := gate.Admit(ctx, access, req)
	if err != nil {
		t.Fatalf("resend Admit: %v", err)
	}
	againAccepted, ok := again.(sessioninput.Accepted)
	if !ok {
		t.Fatalf("resend Admit = %T; want Accepted", again)
	}
	if !receiptsEqual(accepted.Receipt, againAccepted.Receipt) {
		t.Fatalf("resend changed receipt:\nfirst=%+v\nagain=%+v", accepted.Receipt, againAccepted.Receipt)
	}
}
