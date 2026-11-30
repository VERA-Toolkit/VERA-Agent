// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// FakeStore is an in-memory Store for tests. It implements the transaction
// contract with a mutex and records observable counters so tests can prove
// "no duplicate side effects" and "Lookup is read-only".
//
// It is test-only: it lives in a _test.go file because it is not part of the
// package's exported surface and has no production consumer.
type FakeStore struct {
	mu       sync.Mutex
	receipts map[Identity]Receipt
	sessions map[SessionRef]Scope
	nextID   uint64

	createCalls int
	bindCalls   int
	txCalls     int
	lookupCalls int

	// Failure injection.
	createErr       error
	txIndeterminate bool
}

// NewFakeStore returns an empty FakeStore.
func NewFakeStore() *FakeStore {
	return &FakeStore{
		receipts: make(map[Identity]Receipt),
		sessions: make(map[SessionRef]Scope),
	}
}

// AddSession registers an existing session owned by scope, for tests that use
// the existing-session target without a prior admission.
func (s *FakeStore) AddSession(session SessionRef, scope Scope) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[session] = scope
}

// SetCreateErr makes the next CreateSession call return err.
func (s *FakeStore) SetCreateErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.createErr = err
}

// SetTxIndeterminate makes the next Tx call run fn (so its writes are applied)
// and then return an error wrapping ErrIndeterminate, modelling a commit whose
// outcome cannot be determined.
func (s *FakeStore) SetTxIndeterminate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txIndeterminate = true
}

// CreateCalls reports how many sessions were created through CreateSession.
func (s *FakeStore) CreateCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createCalls
}

// BindCalls reports how many bindings were written through BindSession.
func (s *FakeStore) BindCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bindCalls
}

// TxCalls reports how many transactions were opened through Tx.
func (s *FakeStore) TxCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.txCalls
}

// LookupCalls reports how many reads were made through Lookup.
func (s *FakeStore) LookupCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookupCalls
}

// SessionCount reports how many sessions exist (created or registered).
func (s *FakeStore) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// Receipt returns the persisted admission fact for id.
func (s *FakeStore) Receipt(id Identity) (Receipt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.receipts[id]
	return r, ok
}

// fakeStoreSnapshot captures the mutable state a Tx callback may change.
type fakeStoreSnapshot struct {
	nextID      uint64
	createCalls int
	bindCalls   int
	receipts    map[Identity]Receipt
	sessions    map[SessionRef]Scope
}

func (s *FakeStore) snapshot() fakeStoreSnapshot {
	return fakeStoreSnapshot{
		nextID:      s.nextID,
		createCalls: s.createCalls,
		bindCalls:   s.bindCalls,
		receipts:    cloneReceipts(s.receipts),
		sessions:    cloneSessions(s.sessions),
	}
}

func (s *FakeStore) restore(snap fakeStoreSnapshot) {
	s.nextID = snap.nextID
	s.createCalls = snap.createCalls
	s.bindCalls = snap.bindCalls
	s.receipts = snap.receipts
	s.sessions = snap.sessions
}

func cloneReceipts(in map[Identity]Receipt) map[Identity]Receipt {
	out := make(map[Identity]Receipt, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneSessions(in map[SessionRef]Scope) map[SessionRef]Scope {
	out := make(map[SessionRef]Scope, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Tx implements Store.Tx with snapshot/restore rollback.
func (s *FakeStore) Tx(ctx context.Context, fn func(Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txCalls++

	snap := s.snapshot()
	tx := &fakeTx{store: s}
	if err := fn(tx); err != nil {
		s.restore(snap)
		return err
	}
	if s.txIndeterminate {
		s.txIndeterminate = false
		return fmt.Errorf("%w: commit outcome unknown", ErrIndeterminate)
	}
	return nil
}

// Lookup implements Store.Lookup.
func (s *FakeStore) Lookup(ctx context.Context, id Identity) (bool, Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookupCalls++
	r, ok := s.receipts[id]
	return ok, r, nil
}

// fakeTx implements Tx against its owning FakeStore. It is valid only inside
// FakeStore.Tx, which holds the store lock for the callback's duration.
type fakeTx struct {
	store *FakeStore
}

func (t *fakeTx) FindBinding(ctx context.Context, id Identity) (bool, Receipt, error) {
	r, ok := t.store.receipts[id]
	return ok, r, nil
}

func (t *fakeTx) CreateSession(ctx context.Context, id Identity, binding ContentBinding, acceptedAt time.Time) (Receipt, error) {
	if t.store.createErr != nil {
		return Receipt{}, t.store.createErr
	}
	if _, exists := t.store.receipts[id]; exists {
		return Receipt{}, fmt.Errorf("%w: %s", ErrIdentityExists, id)
	}
	t.store.nextID++
	session := SessionRef(fmt.Sprintf("session-%d", t.store.nextID))
	t.store.sessions[session] = id.Scope
	receipt := Receipt{Identity: id, Binding: binding, Session: session, AcceptedAt: acceptedAt}
	t.store.receipts[id] = receipt
	t.store.createCalls++
	return receipt, nil
}

func (t *fakeTx) BindSession(ctx context.Context, id Identity, session SessionRef, binding ContentBinding, acceptedAt time.Time) (Receipt, error) {
	if _, exists := t.store.receipts[id]; exists {
		return Receipt{}, fmt.Errorf("%w: %s", ErrIdentityExists, id)
	}
	receipt := Receipt{Identity: id, Binding: binding, Session: session, AcceptedAt: acceptedAt}
	t.store.receipts[id] = receipt
	t.store.bindCalls++
	return receipt, nil
}

func (t *fakeTx) SessionExists(ctx context.Context, session SessionRef, scope Scope) (bool, error) {
	owner, ok := t.store.sessions[session]
	if !ok {
		return false, nil
	}
	return owner == scope, nil
}

// TestFakeStoreTxRollsBackOnError proves the rollback contract: a callback
// that writes and then fails must leave no visible receipt, session or
// counter change.
func TestFakeStoreTxRollsBackOnError(t *testing.T) {
	store := NewFakeStore()
	ctx := context.Background()
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))

	err := store.Tx(ctx, func(tx Tx) error {
		if _, err := tx.CreateSession(ctx, req.Identity, req.Binding, time.Now()); err != nil {
			return err
		}
		// A later failure aborts the transaction after the write.
		return errors.New("later failure")
	})
	if err == nil {
		t.Fatal("Tx error = nil; want the injected failure")
	}
	if _, ok := store.Receipt(req.Identity); ok {
		t.Fatal("receipt survived rollback")
	}
	if store.SessionCount() != 0 {
		t.Fatalf("session survived rollback: %d", store.SessionCount())
	}
	if store.CreateCalls() != 0 {
		t.Fatalf("createCalls survived rollback: %d", store.CreateCalls())
	}
}
