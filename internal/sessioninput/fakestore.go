// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// FakeStore is an in-memory Store for offline tests and demonstrations. It
// implements the transaction contract with a mutex and records observable
// counters so tests can prove "no duplicate side effects" and "Lookup is
// read-only".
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
	bindErr         error
	lookupErr       error
	txErr           error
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

// Tx implements Store.Tx.
func (s *FakeStore) Tx(ctx context.Context, fn func(Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.txCalls++
	if s.txErr != nil {
		return s.txErr
	}
	tx := &fakeTx{store: s}
	if err := fn(tx); err != nil {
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
	if s.lookupErr != nil {
		return false, Receipt{}, s.lookupErr
	}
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
	if t.store.bindErr != nil {
		return Receipt{}, t.store.bindErr
	}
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
