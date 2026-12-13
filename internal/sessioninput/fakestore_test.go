// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"errors"
	"fmt"
	"sort"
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
	sessions map[SessionRef]fakeSession
	nextID   uint64
	now      func() time.Time

	createCalls      int
	bindCalls        int
	txCalls          int
	lookupCalls      int
	emptyCreateCalls int
	inputListCalls   int
	lastInputLimit   int

	// Failure injection.
	createErr       error
	emptyErr        error
	txIndeterminate bool
}

// fakeSession is the fake's storage shape for one session. operation is the
// identity that created it (a session-create identity for empty sessions, or
// the first session-input identity for the input-new-session branch).
type fakeSession struct {
	scope          Scope
	title          string
	titleSource    TitleSource
	titleVersion   int
	titleUpdatedAt time.Time
	createdAt      time.Time
	operation      Identity
}

// entry renders the session as the public read shape.
func (fs fakeSession) entry(session SessionRef) SessionEntry {
	return SessionEntry{
		Session:        session,
		Title:          fs.title,
		TitleSource:    fs.titleSource,
		TitleVersion:   fs.titleVersion,
		TitleUpdatedAt: fs.titleUpdatedAt,
		CreatedAt:      fs.createdAt,
	}
}

// fakeTitle renders a stable fake title. The production generated form is
// "Session " + the first eight lowercase hex digits of the session UUID; the
// fake uses a non-UUID session reference, so it only preserves the prefix.
func fakeTitle(session SessionRef) string { return "Session fake-" + string(session) }

// NewFakeStore returns an empty FakeStore.
func NewFakeStore() *FakeStore {
	return &FakeStore{
		receipts: make(map[Identity]Receipt),
		sessions: make(map[SessionRef]fakeSession),
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// AddSession registers an existing session owned by scope, for tests that use
// the existing-session target without a prior admission.
func (s *FakeStore) AddSession(session SessionRef, scope Scope) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC().Truncate(time.Microsecond)
	s.sessions[session] = fakeSession{
		scope:          scope,
		title:          fakeTitle(session),
		titleSource:    TitleSourceServer,
		titleUpdatedAt: now,
		createdAt:      now,
	}
}

// Expire marks an existing admission fact expired without deleting it. It is
// the test-only equivalent of the maintenance expire command.
func (s *FakeStore) Expire(id Identity) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	receipt, ok := s.receipts[id]
	if !ok {
		return false
	}
	receipt.ExpiredAt = s.now().UTC().Truncate(time.Microsecond)
	s.receipts[id] = receipt
	return true
}

// SetCreateErr makes the next CreateSession call return err.
func (s *FakeStore) SetCreateErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.createErr = err
}

// SetEmptyCreateErr makes the next CreateEmptySession call return err.
func (s *FakeStore) SetEmptyCreateErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emptyErr = err
}

// SetNow overrides the fake clock used for empty-session creation times.
func (s *FakeStore) SetNow(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// EmptyCreateCalls reports how many independent empty sessions were created.
func (s *FakeStore) EmptyCreateCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.emptyCreateCalls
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

// PutReceipt stores an admission fact directly. It exists for read-path tests
// that need a deterministic acceptance order; production writes go through Tx.
func (s *FakeStore) PutReceipt(r Receipt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.receipts[r.Identity] = r
}

// InputListCalls reports how many input-history reads were made.
func (s *FakeStore) InputListCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inputListCalls
}

// LastInputListLimit reports the limit the last input-history read received.
func (s *FakeStore) LastInputListLimit() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastInputLimit
}

// fakeStoreSnapshot captures the mutable state a Tx callback may change.
type fakeStoreSnapshot struct {
	nextID           uint64
	createCalls      int
	bindCalls        int
	emptyCreateCalls int
	receipts         map[Identity]Receipt
	sessions         map[SessionRef]fakeSession
}

func (s *FakeStore) snapshot() fakeStoreSnapshot {
	return fakeStoreSnapshot{
		nextID:           s.nextID,
		createCalls:      s.createCalls,
		bindCalls:        s.bindCalls,
		emptyCreateCalls: s.emptyCreateCalls,
		receipts:         cloneReceipts(s.receipts),
		sessions:         cloneSessions(s.sessions),
	}
}

func (s *FakeStore) restore(snap fakeStoreSnapshot) {
	s.nextID = snap.nextID
	s.createCalls = snap.createCalls
	s.bindCalls = snap.bindCalls
	s.emptyCreateCalls = snap.emptyCreateCalls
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

func cloneSessions(in map[SessionRef]fakeSession) map[SessionRef]fakeSession {
	out := make(map[SessionRef]fakeSession, len(in))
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

// CreateEmptySession implements Store.CreateEmptySession.
func (s *FakeStore) CreateEmptySession(ctx context.Context, id Identity) (SessionEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emptyCreateCalls++
	if s.emptyErr != nil {
		return SessionEntry{}, false, s.emptyErr
	}
	for session, entry := range s.sessions {
		if entry.operation == id {
			return entry.entry(session), true, nil
		}
	}
	s.nextID++
	session := SessionRef(fmt.Sprintf("session-%d", s.nextID))
	createdAt := s.now().UTC().Truncate(time.Microsecond)
	title := fakeTitle(session)
	entry := fakeSession{
		scope:          id.Scope,
		title:          title,
		titleSource:    TitleSourceServer,
		titleUpdatedAt: createdAt,
		createdAt:      createdAt,
		operation:      id,
	}
	s.sessions[session] = entry
	return entry.entry(session), false, nil
}

// FindSessionByOperation implements Store.FindSessionByOperation.
func (s *FakeStore) FindSessionByOperation(ctx context.Context, id Identity) (bool, SessionEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for session, entry := range s.sessions {
		if entry.operation == id && entry.scope == id.Scope {
			return true, entry.entry(session), nil
		}
	}
	return false, SessionEntry{}, nil
}

// ListSessions implements Store.ListSessions.
func (s *FakeStore) ListSessions(ctx context.Context, scope Scope, after *SessionCursor, limit int) ([]SessionEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > MaxSessionListLimit {
		return nil, false, fmt.Errorf("fake: invalid session list limit %d", limit)
	}
	entries := make([]SessionEntry, 0, len(s.sessions))
	for session, entry := range s.sessions {
		if entry.scope != scope {
			continue
		}
		entries = append(entries, entry.entry(session))
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].CreatedAt.Equal(entries[j].CreatedAt) {
			return entries[i].CreatedAt.After(entries[j].CreatedAt)
		}
		return entries[i].Session > entries[j].Session
	})
	if after != nil {
		filtered := entries[:0]
		for _, entry := range entries {
			if entry.CreatedAt.Before(after.CreatedAt) ||
				(entry.CreatedAt.Equal(after.CreatedAt) && entry.Session < after.Session) {
				filtered = append(filtered, entry)
			}
		}
		entries = filtered
	}
	hasMore := len(entries) > limit
	if hasMore {
		entries = entries[:limit]
	}
	return entries, hasMore, nil
}

// GetSession implements Store.GetSession.
func (s *FakeStore) GetSession(ctx context.Context, ref SessionRef, scope Scope) (bool, SessionEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.sessions[ref]
	if !ok || entry.scope != scope {
		return false, SessionEntry{}, nil
	}
	return true, entry.entry(ref), nil
}

// SetSessionTitle implements Store.SetSessionTitle.
func (s *FakeStore) SetSessionTitle(ctx context.Context, ref SessionRef, scope Scope, title string, source TitleSource, expectedVersion *int) (TitleUpdateResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.sessions[ref]
	if !ok || entry.scope != scope {
		return TitleUpdateResult{}, nil
	}
	if expectedVersion != nil && *expectedVersion != entry.titleVersion {
		return TitleUpdateResult{Found: true, VersionMismatch: true}, nil
	}
	entry.title = title
	entry.titleSource = source
	entry.titleVersion++
	entry.titleUpdatedAt = s.now().UTC().Truncate(time.Microsecond)
	s.sessions[ref] = entry
	return TitleUpdateResult{Found: true, Entry: entry.entry(ref)}, nil
}

// ListSessionInputs implements Store.ListSessionInputs.
func (s *FakeStore) ListSessionInputs(ctx context.Context, session SessionRef, scope Scope, limit int) ([]InputEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inputListCalls++
	s.lastInputLimit = limit
	if limit < 1 || limit > MaxSessionInputListLimit {
		return nil, false, fmt.Errorf("fake: invalid input list limit %d", limit)
	}
	owner, ok := s.sessions[session]
	if !ok || owner.scope != scope {
		return []InputEntry{}, false, nil
	}
	entries := make([]InputEntry, 0, len(s.receipts))
	for _, receipt := range s.receipts {
		if receipt.Session != session || receipt.Expired() {
			continue
		}
		entries = append(entries, NewInputEntry(receipt.Identity, receipt.Binding.Content, receipt.AcceptedAt))
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].AcceptedAt.Equal(entries[j].AcceptedAt) {
			return entries[i].AcceptedAt.Before(entries[j].AcceptedAt)
		}
		return entries[i].OperationID < entries[j].OperationID
	})
	hasMore := len(entries) > limit
	if hasMore {
		entries = entries[:limit]
	}
	return entries, hasMore, nil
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
	title := AutoTitleFromInput(binding.Content.Text)
	if title == "" {
		title = fakeTitle(session)
	}
	t.store.sessions[session] = fakeSession{
		scope:          id.Scope,
		title:          title,
		titleSource:    TitleSourceAuto,
		titleUpdatedAt: acceptedAt,
		createdAt:      acceptedAt,
		operation:      id,
	}
	receipt := Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          session,
		SessionTitle:     title,
		SessionCreatedAt: acceptedAt,
		AcceptedAt:       acceptedAt,
	}
	t.store.receipts[id] = receipt
	t.store.createCalls++
	return receipt, nil
}

func (t *fakeTx) BindSession(ctx context.Context, id Identity, session SessionRef, binding ContentBinding, acceptedAt time.Time) (Receipt, error) {
	if _, exists := t.store.receipts[id]; exists {
		return Receipt{}, fmt.Errorf("%w: %s", ErrIdentityExists, id)
	}
	entry, ok := t.store.sessions[session]
	if !ok {
		return Receipt{}, fmt.Errorf("fake: bind to missing session %s", session)
	}
	receipt := Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          session,
		SessionTitle:     entry.title,
		SessionCreatedAt: entry.createdAt,
		AcceptedAt:       acceptedAt,
	}
	t.store.receipts[id] = receipt
	t.store.bindCalls++
	return receipt, nil
}

func (t *fakeTx) SessionExists(ctx context.Context, session SessionRef, scope Scope) (bool, error) {
	owner, ok := t.store.sessions[session]
	if !ok {
		return false, nil
	}
	return owner.scope == scope, nil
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
