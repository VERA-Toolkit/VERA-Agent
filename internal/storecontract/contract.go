// SPDX-License-Identifier: Apache-2.0

// Package storecontract is the shared, dialect-parameterized contract test for
// session-input persistence backends. Both the PostgreSQL backend and the
// single-user SQLite backend run this same suite, so dialect drift (unique
// constraints, time precision, JSON identity encoding, transaction isolation,
// maintenance tombstones) fails a test instead of surfacing in production.
//
// It is test-support code: no production package imports it.
package storecontract

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
)

// OpenFunc returns a fresh, empty backend for one subtest. The backend is closed
// automatically when the subtest ends.
type OpenFunc func(t *testing.T) store.Backend

// Run executes the whole dialect contract against open.
func Run(t *testing.T, open OpenFunc) {
	t.Helper()

	t.Run("admit a new session and read it back by the original identity", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		id := identity(scope, "op-1")
		binding := newSessionBinding("hello world")
		// A nanosecond component proves both dialects normalize to the
		// microsecond precision of the durable timestamp type.
		acceptedAt := time.Date(2026, 12, 3, 9, 0, 0, 123456789, time.UTC)
		wantAcceptedAt := acceptedAt.Truncate(time.Microsecond)

		var created sessioninput.Receipt
		mustTx(t, b, ctx, func(tx sessioninput.Tx) error {
			r, err := tx.CreateSession(ctx, id, binding, acceptedAt)
			created = r
			return err
		})

		if created.Session == "" {
			t.Fatal("CreateSession returned an empty session reference")
		}
		if want := "Session " + string(created.Session)[:8]; created.SessionTitle != want {
			t.Fatalf("session title = %q; want %q", created.SessionTitle, want)
		}
		if !created.AcceptedAt.Equal(wantAcceptedAt) {
			t.Fatalf("created accepted_at = %v; want %v", created.AcceptedAt, wantAcceptedAt)
		}

		found, got, err := b.Lookup(ctx, id)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		if !found {
			t.Fatal("Lookup = not found; want the admitted fact")
		}
		if got.Identity != id {
			t.Fatalf("identity = %v; want %v (JSON identity encoding must round-trip)", got.Identity, id)
		}
		if got.Binding != binding {
			t.Fatalf("binding = %+v; want %+v", got.Binding, binding)
		}
		if got.Session != created.Session || got.SessionTitle != created.SessionTitle {
			t.Fatalf("session facts = (%q,%q); want (%q,%q)",
				got.Session, got.SessionTitle, created.Session, created.SessionTitle)
		}
		if !got.AcceptedAt.Equal(wantAcceptedAt) {
			t.Fatalf("stored accepted_at = %v; want %v", got.AcceptedAt, wantAcceptedAt)
		}
		if !got.SessionCreatedAt.Equal(created.SessionCreatedAt) {
			t.Fatalf("session created_at = %v; want %v", got.SessionCreatedAt, created.SessionCreatedAt)
		}
		if got.Expired() {
			t.Fatalf("fresh fact is marked expired at %v", got.ExpiredAt)
		}
	})

	t.Run("a duplicate identity is refused and writes nothing", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		id := identity(scope, "op-dup")
		binding := newSessionBinding("first")
		acceptedAt := time.Date(2026, 12, 3, 9, 10, 0, 0, time.UTC)

		var first sessioninput.Receipt
		mustTx(t, b, ctx, func(tx sessioninput.Tx) error {
			r, err := tx.CreateSession(ctx, id, binding, acceptedAt)
			first = r
			return err
		})

		err := b.Tx(ctx, func(tx sessioninput.Tx) error {
			_, err := tx.CreateSession(ctx, id, newSessionBinding("second"), acceptedAt.Add(time.Minute))
			return err
		})
		if !errors.Is(err, sessioninput.ErrIdentityExists) {
			t.Fatalf("second CreateSession = %v; want ErrIdentityExists", err)
		}

		found, got, err := b.Lookup(ctx, id)
		if err != nil || !found {
			t.Fatalf("Lookup after duplicate = (%v,%v); want the original fact", found, err)
		}
		if got.Session != first.Session || got.Binding.Content.Text != "first" {
			t.Fatalf("original fact was overwritten: %+v", got)
		}
		if entries := listAll(t, b, ctx, scope); len(entries) != 1 {
			t.Fatalf("sessions = %d; want exactly 1 (no orphan session from the refused write)", len(entries))
		}
	})

	t.Run("create empty session is idempotent per identity", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		id := identity(scope, "create-1")

		entry, replayed, err := b.CreateEmptySession(ctx, id)
		if err != nil {
			t.Fatalf("CreateEmptySession: %v", err)
		}
		if replayed {
			t.Fatal("first CreateEmptySession reports replayed=true")
		}
		if entry.Session == "" || entry.Title != "Session "+string(entry.Session)[:8] {
			t.Fatalf("entry = %+v; want a generated session and title", entry)
		}
		if entry.CreatedAt.IsZero() {
			t.Fatal("entry created_at is zero")
		}

		again, replayed, err := b.CreateEmptySession(ctx, id)
		if err != nil {
			t.Fatalf("second CreateEmptySession: %v", err)
		}
		if !replayed {
			t.Fatal("second CreateEmptySession reports replayed=false")
		}
		if again.Session != entry.Session || again.Title != entry.Title || !again.CreatedAt.Equal(entry.CreatedAt) {
			t.Fatalf("replay = %+v; want the original %+v", again, entry)
		}

		found, read, err := b.FindSessionByOperation(ctx, id)
		if err != nil || !found {
			t.Fatalf("FindSessionByOperation = (%v,%v); want found", found, err)
		}
		if read.Session != entry.Session {
			t.Fatalf("FindSessionByOperation session = %q; want %q", read.Session, entry.Session)
		}
	})

	t.Run("bind an existing session and keep the transaction atomic", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		owner := identity(scope, "owner")
		entry, _, err := b.CreateEmptySession(ctx, owner)
		if err != nil {
			t.Fatalf("CreateEmptySession: %v", err)
		}

		id := identity(scope, "bind-1")
		binding := sessioninput.ContentBinding{
			Target:  sessioninput.Target{Session: entry.Session},
			Premise: sessioninput.Premise{Shape: sessioninput.PremiseShapeFrozenBasis, Basis: "basis-1"},
			Content: sessioninput.Content{Kind: sessioninput.ContentKindBody, Text: "bound"},
		}
		var receipt sessioninput.Receipt
		mustTx(t, b, ctx, func(tx sessioninput.Tx) error {
			r, err := tx.BindSession(ctx, id, entry.Session, binding, time.Now().UTC())
			receipt = r
			return err
		})
		if receipt.Session != entry.Session || receipt.SessionTitle != entry.Title {
			t.Fatalf("receipt = %+v; want session %q title %q", receipt, entry.Session, entry.Title)
		}

		// Binding to a session that does not exist fails and leaves no input.
		missing := sessioninput.SessionRef("00000000-0000-0000-0000-000000000001")
		missingID := identity(scope, "bind-missing")
		err = b.Tx(ctx, func(tx sessioninput.Tx) error {
			_, err := tx.BindSession(ctx, missingID, missing, binding, time.Now().UTC())
			return err
		})
		if err == nil {
			t.Fatal("BindSession to a missing session succeeded; want an error")
		}
		if found, _, err := b.Lookup(ctx, missingID); err != nil || found {
			t.Fatalf("Lookup after failed bind = (%v,%v); want a miss", found, err)
		}
	})

	t.Run("session directory orders, paginates and isolates scopes", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		other := uniqueScope(t)
		var entries []sessioninput.SessionEntry
		for i := 0; i < 3; i++ {
			entry, _, err := b.CreateEmptySession(ctx, identity(scope, fmt.Sprintf("dir-%d", i)))
			if err != nil {
				t.Fatalf("CreateEmptySession %d: %v", i, err)
			}
			entries = append(entries, entry)
		}
		if _, _, err := b.CreateEmptySession(ctx, identity(other, "dir-other")); err != nil {
			t.Fatalf("CreateEmptySession other scope: %v", err)
		}

		first, hasMore, err := b.ListSessions(ctx, scope, nil, 2)
		if err != nil {
			t.Fatalf("ListSessions first page: %v", err)
		}
		if len(first) != 2 || !hasMore {
			t.Fatalf("first page = %d entries, hasMore=%v; want 2 and true", len(first), hasMore)
		}
		cursor := &sessioninput.SessionCursor{CreatedAt: first[len(first)-1].CreatedAt, Session: first[len(first)-1].Session}
		second, hasMore, err := b.ListSessions(ctx, scope, cursor, 2)
		if err != nil {
			t.Fatalf("ListSessions second page: %v", err)
		}
		if len(second) != 1 || hasMore {
			t.Fatalf("second page = %d entries, hasMore=%v; want 1 and false", len(second), hasMore)
		}
		all := append(first, second...)
		for i := 1; i < len(all); i++ {
			prev, cur := all[i-1], all[i]
			if prev.CreatedAt.Before(cur.CreatedAt) || (prev.CreatedAt.Equal(cur.CreatedAt) && prev.Session <= cur.Session) {
				t.Fatalf("page order at %d = (%v,%q) then (%v,%q); want (created_at DESC, session DESC)",
					i, prev.CreatedAt, prev.Session, cur.CreatedAt, cur.Session)
			}
		}

		found, read, err := b.GetSession(ctx, entries[0].Session, scope)
		if err != nil || !found {
			t.Fatalf("GetSession = (%v,%v); want found", found, err)
		}
		if read.Session != entries[0].Session {
			t.Fatalf("GetSession session = %q; want %q", read.Session, entries[0].Session)
		}
		if found, _, err := b.GetSession(ctx, entries[0].Session, other); err != nil || found {
			t.Fatalf("GetSession from another scope = (%v,%v); want a miss", found, err)
		}
		if entries := listAll(t, b, ctx, other); len(entries) != 1 {
			t.Fatalf("other scope sessions = %d; want exactly 1", len(entries))
		}
	})

	t.Run("a rolled-back transaction leaves no partial state", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		id := identity(scope, "rollback")
		rollback := errors.New("contract: roll back")

		err := b.Tx(ctx, func(tx sessioninput.Tx) error {
			if _, err := tx.CreateSession(ctx, id, newSessionBinding("rolled back"), time.Now().UTC()); err != nil {
				return err
			}
			// Read-your-writes inside the same transaction.
			found, _, err := tx.FindBinding(ctx, id)
			if err != nil {
				return err
			}
			if !found {
				t.Fatal("FindBinding inside the transaction = not found; want read-your-writes")
			}
			return rollback
		})
		if !errors.Is(err, rollback) {
			t.Fatalf("Tx = %v; want the caller error", err)
		}
		if found, _, err := b.Lookup(ctx, id); err != nil || found {
			t.Fatalf("Lookup after rollback = (%v,%v); want a miss", found, err)
		}
		if entries := listAll(t, b, ctx, scope); len(entries) != 0 {
			t.Fatalf("sessions after rollback = %d; want 0", len(entries))
		}
	})

	t.Run("maintenance marks facts expired without deleting them", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		id := identity(scope, "expire-1")
		acceptedAt := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
		mustTx(t, b, ctx, func(tx sessioninput.Tx) error {
			_, err := tx.CreateSession(ctx, id, newSessionBinding("old"), acceptedAt)
			return err
		})

		// The sweep is scoped to this subtest's scope. A store-wide expiry would
		// tombstone unrelated rows on a shared database (and make the second
		// assertion depend on what other writers did); this scope name is random,
		// so no other test run, process or tenant can add a matching row while
		// this subtest runs. The predicate also requires expired_at IS NULL, so
		// the repeated call below cannot double-mark the same row.
		expired, err := b.ExpireInputs(ctx, time.Hour, scope)
		if err != nil {
			t.Fatalf("ExpireInputs: %v", err)
		}
		if expired < 1 {
			t.Fatalf("ExpireInputs marked %d rows; want at least 1", expired)
		}
		found, got, err := b.Lookup(ctx, id)
		if err != nil || !found {
			t.Fatalf("Lookup after maintenance = (%v,%v); want the tombstoned fact", found, err)
		}
		if !got.Expired() {
			t.Fatal("fact is not marked expired after maintenance")
		}
		if !got.AcceptedAt.Equal(acceptedAt) {
			t.Fatalf("accepted_at changed by maintenance: %v; want %v", got.AcceptedAt, acceptedAt)
		}
		again, err := b.ExpireInputs(ctx, time.Hour, scope)
		if err != nil {
			t.Fatalf("second ExpireInputs: %v", err)
		}
		if again != 0 {
			t.Fatalf("second ExpireInputs marked %d rows; want 0 (already expired)", again)
		}
	})

	t.Run("the stored identity is an exact JSON round-trip of all four parts", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := sessioninput.Scope(`scope-"quoted"-\-café`)
		id := identity(scope, `op-"escaped"-\-id`)
		mustTx(t, b, ctx, func(tx sessioninput.Tx) error {
			_, err := tx.CreateSession(ctx, id, newSessionBinding(`{"json":"body"}`), time.Now().UTC())
			return err
		})
		found, got, err := b.Lookup(ctx, id)
		if err != nil || !found {
			t.Fatalf("Lookup = (%v,%v); want found", found, err)
		}
		if got.Identity != id {
			t.Fatalf("identity = %v; want %v", got.Identity, id)
		}
		if got.Binding.Content.Text != `{"json":"body"}` {
			t.Fatalf("content text = %q; want the JSON body", got.Binding.Content.Text)
		}
	})

	t.Run("concurrent admission of one identity commits exactly one row", func(t *testing.T) {
		b := openBackend(t, open)
		ctx := context.Background()
		scope := uniqueScope(t)
		id := identity(scope, "concurrent")

		const workers = 6
		var wg sync.WaitGroup
		errs := make([]error, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				errs[i] = b.Tx(ctx, func(tx sessioninput.Tx) error {
					_, err := tx.CreateSession(ctx, id, newSessionBinding("race"), time.Now().UTC())
					return err
				})
			}(i)
		}
		close(start)
		wg.Wait()

		var succeeded int
		for i, err := range errs {
			switch {
			case err == nil:
				succeeded++
			case errors.Is(err, sessioninput.ErrIdentityExists):
			default:
				t.Fatalf("worker %d: %v", i, err)
			}
		}
		if succeeded != 1 {
			t.Fatalf("successful admissions = %d; want exactly 1", succeeded)
		}
		if entries := listAll(t, b, ctx, scope); len(entries) != 1 {
			t.Fatalf("sessions = %d; want exactly 1", len(entries))
		}
	})
}

func openBackend(t *testing.T, open OpenFunc) store.Backend {
	t.Helper()
	b := open(t)
	if b == nil {
		t.Fatal("backend factory returned nil")
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return b
}

func mustTx(t *testing.T, b store.Backend, ctx context.Context, fn func(sessioninput.Tx) error) {
	t.Helper()
	if err := b.Tx(ctx, fn); err != nil {
		t.Fatalf("Tx: %v", err)
	}
}

func listAll(t *testing.T, b store.Backend, ctx context.Context, scope sessioninput.Scope) []sessioninput.SessionEntry {
	t.Helper()
	entries, _, err := b.ListSessions(ctx, scope, nil, sessioninput.MaxSessionListLimit)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	return entries
}

func identity(scope sessioninput.Scope, opID string) sessioninput.Identity {
	return sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   scope,
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      sessioninput.OperationID(opID),
	}
}

func newSessionBinding(text string) sessioninput.ContentBinding {
	return sessioninput.ContentBinding{
		Target:  sessioninput.NewSessionTarget(),
		Premise: sessioninput.Premise{Shape: sessioninput.PremiseShapeFrozenBasis, Basis: "basis-1"},
		Content: sessioninput.Content{Kind: sessioninput.ContentKindBody, Text: text},
	}
}

// uniqueScope keeps each subtest isolated even on a shared PostgreSQL database
// that retains rows from earlier runs.
func uniqueScope(t *testing.T) sessioninput.Scope {
	t.Helper()
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("random scope: %v", err)
	}
	return sessioninput.Scope("contract-" + hex.EncodeToString(raw[:]))
}
