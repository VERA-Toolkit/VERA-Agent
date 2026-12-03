// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// TestFirstInputTransactionLeavesNoResidue proves the first-input unit of work
// directly against the bootstrap schema: the session INSERT and the input
// INSERT share one transaction, so an input that cannot be stored rolls the
// session back too. It also pins the resulting database invariant: no session
// exists without an input.
func TestFirstInputTransactionLeavesNoResidue(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	scope := sessioninput.Scope("atomic-first-input")
	failed := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   scope,
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      "op-failed",
	}
	binding := firstInputBinding(t)

	// Make every input INSERT abort. The session INSERT still succeeds inside
	// the transaction, so this is exactly the "input not admissible after the
	// session was written" case.
	if _, err := store.db.ExecContext(ctx,
		`CREATE TRIGGER reject_inputs BEFORE INSERT ON inputs BEGIN SELECT RAISE(ABORT, 'injected: input not admissible'); END`); err != nil {
		t.Fatalf("create rejecting trigger: %v", err)
	}
	err = store.Tx(ctx, func(tx sessioninput.Tx) error {
		_, err := tx.CreateSession(ctx, failed, binding, time.Now().UTC())
		return err
	})
	if err == nil {
		t.Fatal("CreateSession with an inadmissible input succeeded; want an error")
	}

	if found, _, err := store.Lookup(ctx, failed); err != nil || found {
		t.Fatalf("Lookup after failed first input = (%v,%v); want a miss", found, err)
	}
	if entries, _, err := store.ListSessions(ctx, scope, nil, 10); err != nil || len(entries) != 0 {
		t.Fatalf("sessions after failed first input = (%d,%v); want none", len(entries), err)
	}
	if n := countInputs(t, store); n != 0 {
		t.Fatalf("input rows after failed first input = %d; want 0", n)
	}

	// With the injection removed the same unit of work commits, and the session
	// invariant holds for the whole database.
	if _, err := store.db.ExecContext(ctx, `DROP TRIGGER reject_inputs`); err != nil {
		t.Fatalf("drop rejecting trigger: %v", err)
	}
	accepted := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   scope,
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      "op-accepted",
	}
	var receipt sessioninput.Receipt
	if err := store.Tx(ctx, func(tx sessioninput.Tx) error {
		var err error
		receipt, err = tx.CreateSession(ctx, accepted, binding, time.Now().UTC())
		return err
	}); err != nil {
		t.Fatalf("CreateSession after removing the injection: %v", err)
	}
	if receipt.Session == "" {
		t.Fatal("committed first input returned no session reference")
	}
	if found, _, err := store.Lookup(ctx, accepted); err != nil || !found {
		t.Fatalf("Lookup after committed first input = (%v,%v); want found", found, err)
	}
	if orphans := countSessionsWithoutInputs(t, store); orphans != 0 {
		t.Fatalf("sessions without an input = %d; want 0", orphans)
	}
}

func firstInputBinding(t *testing.T) sessioninput.ContentBinding {
	t.Helper()
	premise, err := sessioninput.FrozenBasisPremise("basis-atomic")
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	return sessioninput.ContentBinding{
		Target:  sessioninput.NewSessionTarget(),
		Premise: premise,
		Content: content,
	}
}

func countInputs(t *testing.T, store *Store) int {
	t.Helper()
	var n int
	if err := store.db.QueryRowContext(context.Background(), `SELECT count(*) FROM inputs`).Scan(&n); err != nil {
		t.Fatalf("count inputs: %v", err)
	}
	return n
}

func countSessionsWithoutInputs(t *testing.T, store *Store) int {
	t.Helper()
	var n int
	if err := store.db.QueryRowContext(context.Background(),
		`SELECT count(*) FROM sessions s
		 LEFT JOIN inputs i ON i.session_id = s.session_id
		 WHERE i.session_id IS NULL`).Scan(&n); err != nil {
		t.Fatalf("count sessions without inputs: %v", err)
	}
	return n
}
