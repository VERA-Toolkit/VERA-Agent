// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// TestSessionInputReadPostgres exercises the real PostgreSQL read of one
// session's admitted input history: ascending acceptance order, body and
// reference projection, the per-entry byte bound, expired tombstones excluded,
// the page bound with has_more, and the scope filter. It is skipped with a
// prominent message unless VERA_TEST_PG_DSN is set.
func TestSessionInputReadPostgres(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()
	ctx := context.Background()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	scope := sessioninput.Scope("read-scope-" + suffix)
	foreignScope := sessioninput.Scope("read-other-" + suffix)
	premise, err := sessioninput.FrozenBasisPremise("basis-" + sessioninput.BasisRef(suffix))
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	body := func(text string) sessioninput.Content {
		content, err := sessioninput.BodyContent(text)
		if err != nil {
			t.Fatalf("BodyContent: %v", err)
		}
		return content
	}
	ref := func(value string) sessioninput.Content {
		content, err := sessioninput.ReferenceContent(sessioninput.ContentRef(value))
		if err != nil {
			t.Fatalf("ReferenceContent: %v", err)
		}
		return content
	}
	identity := func(scope sessioninput.Scope, id string) sessioninput.Identity {
		return sessioninput.Identity{
			Version: sessioninput.SupportedContractVersion,
			Scope:   scope,
			Kind:    sessioninput.OperationKindSessionInput,
			ID:      sessioninput.OperationID(id),
		}
	}

	// The first input creates the session; later inputs are bound to it.
	base := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
	firstID := identity(scope, "read-op-1-"+suffix)
	var first sessioninput.Receipt
	err = store.Tx(ctx, func(tx sessioninput.Tx) error {
		var txErr error
		first, txErr = tx.CreateSession(ctx, firstID, sessioninput.ContentBinding{
			Target: sessioninput.NewSessionTarget(), Premise: premise, Content: body("first message"),
		}, base)
		return txErr
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	session := first.Session

	// The first input names the session deterministically, and the mutable-title
	// metadata is a real PostgreSQL read-back/write: an explicit rename
	// increments title_version atomically, a stale compare-and-swap writes
	// nothing, and another scope sees an unknown session.
	if first.SessionTitle != "first message" {
		t.Fatalf("created session title = %q; want the first-input auto title", first.SessionTitle)
	}
	found, created, err := store.GetSession(ctx, session, scope)
	if err != nil || !found {
		t.Fatalf("GetSession = (%v,%v); want the created session", found, err)
	}
	if created.TitleSource != sessioninput.TitleSourceAuto || created.TitleVersion != 0 || !created.TitleUpdatedAt.Equal(created.CreatedAt) {
		t.Fatalf("created title metadata = (%q,%d,%v); want (auto,0,created_at)",
			created.TitleSource, created.TitleVersion, created.TitleUpdatedAt)
	}
	renamed, err := store.SetSessionTitle(ctx, session, scope, "Renamed session", sessioninput.TitleSourceUser, nil)
	if err != nil || !renamed.Found || renamed.Entry.TitleVersion != 1 || renamed.Entry.Title != "Renamed session" {
		t.Fatalf("SetSessionTitle = (%+v,%v); want the rename at version 1", renamed, err)
	}
	stale := 0
	conflict, err := store.SetSessionTitle(ctx, session, scope, "Stale rename", sessioninput.TitleSourceUser, &stale)
	if err != nil || !conflict.Found || !conflict.VersionMismatch {
		t.Fatalf("stale SetSessionTitle = (%+v,%v); want a version mismatch", conflict, err)
	}
	if cross, err := store.SetSessionTitle(ctx, session, foreignScope, "Cross", sessioninput.TitleSourceUser, nil); err != nil || cross.Found {
		t.Fatalf("cross-scope SetSessionTitle = (%+v,%v); want not found", cross, err)
	}
	found, current, err := store.GetSession(ctx, session, scope)
	if err != nil || !found || current.Title != "Renamed session" || current.TitleVersion != 1 {
		t.Fatalf("title after renames = (%v,%+v,%v); want the single rename at version 1", found, current, err)
	}

	longBody := strings.Repeat("a", sessioninput.MaxInputContentBytes+700)
	secondID := identity(scope, "read-op-2-"+suffix)
	thirdID := identity(scope, "read-op-3-"+suffix)
	for i, input := range []struct {
		id      sessioninput.Identity
		content sessioninput.Content
		at      time.Time
	}{
		{id: secondID, content: body(longBody), at: base.Add(time.Minute)},
		{id: thirdID, content: ref("content-ref-9"), at: base.Add(2 * time.Minute)},
	} {
		err = store.Tx(ctx, func(tx sessioninput.Tx) error {
			_, txErr := tx.BindSession(ctx, input.id, session, sessioninput.ContentBinding{
				Target: sessioninput.Target{Session: session}, Premise: premise, Content: input.content,
			}, input.at)
			return txErr
		})
		if err != nil {
			t.Fatalf("BindSession input %d: %v", i, err)
		}
	}

	// An expired tombstone is preserved (it is not deleted) but must not be
	// listed: its content is no longer disclosed by a read surface.
	expiredID := identity(scope, "read-op-expired-"+suffix)
	err = store.Tx(ctx, func(tx sessioninput.Tx) error {
		_, txErr := tx.BindSession(ctx, expiredID, session, sessioninput.ContentBinding{
			Target: sessioninput.Target{Session: session}, Premise: premise, Content: body("expired message"),
		}, time.Now().UTC().Add(-2*time.Hour))
		return txErr
	})
	if err != nil {
		t.Fatalf("BindSession expired: %v", err)
	}
	expiredCount, err := store.ExpireInputs(ctx, time.Hour, scope)
	if err != nil {
		t.Fatalf("ExpireInputs: %v", err)
	}
	if expiredCount != 1 {
		t.Fatalf("ExpireInputs marked %d rows; want exactly the old input", expiredCount)
	}

	entries, hasMore, err := store.ListSessionInputs(ctx, session, scope, sessioninput.MaxSessionInputListLimit)
	if err != nil {
		t.Fatalf("ListSessionInputs: %v", err)
	}
	if hasMore {
		t.Fatal("hasMore = true for a complete page")
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %d; want the three live inputs (expired excluded)", len(entries))
	}
	for i, wantID := range []sessioninput.OperationID{"read-op-1-" + sessioninput.OperationID(suffix), "read-op-2-" + sessioninput.OperationID(suffix), "read-op-3-" + sessioninput.OperationID(suffix)} {
		if entries[i].OperationID != wantID {
			t.Fatalf("entry[%d] operation = %q; want %q (ascending acceptance order)", i, entries[i].OperationID, wantID)
		}
	}
	if !entries[0].AcceptedAt.Equal(base) || !entries[1].AcceptedAt.Equal(base.Add(time.Minute)) || !entries[2].AcceptedAt.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("acceptance times = %v/%v/%v; want ascending stored times", entries[0].AcceptedAt, entries[1].AcceptedAt, entries[2].AcceptedAt)
	}
	if entries[0].Content.Text != "first message" || entries[0].Truncated {
		t.Fatalf("first entry = %+v; want the complete first body", entries[0])
	}
	if !entries[1].Truncated || entries[1].BodyBytes != len(longBody) || len(entries[1].Content.Text) > sessioninput.MaxInputContentBytes {
		t.Fatalf("second entry = truncated:%v bytes:%d text:%d; want the bounded prefix of %d bytes",
			entries[1].Truncated, entries[1].BodyBytes, len(entries[1].Content.Text), len(longBody))
	}
	if !utf8.ValidString(entries[1].Content.Text) || !strings.HasPrefix(longBody, entries[1].Content.Text) {
		t.Fatal("truncated PostgreSQL body is not a valid UTF-8 prefix of the admitted body")
	}
	if entries[2].Content.Kind != sessioninput.ContentKindReference || entries[2].Content.Ref != "content-ref-9" {
		t.Fatalf("third entry = %+v; want the carried reference", entries[2])
	}

	page, hasMore, err := store.ListSessionInputs(ctx, session, scope, 2)
	if err != nil {
		t.Fatalf("ListSessionInputs page: %v", err)
	}
	if !hasMore || len(page) != 2 || page[1].OperationID != entries[1].OperationID {
		t.Fatalf("page = %d entries hasMore=%v; want the first two entries and hasMore", len(page), hasMore)
	}

	// The scope is part of the read: a session read under another scope, and a
	// foreign session read under this scope, both yield no rows.
	if leaked, _, err := store.ListSessionInputs(ctx, session, foreignScope, 10); err != nil || len(leaked) != 0 {
		t.Fatalf("cross-scope read = (%d,%v); want an empty page", len(leaked), err)
	}
	foreignID := identity(foreignScope, "read-foreign-"+suffix)
	var foreign sessioninput.Receipt
	err = store.Tx(ctx, func(tx sessioninput.Tx) error {
		var txErr error
		foreign, txErr = tx.CreateSession(ctx, foreignID, sessioninput.ContentBinding{
			Target: sessioninput.NewSessionTarget(), Premise: premise, Content: body("foreign message"),
		}, base)
		return txErr
	})
	if err != nil {
		t.Fatalf("CreateSession foreign: %v", err)
	}
	if leaked, _, err := store.ListSessionInputs(ctx, foreign.Session, scope, 10); err != nil || len(leaked) != 0 {
		t.Fatalf("foreign-session read = (%d,%v); want an empty page", len(leaked), err)
	}

	if _, _, err := store.ListSessionInputs(ctx, session, scope, sessioninput.MaxSessionInputListLimit+1); err == nil {
		t.Fatal("ListSessionInputs accepted a limit above the maximum")
	}
	// An unusable store fails closed instead of returning an empty page.
	unconnected, err := NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	if _, _, err := unconnected.NewStore().ListSessionInputs(ctx, session, scope, 10); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("unconnected ListSessionInputs = %v; want ErrNotConnected", err)
	}
}
