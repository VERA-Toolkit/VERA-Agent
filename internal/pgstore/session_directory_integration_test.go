// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

func testCreateIdentity(scope sessioninput.Scope, id string) sessioninput.Identity {
	return sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   scope,
		Kind:    sessioninput.OperationKindSessionCreate,
		ID:      sessioninput.OperationID(id),
	}
}

func countRows(t *testing.T, p *Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := p.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count query: %v", err)
	}
	return n
}

func insertSessionAt(t *testing.T, p *Pool, id sessioninput.Identity, session sessioninput.SessionRef, at time.Time) {
	t.Helper()
	raw, err := parseSessionID(session)
	if err != nil {
		t.Fatalf("parseSessionID(%q): %v", session, err)
	}
	_, err = p.pool.Exec(context.Background(),
		`INSERT INTO agent.sessions (session_id, original_operation_id, scope, created_at) VALUES ($1, $2, $3, $4)`,
		pgtype.UUID{Bytes: raw, Valid: true}, encodeIdentity(id), string(id.Scope), at,
	)
	if err != nil {
		t.Fatalf("insert session at %s: %v", at, err)
	}
}

// Independent empty creation is idempotent, writes no input row, and its
// directory facts are readable in the same scope only.
func TestStoreCreateEmptySessionIdempotent(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()
	ctx := context.Background()

	id := testCreateIdentity("scope-dir-create", "create-1")
	first, firstAt, replay, err := store.CreateEmptySession(ctx, id)
	if err != nil {
		t.Fatalf("CreateEmptySession: %v", err)
	}
	if replay {
		t.Fatal("first create replay = true; want false")
	}

	second, secondAt, replay, err := store.CreateEmptySession(ctx, id)
	if err != nil {
		t.Fatalf("CreateEmptySession replay: %v", err)
	}
	if !replay {
		t.Fatal("second create replay = false; want true")
	}
	if second != first || !secondAt.Equal(firstAt) {
		t.Fatalf("replay = (%s,%v); want (%s,%v)", second, secondAt, first, firstAt)
	}

	if got := countRows(t, p, `SELECT count(*) FROM agent.sessions WHERE original_operation_id = $1`, encodeIdentity(id)); got != 1 {
		t.Fatalf("session rows = %d; want 1", got)
	}
	raw, err := parseSessionID(first)
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	if got := countRows(t, p, `SELECT count(*) FROM agent.inputs WHERE session_id = $1`, pgtype.UUID{Bytes: raw, Valid: true}); got != 0 {
		t.Fatalf("input rows for empty session = %d; want 0", got)
	}

	found, entry, err := store.FindSessionByOperation(ctx, id)
	if err != nil {
		t.Fatalf("FindSessionByOperation: %v", err)
	}
	if !found || entry.Session != first || !entry.CreatedAt.Equal(firstAt) {
		t.Fatalf("FindSessionByOperation = (%v,%+v); want (%s,%v)", found, entry, first, firstAt)
	}

	found, entry, err = store.GetSession(ctx, first, id.Scope)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if !found || entry.Session != first {
		t.Fatalf("GetSession = (%v,%+v); want found %s", found, entry, first)
	}
	found, _, err = store.GetSession(ctx, first, "scope-other")
	if err != nil {
		t.Fatalf("GetSession other scope: %v", err)
	}
	if found {
		t.Fatal("GetSession other scope = true; want false")
	}
}

// Concurrent creators for one identity must all converge on the same session.
// This exercises the separate-statement conflict read-back, not a same-CTE
// snapshot.
func TestStoreCreateEmptySessionConcurrent(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()
	ctx := context.Background()
	id := testCreateIdentity("scope-dir-race", "create-race")

	const n = 8
	type outcome struct {
		session sessioninput.SessionRef
		at      time.Time
		replay  bool
		err     error
	}
	outcomes := make(chan outcome, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			session, at, replay, err := store.CreateEmptySession(ctx, id)
			outcomes <- outcome{session: session, at: at, replay: replay, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(outcomes)

	var (
		wantSession sessioninput.SessionRef
		wantAt      time.Time
		created     int
	)
	for out := range outcomes {
		if out.err != nil {
			t.Fatalf("concurrent CreateEmptySession: %v", out.err)
		}
		if wantSession == "" {
			wantSession, wantAt = out.session, out.at
		}
		if out.session != wantSession || !out.at.Equal(wantAt) {
			t.Fatalf("concurrent outcome = (%s,%v); want (%s,%v)", out.session, out.at, wantSession, wantAt)
		}
		if !out.replay {
			created++
		}
	}
	if created != 1 {
		t.Fatalf("created outcomes = %d; want exactly 1", created)
	}
	if got := countRows(t, p, `SELECT count(*) FROM agent.sessions WHERE original_operation_id = $1`, encodeIdentity(id)); got != 1 {
		t.Fatalf("session rows = %d; want 1", got)
	}
	raw, err := parseSessionID(wantSession)
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	if got := countRows(t, p, `SELECT count(*) FROM agent.inputs WHERE session_id = $1`, pgtype.UUID{Bytes: raw, Valid: true}); got != 0 {
		t.Fatalf("input rows for empty session = %d; want 0", got)
	}
}

// Cursor pagination is scoped, bounded and stable on the unique key even when
// every row shares one created_at. Pre-v3 rows with a NULL scope are excluded.
func TestStoreListSessionsScopedCursorStable(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()
	ctx := context.Background()

	scope := sessioninput.Scope("scope-dir-cursor")
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ids := []sessioninput.SessionRef{
		"00000000-0000-0000-0000-000000000001",
		"00000000-0000-0000-0000-000000000002",
		"00000000-0000-0000-0000-000000000003",
	}
	for i, session := range ids {
		insertSessionAt(t, p, testCreateIdentity(scope, fmt.Sprintf("cursor-%d", i+1)), session, at)
	}
	insertSessionAt(t, p, testCreateIdentity("scope-dir-other", "cursor-other"), "00000000-0000-0000-0000-000000000099", at)

	// A pre-v3-style row: scope is NULL, so directory queries must not see it.
	nullID := testCreateIdentity(scope, "cursor-null")
	rawNull, err := parseSessionID("00000000-0000-0000-0000-000000000098")
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	if _, err := p.pool.Exec(ctx,
		`INSERT INTO agent.sessions (session_id, original_operation_id, created_at) VALUES ($1, $2, $3)`,
		pgtype.UUID{Bytes: rawNull, Valid: true}, encodeIdentity(nullID), at,
	); err != nil {
		t.Fatalf("insert NULL-scope session: %v", err)
	}

	first, hasMore, err := store.ListSessions(ctx, scope, nil, 2)
	if err != nil {
		t.Fatalf("ListSessions first: %v", err)
	}
	if !hasMore {
		t.Fatal("first page hasMore = false; want true")
	}
	if len(first) != 2 || first[0].Session != ids[2] || first[1].Session != ids[1] {
		t.Fatalf("first page = %v; want [%s %s]", first, ids[2], ids[1])
	}

	second, hasMore, err := store.ListSessions(ctx, scope, &sessioninput.SessionCursor{CreatedAt: at, Session: first[1].Session}, 2)
	if err != nil {
		t.Fatalf("ListSessions second: %v", err)
	}
	if hasMore {
		t.Fatal("second page hasMore = true; want false")
	}
	if len(second) != 1 || second[0].Session != ids[0] {
		t.Fatalf("second page = %v; want [%s]", second, ids[0])
	}

	if found, _, err := store.GetSession(ctx, "00000000-0000-0000-0000-000000000098", scope); err != nil || found {
		t.Fatalf("GetSession(NULL scope) = (%v,%v); want (false,nil)", found, err)
	}
}

// The first-input create path now writes the session scope, so its session is
// visible to directory queries.
func TestStoreCreateSessionWritesScope(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	p := connectPool(t, dsn)
	store := p.NewStore()
	id := testIdentity("op-scope-write")
	created := runCreate(t, store, id, testBindingNew(t))

	raw, err := parseSessionID(created.Session)
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	var scope string
	if err := p.pool.QueryRow(context.Background(),
		`SELECT scope FROM agent.sessions WHERE session_id = $1`,
		pgtype.UUID{Bytes: raw, Valid: true},
	).Scan(&scope); err != nil {
		t.Fatalf("select scope: %v", err)
	}
	if scope != string(id.Scope) {
		t.Fatalf("scope = %q; want %q", scope, id.Scope)
	}
}
