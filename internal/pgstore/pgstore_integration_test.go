// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	testDSNEnv     = "VERA_TEST_PG_DSN"
	restrictedRole = "vera_agent_pgstore_restricted"
)

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv(testDSNEnv)
	if dsn == "" {
		t.Skipf("%s is not set; skipping PostgreSQL integration test", testDSNEnv)
	}
	return dsn
}

func connectPool(t *testing.T, dsn string) *Pool {
	t.Helper()
	p, err := NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	t.Cleanup(p.Close)
	if err := p.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return p
}

func migrateForTest(t *testing.T, dsn string) {
	t.Helper()
	p := connectPool(t, dsn)
	if err := p.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
}

func TestMigrateThenCheck(t *testing.T) {
	dsn := testDSN(t)

	migrateForTest(t, dsn)
	migrateForTest(t, dsn) // must be idempotent

	p := connectPool(t, dsn)
	if err := p.Check(context.Background()); err != nil {
		t.Fatalf("Check after migrate = %v; want nil", err)
	}
}

func TestCheckVersionMismatch(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)

	p := connectPool(t, dsn)
	ctx := context.Background()
	const wrongVersion = 999999

	if _, err := p.pool.Exec(ctx, "UPDATE agent.schema_migrations SET version = $1 WHERE version = $2", wrongVersion, SchemaVersion); err != nil {
		t.Fatalf("corrupt schema version: %v", err)
	}
	t.Cleanup(func() {
		if _, err := p.pool.Exec(context.Background(), "UPDATE agent.schema_migrations SET version = $1 WHERE version = $2", SchemaVersion, wrongVersion); err != nil {
			t.Errorf("restore schema version: %v", err)
		}
	})

	err := p.Check(ctx)
	if !errors.Is(err, ErrSchemaVersionMismatch) {
		t.Fatalf("Check = %v; want ErrSchemaVersionMismatch", err)
	}
}

func TestConnectFailureNoPanic(t *testing.T) {
	dsn := testDSN(t)

	p, err := NewPool(unreachableDSN(t, dsn))
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer p.Close()

	err = p.Connect(context.Background())
	if !errors.Is(err, ErrConnect) {
		t.Fatalf("Connect = %v; want ErrConnect", err)
	}
}

func TestCheckPermissionDenied(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)

	admin := connectPool(t, dsn)
	ctx := context.Background()

	dropRestrictedRole(t, admin, ctx, dsn)
	createRestrictedRole(t, admin, ctx, dsn)
	t.Cleanup(func() {
		dropRestrictedRole(t, admin, context.Background(), dsn)
	})

	p := connectPool(t, restrictedDSN(t, dsn, restrictedRole))
	err := p.Check(ctx)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("Check with restricted role = %v; want ErrPermissionDenied", err)
	}
}

func TestBorrowedConnectionNotClosedByPoolClose(t *testing.T) {
	dsn := testDSN(t)

	p, err := NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	ctx := context.Background()
	if err := p.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	conn, err := p.Acquire(ctx)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}

	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()

	select {
	case <-closed:
		t.Fatal("Pool.Close returned while a connection was still borrowed")
	case <-time.After(200 * time.Millisecond):
	}

	var one int
	if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Fatalf("borrowed connection became unusable during pool close: %v", err)
	}
	if one != 1 {
		t.Fatalf("SELECT 1 = %d; want 1", one)
	}

	conn.Release()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Pool.Close did not return after the borrowed connection was released")
	}
}

func createRestrictedRole(t *testing.T, admin *Pool, ctx context.Context, dsn string) {
	t.Helper()
	role := pgx.Identifier{restrictedRole}
	db := pgx.Identifier{databaseName(t, dsn)}
	if _, err := admin.pool.Exec(ctx, "CREATE ROLE "+role.Sanitize()+" LOGIN"); err != nil {
		t.Fatalf("create restricted role: %v", err)
	}
	if _, err := admin.pool.Exec(ctx, "GRANT CONNECT ON DATABASE "+db.Sanitize()+" TO "+role.Sanitize()); err != nil {
		t.Fatalf("grant connect: %v", err)
	}
}

func dropRestrictedRole(t *testing.T, admin *Pool, ctx context.Context, dsn string) {
	t.Helper()
	role := pgx.Identifier{restrictedRole}
	db := pgx.Identifier{databaseName(t, dsn)}

	var exists bool
	if err := admin.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", restrictedRole).Scan(&exists); err != nil {
		t.Errorf("check restricted role: %v", err)
		return
	}
	if !exists {
		return
	}
	if _, err := admin.pool.Exec(ctx, "REVOKE CONNECT ON DATABASE "+db.Sanitize()+" FROM "+role.Sanitize()); err != nil {
		t.Errorf("revoke connect: %v", err)
		return
	}
	if _, err := admin.pool.Exec(ctx, "DROP ROLE "+role.Sanitize()); err != nil {
		t.Errorf("drop restricted role: %v", err)
	}
}

func unreachableDSN(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	u.Host = "127.0.0.1:1"
	q := u.Query()
	q.Set("connect_timeout", "1")
	u.RawQuery = q.Encode()
	return u.String()
}

func restrictedDSN(t *testing.T, dsn, role string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	u.User = url.User(role)
	return u.String()
}

func databaseName(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	return strings.TrimPrefix(u.Path, "/")
}
