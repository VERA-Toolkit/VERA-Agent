// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	testDSNEnv     = "VERA_TEST_PG_DSN"
	restrictedRole = "vera_agent_pgstore_restricted"
)

func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv(testDSNEnv)
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL integration): %s is not set; real PostgreSQL behavior is NOT verified by this run", testDSNEnv)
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
	password := createRestrictedRole(t, admin, ctx, dsn)
	t.Cleanup(func() {
		dropRestrictedRole(t, admin, context.Background(), dsn)
	})

	p := connectPool(t, restrictedDSN(t, dsn, restrictedRole, password))
	err := p.Check(ctx)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("Check with restricted role = %v; want ErrPermissionDenied", err)
	}
}

func TestCheckFailsAfterBackendTerminated(t *testing.T) {
	dsn := testDSN(t)

	p, err := NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	t.Cleanup(p.Close)
	// Disable pgxpool's transparent idle-connection healing. This test only
	// asserts that using a dead connection yields an explicit error; it does
	// not claim a dropped connection must fail under the default pool config,
	// where pgxpool would replace the dead connection with a fresh one (the
	// better behavior).
	p.config.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Read the pid of the pooled backend established by Connect, then kill that
	// backend from an independent connection.
	var pid int
	if err := p.pool.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatalf("read backend pid: %v", err)
	}

	terminator, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect terminator: %v", err)
	}
	if _, err := terminator.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
		_ = terminator.Close(context.Background())
		t.Fatalf("terminate backend: %v", err)
	}
	for {
		var alive bool
		if err := terminator.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)", pid).Scan(&alive); err != nil {
			_ = terminator.Close(context.Background())
			t.Fatalf("check backend liveness: %v", err)
		}
		if !alive {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := terminator.Close(context.Background()); err != nil {
		t.Fatalf("close terminator: %v", err)
	}

	// Check must fail with an explicit connect error: no panic, no retry, no
	// fallback to an in-memory store.
	start := time.Now()
	err = p.Check(ctx)
	if err == nil {
		t.Fatal("Check succeeded after the backend was terminated; want an explicit failure")
	}
	t.Logf("Check after backend termination returned: %v", err)
	if !errors.Is(err, ErrConnect) {
		t.Fatalf("Check after backend termination = %v; want ErrConnect", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Check took %v; want a prompt failure with no retry", elapsed)
	}

	// Closing the pool must not hang: no goroutine may remain stuck holding the
	// dead connection.
	closed := make(chan struct{})
	go func() {
		p.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Pool.Close blocked after backend termination")
	}
}

// createRestrictedRole creates a login-only role and returns its generated
// password. The password is required because the test PostgreSQL surface uses
// password authentication (scram-sha-256), not trust.
//
// CREATE ROLE is a utility statement and does not accept bind parameters in the
// statement text, so the role and password are passed as bind parameters to
// PostgreSQL's format() with %I/%L quoting, then the generated statement is
// executed. No Go-side string interpolation of either value is used.
func createRestrictedRole(t *testing.T, admin *Pool, ctx context.Context, dsn string) string {
	t.Helper()
	role := pgx.Identifier{restrictedRole}
	db := pgx.Identifier{databaseName(t, dsn)}
	password := randomPassword(t)

	var createRoleSQL string
	if err := admin.pool.QueryRow(ctx,
		`SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', $1::text, $2::text)`,
		restrictedRole, password,
	).Scan(&createRoleSQL); err != nil {
		t.Fatalf("build restricted role statement: %v", err)
	}
	if _, err := admin.pool.Exec(ctx, createRoleSQL); err != nil {
		t.Fatalf("create restricted role: %v", err)
	}
	if _, err := admin.pool.Exec(ctx, "GRANT CONNECT ON DATABASE "+db.Sanitize()+" TO "+role.Sanitize()); err != nil {
		t.Fatalf("grant connect: %v", err)
	}
	return password
}

func randomPassword(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("generate restricted role password: %v", err)
	}
	return hex.EncodeToString(b[:])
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

func restrictedDSN(t *testing.T, dsn, role, password string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	u.User = url.UserPassword(role, password)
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
