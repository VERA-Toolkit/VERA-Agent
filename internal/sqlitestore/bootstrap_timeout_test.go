// SPDX-License-Identifier: Apache-2.0

package sqlitestore_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

// TestDefaultBootstrapTimeoutIsBounded pins the load-tolerance default and the
// upper bound around it: the bootstrap deadline stays finite (a stuck open must
// fail explicitly instead of hanging startup) and the default is the acceptance
// harness's own 30s startup discovery window, not the old tight 10s that expired
// under parallel load (#417/#423).
func TestDefaultBootstrapTimeoutIsBounded(t *testing.T) {
	if got, want := sqlitestore.DefaultBootstrapTimeout, 30*time.Second; got != want {
		t.Fatalf("DefaultBootstrapTimeout = %s; want %s (the acceptance harness startup window)", got, want)
	}
	if sqlitestore.MaxBootstrapTimeout <= sqlitestore.DefaultBootstrapTimeout {
		t.Fatalf("MaxBootstrapTimeout = %s; must exceed the default %s",
			sqlitestore.MaxBootstrapTimeout, sqlitestore.DefaultBootstrapTimeout)
	}
}

// TestOpenWithoutExplicitTimeoutStillBootstraps proves the default path opens a
// fresh store: the widened default is not a default that fails.
func TestOpenWithoutExplicitTimeoutStillBootstraps(t *testing.T) {
	store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.Check(context.Background()); err != nil {
		t.Fatalf("Check on the freshly bootstrapped store: %v", err)
	}
}

// TestOpenWithBootstrapTimeoutRejectsUnboundedDeadlines pins that the deadline
// can never become infinite: zero, negative and over-the-maximum windows are
// configuration errors that name the bootstrap timeout.
func TestOpenWithBootstrapTimeoutRejectsUnboundedDeadlines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	cases := []struct {
		name    string
		timeout time.Duration
	}{
		{name: "zero", timeout: 0},
		{name: "negative", timeout: -time.Second},
		{name: "above maximum", timeout: sqlitestore.MaxBootstrapTimeout + time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, err := sqlitestore.OpenWithBootstrapTimeout(path, tc.timeout)
			if err == nil {
				_ = store.Close()
				t.Fatalf("OpenWithBootstrapTimeout(%s) = nil error; want a configuration error", tc.timeout)
			}
			if !strings.Contains(err.Error(), "bootstrap timeout") {
				t.Fatalf("error = %q; want it to name the bootstrap timeout", err)
			}
		})
	}
}

// TestOpenWithBootstrapTimeoutClassification pins the failure class of an
// expired bootstrap deadline: it wraps ErrBootstrapTimeout AND keeps
// context.DeadlineExceeded, so a slow/hung bootstrap stays distinguishable from
// an unusable path or a real SQL error and is never swallowed. The expired
// window is injected through a deliberately tiny deadline; the successful case
// below proves the timer does not fire on a normal bootstrap.
func TestOpenWithBootstrapTimeoutClassification(t *testing.T) {
	store, err := sqlitestore.OpenWithBootstrapTimeout(filepath.Join(t.TempDir(), "agent.db"), time.Nanosecond)
	if err == nil {
		_ = store.Close()
		t.Fatal("OpenWithBootstrapTimeout(1ns) = nil error; want the classified timeout")
	}
	if !errors.Is(err, sqlitestore.ErrBootstrapTimeout) {
		t.Fatalf("error = %v; want it to wrap ErrBootstrapTimeout", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v; want it to keep context.DeadlineExceeded in the chain", err)
	}
	if !strings.Contains(err.Error(), "bootstrap schema") {
		t.Fatalf("error = %q; want it to name the bootstrap schema stage", err)
	}
}

// TestOpenWithBootstrapTimeoutCompletesWithBoundedWindow proves a bounded window
// that any normal bootstrap fits still opens the store, so widening and
// parameterizing the deadline did not change the successful path.
func TestOpenWithBootstrapTimeoutCompletesWithBoundedWindow(t *testing.T) {
	store, err := sqlitestore.OpenWithBootstrapTimeout(filepath.Join(t.TempDir(), "agent.db"), 20*time.Second)
	if err != nil {
		t.Fatalf("OpenWithBootstrapTimeout(20s): %v", err)
	}
	defer func() { _ = store.Close() }()
	if err := store.Check(context.Background()); err != nil {
		t.Fatalf("Check on the freshly bootstrapped store: %v", err)
	}
}

// lockedBootstrapTarget creates a SQLite file whose write lock is held by a
// second connection until release is called. The bootstrap DDL then has to wait
// for the lock, which is the controlled slow start these tests use: a real
// I/O/contention pause, no delay seam in production code.
func lockedBootstrapTarget(t *testing.T) (path string, release func()) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "agent.db")
	holder, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("lock holder: open: %v", err)
	}
	holder.SetMaxOpenConns(1)
	if _, err := holder.Exec(`CREATE TABLE lock_holder (id INTEGER PRIMARY KEY)`); err != nil {
		_ = holder.Close()
		t.Fatalf("lock holder: create table: %v", err)
	}
	tx, err := holder.Begin()
	if err != nil {
		_ = holder.Close()
		t.Fatalf("lock holder: begin: %v", err)
	}
	if _, err := tx.Exec(`INSERT INTO lock_holder (id) VALUES (1)`); err != nil {
		_ = holder.Close()
		t.Fatalf("lock holder: take the write lock: %v", err)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			_ = tx.Rollback()
			_ = holder.Close()
		})
	}
	t.Cleanup(release)
	return path, release
}

// TestOpenWithBootstrapTimeoutToleratesASlowBootstrap is the "slow disk / high
// load" start-success case the ticket asks for: the bootstrap waits 250ms on
// another writer's lock and the open still succeeds because the pause stays
// inside the bounded window. The lock is released well inside the 5s window, so
// the test costs under a second; the timeout is a short scale model of the 30s
// production budget, whose expired side is covered above (an overrun still
// fails with the classified timeout, so the slow start can never make a real
// failure look like success).
func TestOpenWithBootstrapTimeoutToleratesASlowBootstrap(t *testing.T) {
	path, release := lockedBootstrapTarget(t)
	const hold = 250 * time.Millisecond
	timer := time.AfterFunc(hold, release)
	defer timer.Stop()

	start := time.Now()
	store, err := sqlitestore.OpenWithBootstrapTimeout(path, 5*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("OpenWithBootstrapTimeout(5s) with a bootstrap that waited %s for a writer lock: %v", hold, err)
	}
	defer func() { _ = store.Close() }()
	if elapsed < hold/2 {
		t.Fatalf("open returned in %s; the contended lock wait was not exercised, so this is not a slow-start case", elapsed)
	}
	if err := store.Check(context.Background()); err != nil {
		t.Fatalf("Check after the slow bootstrap: %v", err)
	}
}

// TestOpenWithBootstrapTimeoutClassifiesASlowBootstrapBeyondTheWindow proves the
// same contended slow start still fails explicitly when it overruns the window,
// so tolerating slow starts did not turn a real failure into a silent success.
func TestOpenWithBootstrapTimeoutClassifiesASlowBootstrapBeyondTheWindow(t *testing.T) {
	path, release := lockedBootstrapTarget(t)
	defer release()

	store, err := sqlitestore.OpenWithBootstrapTimeout(path, 100*time.Millisecond)
	if err == nil {
		_ = store.Close()
		t.Fatal("OpenWithBootstrapTimeout(100ms) while the lock was held = nil error; want the classified timeout")
	}
	if !errors.Is(err, sqlitestore.ErrBootstrapTimeout) {
		t.Fatalf("error = %v; want it to wrap ErrBootstrapTimeout", err)
	}
}

// TestOpenContextParentCancellationIsNotABootstrapTimeout proves the dev host's
// SIGINT context can abort a slow bootstrap: a parent cancellation is reported
// as a cancellation (and promptly), never as a bootstrap timeout, so shutdown
// does not wait out the deadline (std-2).
func TestOpenContextParentCancellationIsNotABootstrapTimeout(t *testing.T) {
	path, release := lockedBootstrapTarget(t)
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(100*time.Millisecond, cancel)
	defer timer.Stop()

	start := time.Now()
	store, err := sqlitestore.OpenContext(ctx, path, 5*time.Second)
	elapsed := time.Since(start)
	if err == nil {
		_ = store.Close()
		t.Fatal("OpenContext with a cancelled parent = nil error; want the cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v; want it to keep context.Canceled", err)
	}
	if errors.Is(err, sqlitestore.ErrBootstrapTimeout) {
		t.Fatal("a parent cancellation was classified as a bootstrap timeout")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("cancellation took %s; the bootstrap did not react to its parent context", elapsed)
	}
}
