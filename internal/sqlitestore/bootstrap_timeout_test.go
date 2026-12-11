// SPDX-License-Identifier: Apache-2.0

package sqlitestore_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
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
