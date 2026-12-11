// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

// TestSelectBootstrapTimeoutDefault pins that an unset variable keeps the
// library's load-tolerant default instead of inventing a host-local value.
func TestSelectBootstrapTimeoutDefault(t *testing.T) {
	timeout, err := selectBootstrapTimeout(func(string) string { return "" })
	if err != nil {
		t.Fatalf("selectBootstrapTimeout(empty): %v", err)
	}
	if want := sqlitestore.DefaultBootstrapTimeout; timeout != want {
		t.Fatalf("timeout = %s; want the library default %s", timeout, want)
	}
}

// TestSelectBootstrapTimeoutOverride pins that the environment selects a
// bounded window in both directions around the default and that surrounding
// whitespace is not a configuration value.
func TestSelectBootstrapTimeoutOverride(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{name: "shorter than the default", raw: "15s", want: 15 * time.Second},
		{name: "longer than the default", raw: "2m", want: 2 * time.Minute},
		{name: "whitespace is trimmed", raw: " 45s ", want: 45 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			timeout, err := selectBootstrapTimeout(func(key string) string {
				if key != sqliteBootstrapTimeoutEnv {
					t.Fatalf("read environment variable %q; want only %q", key, sqliteBootstrapTimeoutEnv)
				}
				return tc.raw
			})
			if err != nil {
				t.Fatalf("selectBootstrapTimeout(%q): %v", tc.raw, err)
			}
			if timeout != tc.want {
				t.Fatalf("timeout = %s; want %s", timeout, tc.want)
			}
		})
	}
}

// TestSelectBootstrapTimeoutRejectsUnusableValues pins that a typo or an
// effectively unbounded value is an explicit startup error naming the variable
// and echoing the rejected value, with the failure class distinguishable
// (unparsable vs out of range) and the time.ParseDuration cause preserved, never
// a silent clamp and never an infinite wait (review std-1).
func TestSelectBootstrapTimeoutRejectsUnusableValues(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		wants []string
	}{
		{name: "not a duration", raw: "banana", wants: []string{
			"not a Go duration", `"banana"`, "invalid duration",
		}},
		{name: "zero", raw: "0s", wants: []string{"outside the allowed window", `"0s"`}},
		{name: "negative", raw: "-5s", wants: []string{"outside the allowed window", `"-5s"`}},
		{name: "above maximum", raw: "11m", wants: []string{"outside the allowed window", `"11m"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			timeout, err := selectBootstrapTimeout(func(string) string { return tc.raw })
			if err == nil {
				t.Fatalf("selectBootstrapTimeout(%q) = %s, nil; want a configuration error", tc.raw, timeout)
			}
			if !strings.Contains(err.Error(), sqliteBootstrapTimeoutEnv) {
				t.Fatalf("error = %q; want it to name %s", err, sqliteBootstrapTimeoutEnv)
			}
			for _, want := range tc.wants {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error = %q; want it to contain %q", err, want)
				}
			}
		})
	}
}

// TestOpenBackendHonorsBootstrapTimeoutEnvironment proves the environment
// reaches the store: a window too short for the bootstrap fails with the
// classified timeout, where the unset default succeeds (#423).
func TestOpenBackendHonorsBootstrapTimeoutEnvironment(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	t.Setenv(sqliteBootstrapTimeoutEnv, "1ns")

	backend, _, _, _, err := openBackend(context.Background())
	if err == nil {
		_ = backend.Close()
		t.Fatal("openBackend with a 1ns bootstrap window = nil error; want the classified timeout (the environment was ignored)")
	}
	if !errors.Is(err, sqlitestore.ErrBootstrapTimeout) {
		t.Fatalf("error = %v; want it to wrap ErrBootstrapTimeout", err)
	}
}

// TestOpenBackendAcceptsUsableBootstrapTimeoutOverride proves a usable override
// really widens the window instead of only failing closed: the host opens the
// bootstrap store with it.
func TestOpenBackendAcceptsUsableBootstrapTimeoutOverride(t *testing.T) {
	t.Setenv(dsnEnv, "")
	path := filepath.Join(t.TempDir(), "agent.db")
	t.Setenv(sqlitePathEnv, path)
	t.Setenv(sqliteBootstrapTimeoutEnv, "45s")

	backend, _, _, _, err := openBackend(context.Background())
	if err != nil {
		t.Fatalf("openBackend with a 45s bootstrap window: %v", err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if err := backend.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

// TestOpenBackendRejectsUnusableBootstrapTimeoutOverride proves an unusable
// value fails startup with a message naming the variable, echoing the rejected
// value and keeping the parse cause; it is not ignored in favour of the default.
func TestOpenBackendRejectsUnusableBootstrapTimeoutOverride(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	t.Setenv(sqliteBootstrapTimeoutEnv, "banana")

	backend, _, _, _, err := openBackend(context.Background())
	if err == nil {
		_ = backend.Close()
		t.Fatal("openBackend with an unparsable bootstrap window = nil error; want a configuration error")
	}
	for _, want := range []string{sqliteBootstrapTimeoutEnv, `"banana"`, "invalid duration"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q; want it to contain %q", err, want)
		}
	}
}

// TestOpenBackendHonorsCancelledParentContext proves openBackend passes its
// context through to the SQLite bootstrap: a cancelled parent fails the open
// promptly as a cancellation, not as a bootstrap timeout, so SIGINT does not
// have to wait out the deadline (review std-2).
func TestOpenBackendHonorsCancelledParentContext(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	backend, _, _, _, err := openBackend(ctx)
	if err == nil {
		_ = backend.Close()
		t.Fatal("openBackend with a cancelled parent = nil error; want the cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v; want it to keep context.Canceled", err)
	}
	if errors.Is(err, sqlitestore.ErrBootstrapTimeout) {
		t.Fatal("a parent cancellation was classified as a bootstrap timeout")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("cancelled open took %s; the bootstrap did not react to the host context", elapsed)
	}
}
