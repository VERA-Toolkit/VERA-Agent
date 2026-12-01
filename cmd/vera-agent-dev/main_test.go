// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestRunRefusesWithoutExplicitDevMode(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d; want 2", code)
	}
}

func TestRunRefusesNonLoopback(t *testing.T) {
	if code := run([]string{"--dev-unauthenticated", "--addr", "0.0.0.0:8080"}); code != 2 {
		t.Fatalf("run(non-loopback) = %d; want 2", code)
	}
}

func TestRunRequiresDSN(t *testing.T) {
	t.Setenv(dsnEnv, "")
	if code := run([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0"}); code != 2 {
		t.Fatalf("run(no DSN) = %d; want 2", code)
	}
}
