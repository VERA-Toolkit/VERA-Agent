// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestRunRequiresSubcommand(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d; want 2", code)
	}
}

func TestExpireRequiresOlderThan(t *testing.T) {
	t.Setenv(dsnEnv, "")
	if code := run([]string{"expire"}); code != 2 {
		t.Fatalf("run(expire without --older-than) = %d; want 2", code)
	}
}

func TestExpireRejectsNegativeDuration(t *testing.T) {
	t.Setenv(dsnEnv, "")
	if code := run([]string{"expire", "--older-than", "-1s"}); code != 2 {
		t.Fatalf("run(expire negative) = %d; want 2", code)
	}
}

func TestExpireRequiresDSN(t *testing.T) {
	t.Setenv(dsnEnv, "")
	if code := run([]string{"expire", "--older-than", "3s"}); code != 2 {
		t.Fatalf("run(expire without DSN) = %d; want 2", code)
	}
}

func TestMigrateRequiresDSN(t *testing.T) {
	t.Setenv(dsnEnv, "")
	if code := run([]string{"-migrate"}); code != 2 {
		t.Fatalf("run(-migrate without DSN) = %d; want 2", code)
	}
}
