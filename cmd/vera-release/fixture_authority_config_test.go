// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestFixtureAuthorityConfigFromEnvRequiresExplicitOptIn proves the local
// test-fixture authority is default-off: without the explicit opt-in the
// fixture source variables are ignored, and with the opt-in a complete
// configuration is required.
func TestFixtureAuthorityConfigFromEnvRequiresExplicitOptIn(t *testing.T) {
	sources := map[string]string{
		envTestFixtureScope:   "scope-a",
		envTestFixturePGDSN:   "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
		envTestFixtureRecords: strings.Join([]string{"/abs/record-a.json", "/abs/record-b-dir"}, string(os.PathListSeparator)),
	}
	complete := map[string]string{envTestFixtureAuthority: "1"}
	for key, value := range sources {
		complete[key] = value
	}
	cfg, ok, err := fixtureAuthorityConfigFromEnv(func(key string) string { return complete[key] })
	if err != nil || !ok || string(cfg.scope) != "scope-a" || len(cfg.buildRecords) != 2 {
		t.Fatalf("complete fixture env = (%+v, %v, %v); want parsed fixture config", cfg, ok, err)
	}
	if empty, ok, err := fixtureAuthorityConfigFromEnv(func(string) string { return "" }); err != nil || ok || empty.dsn != "" {
		t.Fatalf("empty env = (%+v, %v, %v); want default unconfigured", empty, ok, err)
	}
	// All three sources present without the explicit opt-in must stay
	// unconfigured, not silently authoritative.
	if off, ok, err := fixtureAuthorityConfigFromEnv(func(key string) string { return sources[key] }); err != nil || ok || off.dsn != "" {
		t.Fatalf("sources without opt-in = (%+v, %v, %v); want ignored and unconfigured", off, ok, err)
	}
	for _, gate := range []string{"0", "yes", "true"} {
		withoutOptIn := map[string]string{envTestFixtureAuthority: gate}
		for key, value := range sources {
			withoutOptIn[key] = value
		}
		if off, ok, err := fixtureAuthorityConfigFromEnv(func(key string) string { return withoutOptIn[key] }); err != nil || ok || off.dsn != "" {
			t.Fatalf("non-\"1\" opt-in %q = (%+v, %v, %v); want ignored and unconfigured", gate, off, ok, err)
		}
	}
	for _, missing := range []string{envTestFixtureScope, envTestFixturePGDSN, envTestFixtureRecords} {
		partial := map[string]string{envTestFixtureAuthority: "1"}
		for key, value := range sources {
			if key != missing {
				partial[key] = value
			}
		}
		if _, ok, err := fixtureAuthorityConfigFromEnv(func(key string) string { return partial[key] }); err == nil || ok {
			t.Fatalf("opt-in env missing %s = (ok=%v, err=%v); want incomplete error", missing, ok, err)
		}
	}
	separatorsOnly := map[string]string{
		envTestFixtureAuthority: "1",
		envTestFixtureScope:     "scope-a",
		envTestFixturePGDSN:     "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
		envTestFixtureRecords:   string(os.PathListSeparator),
	}
	if _, ok, err := fixtureAuthorityConfigFromEnv(func(key string) string { return separatorsOnly[key] }); err == nil || ok {
		t.Fatalf("separators-only records = (ok=%v, err=%v); want error", ok, err)
	}
}

func TestRunMainDefaultsToRefusalAndDoesNotLeakFixtureDSN(t *testing.T) {
	root := t.TempDir()
	stdout := captureReleaseStream(t, &os.Stdout)
	stderr := captureReleaseStream(t, &os.Stderr)
	code := runMain(context.Background(), []string{"rollback", "-root", root}, func(string) string { return "" })
	if code != 1 || strings.TrimSpace(stdout()) != "" || !strings.Contains(stderr(), "no trusted review authority configured") {
		t.Fatalf("default runMain = (%d, %q, %q); want original no-authority refusal", code, stdout(), stderr())
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("default refusal touched root: %v", entries)
	}

	// Fixture source variables alone must not enable the fixture surface.
	ignoredRoot := t.TempDir()
	ignored := map[string]string{
		envTestFixtureScope:   "scope-a",
		envTestFixturePGDSN:   "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
		envTestFixtureRecords: os.TempDir(),
	}
	stdout = captureReleaseStream(t, &os.Stdout)
	stderr = captureReleaseStream(t, &os.Stderr)
	code = runMain(context.Background(), []string{"rollback", "-root", ignoredRoot}, func(key string) string { return ignored[key] })
	if code != 1 || !strings.Contains(stderr(), "no trusted review authority configured") {
		t.Fatalf("fixture sources without opt-in = (%d, %q, %q); want default refusal", code, stdout(), stderr())
	}
	if entries, _ := os.ReadDir(ignoredRoot); len(entries) != 0 {
		t.Fatalf("ignored fixture sources touched root: %v", entries)
	}

	partialRoot := t.TempDir()
	stdout = captureReleaseStream(t, &os.Stdout)
	stderr = captureReleaseStream(t, &os.Stderr)
	code = runMain(context.Background(), []string{"rollback", "-root", partialRoot}, func(key string) string {
		if key == envTestFixtureAuthority {
			return "1"
		}
		if key == envTestFixtureScope {
			return "scope-only"
		}
		return ""
	})
	if code != 1 || !strings.Contains(stderr(), "incomplete test-fixture durable authority configuration") {
		t.Fatalf("partial fixture configuration = (%d, %q, %q); want fail-closed incomplete error", code, stdout(), stderr())
	}
	if entries, _ := os.ReadDir(partialRoot); len(entries) != 0 {
		t.Fatalf("partial configuration touched root: %v", entries)
	}

	const marker = "fixture_synthetic_secret_marker_do_not_print"
	unreachableRoot := t.TempDir()
	env := map[string]string{
		envTestFixtureAuthority: "1",
		envTestFixtureScope:     "scope-a",
		envTestFixturePGDSN:     "postgres://u:" + marker + "@127.0.0.1:1/db?sslmode=disable&connect_timeout=1",
		envTestFixtureRecords:   os.TempDir(),
	}
	stdout = captureReleaseStream(t, &os.Stdout)
	stderr = captureReleaseStream(t, &os.Stderr)
	code = runMain(context.Background(), []string{"rollback", "-root", unreachableRoot}, func(key string) string { return env[key] })
	if code != 1 || !strings.Contains(stderr(), "test-fixture durable authority store unavailable") {
		t.Fatalf("unreachable fixture store = (%d, %q, %q); want bounded unavailable refusal", code, stdout(), stderr())
	}
	if strings.Contains(stdout(), marker) || strings.Contains(stderr(), marker) {
		t.Fatalf("fixture store failure leaked the configured DSN password marker: stdout=%q stderr=%q", stdout(), stderr())
	}
	if entries, _ := os.ReadDir(unreachableRoot); len(entries) != 0 {
		t.Fatalf("unreachable fixture store touched root: %v", entries)
	}
}
