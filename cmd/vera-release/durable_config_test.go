// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestDurableConfigFromEnvCompleteAndPartial(t *testing.T) {
	complete := map[string]string{
		envTrustedScope: "scope-a",
		envPGDSN:        "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
		envBuildRecords: strings.Join([]string{"/abs/record-a.json", "/abs/record-b-dir"}, string(os.PathListSeparator)),
	}
	cfg, ok, err := durableConfigFromEnv(func(key string) string { return complete[key] })
	if err != nil || !ok || string(cfg.scope) != "scope-a" || len(cfg.buildRecords) != 2 {
		t.Fatalf("complete env = (%+v, %v, %v); want parsed durable config", cfg, ok, err)
	}
	if empty, ok, err := durableConfigFromEnv(func(string) string { return "" }); err != nil || ok || empty.dsn != "" {
		t.Fatalf("empty env = (%+v, %v, %v); want default unconfigured", empty, ok, err)
	}
	for _, missing := range []string{envTrustedScope, envPGDSN, envBuildRecords} {
		partial := map[string]string{}
		for key, value := range complete {
			if key != missing {
				partial[key] = value
			}
		}
		if _, ok, err := durableConfigFromEnv(func(key string) string { return partial[key] }); err == nil || ok {
			t.Fatalf("env missing %s = (ok=%v, err=%v); want incomplete error", missing, ok, err)
		}
	}
}

func TestRunMainDefaultsToRefusalAndDoesNotLeakDurableDSN(t *testing.T) {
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

	partialRoot := t.TempDir()
	stdout = captureReleaseStream(t, &os.Stdout)
	stderr = captureReleaseStream(t, &os.Stderr)
	code = runMain(context.Background(), []string{"rollback", "-root", partialRoot}, func(key string) string {
		if key == envTrustedScope {
			return "scope-only"
		}
		return ""
	})
	if code != 1 || !strings.Contains(stderr(), "incomplete durable authority configuration") {
		t.Fatalf("partial durable configuration = (%d, %q, %q); want fail-closed incomplete error", code, stdout(), stderr())
	}
	if entries, _ := os.ReadDir(partialRoot); len(entries) != 0 {
		t.Fatalf("partial configuration touched root: %v", entries)
	}

	const marker = "durable_synthetic_secret_marker_do_not_print"
	unreachableRoot := t.TempDir()
	env := map[string]string{
		envTrustedScope: "scope-a",
		envPGDSN:        "postgres://u:" + marker + "@127.0.0.1:1/db?sslmode=disable&connect_timeout=1",
		envBuildRecords: os.TempDir(),
	}
	stdout = captureReleaseStream(t, &os.Stdout)
	stderr = captureReleaseStream(t, &os.Stderr)
	code = runMain(context.Background(), []string{"rollback", "-root", unreachableRoot}, func(key string) string { return env[key] })
	if code != 1 || !strings.Contains(stderr(), "durable authority store unavailable") {
		t.Fatalf("unreachable durable store = (%d, %q, %q); want bounded unavailable refusal", code, stdout(), stderr())
	}
	if strings.Contains(stdout(), marker) || strings.Contains(stderr(), marker) {
		t.Fatalf("durable store failure leaked the configured DSN password marker: stdout=%q stderr=%q", stdout(), stderr())
	}
	if entries, _ := os.ReadDir(unreachableRoot); len(entries) != 0 {
		t.Fatalf("unreachable durable store touched root: %v", entries)
	}
}
