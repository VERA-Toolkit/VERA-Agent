// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// withSelfE2EGoEnvRunner replaces the Go env runner for one test.
func withSelfE2EGoEnvRunner(t *testing.T, run selfE2EGoEnvRun) {
	t.Helper()
	original := selfE2EGoEnvRunner
	selfE2EGoEnvRunner = run
	t.Cleanup(func() { selfE2EGoEnvRunner = original })
}

// errFakeGoEnvExit is the runner error identity injected by the command-failure
// negative test below.
var errFakeGoEnvExit = errors.New("fake go env failure: exit status 2")

func TestResolveSelfE2EDefaultGoEnvRejectsCommandFailure(t *testing.T) {
	// The failing runner returns non-empty stdout on purpose: if the resolver's
	// error branch were dropped, that stdout would be trimmed into a successful
	// resolved value and this test would fail. The error-identity assertion
	// catches a resolver that loses the runner error while still failing.
	const partialStdout = "C:/from-failing-go-env/pkg/mod"
	withSelfE2EGoEnvRunner(t, func(goExe, name string) ([]byte, selfE2EGoEnvEvidence, error) {
		return []byte(partialStdout + "\n"), selfE2EGoEnvEvidence{
			Name: name, Argv: []string{goExe, "env", name}, ExitCode: 2,
			Stdout: partialStdout + "\n", Stderr: "boom", Error: "exit status 2",
		}, errFakeGoEnvExit
	})
	value, evidence, err := resolveSelfE2EDefaultGoEnv("go-fake", "GOMODCACHE")
	if err == nil {
		t.Fatalf("resolve with failing toolchain = %q, nil; want error", value)
	}
	if !errors.Is(err, errFakeGoEnvExit) {
		t.Fatalf("resolve error = %v; want wrapped runner error identity %v", err, errFakeGoEnvExit)
	}
	if value != "" || evidence.Resolved != "" {
		t.Fatalf("resolve with failing toolchain value = %q, evidence.Resolved = %q; want both empty", value, evidence.Resolved)
	}
	if evidence.ExitCode != 2 || evidence.Error != "exit status 2" {
		t.Fatalf("failure evidence = %+v; want exit 2 and the runner's recorded error text", evidence)
	}
}

func TestResolveSelfE2EDefaultGoEnvRejectsEmptyOutput(t *testing.T) {
	for _, out := range []string{"", "  \n", "\r\n\t "} {
		withSelfE2EGoEnvRunner(t, func(goExe, name string) ([]byte, selfE2EGoEnvEvidence, error) {
			return []byte(out), selfE2EGoEnvEvidence{Name: name, Argv: []string{goExe, "env", name}, ExitCode: 0, Stdout: out}, nil
		})
		value, evidence, err := resolveSelfE2EDefaultGoEnv("go-fake", "GOMODCACHE")
		if err == nil || value != "" {
			t.Fatalf("resolve with output %q = %q, %v; want empty-output error", out, value, err)
		}
		if evidence.Resolved != "" || evidence.Error == "" {
			t.Fatalf("empty-output evidence = %+v; want unresolved value and error", evidence)
		}
	}
}

func TestSelfE2EGoEnvWhitelistDropsUnlistedVariables(t *testing.T) {
	t.Setenv("VERA_SELF_E2E_TEST_SECRET_CANARY", "do-not-pass")
	t.Setenv("GOMODCACHE", filepath.Join(t.TempDir(), "outer-must-not-pass"))
	t.Setenv("GOPATH", filepath.Join(t.TempDir(), "gopath-pass"))
	env := selfE2EGoEnvWhitelist()
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "VERA_SELF_E2E_TEST_SECRET_CANARY") {
		t.Fatalf("whitelist leaked an unlisted variable: %q", joined)
	}
	if strings.Contains(joined, "GOMODCACHE=") {
		t.Fatalf("default resolver environment must not carry an outer GOMODCACHE: %q", joined)
	}
	if !strings.Contains(joined, "GOPATH=") {
		t.Fatalf("whitelist dropped GOPATH needed to resolve the default cache: %q", joined)
	}
}

func TestSelfE2ERunGoEnvResolvesDefaultWithWhitelist(t *testing.T) {
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goBin += ".exe"
	}
	if _, err := os.Stat(goBin); err != nil {
		t.Fatalf("go binary %s: %v", goBin, err)
	}
	gopath := t.TempDir()
	t.Setenv("GOPATH", gopath)
	t.Setenv("GOMODCACHE", filepath.Join(t.TempDir(), "outer-must-not-pass"))
	out, evidence, err := selfE2ERunGoEnv(goBin, "GOMODCACHE")
	if err != nil {
		t.Fatalf("go env GOMODCACHE: %v (stderr=%s)", err, evidence.Stderr)
	}
	want := filepath.Join(gopath, "pkg", "mod")
	if got := strings.TrimSpace(string(out)); !strings.EqualFold(got, want) {
		t.Fatalf("go env GOMODCACHE = %q; want default derived from whitelisted GOPATH %q", got, want)
	}
	if evidence.ExitCode != 0 || len(evidence.Argv) != 3 || evidence.Resolved != "" {
		t.Fatalf("raw invocation evidence = %+v; want exit 0, argv [go env GOMODCACHE], resolved unset", evidence)
	}
	if strings.Contains(strings.Join(evidence.EnvWhitelist, "\n"), "GOMODCACHE=") {
		t.Fatalf("raw invocation env unexpectedly carried GOMODCACHE: %q", evidence.EnvWhitelist)
	}
}
