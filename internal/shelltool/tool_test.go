// SPDX-License-Identifier: Apache-2.0

package shelltool

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
)

// fakeBackend is the injected sandbox seam of the shell tool unit tests: it
// records every RunSpec and returns a scripted outcome, so the decision face is
// exercised without podman and a refused call can be proven to have reached no
// backend work. It also counts probes and sweeps: NewTool must probe but must
// never sweep (a per-task sweep would kill another task's live container).
type fakeBackend struct {
	mu         sync.Mutex
	probeErr   error
	probeCalls int
	sweepCalls int
	specs      []sandbox.RunSpec
	runFn      func(ctx context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error)
}

func (f *fakeBackend) Probe(context.Context) (sandbox.BackendInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probeCalls++
	if f.probeErr != nil {
		return sandbox.BackendInfo{}, f.probeErr
	}
	return sandbox.BackendInfo{Version: "fake"}, nil
}

func (f *fakeBackend) Run(ctx context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error) {
	f.mu.Lock()
	f.specs = append(f.specs, spec)
	runFn := f.runFn
	f.mu.Unlock()
	if runFn != nil {
		return runFn(ctx, spec)
	}
	return okOutcome(), nil
}

func (f *fakeBackend) Sweep(context.Context) (sandbox.SweepReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweepCalls++
	return sandbox.SweepReport{}, nil
}

func (f *fakeBackend) runs() []sandbox.RunSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sandbox.RunSpec(nil), f.specs...)
}

func (f *fakeBackend) setProbeErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probeErr = err
}

func (f *fakeBackend) setRunFn(fn func(ctx context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runFn = fn
}

func (f *fakeBackend) counts() (probes, sweeps int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.probeCalls, f.sweepCalls
}

func okOutcome() sandbox.RunResult {
	return sandbox.RunResult{
		ExitCode:       0,
		KillReason:     sandbox.KillNormal,
		Classification: sandbox.CodeOK,
		Enforcement: sandbox.EnforcementFacts{
			File: sandbox.LevelFull, Network: sandbox.LevelFull,
			Process: sandbox.LevelPartial, Cleanup: sandbox.LevelFull,
		},
		Cleanup: sandbox.CleanupReport{ContainerRemoved: true},
	}
}

// testWorkspace creates a workspace with one write domain directory and one file
// outside it, and returns the absolute root.
func testWorkspace(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src", "sub"), 0o755); err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("create workspace file: %v", err)
	}
	return root
}

func testGrant(backend sandbox.Backend) Grant {
	return Grant{WriteDomain: "src", Backend: backend}
}

func newTestTool(t *testing.T, grant Grant) (*Tool, *fakeBackend, string) {
	t.Helper()
	backend, ok := grant.Backend.(*fakeBackend)
	if !ok {
		t.Fatal("test grant needs a fake backend")
	}
	root := testWorkspace(t)
	tool, err := NewTool(context.Background(), root, grant)
	if err != nil {
		t.Fatalf("NewTool: %v", err)
	}
	return tool, backend, root
}

func shellArgs(t *testing.T, argv []string, cwd string) json.RawMessage {
	t.Helper()
	object := map[string]any{"argv": argv}
	if cwd != "" {
		object["cwd"] = cwd
	}
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatalf("marshal shell arguments: %v", err)
	}
	return raw
}

func TestToolDeclaration(t *testing.T) {
	tool, _, _ := newTestTool(t, testGrant(&fakeBackend{}))
	if tool.Name() != ToolName || tool.Version() != ToolVersion {
		t.Fatalf("tool = %s/%d", tool.Name(), tool.Version())
	}
	if !strings.Contains(tool.Description(), "argv") {
		t.Fatal("description does not state the argv contract")
	}
	var schema struct {
		Type       string                     `json:"type"`
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(tool.Parameters(), &schema); err != nil {
		t.Fatalf("decode parameters schema: %v", err)
	}
	if schema.Type != "object" || len(schema.Properties) != 2 || schema.Required[0] != "argv" {
		t.Fatalf("parameters schema = %+v", schema)
	}
	if tool.Valid(shellArgs(t, []string{"ls"}, "")) != true {
		t.Fatal("a plain argv command was not shape-valid")
	}
	if tool.Valid([]byte(`{"command":"ls"}`)) {
		t.Fatal("an unknown parameter was accepted")
	}
	if tool.Valid([]byte(`{"argv":[]}`)) {
		t.Fatal("an empty argv was accepted")
	}
}

func TestDangerousCommandNodesAreStructurallyRefused(t *testing.T) {
	cases := []struct {
		name string
		argv []string
	}{
		{"redirection out", []string{"echo", "hi>out.txt"}},
		{"redirection in", []string{"cat", "<in.txt"}},
		{"pipe", []string{"echo", "a|b"}},
		{"control flow semicolon", []string{"echo", "a;b"}},
		{"control flow and", []string{"echo", "a&&b"}},
		{"command substitution dollar", []string{"echo", "$(id)"}},
		{"command substitution backtick", []string{"echo", "`id`"}},
		{"heredoc", []string{"cat", "<<EOF"}},
		{"newline", []string{"echo", "a\nb"}},
		{"process substitution", []string{"cat", "<(id)"}},
		{"variable expansion", []string{"echo", "${HOME}"}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			tool, backend, _ := newTestTool(t, testGrant(&fakeBackend{}))
			result := tool.Run(context.Background(), shellArgs(t, testCase.argv, ""))
			if result.OK || result.Output != nil {
				t.Fatalf("result = %+v; want a refusal with no output", result)
			}
			if result.Error == nil || result.Error.Code != CodeInvalidCommand || result.Error.Hint != HintShellSyntax {
				t.Fatalf("error = %+v; want invalid_command/hint", result.Error)
			}
			if !strings.Contains(result.Error.Message, "shell syntax node") {
				t.Fatalf("message %q does not name the structural cause", result.Error.Message)
			}
			if len(backend.runs()) != 0 {
				t.Fatalf("a structurally refused command reached the sandbox: %d runs", len(backend.runs()))
			}
		})
	}
}

func TestForbiddenAndPathCommandsAreRefused(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		code string
		hint string
	}{
		{"shell", []string{"bash"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"shell interpreter dash c", []string{"sh", "-c", "id"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"launcher env", []string{"env", "ls"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"launcher nice", []string{"nice", "sh", "-c", "id"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"launcher timeout", []string{"timeout", "5", "sh", "-c", "id"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"sandbox control", []string{"podman", "run"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"host control", []string{"kill", "1"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"network fetcher", []string{"curl", "http://example.com"}, CodeForbiddenCommand, HintForbiddenCommand},
		{"path command", []string{"/bin/ls"}, CodeInvalidCommand, HintBareCommand},
		{"relative path command", []string{"./run.sh"}, CodeInvalidCommand, HintBareCommand},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			tool, backend, _ := newTestTool(t, testGrant(&fakeBackend{}))
			result := tool.Run(context.Background(), shellArgs(t, testCase.argv, ""))
			if result.Error == nil || result.Error.Code != testCase.code || result.Error.Hint != testCase.hint {
				t.Fatalf("error = %+v; want %s/%s", result.Error, testCase.code, testCase.hint)
			}
			if len(backend.runs()) != 0 {
				t.Fatalf("a refused command reached the sandbox: %d runs", len(backend.runs()))
			}
		})
	}
}

func TestSandboxUnavailableFailsClosed(t *testing.T) {
	tool, backend, _ := newTestTool(t, testGrant(&fakeBackend{probeErr: errors.New("podman is not running")}))
	result := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, ""))
	if result.OK || result.Output != nil {
		t.Fatalf("result = %+v; want no output", result)
	}
	if result.Error == nil || result.Error.Code != CodeSandboxUnavailable || result.Error.Hint != HintSandbox {
		t.Fatalf("error = %+v; want sandbox_unavailable", result.Error)
	}
	if len(backend.runs()) != 0 {
		t.Fatalf("an unavailable sandbox still ran the command: %d runs", len(backend.runs()))
	}
	if probes, _ := backend.counts(); probes < 2 {
		t.Fatalf("probe calls = %d; a refused call must re-probe instead of using a sticky fact", probes)
	}
}

// TestUnavailableProbeIsNotSticky proves a failed probe does not permanently
// disable the tool: the next call re-probes and executes once the backend is
// back.
func TestUnavailableProbeIsNotSticky(t *testing.T) {
	backend := &fakeBackend{probeErr: errors.New("podman is not running")}
	tool, _, _ := newTestTool(t, testGrant(backend))
	if first := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, "")); first.Error == nil || first.Error.Code != CodeSandboxUnavailable {
		t.Fatalf("first error = %+v; want sandbox_unavailable", first.Error)
	}
	backend.setProbeErr(nil)
	second := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, ""))
	if !second.OK || second.Error != nil {
		t.Fatalf("second result = %+v; a recovered backend must execute", second)
	}
	if len(backend.runs()) != 1 {
		t.Fatalf("backend runs = %d; want 1 after recovery", len(backend.runs()))
	}
}

// TestRuntimeBackendFailureIsNotSticky proves a runtime sandbox_unavailable does
// not brick the task: the next call re-probes and executes if the backend works
// (a podman usage error / transient failure is not a permanent fact).
func TestRuntimeBackendFailureIsNotSticky(t *testing.T) {
	backend := &fakeBackend{runFn: func(context.Context, sandbox.RunSpec) (sandbox.RunResult, error) {
		return sandbox.RunResult{KillReason: sandbox.KillBackendError, Classification: sandbox.CodeSandboxUnavailable}, nil
	}}
	tool, _, _ := newTestTool(t, testGrant(backend))
	first := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, ""))
	if first.Error == nil || first.Error.Code != CodeSandboxUnavailable {
		t.Fatalf("first error = %+v; want sandbox_unavailable", first.Error)
	}
	backend.setRunFn(nil) // the backend works again
	second := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, ""))
	if !second.OK || second.Error != nil {
		t.Fatalf("second result = %+v; a runtime failure must not be permanent", second)
	}
	if len(backend.runs()) != 2 {
		t.Fatalf("backend runs = %d; want 2 (one failed, one retried)", len(backend.runs()))
	}
}

// TestNewToolDoesNotSweepAndKeepsAnotherTaskRunAlive proves the review must-fix:
// opening a second task must not sweep, so the first task's live container is
// not killed.
func TestNewToolDoesNotSweepAndKeepsAnotherTaskRunAlive(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	backend := &fakeBackend{runFn: func(_ context.Context, _ sandbox.RunSpec) (sandbox.RunResult, error) {
		close(started)
		<-release
		return okOutcome(), nil
	}}
	root := testWorkspace(t)
	toolA, err := NewTool(context.Background(), root, testGrant(backend))
	if err != nil {
		t.Fatalf("NewTool A: %v", err)
	}
	resultCh := make(chan Result, 1)
	go func() {
		resultCh <- toolA.Run(context.Background(), shellArgs(t, []string{"ls"}, ""))
	}()
	<-started
	// Task B opens while task A's command is in flight.
	if _, err := NewTool(context.Background(), root, testGrant(backend)); err != nil {
		t.Fatalf("NewTool B: %v", err)
	}
	if _, sweeps := backend.counts(); sweeps != 0 {
		t.Fatalf("task open swept %d time(s); a per-task sweep can kill another task's live container", sweeps)
	}
	close(release)
	result := <-resultCh
	if !result.OK {
		t.Fatalf("task A run = %+v; opening task B disturbed it", result)
	}
}

func TestSpecIsAssembledFromTheGrantedDomain(t *testing.T) {
	tool, backend, root := newTestTool(t, testGrant(&fakeBackend{}))
	result := tool.Run(context.Background(), shellArgs(t, []string{"ls", "-la"}, "sub"))
	if !result.OK {
		t.Fatalf("result = %+v; want an execution", result)
	}
	runs := backend.runs()
	if len(runs) != 1 {
		t.Fatalf("backend runs = %d; want 1", len(runs))
	}
	spec := runs[0]
	if strings.Join(spec.Argv, "\x00") != "ls\x00-la" {
		t.Fatalf("spec argv = %v; want the validated proposal verbatim (no post-decision rewrite)", spec.Argv)
	}
	if spec.Cwd != "/work/src/sub" {
		t.Fatalf("container cwd = %q; want /work/src/sub", spec.Cwd)
	}
	if spec.Network != sandbox.NetworkNone || !spec.ReadOnlyRoot {
		t.Fatalf("spec enforcement = %+v", spec)
	}
	if len(spec.Mounts) != 2 || spec.Mounts[0].ReadOnly != true || spec.Mounts[1].ReadOnly != false {
		t.Fatalf("mounts = %+v; want a read-only root and a read-write write domain", spec.Mounts)
	}
	if spec.Mounts[0].ContainerPath != sandbox.ContainerWorkspace || spec.Mounts[1].ContainerPath != "/work/src" {
		t.Fatalf("mount paths = %+v", spec.Mounts)
	}
	if spec.Mounts[1].HostPath != filepath.Join(root, "src") {
		t.Fatalf("write-domain mount host path = %q; want %q", spec.Mounts[1].HostPath, filepath.Join(root, "src"))
	}
	if len(spec.EnvDeclared) != 0 {
		t.Fatalf("spec env = %v; want no env by default", spec.EnvDeclared)
	}
	if spec.Timeout != sandbox.DefaultTimeout || spec.OutputCap != sandbox.DefaultOutputCap {
		t.Fatalf("spec bounds = %v/%d", spec.Timeout, spec.OutputCap)
	}
	if !strings.HasPrefix(spec.ImageRef, "docker.io/library/alpine:latest@sha256:") {
		t.Fatalf("image = %q; want the digest-pinned default", spec.ImageRef)
	}
}

func TestWholeRootWriteDomain(t *testing.T) {
	grant := testGrant(&fakeBackend{})
	grant.WriteDomain = "."
	tool, backend, root := newTestTool(t, grant)
	result := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, ""))
	if !result.OK {
		t.Fatalf("result = %+v", result)
	}
	spec := backend.runs()[0]
	if spec.Cwd != "/work" || len(spec.Mounts) != 1 || spec.Mounts[0].ReadOnly || spec.Mounts[0].HostPath != root {
		t.Fatalf("whole-root spec = %+v", spec)
	}
}

func TestCwdEscapeIsRefused(t *testing.T) {
	cases := []string{"..", "../outside", "/etc", `C:\Windows`, "missing-dir"}
	for _, cwd := range cases {
		t.Run(cwd, func(t *testing.T) {
			tool, backend, _ := newTestTool(t, testGrant(&fakeBackend{}))
			result := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, cwd))
			if result.Error == nil || result.Error.Code != CodeInvalidCommand {
				t.Fatalf("error = %+v; want invalid_command", result.Error)
			}
			if len(backend.runs()) != 0 {
				t.Fatalf("an escaped cwd reached the sandbox")
			}
		})
	}
}

func TestSymlinkEscapeIsRefused(t *testing.T) {
	tool, backend, root := newTestTool(t, testGrant(&fakeBackend{}))
	outside := t.TempDir()
	link := filepath.Join(root, "src", "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("SKIP (symlink unavailable on this host): %v", err)
	}
	result := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, "escape"))
	if result.Error == nil || result.Error.Code != CodeInvalidCommand || result.Error.Hint != HintWriteDomain {
		t.Fatalf("error = %+v; want a write-domain refusal", result.Error)
	}
	if len(backend.runs()) != 0 {
		t.Fatal("a symlink-escaped cwd reached the sandbox")
	}
}

func TestGrantValidationRefusesUnsafeConfig(t *testing.T) {
	backend := &fakeBackend{}
	cases := []struct {
		name  string
		grant Grant
	}{
		{"no backend", Grant{WriteDomain: "src"}},
		{"no domain", Grant{Backend: backend}},
		{"absolute domain", Grant{WriteDomain: "/work/src", Backend: backend}},
		{"escaping domain", Grant{WriteDomain: "../src", Backend: backend}},
		{"unpinned image", Grant{WriteDomain: "src", Backend: backend, ImageRef: "alpine:latest"}},
		{"credential env", Grant{WriteDomain: "src", Backend: backend, EnvDeclared: []string{"GITHUB_TOKEN"}}},
		{"bad limits", Grant{WriteDomain: "src", Backend: backend, Limits: sandbox.Limits{MemoryBytes: 32 << 20, Pids: 16}}},
		{"huge timeout", Grant{WriteDomain: "src", Backend: backend, Timeout: time.Hour}},
		{"huge cap", Grant{WriteDomain: "src", Backend: backend, OutputCap: 1 << 20}},
		{"reserved label", Grant{WriteDomain: "src", Backend: backend, Labels: map[string]string{"vera.sl1b.managed": "x"}}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := ValidateGrant(testCase.grant); err == nil {
				t.Fatalf("grant %+v passed validation; want a refusal", testCase.grant)
			}
		})
	}
}

func TestDeclaredEnvIsForwardedByNameOnly(t *testing.T) {
	t.Setenv("VERA_SL1B_TEST_VAR", "value-not-in-argv")
	grant := testGrant(&fakeBackend{})
	grant.EnvDeclared = []string{"VERA_SL1B_TEST_VAR"}
	tool, backend, _ := newTestTool(t, grant)
	if result := tool.Run(context.Background(), shellArgs(t, []string{"ls"}, "")); !result.OK {
		t.Fatalf("result = %+v", result)
	}
	spec := backend.runs()[0]
	if len(spec.EnvDeclared) != 1 || spec.EnvDeclared[0] != "VERA_SL1B_TEST_VAR" {
		t.Fatalf("spec env = %v; want the declared name only", spec.EnvDeclared)
	}
	argv, err := sandbox.BuildRunArgv("podman", spec)
	if err != nil {
		t.Fatalf("BuildRunArgv: %v", err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-e VERA_SL1B_TEST_VAR") || strings.Contains(joined, "value-not-in-argv") {
		t.Fatalf("argv %q does not forward the declared name only", joined)
	}
}

func TestDeclaredEnvMustExist(t *testing.T) {
	grant := testGrant(&fakeBackend{})
	grant.EnvDeclared = []string{"VERA_SL1B_ABSENT_VAR"}
	if _, err := NewTool(context.Background(), testWorkspace(t), grant); err == nil {
		t.Fatal("a declared but absent env name was accepted")
	}
}

func TestExecutedOutcomesAreHonest(t *testing.T) {
	cases := []struct {
		name           string
		outcome        sandbox.RunResult
		wantCode       string
		wantKilled     bool
		wantKillReason string
	}{
		{"ok", okOutcome(), sandbox.CodeOK, false, string(sandbox.KillNormal)},
		{"nonzero", sandbox.RunResult{ExitCode: 3, KillReason: sandbox.KillNormal, Classification: sandbox.CodeNonzeroExit, Enforcement: okOutcome().Enforcement, Cleanup: sandbox.CleanupReport{ContainerRemoved: true}}, sandbox.CodeNonzeroExit, false, string(sandbox.KillNormal)},
		{"timeout", sandbox.RunResult{ExitCode: -1, KillReason: sandbox.KillTimeout, Classification: sandbox.CodeTimeout, Enforcement: okOutcome().Enforcement, Cleanup: sandbox.CleanupReport{ContainerRemoved: true}}, sandbox.CodeTimeout, true, string(sandbox.KillTimeout)},
		{"cancelled", sandbox.RunResult{ExitCode: -1, KillReason: sandbox.KillCancelled, Classification: sandbox.CodeCancelled, Enforcement: okOutcome().Enforcement, Cleanup: sandbox.CleanupReport{ContainerRemoved: true}}, sandbox.CodeCancelled, true, string(sandbox.KillCancelled)},
		{"truncated", sandbox.RunResult{ExitCode: -1, KillReason: sandbox.KillOutputCap, Classification: sandbox.CodeOutputTruncated, Stdout: sandbox.Stream{Bytes: 16, BytesSeen: 99, Truncated: true}, Enforcement: okOutcome().Enforcement, Cleanup: sandbox.CleanupReport{ContainerRemoved: true}}, sandbox.CodeOutputTruncated, true, string(sandbox.KillOutputCap)},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			backend := &fakeBackend{runFn: func(context.Context, sandbox.RunSpec) (sandbox.RunResult, error) {
				return testCase.outcome, nil
			}}
			tool, _, _ := newTestTool(t, testGrant(backend))
			result := tool.Run(context.Background(), shellArgs(t, []string{"true"}, ""))
			if !result.OK || result.Error != nil || result.Output == nil {
				t.Fatalf("result = %+v; want an honest executed output", result)
			}
			var output runOutput
			if err := json.Unmarshal(result.Output, &output); err != nil {
				t.Fatalf("decode output: %v", err)
			}
			if output.Code != testCase.wantCode || output.Killed != testCase.wantKilled {
				t.Fatalf("output code/killed = %s/%t; want %s/%t", output.Code, output.Killed, testCase.wantCode, testCase.wantKilled)
			}
			if output.KillReason != testCase.wantKillReason {
				t.Fatalf("kill reason = %q; want the host-observed %q", output.KillReason, testCase.wantKillReason)
			}
			if output.Cleanup.ContainerRemoved != true {
				t.Fatalf("output cleanup = %+v", output.Cleanup)
			}
			if output.Enforcement.Process == "" || output.Enforcement.Network == "" {
				t.Fatalf("output enforcement = %+v", output.Enforcement)
			}
		})
	}
}

func TestCancellationMapsToCancelledOutput(t *testing.T) {
	started := make(chan struct{})
	backend := &fakeBackend{runFn: func(ctx context.Context, _ sandbox.RunSpec) (sandbox.RunResult, error) {
		close(started)
		<-ctx.Done()
		return sandbox.RunResult{KillReason: sandbox.KillCancelled, Classification: sandbox.CodeCancelled}, nil
	}}
	tool, _, _ := newTestTool(t, testGrant(backend))
	ctx, cancel := context.WithCancel(context.Background())
	resultCh := make(chan Result, 1)
	go func() {
		resultCh <- tool.Run(ctx, shellArgs(t, []string{"true"}, ""))
	}()
	go func() {
		<-started
		cancel()
	}()
	result := <-resultCh
	if !result.OK || result.Error != nil {
		t.Fatalf("result = %+v; want an executed cancelled outcome", result)
	}
	var output runOutput
	if err := json.Unmarshal(result.Output, &output); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if output.Code != sandbox.CodeCancelled || !output.Killed {
		t.Fatalf("output = %+v; want cancelled/killed", output)
	}
	if output.KillReason != string(sandbox.KillCancelled) {
		t.Fatalf("kill reason = %q; want %q", output.KillReason, sandbox.KillCancelled)
	}
}

// TestHostStartupSweepIsNotATaskStep pins the review must-fix at the seam: the
// backend's Sweep is a host-startup operation and no task construction path
// (NewTool) calls it.
func TestHostStartupSweepIsNotATaskStep(t *testing.T) {
	backend := &fakeBackend{}
	root := testWorkspace(t)
	for index := 0; index < 3; index++ {
		if _, err := NewTool(context.Background(), root, testGrant(backend)); err != nil {
			t.Fatalf("NewTool %d: %v", index, err)
		}
	}
	if _, sweeps := backend.counts(); sweeps != 0 {
		t.Fatalf("NewTool swept %d time(s); sweep belongs to host startup", sweeps)
	}
}
