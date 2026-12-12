// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCLI is the injected command seam of the sandbox unit tests. It records
// every podman invocation and runs a test-scripted process, so watchdog,
// kill/remove ordering, sweep, output cap and classification are exercised
// without podman on the test host.
type fakeCLI struct {
	mu       sync.Mutex
	calls    [][]string
	runFn    func(ctx context.Context, argv []string, stdout, stderr io.Writer) (int, error)
	outputFn func(ctx context.Context, argv []string) ([]byte, int, error)
}

func (f *fakeCLI) RunWithStreams(ctx context.Context, argv []string, stdout, stderr io.Writer) (int, error) {
	f.record(argv)
	if f.runFn != nil {
		return f.runFn(ctx, argv, stdout, stderr)
	}
	return 0, nil
}

func (f *fakeCLI) Output(ctx context.Context, argv []string) ([]byte, int, error) {
	f.record(argv)
	if f.outputFn != nil {
		return f.outputFn(ctx, argv)
	}
	return nil, 0, nil
}

func (f *fakeCLI) record(argv []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), argv...))
}

func (f *fakeCLI) recorded() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeCLI) called(parts ...string) bool {
	for _, call := range f.recorded() {
		if containsSequence(call, parts) {
			return true
		}
	}
	return false
}

func containsSequence(call, parts []string) bool {
	for index := 0; index+len(parts) <= len(call); index++ {
		matched := true
		for offset, part := range parts {
			if call[index+offset] != part {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// testSpec returns a valid spec whose only mount is the test temp directory at
// the fixed workspace path.
func testSpec(t *testing.T) RunSpec {
	t.Helper()
	return RunSpec{
		RunID:        "run-1",
		ImageRef:     "docker.io/library/alpine:latest@sha256:" + strings.Repeat("a", 64),
		Argv:         []string{"echo", "hello"},
		Cwd:          ContainerWorkspace,
		Mounts:       []Mount{{HostPath: t.TempDir(), ContainerPath: ContainerWorkspace, ReadOnly: false}},
		ReadOnlyRoot: true,
		Network:      NetworkNone,
		Limits:       DefaultLimits(),
		Timeout:      time.Second,
		OutputCap:    1024,
	}
}

func TestBuildRunArgvAssemblesBoundedFlags(t *testing.T) {
	spec := testSpec(t)
	spec.EnvDeclared = []string{"PATH", "LANG"}
	spec.Labels = map[string]string{"vera.task": "task-1"}
	spec.Argv = []string{"ls", "-la", "/work"}
	argv, err := BuildRunArgv("podman", spec)
	if err != nil {
		t.Fatalf("BuildRunArgv: %v", err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"podman run --rm --pull=never --name vera-sl1b-run-1",
		"--label vera.sl1b.managed=true",
		"--label vera.task=task-1",
		"--read-only --tmpfs /tmp:rw,size=64m",
		"--network none",
		"--cpus 0.5 --memory 268435456 --pids-limit 64",
		"--timeout 11",
		"-e PATH -e LANG",
		"--workdir /work",
		spec.ImageRef,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("run argv %q does not contain %q", joined, want)
		}
	}
	for _, forbidden := range []string{"--privileged", "--env-host", "--env-file", ":/work:rw:ro"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("run argv %q contains forbidden flag %q", joined, forbidden)
		}
	}
	if strings.Count(joined, " -e ") != len(spec.EnvDeclared) {
		t.Fatalf("run argv %q did not forward exactly the declared env names", joined)
	}
	for _, token := range argv {
		if strings.HasPrefix(token, "PATH=") || strings.HasPrefix(token, "LANG=") {
			t.Fatalf("run argv %q leaks an env value", joined)
		}
	}
	if strings.Count(joined, " -v ") != len(spec.Mounts) {
		t.Fatalf("run argv %q does not have exactly the spec mounts", joined)
	}
	tail := argv[len(argv)-len(spec.Argv):]
	if strings.Join(tail, " ") != strings.Join(spec.Argv, " ") {
		t.Fatalf("command tail = %v; want the validated argv appended verbatim", tail)
	}
}

func TestRunSpecValidationRefusesUnsafeInput(t *testing.T) {
	base := func() RunSpec {
		return RunSpec{
			RunID:        "run-1",
			ImageRef:     "docker.io/library/alpine:latest@sha256:" + strings.Repeat("a", 64),
			Argv:         []string{"true"},
			Cwd:          ContainerWorkspace,
			Mounts:       []Mount{{HostPath: filepath.Join(string(filepath.Separator), "tmp", "ws"), ContainerPath: ContainerWorkspace, ReadOnly: true}},
			ReadOnlyRoot: true,
			Network:      NetworkNone,
			Limits:       DefaultLimits(),
			Timeout:      time.Second,
			OutputCap:    1024,
		}
	}
	cases := []struct {
		name   string
		mutate func(*RunSpec)
	}{
		{"empty run id", func(spec *RunSpec) { spec.RunID = "" }},
		{"unsafe run id", func(spec *RunSpec) { spec.RunID = "Run 1;rm" }},
		{"empty image", func(spec *RunSpec) { spec.ImageRef = "" }},
		{"unpinned image", func(spec *RunSpec) { spec.ImageRef = "docker.io/library/alpine:latest" }},
		{"empty argv", func(spec *RunSpec) { spec.Argv = nil }},
		{"nul token", func(spec *RunSpec) { spec.Argv = []string{"echo", "a\x00b"} }},
		{"relative cwd", func(spec *RunSpec) { spec.Cwd = "work" }},
		{"cwd outside mount", func(spec *RunSpec) { spec.Cwd = "/etc" }},
		{"relative mount", func(spec *RunSpec) { spec.Mounts[0].HostPath = "relative" }},
		{"mount outside workspace", func(spec *RunSpec) { spec.Mounts[0].ContainerPath = "/host" }},
		{"duplicate mount", func(spec *RunSpec) {
			spec.Mounts = append(spec.Mounts, spec.Mounts[0])
		}},
		{"allowlist network", func(spec *RunSpec) { spec.Network = NetworkAllowlist }},
		{"unknown network", func(spec *RunSpec) { spec.Network = "full" }},
		{"bad env name", func(spec *RunSpec) { spec.EnvDeclared = []string{"A=B"} }},
		{"credential env", func(spec *RunSpec) { spec.EnvDeclared = []string{"API_TOKEN"} }},
		{"zero cpu", func(spec *RunSpec) { spec.Limits.CPUMilli = 0 }},
		{"huge memory", func(spec *RunSpec) { spec.Limits.MemoryBytes = 8 << 30 }},
		{"zero timeout", func(spec *RunSpec) { spec.Timeout = 0 }},
		{"huge timeout", func(spec *RunSpec) { spec.Timeout = time.Hour }},
		{"zero cap", func(spec *RunSpec) { spec.OutputCap = 0 }},
		{"reserved label", func(spec *RunSpec) { spec.Labels = map[string]string{managedLabel: "x"} }},
		{"bad label", func(spec *RunSpec) { spec.Labels = map[string]string{"bad key": "x"} }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			spec := base()
			testCase.mutate(&spec)
			if err := spec.Validate(); err == nil {
				t.Fatalf("spec %+v was accepted; want a refusal", spec)
			}
		})
	}
}

func TestValidateEnvDeclaredRefusesCredentials(t *testing.T) {
	for _, name := range []string{"GITHUB_TOKEN", "DATABASE_URL", "AWS_SECRET_ACCESS_KEY", "MY_PASSWORD", "SIGNING_KEY", "PGPASSWORD"} {
		if err := ValidateEnvDeclared([]string{name}); err == nil {
			t.Fatalf("declared env %q was accepted; want the empty-credential refusal", name)
		}
	}
	if err := ValidateEnvDeclared([]string{"PATH", "LANG", "HOME"}); err != nil {
		t.Fatalf("safe declared env was refused: %v", err)
	}
	if _, err := ResolveEnvDeclared([]string{"DECLARED_ONLY"}, func(name string) (string, bool) {
		return "", false
	}); err == nil {
		t.Fatal("a declared but absent env name was accepted; want a fail-closed refusal")
	}
	names, err := ResolveEnvDeclared([]string{"DECLARED_ONLY"}, func(name string) (string, bool) {
		return "value", name == "DECLARED_ONLY"
	})
	if err != nil || len(names) != 1 || names[0] != "DECLARED_ONLY" {
		t.Fatalf("ResolveEnvDeclared = %v, %v; want the name only", names, err)
	}
}

func TestCollectorCapsAndDrains(t *testing.T) {
	collector := newCollector(16)
	if _, err := collector.Write([]byte(strings.Repeat("a", 10))); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := collector.Write([]byte(strings.Repeat("b", 10))); err != nil {
		t.Fatalf("Write: %v", err)
	}
	select {
	case <-collector.Capped():
	default:
		t.Fatal("collector did not report the cap")
	}
	stream := collector.Stream()
	if stream.Bytes != 16 || stream.BytesSeen != 20 || !stream.Truncated || string(stream.Text) != strings.Repeat("a", 10)+strings.Repeat("b", 6) {
		t.Fatalf("stream = %+v; want the capped 16 of 20 bytes", stream)
	}
}

func TestClassifyAttempt(t *testing.T) {
	cases := []struct {
		name     string
		result   RunResult
		startErr error
		want     string
	}{
		{"normal", RunResult{ExitCode: 0}, nil, CodeOK},
		{"nonzero", RunResult{ExitCode: 3}, nil, CodeNonzeroExit},
		{"timeout", RunResult{ExitCode: -1, KillReason: KillTimeout}, nil, CodeTimeout},
		{"cancelled", RunResult{ExitCode: -1, KillReason: KillCancelled}, nil, CodeCancelled},
		{"output cap", RunResult{ExitCode: -1, KillReason: KillOutputCap}, nil, CodeOutputTruncated},
		{"start failure", RunResult{ExitCode: -1}, errors.New("podman not found"), CodeSandboxUnavailable},
		{"podman 125", RunResult{ExitCode: 125}, nil, CodeSandboxUnavailable},
		{"business 125", RunResult{ExitCode: 125, Stderr: Stream{Text: []byte("application error")}}, nil, CodeSandboxUnavailable},
		{"backend error kill", RunResult{ExitCode: -1, KillReason: KillBackendError}, nil, CodeSandboxUnavailable},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := classifyAttempt(testCase.result, testCase.startErr); got != testCase.want {
				t.Fatalf("classifyAttempt = %q; want %q", got, testCase.want)
			}
		})
	}
}

func TestProbe(t *testing.T) {
	cli := &fakeCLI{outputFn: func(_ context.Context, argv []string) ([]byte, int, error) {
		if containsSequence(argv, []string{"version"}) {
			return []byte("6.2.0\n"), 0, nil
		}
		return nil, 1, nil
	}}
	backend := newTestBackend(t, cli)
	info, err := backend.Probe(context.Background())
	if err != nil || info.Version != "6.2.0" {
		t.Fatalf("Probe = %+v, %v; want 6.2.0", info, err)
	}

	broken := newTestBackend(t, &fakeCLI{outputFn: func(context.Context, []string) ([]byte, int, error) {
		return nil, 125, nil
	}})
	if _, err := broken.Probe(context.Background()); !errors.Is(err, ErrSandboxUnavailable) {
		t.Fatalf("Probe error = %v; want ErrSandboxUnavailable", err)
	}
}

func TestSweepOnlyTouchesManagedContainers(t *testing.T) {
	cli := &fakeCLI{outputFn: func(_ context.Context, argv []string) ([]byte, int, error) {
		switch {
		case containsSequence(argv, []string{"ps"}):
			return []byte("abc123\ndef456\nbad;id\n"), 0, nil
		default:
			return nil, 0, nil
		}
	}}
	backend := newTestBackend(t, cli)
	report, err := backend.Sweep(context.Background())
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if report.Removed != 2 || len(report.Notes) != 1 {
		t.Fatalf("Sweep = %+v; want 2 removed and 1 malformed name note", report)
	}
	if !cli.called("ps", "-a", "--filter", "label=vera.sl1b.managed=true", "--format", "{{.Names}}") {
		t.Fatalf("Sweep calls = %v; want the managed label filter and name listing", cli.recorded())
	}
	if !cli.called("rm", "-f", "abc123") || !cli.called("rm", "-f", "def456") {
		t.Fatalf("Sweep calls = %v; want both managed containers removed", cli.recorded())
	}
	if cli.called("rm", "-f", "bad;id") {
		t.Fatal("Sweep removed a malformed name")
	}
}

// TestSweepSkipsActiveRunContainer proves a startup/periodic sweep cannot kill a
// container that belongs to a run the backend is still executing: the active
// name is left alone, only the orphan is removed.
func TestSweepSkipsActiveRunContainer(t *testing.T) {
	cli := &fakeCLI{}
	started := make(chan struct{})
	release := make(chan struct{})
	cli.runFn = func(_ context.Context, _ []string, _, _ io.Writer) (int, error) {
		close(started)
		<-release
		return 0, nil
	}
	cli.outputFn = func(_ context.Context, argv []string) ([]byte, int, error) {
		if containsSequence(argv, []string{"ps"}) {
			return []byte("vera-sl1b-run-1\nvera-sl1b-orphan\n"), 0, nil
		}
		return nil, 0, nil
	}
	backend := newTestBackend(t, cli)
	done := make(chan RunResult, 1)
	go func() {
		result, err := backend.Run(context.Background(), testSpec(t))
		if err != nil {
			t.Errorf("Run: %v", err)
		}
		done <- result
	}()
	<-started
	report, err := backend.Sweep(context.Background())
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if report.Removed != 1 || report.SkippedActive != 1 {
		t.Fatalf("Sweep = %+v; want 1 removed and 1 active run skipped", report)
	}
	if cli.called("rm", "-f", "vera-sl1b-run-1") {
		t.Fatal("Sweep removed the live run's container")
	}
	if !cli.called("rm", "-f", "vera-sl1b-orphan") {
		t.Fatal("Sweep did not remove the orphan container")
	}
	close(release)
	result := <-done
	if result.Classification != CodeOK {
		t.Fatalf("live run classification = %q; want ok", result.Classification)
	}
}

// TestRunRemoveUnconfirmedIsPartial pins the honest cleanup fact when force
// removal fails and the container is still present: the result says the cleanup
// is unconfirmed and the enforcement cleanup axis drops to partial.
func TestRunRemoveUnconfirmedIsPartial(t *testing.T) {
	cli := &fakeCLI{}
	runDone := make(chan struct{})
	cli.runFn = func(_ context.Context, _ []string, _, _ io.Writer) (int, error) {
		<-runDone
		return 137, nil
	}
	cli.outputFn = func(_ context.Context, argv []string) ([]byte, int, error) {
		switch {
		case containsSequence(argv, []string{"kill"}):
			close(runDone)
			return nil, 0, nil
		case containsSequence(argv, []string{"rm", "-f"}):
			return nil, 1, nil
		case containsSequence(argv, []string{"container", "exists"}):
			return nil, 0, nil // the container is still present
		default:
			return nil, 0, nil
		}
	}
	backend := newTestBackend(t, cli)
	spec := testSpec(t)
	spec.Timeout = 20 * time.Millisecond
	result, err := backend.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Cleanup.ContainerRemoved {
		t.Fatalf("cleanup = %+v; want an unconfirmed removal", result.Cleanup)
	}
	if len(result.Cleanup.Notes) != 1 || result.Cleanup.Notes[0] != "container_remove_unconfirmed" {
		t.Fatalf("cleanup notes = %v", result.Cleanup.Notes)
	}
	if result.Enforcement.Cleanup != LevelPartial {
		t.Fatalf("enforcement = %+v; want cleanup partial", result.Enforcement)
	}
}

func TestRunNormalCapturesStreams(t *testing.T) {
	cli := &fakeCLI{runFn: func(_ context.Context, _ []string, stdout, stderr io.Writer) (int, error) {
		_, _ = stdout.Write([]byte("out"))
		_, _ = stderr.Write([]byte("err"))
		return 0, nil
	}}
	backend := newTestBackend(t, cli)
	result, err := backend.Run(context.Background(), testSpec(t))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Classification != CodeOK || result.KillReason != KillNormal {
		t.Fatalf("result = %+v; want ok/normal", result)
	}
	if string(result.Stdout.Text) != "out" || string(result.Stderr.Text) != "err" {
		t.Fatalf("streams = %q/%q", result.Stdout.Text, result.Stderr.Text)
	}
	if !result.Cleanup.ContainerRemoved || result.Enforcement.Process != LevelPartial {
		t.Fatalf("facts = %+v; want removed and process partial", result)
	}
	if cli.called("kill") || cli.called("rm", "-f") {
		t.Fatalf("normal run called kill/rm: %v", cli.recorded())
	}
}

func TestRunTimeoutKillsAndRemoves(t *testing.T) {
	cli := &fakeCLI{}
	runDone := make(chan struct{})
	cli.runFn = func(ctx context.Context, _ []string, _, _ io.Writer) (int, error) {
		<-runDone
		return 137, nil
	}
	cli.outputFn = func(_ context.Context, argv []string) ([]byte, int, error) {
		if containsSequence(argv, []string{"kill"}) {
			select {
			case <-runDone:
			default:
				close(runDone)
			}
		}
		return nil, 0, nil
	}
	backend := newTestBackend(t, cli)
	spec := testSpec(t)
	spec.Timeout = 30 * time.Millisecond
	result, err := backend.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Classification != CodeTimeout || result.KillReason != KillTimeout {
		t.Fatalf("result = %+v; want timeout", result)
	}
	if !cli.called("kill", "vera-sl1b-run-1") {
		t.Fatalf("timeout did not kill the container: %v", cli.recorded())
	}
	if !cli.called("rm", "-f", "vera-sl1b-run-1") {
		t.Fatalf("timeout did not remove the container: %v", cli.recorded())
	}
	if !result.Cleanup.ContainerRemoved {
		t.Fatalf("cleanup = %+v; want a confirmed removal", result.Cleanup)
	}
	if result.Duration < spec.Timeout {
		t.Fatalf("duration = %v; want at least the watchdog bound", result.Duration)
	}
}

func TestRunCancellationKillsAndRemoves(t *testing.T) {
	cli := &fakeCLI{}
	started := make(chan struct{})
	runDone := make(chan struct{})
	cli.runFn = func(_ context.Context, _ []string, _, _ io.Writer) (int, error) {
		close(started)
		<-runDone
		return 137, nil
	}
	cli.outputFn = func(_ context.Context, argv []string) ([]byte, int, error) {
		if containsSequence(argv, []string{"kill"}) {
			select {
			case <-runDone:
			default:
				close(runDone)
			}
		}
		return nil, 0, nil
	}
	backend := newTestBackend(t, cli)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	result, err := backend.Run(ctx, testSpec(t))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Classification != CodeCancelled {
		t.Fatalf("classification = %q; want cancelled", result.Classification)
	}
	if !cli.called("kill", "vera-sl1b-run-1") || !cli.called("rm", "-f", "vera-sl1b-run-1") {
		t.Fatalf("cancellation did not clean up: %v", cli.recorded())
	}
}

func TestRunOutputCapTruncatesAndStopsContainer(t *testing.T) {
	cli := &fakeCLI{}
	runDone := make(chan struct{})
	cli.runFn = func(_ context.Context, _ []string, stdout, _ io.Writer) (int, error) {
		_, _ = stdout.Write([]byte(strings.Repeat("x", 128)))
		<-runDone
		return 137, nil
	}
	cli.outputFn = func(_ context.Context, argv []string) ([]byte, int, error) {
		if containsSequence(argv, []string{"kill"}) {
			select {
			case <-runDone:
			default:
				close(runDone)
			}
		}
		return nil, 0, nil
	}
	backend := newTestBackend(t, cli)
	spec := testSpec(t)
	spec.OutputCap = 16
	result, err := backend.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Classification != CodeOutputTruncated || !result.Stdout.Truncated {
		t.Fatalf("result = %+v; want output_truncated", result)
	}
	if result.Stdout.Bytes != 16 || result.Stdout.BytesSeen != 128 {
		t.Fatalf("stdout = %+v; want 16 of 128 bytes", result.Stdout)
	}
	if !cli.called("kill", "vera-sl1b-run-1") {
		t.Fatal("output cap did not stop the container")
	}
	if result.Enforcement.Network != LevelFull || result.Enforcement.Process != LevelPartial {
		t.Fatalf("enforcement = %+v; want network full and process partial", result.Enforcement)
	}
}

func TestRunStartFailureIsSandboxUnavailable(t *testing.T) {
	cli := &fakeCLI{runFn: func(context.Context, []string, io.Writer, io.Writer) (int, error) {
		return -1, errors.New("exec: podman: executable file not found")
	}}
	backend := newTestBackend(t, cli)
	result, err := backend.Run(context.Background(), testSpec(t))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Classification != CodeSandboxUnavailable {
		t.Fatalf("classification = %q; want sandbox_unavailable", result.Classification)
	}
	if result.KillReason != KillBackendError {
		t.Fatalf("kill reason = %q; a start failure is a backend error", result.KillReason)
	}
	if result.Cleanup.ContainerRemoved {
		t.Fatalf("cleanup = %+v; a client that never started did not confirm a removal", result.Cleanup)
	}
}

// TestRunTimeoutTreatsAlreadyRemovedContainerAsClean pins the `--rm` race: the
// container may already be gone when the backend force-removes it after a kill,
// and that must still be an honest confirmed cleanup instead of a false
// "unconfirmed" fact.
func TestRunTimeoutTreatsAlreadyRemovedContainerAsClean(t *testing.T) {
	cli := &fakeCLI{}
	runDone := make(chan struct{})
	cli.runFn = func(_ context.Context, _ []string, _, _ io.Writer) (int, error) {
		<-runDone
		return 137, nil
	}
	cli.outputFn = func(_ context.Context, argv []string) ([]byte, int, error) {
		switch {
		case containsSequence(argv, []string{"kill"}):
			close(runDone)
			return nil, 0, nil
		case containsSequence(argv, []string{"rm", "-f"}):
			return nil, 1, nil // the --rm contract already removed it
		case containsSequence(argv, []string{"container", "exists"}):
			return nil, 1, nil // confirms the container is absent
		default:
			return nil, 0, nil
		}
	}
	backend := newTestBackend(t, cli)
	spec := testSpec(t)
	spec.Timeout = 20 * time.Millisecond
	result, err := backend.Run(context.Background(), spec)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !result.Cleanup.ContainerRemoved {
		t.Fatalf("cleanup = %+v; an already-removed container is clean", result.Cleanup)
	}
	if len(result.Cleanup.Notes) != 1 || result.Cleanup.Notes[0] != "container_already_gone" {
		t.Fatalf("cleanup notes = %v; want the already-gone fact", result.Cleanup.Notes)
	}
}

func newTestBackend(t *testing.T, cli CLI) *PodmanBackend {
	t.Helper()
	backend, err := NewPodmanBackend(PodmanConfig{Binary: "podman", CLI: cli, OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewPodmanBackend: %v", err)
	}
	return backend
}
