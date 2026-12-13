// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This file is the real-podman leg of the sandbox seam (#467). It is opt-in: the
// no-DSN / no-podman CI run must report an explicit SKIP, never a fake PASS.
// Run it with a running podman machine and the alpine image present:
//
//	VERA_TEST_PODMAN=1 go test ./internal/sandbox -run TestPodmanSandboxIntegration -count=1 -v -timeout 10m
func TestPodmanSandboxIntegration(t *testing.T) {
	if os.Getenv("VERA_TEST_PODMAN") != "1" {
		t.Skip("SKIP (podman integration): VERA_TEST_PODMAN is not set; set it to 1 with a running podman to run the real-container leg")
	}
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skipf("SKIP (podman integration): podman executable not found: %v", err)
	}
	image := localAlpineImage(t)
	backend, err := NewPodmanBackend(PodmanConfig{Binary: "podman", OperationTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("NewPodmanBackend: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := backend.Probe(ctx); err != nil {
		// The environment asked for this leg, so a broken podman must be a
		// failure, not a silent skip.
		t.Fatalf("podman is installed but the sandbox probe failed: %v", err)
	}
	if report, sweepErr := backend.Sweep(ctx); sweepErr != nil {
		t.Fatalf("pre-run sweep: %v", sweepErr)
	} else if report.Removed > 0 {
		t.Logf("pre-run sweep removed %d residual container(s)", report.Removed)
	}

	workspace := t.TempDir()
	writeDomain := filepath.Join(workspace, "sub")
	if err := os.MkdirAll(writeDomain, 0o755); err != nil {
		t.Fatalf("create write domain: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "hello.txt"), []byte("hello-sandbox\n"), 0o644); err != nil {
		t.Fatalf("create workspace file: %v", err)
	}
	mounts := []Mount{
		{HostPath: workspace, ContainerPath: ContainerWorkspace, ReadOnly: true},
		{HostPath: writeDomain, ContainerPath: ContainerWorkspace + "/sub", ReadOnly: false},
	}

	t.Run("read-only command succeeds", func(t *testing.T) {
		result := runIntegration(t, ctx, backend, integrationSpec(image, "it-read", []string{"cat", "/work/hello.txt"}, mounts, 2*time.Minute))
		if result.Classification != CodeOK || result.ExitCode != 0 {
			t.Fatalf("result = %+v; want ok/0", result)
		}
		if string(result.Stdout.Text) != "hello-sandbox\n" {
			t.Fatalf("stdout = %q; want the workspace file content", result.Stdout.Text)
		}
		if !result.Cleanup.ContainerRemoved {
			t.Fatalf("cleanup = %+v; want a confirmed removal", result.Cleanup)
		}
	})

	t.Run("write outside the granted domain is refused", func(t *testing.T) {
		result := runIntegration(t, ctx, backend, integrationSpec(image, "it-outside", []string{"touch", "/work/outside.txt"}, mounts, 2*time.Minute))
		if result.Classification != CodeNonzeroExit || result.ExitCode == 0 {
			t.Fatalf("result = %+v; want a non-zero exit", result)
		}
		if !strings.Contains(string(result.Stderr.Text), "Read-only file system") {
			t.Fatalf("stderr = %q; want the read-only mount refusal", result.Stderr.Text)
		}
		if _, statErr := os.Stat(filepath.Join(workspace, "outside.txt")); statErr == nil {
			t.Fatal("the out-of-domain write landed on the host")
		}
	})

	t.Run("write inside the granted domain succeeds", func(t *testing.T) {
		result := runIntegration(t, ctx, backend, integrationSpec(image, "it-inside", []string{"touch", "/work/sub/inside.txt"}, mounts, 2*time.Minute))
		if result.Classification != CodeOK || result.ExitCode != 0 {
			t.Fatalf("result = %+v; want ok/0", result)
		}
		if _, statErr := os.Stat(filepath.Join(writeDomain, "inside.txt")); statErr != nil {
			t.Fatalf("the granted write did not land on the host: %v", statErr)
		}
	})

	t.Run("timeout kills the container", func(t *testing.T) {
		spec := integrationSpec(image, "it-timeout", []string{"sleep", "30"}, mounts, 3*time.Second)
		result := runIntegration(t, ctx, backend, spec)
		if result.Classification != CodeTimeout || result.KillReason != KillTimeout {
			t.Fatalf("result = %+v; want timeout", result)
		}
		if result.Duration > 20*time.Second {
			t.Fatalf("duration = %v; the killed command was not bounded", result.Duration)
		}
		if !result.Cleanup.ContainerRemoved {
			t.Fatalf("cleanup = %+v; want a confirmed removal", result.Cleanup)
		}
	})

	// #477: a cancelled run (the turn Stop path at this seam) must kill the
	// container, drain the client and force-remove the container within a bound,
	// instead of leaving a long command running.
	t.Run("cancellation kills the container", func(t *testing.T) {
		runCtx, cancelRun := context.WithCancel(ctx)
		defer cancelRun()
		spec := integrationSpec(image, "it-cancel", []string{"sleep", "60"}, mounts, 5*time.Minute)
		resultCh := make(chan RunResult, 1)
		errCh := make(chan error, 1)
		go func() {
			result, runErr := backend.Run(runCtx, spec)
			if runErr != nil {
				errCh <- runErr
				return
			}
			resultCh <- result
		}()
		waitPodmanRunning(t, spec.ContainerName(), 30*time.Second)
		cancelledAt := time.Now()
		cancelRun()
		var result RunResult
		select {
		case result = <-resultCh:
		case runErr := <-errCh:
			t.Fatalf("cancelled run: %v", runErr)
		case <-time.After(20 * time.Second):
			t.Fatal("the cancelled run did not return within the cleanup bound")
		}
		elapsed := time.Since(cancelledAt)
		t.Logf("cancel -> run returned: %v (classification=%s kill=%s cleanup=%+v)",
			elapsed, result.Classification, result.KillReason, result.Cleanup)
		if result.Classification != CodeCancelled || result.KillReason != KillCancelled {
			t.Fatalf("result = %+v; want cancelled", result)
		}
		if !result.Cleanup.ContainerRemoved {
			t.Fatalf("cleanup = %+v; want a confirmed container removal", result.Cleanup)
		}
		if elapsed > 20*time.Second {
			t.Fatalf("cancel -> return = %v; the kill/remove path was not bounded", elapsed)
		}
		waitPodmanGone(t, spec.ContainerName(), 10*time.Second)
	})

	// The whole leg must leave no managed container behind.
	report, err := backend.Sweep(ctx)
	if err != nil {
		t.Fatalf("post-run sweep: %v", err)
	}
	if report.Removed != 0 {
		t.Fatalf("post-run sweep removed %d residual container(s): %v", report.Removed, report.Notes)
	}
}

// runIntegration executes one spec and fails the test on a backend error.
func runIntegration(t *testing.T, ctx context.Context, backend *PodmanBackend, spec RunSpec) RunResult {
	t.Helper()
	result, err := backend.Run(ctx, spec)
	if err != nil {
		t.Fatalf("sandbox run: %v", err)
	}
	t.Logf("run %s: classification=%s exit=%d duration=%v stdout=%dB stderr=%dB cleanup=%+v",
		spec.RunID, result.Classification, result.ExitCode, result.Duration,
		result.Stdout.Bytes, result.Stderr.Bytes, result.Cleanup)
	return result
}

// integrationSpec builds a valid one-shot spec for the real backend.
func integrationSpec(image, runID string, argv []string, mounts []Mount, timeout time.Duration) RunSpec {
	return RunSpec{
		RunID:        runID,
		ImageRef:     image,
		Argv:         argv,
		Cwd:          ContainerWorkspace,
		Mounts:       mounts,
		ReadOnlyRoot: true,
		Network:      NetworkNone,
		Limits:       DefaultLimits(),
		Timeout:      timeout,
		OutputCap:    DefaultOutputCap,
	}
}

// localAlpineImage resolves the digest of the locally installed alpine image.
// The S2 spike pinned a digest from its own host; this leg uses the digest that
// is actually present instead of hardcoding a machine-specific one, and it skips
// when the image is absent so the skip names the missing prerequisite.
func localAlpineImage(t *testing.T) string {
	t.Helper()
	command := exec.Command("podman", "image", "inspect", "docker.io/library/alpine:latest", "--format", "{{.Digest}}")
	out, err := command.Output()
	if err != nil {
		t.Skipf("SKIP (podman integration): the alpine image is not present locally: %v", err)
	}
	digest := strings.TrimSpace(string(out))
	if !strings.HasPrefix(digest, "sha256:") {
		t.Skipf("SKIP (podman integration): alpine image digest is unusable: %q", digest)
	}
	return "docker.io/library/alpine:latest@" + digest
}

// waitPodmanRunning waits until the named container is running.
func waitPodmanRunning(t *testing.T, name string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("podman", "ps", "--filter", "name="+name, "--format", "{{.Names}}").Output()
		if err != nil {
			t.Fatalf("podman ps: %v", err)
		}
		if strings.TrimSpace(string(out)) == name {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("container %s did not become running within %v", name, timeout)
}

// waitPodmanGone waits until the named container no longer exists.
func waitPodmanGone(t *testing.T, name string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("podman", "ps", "-a", "--filter", "name="+name, "--format", "{{.Names}}").Output()
		if err != nil {
			t.Fatalf("podman ps -a: %v", err)
		}
		if strings.TrimSpace(string(out)) == "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("container %s still exists after %v", name, timeout)
}
