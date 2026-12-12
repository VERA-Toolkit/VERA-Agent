// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Compiled operation bounds of the podman backend. They are wall-clock bounds
// for host-side operations (probe, kill, remove, sweep), not command timeouts.
const (
	defaultOperationTimeout = 10 * time.Second
	// sweepIDPattern accepts the container id/name shape a sweep may remove.
	sweepIDPattern = `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`
)

var sweepID = regexp.MustCompile(sweepIDPattern)

// errKillWait means the podman client did not exit after the container kill and
// the client cancellation within the operation bound.
var errKillWait = errors.New("sandbox: podman client did not exit after the container kill")

// PodmanConfig configures the one-shot podman backend. Every value is host
// configuration.
type PodmanConfig struct {
	// Binary is the podman executable; empty means "podman" on PATH.
	Binary string
	// CLI injects the command seam. nil means the real process CLI; tests use
	// a scripted CLI instead of depending on podman.
	CLI CLI
	// OperationTimeout bounds probe/kill/remove/sweep calls.
	OperationTimeout time.Duration
}

// PodmanBackend runs each command in one throw-away podman container. One
// RunSpec is one container: `--rm` removes it on a normal exit, and a killed
// run is explicitly killed and force-removed, with a label-scoped sweep for
// crash residue (spike §6).
//
// Sweep is a host-startup/periodic operation, never a per-task step. It never
// removes a container of a run this backend is still executing: the in-flight
// run names are tracked and skipped, so opening another task or a periodic
// sweep cannot kill a live command.
type PodmanBackend struct {
	binary           string
	cli              CLI
	operationTimeout time.Duration

	mu     sync.Mutex
	active map[string]bool
}

// NewPodmanBackend validates the host configuration and returns the backend. It
// performs no I/O: availability is probed explicitly through Probe.
func NewPodmanBackend(cfg PodmanConfig) (*PodmanBackend, error) {
	binary := strings.TrimSpace(cfg.Binary)
	if binary == "" {
		binary = "podman"
	}
	cli := cfg.CLI
	if cli == nil {
		cli = NewExecCLI(cfg.Binary)
	}
	timeout := cfg.OperationTimeout
	if timeout <= 0 {
		timeout = defaultOperationTimeout
	}
	if timeout > time.Minute {
		return nil, fmt.Errorf("%w: operation timeout is outside the compiled bound", ErrSpecInvalid)
	}
	return &PodmanBackend{binary: binary, cli: cli, operationTimeout: timeout, active: make(map[string]bool)}, nil
}

// markActive records one run's container as in flight so a concurrent sweep
// leaves it alone.
func (b *PodmanBackend) markActive(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.active == nil {
		b.active = make(map[string]bool)
	}
	b.active[name] = true
}

// releaseActive forgets one finished run's container.
func (b *PodmanBackend) releaseActive(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.active, name)
}

// isActive reports whether name belongs to a run this backend is executing.
func (b *PodmanBackend) isActive(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active[name]
}

// Probe reports whether the podman client answers. A failing probe is
// ErrSandboxUnavailable, never a fallback to a bare-host run.
func (b *PodmanBackend) Probe(ctx context.Context) (BackendInfo, error) {
	probeCtx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	stdout, code, err := b.cli.Output(probeCtx, []string{b.binary, "version", "--format", "{{.Client.Version}}"})
	if err != nil || code != 0 {
		return BackendInfo{}, ErrSandboxUnavailable
	}
	version := strings.TrimSpace(string(stdout))
	if version == "" {
		return BackendInfo{}, ErrSandboxUnavailable
	}
	return BackendInfo{Version: version}, nil
}

// Sweep removes containers owned by this seam (managed label only). It never
// touches an unrelated container and it skips the containers of runs this
// backend is still executing, so a startup/periodic sweep cannot kill a live
// command. The report says how many were removed and how many live runs were
// left alone instead of claiming a clean host.
func (b *PodmanBackend) Sweep(ctx context.Context) (SweepReport, error) {
	sweepCtx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	args := []string{b.binary, "ps", "-a",
		"--filter", "label=" + managedLabel + "=" + managedLabelValue,
		"--format", "{{.Names}}"}
	stdout, code, err := b.cli.Output(sweepCtx, args)
	if err != nil || code != 0 {
		return SweepReport{}, ErrSandboxUnavailable
	}
	report := SweepReport{}
	for _, name := range strings.Fields(string(stdout)) {
		if !sweepID.MatchString(name) {
			report.Notes = append(report.Notes, "sweep_listing_bad_name")
			continue
		}
		if b.isActive(name) {
			report.SkippedActive++
			report.Notes = append(report.Notes, "sweep_skipped_active_run")
			continue
		}
		if b.removeByID(ctx, name) {
			report.Removed++
		} else {
			report.Notes = append(report.Notes, "sweep_remove_unconfirmed")
		}
	}
	return report, nil
}

// Run executes one decided spec to completion. A normal exit returns the honest
// result; a watchdog timeout, a caller cancellation or an output cap kills the
// container, waits for the client, force-removes the container and reports a
// cleanup fact. A start failure is ErrSandboxUnavailable-classified. The
// container name is registered as active for the duration so a concurrent sweep
// cannot remove it.
func (b *PodmanBackend) Run(ctx context.Context, spec RunSpec) (RunResult, error) {
	start := time.Now()
	argv, err := BuildRunArgv(b.binary, spec)
	if err != nil {
		return RunResult{}, err
	}
	name := spec.ContainerName()
	b.markActive(name)
	defer b.releaseActive(name)
	stdout := newCollector(spec.OutputCap)
	stderr := newCollector(spec.OutputCap)
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	done := make(chan cliOutcome, 1)
	go func() {
		exitCode, runErr := b.cli.RunWithStreams(runCtx, argv, stdout, stderr)
		done <- cliOutcome{exitCode: exitCode, err: runErr}
	}()
	outcome, killReason := b.watch(ctx, spec.Timeout, stdout, stderr, done)
	cleanup := CleanupReport{}
	if killReason == KillNormal {
		if outcome.err == nil {
			// The `--rm` contract removes the container as the client exits
			// normally.
			cleanup.ContainerRemoved = true
		} else {
			// The client could not even start: the run is a backend failure and
			// no removal was observed.
			killReason = KillBackendError
			cleanup.Notes = []string{"container_start_unconfirmed"}
		}
	} else {
		outcome = b.terminate(name, done, cancelRun)
		cleanup = b.removeContainer(name)
	}
	result := RunResult{
		ExitCode:   outcome.exitCode,
		Stdout:     stdout.Stream(),
		Stderr:     stderr.Stream(),
		KillReason: killReason,
		Duration:   time.Since(start),
		Cleanup:    cleanup,
	}
	result.Enforcement = enforcementFacts(cleanup)
	result.Classification = classifyAttempt(result, outcome.err)
	return result, nil
}

// cliOutcome is one finished podman client invocation.
type cliOutcome struct {
	exitCode int
	err      error
}

// watch blocks until the client exits or a host-side stop condition fires. The
// returned reason is the classification authority of the run.
func (b *PodmanBackend) watch(ctx context.Context, timeout time.Duration, stdout, stderr *collector, done <-chan cliOutcome) (cliOutcome, KillReason) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case outcome := <-done:
		return outcome, KillNormal
	case <-ctx.Done():
		return cliOutcome{exitCode: -1}, KillCancelled
	case <-timer.C:
		return cliOutcome{exitCode: -1}, KillTimeout
	case <-stdout.Capped():
		return cliOutcome{exitCode: -1}, KillOutputCap
	case <-stderr.Capped():
		return cliOutcome{exitCode: -1}, KillOutputCap
	}
}

// terminate kills the container (not just the client), waits for the client and
// only then cancels the client context. The order is the lesson of spike §0
// pitfall 1: a killed client leaves a running container behind.
func (b *PodmanBackend) terminate(name string, done <-chan cliOutcome, cancelRun context.CancelFunc) cliOutcome {
	killCtx, cancelKill := context.WithTimeout(context.Background(), b.operationTimeout)
	_, _, _ = b.cli.Output(killCtx, []string{b.binary, "kill", name})
	cancelKill()
	if outcome, finished := awaitClient(done, b.operationTimeout); finished {
		return outcome
	}
	cancelRun()
	if outcome, finished := awaitClient(done, b.operationTimeout); finished {
		return outcome
	}
	return cliOutcome{exitCode: -1, err: errKillWait}
}

func awaitClient(done <-chan cliOutcome, wait time.Duration) (cliOutcome, bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case outcome := <-done:
		return outcome, true
	case <-timer.C:
		return cliOutcome{}, false
	}
}

// removeContainer force-removes one container and reports whether the container
// is gone. `--rm` may already have removed it after the client exited, so a
// failed `podman rm -f` is checked against the container existence instead of
// being reported as an unconfirmed cleanup. A container that is still present
// after the failed remove stays unconfirmed and the sweep remains the
// best-effort backstop.
func (b *PodmanBackend) removeContainer(name string) CleanupReport {
	ctx, cancel := context.WithTimeout(context.Background(), b.operationTimeout)
	defer cancel()
	_, code, err := b.cli.Output(ctx, []string{b.binary, "rm", "-f", name})
	if err == nil && code == 0 {
		return CleanupReport{ContainerRemoved: true}
	}
	if b.containerAbsent(ctx, name) {
		return CleanupReport{ContainerRemoved: true, Notes: []string{"container_already_gone"}}
	}
	return CleanupReport{Notes: []string{"container_remove_unconfirmed"}}
}

// containerAbsent reports whether podman confirms the container no longer
// exists. `podman container exists` exits 0 for an existing container and 1 for
// a missing one.
func (b *PodmanBackend) containerAbsent(ctx context.Context, name string) bool {
	_, code, err := b.cli.Output(ctx, []string{b.binary, "container", "exists", name})
	return err == nil && code != 0
}

// removeByID removes one container id found by a sweep.
func (b *PodmanBackend) removeByID(ctx context.Context, id string) bool {
	removeCtx, cancel := context.WithTimeout(ctx, b.operationTimeout)
	defer cancel()
	_, code, err := b.cli.Output(removeCtx, []string{b.binary, "rm", "-f", id})
	return err == nil && code == 0
}
