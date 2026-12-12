// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

// CLI is the injectable command seam of the podman backend. It exists so the
// backend's watchdog, kill, cleanup, sweep and classification can be unit-tested
// against a scripted process without podman on the test host. The only
// production implementation is ExecCLI.
type CLI interface {
	// RunWithStreams runs one CLI invocation and writes its streams to the
	// given writers. It returns the process exit code; the returned error is
	// only for a failure that produced no exit code (for example a missing
	// binary).
	RunWithStreams(ctx context.Context, argv []string, stdout, stderr io.Writer) (int, error)
	// Output runs one CLI invocation and captures its stdout. It returns the
	// exit code and, like RunWithStreams, an error only for a start failure.
	Output(ctx context.Context, argv []string) (stdout []byte, exitCode int, err error)
}

// ExecCLI runs the podman CLI as a real child process. The host process is
// killed when the context ends, but the authoritative kill of a run is the
// container kill performed by the backend: killing the client alone leaves the
// container running (spike §0 pitfall 1).
type ExecCLI struct {
	// path is the podman executable; empty means "podman" resolved on PATH.
	path string
	// waitDelay bounds how long a cancelled process may linger after its kill.
	waitDelay time.Duration
}

// NewExecCLI returns the real process CLI. An empty path resolves podman on
// PATH at execution time.
func NewExecCLI(path string) ExecCLI {
	return ExecCLI{path: path, waitDelay: 5 * time.Second}
}

func (e ExecCLI) executable() string {
	if e.path == "" {
		return "podman"
	}
	return e.path
}

func (e ExecCLI) wait() time.Duration {
	if e.waitDelay <= 0 {
		return 5 * time.Second
	}
	return e.waitDelay
}

// RunWithStreams implements CLI.
func (e ExecCLI) RunWithStreams(ctx context.Context, argv []string, stdout, stderr io.Writer) (int, error) {
	if len(argv) == 0 {
		return -1, errors.New("sandbox: empty podman argv")
	}
	command := exec.CommandContext(ctx, e.executable(), argv[1:]...)
	command.Stdout = stdout
	command.Stderr = stderr
	command.WaitDelay = e.wait()
	err := command.Run()
	return exitCodeOf(err)
}

// Output implements CLI.
func (e ExecCLI) Output(ctx context.Context, argv []string) ([]byte, int, error) {
	if len(argv) == 0 {
		return nil, -1, errors.New("sandbox: empty podman argv")
	}
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, e.executable(), argv[1:]...)
	command.Stdout = &stdout
	command.Stderr = &stderr
	command.WaitDelay = e.wait()
	err := command.Run()
	code, err := exitCodeOf(err)
	return stdout.Bytes(), code, err
}

// exitCodeOf maps a finished child into an exit code. A process killed by a
// signal reports its platform exit code; the backend never derives a kill
// reason from it (spike §0 pitfall 3).
func exitCodeOf(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return -1, err
}
