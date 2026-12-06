// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package m3verify

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
)

// unixOwnedProcess is one POSIX process group. It is the non-Windows fallback of
// the Job Object ownership container: the root is started as a group leader and
// termination signals the whole group.
type unixOwnedProcess struct {
	cmd           *exec.Cmd
	pgid          int
	stdoutCapture *outputCapture
	stderrCapture *outputCapture

	mu       sync.Mutex
	released bool

	waitOnce sync.Once
	exitCode int
	waitErr  error
}

// startOwnedProcess starts the root process in its own process group.
func startOwnedProcess(spec processSpec) (ownedProcess, error) {
	stdoutCapture := newOutputCapture()
	stderrCapture := newOutputCapture()
	command := exec.Command(spec.Program, spec.Args...)
	command.Dir = spec.Dir
	command.Env = spec.Env
	command.Stdout = stdoutCapture
	command.Stderr = stderrCapture
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		return nil, err
	}
	return &unixOwnedProcess{
		cmd:           command,
		pgid:          command.Process.Pid,
		stdoutCapture: stdoutCapture,
		stderrCapture: stderrCapture,
	}, nil
}

// wait implements ownedProcess.
func (p *unixOwnedProcess) wait() (int, error) {
	p.waitOnce.Do(func() {
		err := p.cmd.Wait()
		if err == nil {
			p.exitCode = 0
			return
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			p.exitCode = exitErr.ExitCode()
			return
		}
		p.exitCode = -1
		p.waitErr = err
	})
	return p.exitCode, p.waitErr
}

// stdout implements ownedProcess.
func (p *unixOwnedProcess) stdout() outputSnapshot { return p.stdoutCapture.snapshot() }

// stderr implements ownedProcess.
func (p *unixOwnedProcess) stderr() outputSnapshot { return p.stderrCapture.snapshot() }

// terminate implements ownedProcess by SIGKILLing the whole process group.
func (p *unixOwnedProcess) terminate() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.released {
		return errors.New("process group is already released")
	}
	return syscall.Kill(-p.pgid, syscall.SIGKILL)
}

// activeProcesses implements ownedProcess by probing the process group.
func (p *unixOwnedProcess) activeProcesses() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.released {
		return 0, errors.New("process group is already released")
	}
	err := syscall.Kill(-p.pgid, 0)
	switch {
	case err == nil:
		return 1, nil
	case errors.Is(err, syscall.ESRCH):
		return 0, nil
	default:
		return -1, err
	}
}

// release implements ownedProcess. A POSIX process group has no kernel handle to
// close; the zero-live-process observation is the release evidence.
func (p *unixOwnedProcess) release() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.released = true
	return nil
}

// ownership implements ownedProcess.
func (p *unixOwnedProcess) ownership() ownershipFacts {
	return ownershipFacts{Kind: "unix_process_group", Created: true, KillOnClose: false}
}
