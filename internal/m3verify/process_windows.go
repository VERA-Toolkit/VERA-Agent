// SPDX-License-Identifier: Apache-2.0

//go:build windows

package m3verify

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ntdll is used only to resume the suspended process after it has been assigned
// to its Job Object. Go's os/exec does not expose the primary thread handle, so
// NtResumeProcess (which resumes every thread of the process) is the documented
// way to start a process whose ownership was fixed while it was suspended.
var (
	ntdllModule     = windows.NewLazySystemDLL("ntdll.dll")
	ntResumeProcess = ntdllModule.NewProc("NtResumeProcess")
)

// jobBasicAccountingInformation is JOBOBJECT_BASIC_ACCOUNTING_INFORMATION. x/sys
// does not define it, so it is declared here with the Windows ABI layout used by
// QueryInformationJobObject(JobObjectBasicAccountingInformation).
type jobBasicAccountingInformation struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

// windowsOwnedProcess is one Windows Job Object plus its root process.
type windowsOwnedProcess struct {
	job           windows.Handle
	cmd           *exec.Cmd
	stdoutCapture *outputCapture
	stderrCapture *outputCapture

	mu       sync.Mutex
	released bool

	waitOnce sync.Once
	exitCode int
	waitErr  error
}

// startOwnedProcess creates the kill-on-close Job Object, creates the root
// process suspended, assigns it to the job and only then resumes it. Because the
// root cannot run before the assignment, no descendant can ever be created
// outside the job.
func startOwnedProcess(spec processSpec) (ownedProcess, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create job object: %w", err)
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)),
		uint32(unsafe.Sizeof(limits)),
	); err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("configure job object: %w", err)
	}
	stdoutCapture := newOutputCapture()
	stderrCapture := newOutputCapture()
	command := exec.Command(spec.Program, spec.Args...)
	command.Dir = spec.Dir
	command.Env = spec.Env
	command.Stdout = stdoutCapture
	command.Stderr = stderrCapture
	command.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_SUSPENDED | windows.CREATE_NEW_PROCESS_GROUP,
	}
	if err := command.Start(); err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("start process: %w", err)
	}
	processHandle, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_SUSPEND_RESUME,
		false,
		uint32(command.Process.Pid),
	)
	if err != nil {
		return abortSuspendedStart(command, job, 0, fmt.Errorf("open suspended process: %w", err))
	}
	defer windows.CloseHandle(processHandle)
	if err := windows.AssignProcessToJobObject(job, processHandle); err != nil {
		return abortSuspendedStart(command, job, processHandle, fmt.Errorf("assign process to job object: %w", err))
	}
	if err := resumeProcess(processHandle); err != nil {
		return abortSuspendedStart(command, job, processHandle, err)
	}
	return &windowsOwnedProcess{
		job:           job,
		cmd:           command,
		stdoutCapture: stdoutCapture,
		stderrCapture: stderrCapture,
	}, nil
}

// abortSuspendedStart kills the still-suspended root, reaps it and releases the
// job so a failed start never leaves a runnable or unreaped process behind.
func abortSuspendedStart(command *exec.Cmd, job windows.Handle, processHandle windows.Handle, cause error) (ownedProcess, error) {
	if processHandle != 0 {
		_ = windows.TerminateProcess(processHandle, 1)
	}
	if command.Process != nil {
		_ = command.Process.Kill()
	}
	_ = command.Wait()
	_ = windows.CloseHandle(job)
	return nil, cause
}

// resumeProcess resumes every thread of the suspended process.
func resumeProcess(processHandle windows.Handle) error {
	status, _, _ := ntResumeProcess.Call(uintptr(processHandle))
	if status != 0 {
		return fmt.Errorf("resume suspended process: NTSTATUS 0x%x", uint32(status))
	}
	return nil
}

// wait implements ownedProcess.
func (p *windowsOwnedProcess) wait() (int, error) {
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
func (p *windowsOwnedProcess) stdout() outputSnapshot { return p.stdoutCapture.snapshot() }

// stderr implements ownedProcess.
func (p *windowsOwnedProcess) stderr() outputSnapshot { return p.stderrCapture.snapshot() }

// terminate implements ownedProcess: it terminates every process still owned by
// the Job Object, not just the root process.
func (p *windowsOwnedProcess) terminate() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.released {
		return errors.New("job object is already released")
	}
	return windows.TerminateJobObject(p.job, 1)
}

// activeProcesses implements ownedProcess using the job accounting information.
func (p *windowsOwnedProcess) activeProcesses() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.released {
		return 0, errors.New("job object is already released")
	}
	var accounting jobBasicAccountingInformation
	if err := windows.QueryInformationJobObject(
		p.job,
		windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&accounting)),
		uint32(unsafe.Sizeof(accounting)),
		nil,
	); err != nil {
		return -1, err
	}
	return int(accounting.ActiveProcesses), nil
}

// release implements ownedProcess. Closing the handle is the documented final
// containment step: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE is set, so a handle that
// is closed while a process is somehow still owned kills that process. The caller
// records the entry unknown when the zero-live-process observation was missing,
// so this close-as-final-kill case is never reported as a proven cleanup.
func (p *windowsOwnedProcess) release() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.released {
		return nil
	}
	p.released = true
	return windows.CloseHandle(p.job)
}

// ownership implements ownedProcess.
func (p *windowsOwnedProcess) ownership() ownershipFacts {
	return ownershipFacts{Kind: "windows_job_object", Created: true, KillOnClose: true}
}
