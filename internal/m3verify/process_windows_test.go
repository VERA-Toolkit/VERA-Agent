// SPDX-License-Identifier: Apache-2.0

//go:build windows

package m3verify

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestWindowsJobObjectTerminatesProcessTree proves the D6 boundary with real
// processes: the helper root spawns a child, the entry times out, and the owned
// Job Object kills both processes before release.
func TestWindowsJobObjectTerminatesProcessTree(t *testing.T) {
	task, candidate := candidateFixture(t)
	pidDir := t.TempDir()
	rootPIDFile := filepath.Join(pidDir, "root.pid")
	childPIDFile := filepath.Join(pidDir, "child.pid")
	entry := helperEntry(t, "check", EntryKindCheckScript, "spawn", 3*time.Second,
		"M3VERIFY_ROOT_PID_FILE="+rootPIDFile,
		"M3VERIFY_CHILD_PID_FILE="+childPIDFile,
	)
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  Manifest{Entries: []Entry{entry}},
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeTimedOut {
		t.Fatalf("outcome = %s, reasons = %v", result.Outcome, result.Reasons)
	}
	evidence := result.Entries[0].Termination
	if evidence == nil {
		t.Fatal("no termination evidence")
	}
	if evidence.Kind != "windows_job_object" || !evidence.JobCreated || !evidence.KillOnClose {
		t.Fatalf("ownership facts = %+v", evidence)
	}
	if !evidence.Terminated || !evidence.ZeroObserved || !evidence.Released {
		t.Fatalf("termination facts = %+v", evidence)
	}
	if evidence.ActiveBefore < 2 {
		t.Fatalf("job did not report both processes before termination: %+v", evidence)
	}
	rootPID := readPIDFile(t, rootPIDFile)
	childPID := readPIDFile(t, childPIDFile)
	if rootPID == childPID {
		t.Fatal("helper wrote the same pid for root and child")
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !windowsProcessAlive(rootPID) && !windowsProcessAlive(childPID) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("owned process tree is still alive after release: root=%d alive=%t child=%d alive=%t",
		rootPID, windowsProcessAlive(rootPID), childPID, windowsProcessAlive(childPID))
}

// readPIDFile reads one pid file written by the helper process.
func readPIDFile(t *testing.T, path string) int {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pid file %s: %v", path, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil || pid <= 0 {
		t.Fatalf("parse pid file %s: %v", path, err)
	}
	return pid
}

// windowsProcessAlive reports whether a pid still names a live process.
func windowsProcessAlive(pid int) bool {
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	event, err := windows.WaitForSingleObject(handle, 0)
	if err != nil {
		return true
	}
	return event == uint32(windows.WAIT_TIMEOUT)
}
