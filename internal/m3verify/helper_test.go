// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMain doubles as the helper process entry point. The verification runner
// starts this same test binary with M3VERIFY_HELPER=1; the helper branches before
// the test framework runs, so tests exercise real child processes without
// depending on a host shell.
func TestMain(m *testing.M) {
	if os.Getenv("M3VERIFY_HELPER") == "1" {
		os.Exit(runHelperProcess())
	}
	os.Exit(m.Run())
}

// runHelperProcess implements the deterministic helper modes.
func runHelperProcess() int {
	switch os.Getenv("M3VERIFY_MODE") {
	case "exit0":
		fmt.Fprint(os.Stdout, "helper stdout ok")
		return 0
	case "exit3":
		fmt.Fprint(os.Stderr, "helper stderr failure")
		return 3
	case "spawn":
		writeHelperPID(os.Getenv("M3VERIFY_ROOT_PID_FILE"))
		executable, err := os.Executable()
		if err != nil {
			fmt.Fprint(os.Stderr, "helper cannot resolve its executable")
			return 4
		}
		child := exec.Command(executable)
		child.Env = append(helperChildEnv(os.Environ()),
			"M3VERIFY_HELPER=1",
			"M3VERIFY_MODE=child",
			"M3VERIFY_CHILD_PID_FILE="+os.Getenv("M3VERIFY_CHILD_PID_FILE"),
		)
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if err := child.Start(); err != nil {
			fmt.Fprint(os.Stderr, "helper cannot spawn its child")
			return 5
		}
		fmt.Fprint(os.Stdout, "helper spawned child")
		time.Sleep(10 * time.Minute)
		return 0
	case "child":
		writeHelperPID(os.Getenv("M3VERIFY_CHILD_PID_FILE"))
		time.Sleep(10 * time.Minute)
		return 0
	case "orphan":
		writeHelperPID(os.Getenv("M3VERIFY_ROOT_PID_FILE"))
		executable, err := os.Executable()
		if err != nil {
			fmt.Fprint(os.Stderr, "helper cannot resolve its executable")
			return 8
		}
		child := exec.Command(executable)
		child.Env = append(helperChildEnv(os.Environ()),
			"M3VERIFY_HELPER=1",
			"M3VERIFY_MODE=child",
			"M3VERIFY_CHILD_PID_FILE="+os.Getenv("M3VERIFY_CHILD_PID_FILE"),
		)
		// The child deliberately does not inherit the root capture pipes: the root
		// exits while the child keeps running, and the wait for the root must not
		// block on a pipe the child still holds open.
		child.Stdout = nil
		child.Stderr = nil
		if err := child.Start(); err != nil {
			fmt.Fprint(os.Stderr, "helper cannot spawn its orphan child")
			return 9
		}
		// Wait until the child has recorded its pid so the test can identify it,
		// then exit naturally with the child still alive.
		childPIDFile := os.Getenv("M3VERIFY_CHILD_PID_FILE")
		if childPIDFile != "" {
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				if _, statErr := os.Stat(childPIDFile); statErr == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		fmt.Fprint(os.Stdout, "helper exited leaving an orphan child")
		return 0
	case "env":
		env := os.Environ()
		sort.Strings(env)
		for _, entry := range env {
			fmt.Fprintln(os.Stdout, entry)
		}
		return 0
	case "writefile":
		if err := os.WriteFile(os.Getenv("M3VERIFY_WRITE_FILE"), []byte("verification artifact\n"), 0o644); err != nil {
			fmt.Fprint(os.Stderr, "helper cannot write the artifact")
			return 6
		}
		return 0
	default:
		fmt.Fprint(os.Stderr, "helper mode is missing")
		return 7
	}
}

// helperChildEnv removes inherited helper-control keys so the grandchild gets
// exactly one M3VERIFY_MODE value.
func helperChildEnv(env []string) []string {
	filtered := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(entry, "M3VERIFY_HELPER=") || strings.HasPrefix(entry, "M3VERIFY_MODE=") || strings.HasPrefix(entry, "M3VERIFY_CHILD_PID_FILE=") {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

// writeHelperPID writes the current process id to path when path is set.
func writeHelperPID(path string) {
	if path == "" {
		return
	}
	_ = os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o644)
}

// helperEntry builds one manifest entry that runs this test binary in helper
// mode. The program is absolute and the environment is explicit, exactly like a
// host-configured check entry.
func helperEntry(t *testing.T, name, kind, mode string, timeout time.Duration, extraEnv ...string) Entry {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	env := append([]string{"M3VERIFY_HELPER=1", "M3VERIFY_MODE=" + mode}, extraEnv...)
	return Entry{
		Name:    name,
		Kind:    kind,
		Program: executable,
		Cwd:     ".",
		Env:     env,
		Timeout: timeout,
	}
}
