// SPDX-License-Identifier: Apache-2.0

package m3precheck

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// requireGit fails the test when no real git executable is available. Precheck
// tests never mock Git: the candidate facts come from a temporary real Git
// repository.
func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("m3precheck tests require a real git executable on PATH: %v", err)
	}
	if os.Getenv("GIT_CONFIG_NOSYSTEM") == "" {
		global := filepath.Join(t.TempDir(), "gitconfig")
		if err := os.WriteFile(global, nil, 0o644); err != nil {
			t.Fatalf("create isolated git config: %v", err)
		}
		t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
		t.Setenv("GIT_CONFIG_GLOBAL", global)
		t.Setenv("GIT_CONFIG_SYSTEM", global)
	}
}

// gitFixture runs one real git command with a deterministic identity.
func gitFixture(t *testing.T, dir string, args ...string) string {
	t.Helper()
	requireGit(t)
	commandArgs := append([]string{
		"-c", "user.name=M3 Precheck Test",
		"-c", "user.email=m3-precheck@example.com",
		"-c", "protocol.file.allow=always",
	}, args...)
	command := exec.Command("git", commandArgs...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "PAGER=cat")
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

// initTestRepo creates one temporary real Git repository with a base commit.
func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitFixture(t, dir, "init", "-q", "-b", "main")
	writeTestFile(t, filepath.Join(dir, "readme.txt"), "hello\n")
	gitFixture(t, dir, "add", "-A")
	gitFixture(t, dir, "commit", "-q", "-m", "base")
	return dir
}

// writeTestFile writes one fixture file, creating its parent directories.
func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent of %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// openTestTask opens one task in a temporary host and registers cleanup.
func openTestTask(t *testing.T, repo string, writeSet m3workspace.WriteSet) *m3workspace.Task {
	t.Helper()
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	task, err := host.Open(t.Context(), m3workspace.TaskSpec{
		TaskID:         "task-1",
		TargetRepo:     repo,
		BaselineCommit: gitFixture(t, repo, "rev-parse", "HEAD"),
		WriteSet:       writeSet,
	})
	if err != nil {
		t.Fatalf("Host.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := task.Close(context.Background()); err != nil {
			t.Errorf("task.Close: %v", err)
		}
	})
	return task
}

// executeTool runs one M3 write tool and fails the test on a refusal.
func executeTool(t *testing.T, task *m3workspace.Task, tool, arguments string) {
	t.Helper()
	result := task.Tools().Execute(tool, []byte(arguments))
	if !result.OK {
		t.Fatalf("tool %s was refused: %+v", tool, result.Error)
	}
}

// markdownCandidate creates a candidate with one modified file and one added
// shell script. The script would create a marker file if it were ever executed;
// the precheck must never execute it.
func markdownCandidate(t *testing.T) (*m3workspace.Task, *m3workspace.Candidate) {
	t.Helper()
	repo := initTestRepo(t)
	task := openTestTask(t, repo, m3workspace.WriteSet{Allow: []string{"readme.txt", "run-me.sh", "second.txt"}})
	version, err := task.FileVersion("readme.txt")
	if err != nil {
		t.Fatalf("FileVersion: %v", err)
	}
	patch := `{"path":"readme.txt","expected_version":"` + version + `","old":"hello","new":"goodbye"}`
	executeTool(t, task, m3workspace.ToolPatchFile, patch)
	executeTool(t, task, m3workspace.ToolCreateFile, `{"path":"run-me.sh","content":"touch /tmp/m3-precheck-marker\n","expected_version":"absent"}`)
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	return task, candidate
}

// gitlinkTextCandidate creates one candidate whose changed path and diff text both
// contain the literal gitlink mode and marker text. A substring check would report
// a false gitlink; the structured manifest fact must not.
func gitlinkTextCandidate(t *testing.T) (*m3workspace.Task, *m3workspace.Candidate) {
	t.Helper()
	repo := initTestRepo(t)
	task := openTestTask(t, repo, m3workspace.WriteSet{Allow: []string{"readme.txt", "notes-160000.md"}})
	version, err := task.FileVersion("readme.txt")
	if err != nil {
		t.Fatalf("FileVersion: %v", err)
	}
	patch := `{"path":"readme.txt","expected_version":"` + version + `","old":"hello","new":"mentions 160000 and Subproject commit"}`
	executeTool(t, task, m3workspace.ToolPatchFile, patch)
	executeTool(t, task, m3workspace.ToolCreateFile, `{"path":"notes-160000.md","content":"mode 160000 is not a gitlink\nSubproject commit\n","expected_version":"absent"}`)
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	return task, candidate
}
