// SPDX-License-Identifier: Apache-2.0

package m3verify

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

// requireGit fails the test when no real git executable is available. Every
// verification test uses a real temporary Git repository and a real candidate.
func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("m3verify tests require a real git executable on PATH: %v", err)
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
		"-c", "user.name=M3 Verify Test",
		"-c", "user.email=m3-verify@example.com",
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
	return openTestTaskNamed(t, repo, "task-1", writeSet)
}

// openTestTaskNamed opens one task with an explicit TaskID and registers cleanup.
func openTestTaskNamed(t *testing.T, repo, taskID string, writeSet m3workspace.WriteSet) *m3workspace.Task {
	t.Helper()
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	task, err := host.Open(t.Context(), m3workspace.TaskSpec{
		TaskID:         taskID,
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

// candidateFixture creates one task with one modified tracked file and returns
// the task and its candidate.
func candidateFixture(t *testing.T) (*m3workspace.Task, *m3workspace.Candidate) {
	t.Helper()
	return candidateFixtureNamed(t, "task-1")
}

// candidateFixtureNamed is candidateFixture with an explicit TaskID.
func candidateFixtureNamed(t *testing.T, taskID string) (*m3workspace.Task, *m3workspace.Candidate) {
	t.Helper()
	repo := initTestRepo(t)
	task := openTestTaskNamed(t, repo, taskID, m3workspace.WriteSet{Allow: []string{"readme.txt", "artifact.txt", "scripts/"}})
	version, err := task.FileVersion("readme.txt")
	if err != nil {
		t.Fatalf("FileVersion: %v", err)
	}
	patch := `{"path":"readme.txt","expected_version":"` + version + `","old":"hello","new":"goodbye"}`
	result := task.Tools().Execute(m3workspace.ToolPatchFile, []byte(patch))
	if !result.OK {
		t.Fatalf("patch_file: %+v", result.Error)
	}
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	return task, candidate
}

// bashPath resolves a real bash executable for the target check-script test.
func bashPath(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no real bash executable is available for the check-script test")
	}
	return path
}
