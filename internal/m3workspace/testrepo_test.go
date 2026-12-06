// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// requireGit fails the test when no real git executable is available. The M3
// tests never mock Git behaviour: every worktree, diff, status and cleanup fact
// is produced by the real program on a temporary real repository.
func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("m3workspace tests require a real git executable on PATH: %v", err)
	}
	if os.Getenv("GIT_CONFIG_NOSYSTEM") == "" {
		// Isolate the machine Git configuration so a host-level core.autocrlf or
		// line-ending policy cannot change fixture bytes. The fixtures still use
		// the real Git program; only its configuration is pinned.
		global := filepath.Join(t.TempDir(), "gitconfig")
		if err := os.WriteFile(global, nil, 0o644); err != nil {
			t.Fatalf("create isolated git config: %v", err)
		}
		t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
		t.Setenv("GIT_CONFIG_GLOBAL", global)
		t.Setenv("GIT_CONFIG_SYSTEM", global)
	}
}

// gitFixture runs one real git command in dir with deterministic identity.
func gitFixture(t *testing.T, dir string, args ...string) string {
	t.Helper()
	requireGit(t)
	commandArgs := append([]string{
		"-c", "user.name=M3 Test",
		"-c", "user.email=m3@example.com",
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

// commitTestFile writes path and commits it on the current branch.
func commitTestFile(t *testing.T, repo, rel, content string) string {
	t.Helper()
	writeTestFile(t, filepath.Join(repo, filepath.FromSlash(rel)), content)
	gitFixture(t, repo, "add", "-A")
	gitFixture(t, repo, "commit", "-q", "-m", "update "+rel)
	return headOf(t, repo)
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent of %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func headOf(t *testing.T, repo string) string {
	t.Helper()
	return gitFixture(t, repo, "rev-parse", "HEAD")
}

func commitCount(t *testing.T, repo string) string {
	t.Helper()
	return gitFixture(t, repo, "rev-list", "--count", "HEAD")
}

// newTestHost builds a host whose worktree base is an empty temporary directory.
func newTestHost(t *testing.T) *Host {
	t.Helper()
	host, err := NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	return host
}

// openTestTask opens a task and registers cleanup, so a failed assertion never
// leaves a registered worktree behind.
func openTestTask(t *testing.T, repo string, writeSet WriteSet) *Task {
	t.Helper()
	return openTestTaskAt(t, newTestHost(t), repo, headOf(t, repo), writeSet)
}

func openTestTaskAt(t *testing.T, host *Host, repo, baseline string, writeSet WriteSet) *Task {
	t.Helper()
	task, err := host.Open(t.Context(), TaskSpec{
		TaskID:         "task-1",
		TargetRepo:     repo,
		BaselineCommit: baseline,
		WriteSet:       writeSet,
	})
	if err != nil {
		t.Fatalf("Host.Open: %v", err)
	}
	t.Cleanup(func() {
		// The test's own context is cancelled before cleanup runs, so cleanup
		// uses the background context.
		if err := task.Close(context.Background()); err != nil {
			t.Errorf("task.Close: %v", err)
		}
	})
	return task
}

// registeredWorktrees returns the Git-registered worktrees of one repository.
func registeredWorktrees(t *testing.T, host *Host, repo string) []string {
	t.Helper()
	entries, err := host.worktreeList(context.Background(), repo)
	if err != nil {
		t.Fatalf("worktree list: %v", err)
	}
	return entries
}

// containsPath reports whether paths contains target, normalizing separators and
// case for Windows Git output.
func containsPath(paths []string, target string) bool {
	want := cleanGitPath(target)
	for _, path := range paths {
		if strings.EqualFold(cleanGitPath(path), want) {
			return true
		}
	}
	return false
}

// execute runs one write tool call with its JSON arguments.
func execute(t *testing.T, task *Task, tool, arguments string) Result {
	t.Helper()
	return task.Tools().Execute(tool, []byte(arguments))
}

// decodeOutput decodes a successful tool output into the canonical file shape.
func decodeOutput(t *testing.T, result Result) fileOutput {
	t.Helper()
	if !result.OK {
		t.Fatalf("tool %s failed: %+v", result.Tool, result.Error)
	}
	var output fileOutput
	if err := json.Unmarshal(result.Output, &output); err != nil {
		t.Fatalf("decode output of %s: %v", result.Tool, err)
	}
	return output
}

// treeFingerprint hashes every file below dir except the administrative .git
// directory, so "zero writes" is a mechanical fact instead of a claim.
func treeFingerprint(t *testing.T, dir string) string {
	t.Helper()
	var entries []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			return relErr
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		sum := sha256.Sum256(body)
		entries = append(entries, filepath.ToSlash(rel)+":"+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatalf("fingerprint %s: %v", dir, err)
	}
	sort.Strings(entries)
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return hex.EncodeToString(sum[:])
}

// newRepoWithSubmodule creates a main repository with one real submodule and
// returns the main repository, the submodule work tree and the gitlink SHA.
func newRepoWithSubmodule(t *testing.T) (mainRepo, subRepo, subSHA string) {
	t.Helper()
	sub := initTestRepo(t)
	main := t.TempDir()
	gitFixture(t, main, "init", "-q", "-b", "main")
	writeTestFile(t, filepath.Join(main, "readme.txt"), "main repository\n")
	gitFixture(t, main, "add", "-A")
	gitFixture(t, main, "commit", "-q", "-m", "base")
	gitFixture(t, main, "submodule", "add", sub, "modules/sub")
	gitFixture(t, main, "commit", "-q", "-m", "add submodule")
	subPath := filepath.Join(main, "modules", "sub")
	return main, subPath, headOf(t, subPath)
}
