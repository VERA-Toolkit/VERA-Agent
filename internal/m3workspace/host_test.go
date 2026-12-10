// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestOpenCreatesDetachedWorktreeAtBaseline proves AC1's view half: one detached
// worktree per task at the resolved baseline commit, and the target repository
// work tree untouched.
func TestOpenCreatesDetachedWorktreeAtBaseline(t *testing.T) {
	repo := initTestRepo(t)
	baseline := headOf(t, repo)
	host := newTestHost(t)
	task := openTestTaskAt(t, host, repo, baseline, WriteSet{Allow: []string{"readme.txt"}})

	if task.BaselineCommit() != baseline {
		t.Fatalf("baseline = %s, want %s", task.BaselineCommit(), baseline)
	}
	if task.ID() != "task-1" {
		t.Fatalf("task id = %q", task.ID())
	}
	if strings.EqualFold(filepath.Clean(task.Worktree()), filepath.Clean(repo)) {
		t.Fatalf("worktree must not be the target repository work tree")
	}
	if !pathWithin(host.base, task.Worktree()) {
		t.Fatalf("worktree %s is not below the host base %s", task.Worktree(), host.base)
	}
	readme, err := os.ReadFile(filepath.Join(task.Worktree(), "readme.txt"))
	if err != nil || string(readme) != "hello\n" {
		t.Fatalf("worktree checkout = %q, err = %v", readme, err)
	}
	if head := gitFixture(t, task.Worktree(), "rev-parse", "HEAD"); head != baseline {
		t.Fatalf("worktree HEAD = %s, want baseline %s", head, baseline)
	}
	// A detached worktree has no symbolic HEAD.
	if err := exec.Command("git", "-C", task.Worktree(), "symbolic-ref", "-q", "HEAD").Run(); err == nil {
		t.Fatalf("worktree HEAD must be detached, but symbolic-ref succeeded")
	}
	if registered := registeredWorktrees(t, host, repo); !containsPath(registered, task.Worktree()) {
		t.Fatalf("worktree registration not found in %v", registered)
	}
	if head := headOf(t, repo); head != baseline {
		t.Fatalf("target repository HEAD moved to %s", head)
	}
	if status := gitFixture(t, repo, "status", "--porcelain"); status != "" {
		t.Fatalf("target repository work tree is dirty: %q", status)
	}
}

// TestOpenAcceptsAbbreviatedBaseline proves the recorded baseline is the resolved
// full commit, not the caller's short form.
func TestOpenAcceptsAbbreviatedBaseline(t *testing.T) {
	repo := initTestRepo(t)
	full := headOf(t, repo)
	task := openTestTaskAt(t, newTestHost(t), repo, full[:12], WriteSet{Allow: []string{"readme.txt"}})
	if task.BaselineCommit() != full {
		t.Fatalf("baseline = %s, want resolved %s", task.BaselineCommit(), full)
	}
}

// TestCloseRemovesWorktreeAndIsIdempotent proves AC1's cleanup half: no worktree
// directory and no Git registration remain, and closing twice is safe.
func TestCloseRemovesWorktreeAndIsIdempotent(t *testing.T) {
	repo := initTestRepo(t)
	baseline := headOf(t, repo)
	host := newTestHost(t)
	task, err := host.Open(t.Context(), TaskSpec{
		TaskID:         "cleanup",
		TargetRepo:     repo,
		BaselineCommit: baseline,
		WriteSet:       WriteSet{Allow: []string{"readme.txt"}},
	})
	if err != nil {
		t.Fatalf("Host.Open: %v", err)
	}
	worktree := task.Worktree()
	if err := task.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(worktree); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worktree directory still exists (err=%v)", err)
	}
	if registered := registeredWorktrees(t, host, repo); containsPath(registered, worktree) {
		t.Fatalf("worktree is still registered: %v", registered)
	}
	if head := headOf(t, repo); head != baseline {
		t.Fatalf("target repository HEAD moved to %s", head)
	}
	if err := task.Close(t.Context()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := task.Candidate(t.Context()); !errors.Is(err, ErrTaskClosed) {
		t.Fatalf("Candidate on a closed task = %v, want ErrTaskClosed", err)
	}
	result := task.Tools().Execute(ToolCreateFile, []byte(`{"path":"readme.txt","content":"x","expected_version":"absent"}`))
	if result.OK || result.Error == nil || result.Error.Code != CodeWriteFailed {
		t.Fatalf("write on a closed task = %+v", result)
	}
}

// TestConcurrentCloseAndReadsStayConsistent exercises the task lifecycle from
// several goroutines: concurrent Closes must all succeed (Close is idempotent)
// while concurrent reads either observe the open task or the closed-task
// refusal, never a half-closed worktree. It is the m3workspace part of the
// run-lifecycle -race coverage (#354).
func TestConcurrentCloseAndReadsStayConsistent(t *testing.T) {
	repo := initTestRepo(t)
	baseline := headOf(t, repo)
	host := newTestHost(t)
	task := openTestTaskAt(t, host, repo, baseline, WriteSet{Allow: []string{"readme.txt"}})
	worktree := task.Worktree()

	const closers = 4
	const readers = 8
	closeResults := make(chan error, closers)
	readResults := make(chan error, readers)
	var wg sync.WaitGroup
	wg.Add(closers + readers)
	for i := 0; i < closers; i++ {
		go func() {
			defer wg.Done()
			closeResults <- task.Close(context.Background())
		}()
	}
	for i := 0; i < readers; i++ {
		go func() {
			defer wg.Done()
			_, err := task.Candidate(context.Background())
			readResults <- err
		}()
	}
	wg.Wait()
	close(closeResults)
	close(readResults)

	for err := range closeResults {
		if err != nil {
			t.Fatalf("concurrent Close: %v", err)
		}
	}
	for err := range readResults {
		if err != nil && !errors.Is(err, ErrTaskClosed) {
			t.Fatalf("concurrent Candidate = %v; want a candidate or ErrTaskClosed", err)
		}
	}
	if _, err := os.Stat(worktree); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worktree directory still exists after the concurrent closes (err=%v)", err)
	}
	if registered := registeredWorktrees(t, host, repo); containsPath(registered, worktree) {
		t.Fatalf("worktree is still registered after the concurrent closes: %v", registered)
	}
}

// TestOpenRejectsInvalidSpecsNoResidue proves every host-side rejection is
// fail-closed and leaves no worktree behind.
func TestOpenRejectsInvalidSpecsNoResidue(t *testing.T) {
	repo := initTestRepo(t)
	base := t.TempDir()
	host, err := NewHost(base)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	cases := []struct {
		name string
		spec TaskSpec
		want error
	}{
		{"missing task id", TaskSpec{TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTaskSpecInvalid},
		{"path-like task id", TaskSpec{TaskID: "../evil", TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTaskSpecInvalid},
		{"dot task id", TaskSpec{TaskID: ".", TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTaskSpecInvalid},
		{"dotdot task id", TaskSpec{TaskID: "..", TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTaskSpecInvalid},
		{"spaced task id", TaskSpec{TaskID: "task 1", TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTaskSpecInvalid},
		{"over-long task id", TaskSpec{TaskID: strings.Repeat("a", 65), TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTaskSpecInvalid},
		{"empty write set", TaskSpec{TaskID: "t", TargetRepo: repo, BaselineCommit: headOf(t, repo)}, ErrWriteSetInvalid},
		{"absolute allow pattern", TaskSpec{TaskID: "t", TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"/etc/passwd"}}}, ErrWriteSetInvalid},
		{"escaping allow pattern", TaskSpec{TaskID: "t", TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"../outside"}}}, ErrWriteSetInvalid},
		{"invalid baseline", TaskSpec{TaskID: "t", TargetRepo: repo, BaselineCommit: "does-not-exist", WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrBaselineInvalid},
		{"non absolute target", TaskSpec{TaskID: "t", TargetRepo: "relative/repo", BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTargetRepoInvalid},
		{"plain directory target", TaskSpec{TaskID: "t", TargetRepo: t.TempDir(), BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTargetRepoInvalid},
		{"subdirectory target", TaskSpec{TaskID: "t", TargetRepo: filepath.Join(repo, "subdir"), BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}}, ErrTargetRepoInvalid},
	}
	if err := os.MkdirAll(filepath.Join(repo, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := host.Open(t.Context(), testCase.spec); !errors.Is(err, testCase.want) {
				t.Fatalf("Open error = %v, want %v", err, testCase.want)
			}
			entries, err := os.ReadDir(base)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("a rejected open left residue: %v", entries)
			}
		})
	}
	t.Run("relative host base", func(t *testing.T) {
		if _, err := NewHost("relative-base"); !errors.Is(err, ErrHostInvalid) {
			t.Fatalf("NewHost relative error = %v, want ErrHostInvalid", err)
		}
	})
	t.Run("host base inside target repository", func(t *testing.T) {
		inside := filepath.Join(repo, "wt-base")
		if err := os.MkdirAll(inside, 0o755); err != nil {
			t.Fatal(err)
		}
		insideHost, err := NewHost(inside)
		if err != nil {
			t.Fatalf("NewHost inside repo: %v", err)
		}
		_, err = insideHost.Open(t.Context(), TaskSpec{TaskID: "t", TargetRepo: repo, BaselineCommit: headOf(t, repo), WriteSet: WriteSet{Allow: []string{"readme.txt"}}})
		if !errors.Is(err, ErrHostInvalid) {
			t.Fatalf("Open error = %v, want ErrHostInvalid", err)
		}
	})
}

// TestNoAutomaticCommitOrPush proves the task lifecycle never commits and never
// pushes: the target repository commit count, its HEAD and the remote ref are
// unchanged after writes, candidate creation and cleanup.
func TestNoAutomaticCommitOrPush(t *testing.T) {
	repo := initTestRepo(t)
	bare := t.TempDir()
	gitFixture(t, bare, "init", "--bare", "-q")
	gitFixture(t, repo, "remote", "add", "origin", bare)
	gitFixture(t, repo, "push", "-q", "origin", "main")
	baseline := headOf(t, repo)
	remoteBefore := gitFixture(t, bare, "rev-parse", "refs/heads/main")
	countBefore := commitCount(t, repo)

	host := newTestHost(t)
	task, err := host.Open(t.Context(), TaskSpec{TaskID: "no-write", TargetRepo: repo, BaselineCommit: baseline, WriteSet: WriteSet{Allow: []string{"readme.txt"}}})
	if err != nil {
		t.Fatalf("Host.Open: %v", err)
	}
	version := fileVersionForTest(t, task, "readme.txt")
	patched := execute(t, task, ToolPatchFile, `{"path":"readme.txt","expected_version":"`+version+`","old":"hello","new":"goodbye"}`)
	if !patched.OK {
		t.Fatalf("patch failed: %+v", patched.Error)
	}
	if candidate, err := task.Candidate(t.Context()); err != nil || candidate.Diff == "" {
		t.Fatalf("Candidate = %+v, %v", candidate, err)
	}
	if head := gitFixture(t, task.Worktree(), "rev-parse", "HEAD"); head != baseline {
		t.Fatalf("worktree HEAD moved during writes: %s", head)
	}
	if err := task.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if count := commitCount(t, repo); count != countBefore {
		t.Fatalf("target repository commit count = %s, want %s", count, countBefore)
	}
	if head := headOf(t, repo); head != baseline {
		t.Fatalf("target repository HEAD moved to %s", head)
	}
	if status := gitFixture(t, repo, "status", "--porcelain"); status != "" {
		t.Fatalf("target repository work tree is dirty: %q", status)
	}
	if remoteAfter := gitFixture(t, bare, "rev-parse", "refs/heads/main"); remoteAfter != remoteBefore {
		t.Fatalf("remote ref moved: %s -> %s", remoteBefore, remoteAfter)
	}
	if count := gitFixture(t, bare, "rev-list", "--all", "--count"); count != "1" {
		t.Fatalf("remote commit count = %s, want 1", count)
	}
}

// fileVersionForTest reads the object version token through the host API.
func fileVersionForTest(t *testing.T, task *Task, rel string) string {
	t.Helper()
	version, err := task.FileVersion(rel)
	if err != nil {
		t.Fatalf("FileVersion(%s): %v", rel, err)
	}
	return version
}

// TestOpenAcceptsMixedCaseTaskID proves the workspace half of the single TaskID
// lexicon: a mixed-case task ID opens normally, so the verification layer must
// accept exactly the same IDs when it registers an unresolved responsibility.
func TestOpenAcceptsMixedCaseTaskID(t *testing.T) {
	repo := initTestRepo(t)
	host := newTestHost(t)
	task, err := host.Open(t.Context(), TaskSpec{
		TaskID:         "Task-Mixed_1.2",
		TargetRepo:     repo,
		BaselineCommit: headOf(t, repo),
		WriteSet:       WriteSet{Allow: []string{"readme.txt"}},
	})
	if err != nil {
		t.Fatalf("Host.Open with a mixed-case task id: %v", err)
	}
	t.Cleanup(func() {
		if err := task.Close(context.Background()); err != nil {
			t.Errorf("task.Close: %v", err)
		}
	})
	if task.ID() != "Task-Mixed_1.2" {
		t.Fatalf("task id = %q", task.ID())
	}
}
