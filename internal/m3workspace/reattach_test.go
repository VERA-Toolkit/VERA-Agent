// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func reattachSpecFor(task *Task, repo string) TaskSpec {
	return TaskSpec{
		TaskID:         task.ID(),
		TargetRepo:     repo,
		BaselineCommit: task.BaselineCommit(),
		WriteSet:       task.WriteSet(),
		WriteSetDigest: task.WriteSetDigest(),
	}
}

// TestReattachValidPreservesWorktree proves a persisted locator reattaches the
// same detached worktree without touching its uncommitted contents, the target
// repository or the Git worktree registrations.
func TestReattachValidPreservesWorktree(t *testing.T) {
	repo := initTestRepo(t)
	baseline := headOf(t, repo)
	host := newTestHost(t)
	writeSet := WriteSet{Allow: []string{"readme.txt", "new.txt"}}
	task := openTestTaskAt(t, host, repo, baseline, writeSet)
	worktree := task.Worktree()
	writeTestFile(t, filepath.Join(worktree, "new.txt"), "uncommitted\n")
	beforeTree := treeFingerprint(t, worktree)
	beforeRegistered := len(registeredWorktrees(t, host, repo))
	beforeEntries, _ := os.ReadDir(host.base)

	reattached, err := host.Reattach(context.Background(), reattachSpecFor(task, repo), worktree)
	if err != nil {
		t.Fatalf("Host.Reattach(valid): %v", err)
	}
	if reattached.ID() != task.ID() || reattached.Worktree() != worktree ||
		reattached.BaselineCommit() != baseline || reattached.WriteSetDigest() != task.WriteSetDigest() {
		t.Fatalf("reattached task = %+v; want the same identity/worktree/baseline/write-set", reattached)
	}
	if got := treeFingerprint(t, worktree); got != beforeTree {
		t.Fatalf("Reattach modified the worktree contents: %s != %s", got, beforeTree)
	}
	if got := len(registeredWorktrees(t, host, repo)); got != beforeRegistered {
		t.Fatalf("worktree registrations = %d; want %d (no new worktree)", got, beforeRegistered)
	}
	afterEntries, _ := os.ReadDir(host.base)
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("worktree base entries = %d; want %d (Reattach creates nothing)", len(afterEntries), len(beforeEntries))
	}
	if body, err := os.ReadFile(filepath.Join(reattached.Worktree(), "new.txt")); err != nil || string(body) != "uncommitted\n" {
		t.Fatalf("uncommitted file after Reattach = %q, %v", body, err)
	}
	// A write tool through the reattached task works and the reattached task
	// closes exactly the original worktree.
	if _, err := reattached.Candidate(context.Background()); err != nil {
		t.Fatalf("Candidate on reattached task: %v", err)
	}
	if err := reattached.Close(context.Background()); err != nil {
		t.Fatalf("Close on reattached task: %v", err)
	}
	if _, err := os.Stat(worktree); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reattached Close did not remove the original worktree (err=%v)", err)
	}
}

// TestReattachRejectsInvalidLocator covers every bounded refusal of Reattach:
// no worktree is created or removed and the original worktree is unchanged.
func TestReattachRejectsInvalidLocator(t *testing.T) {
	repo := initTestRepo(t)
	baseline := headOf(t, repo)
	otherRepo := initTestRepo(t)
	ctx := context.Background()
	writeSet := WriteSet{Allow: []string{"readme.txt"}}
	base := t.TempDir()
	host, err := NewHost(base)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	task, err := host.Open(ctx, TaskSpec{TaskID: "reattach-task", TargetRepo: repo, BaselineCommit: baseline[:12], WriteSet: writeSet})
	if err != nil {
		t.Fatalf("Host.Open: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(context.Background()) })
	worktree := task.Worktree()
	spec := reattachSpecFor(task, repo)
	// The task stores the caller's abbreviated baseline; Reattach resolves it.
	if !strings.HasPrefix(spec.BaselineCommit, baseline[:12]) {
		spec.BaselineCommit = baseline[:12]
	}

	// Wrong repository: the same directory is not a registered worktree there.
	wrongRepoSpec := spec
	wrongRepoSpec.TargetRepo = otherRepo
	if _, err := host.Reattach(ctx, wrongRepoSpec, worktree); !errors.Is(err, ErrWorktreeNotRegistered) {
		t.Fatalf("Reattach(wrong repo) = %v; want ErrWorktreeNotRegistered (not a baseline error)", err)
	}
	// Wrong write-set digest.
	wrongDigest := spec
	wrongDigest.WriteSetDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := host.Reattach(ctx, wrongDigest, worktree); !errors.Is(err, ErrWriteSetMismatch) {
		t.Fatalf("Reattach(wrong write-set digest) = %v; want ErrWriteSetMismatch", err)
	}
	// Missing write-set digest is refused, never treated as "no digest to check".
	emptyDigest := spec
	emptyDigest.WriteSetDigest = ""
	if _, err := host.Reattach(ctx, emptyDigest, worktree); !errors.Is(err, ErrWriteSetMismatch) {
		t.Fatalf("Reattach(empty write-set digest) = %v; want ErrWriteSetMismatch", err)
	}
	// Empty and relative locators.
	if _, err := host.Reattach(ctx, spec, ""); !errors.Is(err, ErrWorktreeMissing) {
		t.Fatalf("Reattach(empty locator) = %v; want ErrWorktreeMissing", err)
	}
	if _, err := host.Reattach(ctx, spec, "relative/worktree"); !errors.Is(err, ErrWorktreeOutsideBase) {
		t.Fatalf("Reattach(relative locator) = %v; want ErrWorktreeOutsideBase", err)
	}
	// Outside the host base.
	if _, err := host.Reattach(ctx, spec, repo); !errors.Is(err, ErrWorktreeOutsideBase) {
		t.Fatalf("Reattach(outside base) = %v; want ErrWorktreeOutsideBase", err)
	}
	// Existing directory inside base that is not a registered Git worktree.
	stray := t.TempDir()
	strayInside := filepath.Join(base, "stray-dir")
	if err := os.Rename(stray, strayInside); err != nil {
		t.Fatalf("prepare stray dir: %v", err)
	}
	if _, err := host.Reattach(ctx, spec, strayInside); !errors.Is(err, ErrWorktreeNotRegistered) {
		t.Fatalf("Reattach(unregistered dir) = %v; want ErrWorktreeNotRegistered", err)
	}
	// Missing worktree directory.
	missingDir := filepath.Join(base, "gone-dir")
	if _, err := host.Reattach(ctx, spec, missingDir); !errors.Is(err, ErrWorktreeMissing) {
		t.Fatalf("Reattach(missing dir) = %v; want ErrWorktreeMissing", err)
	}
	// Wrong baseline commit (a second commit exists in the repo).
	second := commitTestFile(t, repo, "readme.txt", "second\n")
	wrongBaseline := spec
	wrongBaseline.BaselineCommit = second
	if _, err := host.Reattach(ctx, wrongBaseline, worktree); !errors.Is(err, ErrWorktreeHEADChanged) {
		t.Fatalf("Reattach(HEAD != baseline) = %v; want ErrWorktreeHEADChanged", err)
	}
	// Non-detached HEAD.
	gitFixture(t, worktree, "checkout", "-q", "-b", "not-detached")
	if _, err := host.Reattach(ctx, spec, worktree); !errors.Is(err, ErrWorktreeNotDetached) {
		t.Fatalf("Reattach(non-detached) = %v; want ErrWorktreeNotDetached", err)
	}
	gitFixture(t, worktree, "checkout", "-q", "--detach", baseline)
	// Moved HEAD after a commit.
	gitFixture(t, worktree, "commit", "--allow-empty", "-q", "-m", "moved")
	if _, err := host.Reattach(ctx, spec, worktree); !errors.Is(err, ErrWorktreeHEADChanged) {
		t.Fatalf("Reattach(HEAD moved) = %v; want ErrWorktreeHEADChanged", err)
	}
	// Reset the detached worktree to its baseline for cleanup.
	gitFixture(t, worktree, "checkout", "-q", "--detach", baseline)
	if len(registeredWorktrees(t, host, repo)) < 2 {
		t.Fatalf("worktree registrations unexpectedly vanished")
	}
}

// TestReattachRejectsMainWorktreeAndRemoveGuard proves a target repository's
// main worktree is never accepted as a recoverable linked worktree and that the
// cleanup helper can never remove the repository root, a path outside the host
// base or a directory this host did not create.
func TestReattachRejectsMainWorktreeAndRemoveGuard(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	repo := filepath.Join(base, "target-repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	gitFixture(t, repo, "init", "-q", "-b", "main")
	writeTestFile(t, filepath.Join(repo, "readme.txt"), "hello\n")
	gitFixture(t, repo, "add", "-A")
	gitFixture(t, repo, "commit", "-q", "-m", "base")
	baseline := headOf(t, repo)
	host, err := NewHost(base)
	if err != nil {
		t.Fatalf("NewHost(parent of repo): %v", err)
	}
	task, err := host.Open(ctx, TaskSpec{TaskID: "main-reject", TargetRepo: repo, BaselineCommit: baseline,
		WriteSet: WriteSet{Allow: []string{"readme.txt"}}})
	if err != nil {
		t.Fatalf("Host.Open: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(context.Background()) })
	spec := reattachSpecFor(task, repo)
	// The main worktree path is below base and registered in the repo's
	// worktree list, yet Reattach must refuse it as not a linked worktree.
	if _, err := host.Reattach(ctx, spec, repo); !errors.Is(err, ErrWorktreeNotLinked) {
		t.Fatalf("Reattach(main worktree) = %v; want ErrWorktreeNotLinked", err)
	}
	if body, err := os.ReadFile(filepath.Join(repo, "readme.txt")); err != nil || string(body) != "hello\n" {
		t.Fatalf("main worktree changed after rejected reattach: %q, %v", body, err)
	}
	// removeWorktree must never delete the repo root even if called directly.
	if err := host.removeWorktree(ctx, repo, repo); !errors.Is(err, ErrWorktreeCleanupFailed) {
		t.Fatalf("removeWorktree(repo root) = %v; want ErrWorktreeCleanupFailed", err)
	}
	if _, err := os.Stat(filepath.Join(repo, "readme.txt")); err != nil {
		t.Fatalf("removeWorktree deleted the target repository root: %v", err)
	}
	// Paths outside the host base and directories not created by this host are
	// never removed either.
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "keep.txt")
	writeTestFile(t, outsideFile, "keep\n")
	if err := host.removeWorktree(ctx, repo, outside); !errors.Is(err, ErrWorktreeCleanupFailed) {
		t.Fatalf("removeWorktree(outside base) = %v; want ErrWorktreeCleanupFailed", err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("removeWorktree touched a path outside the base: %v", err)
	}
	stray := filepath.Join(base, "not-host-created")
	if err := os.MkdirAll(stray, 0o755); err != nil {
		t.Fatalf("mkdir stray: %v", err)
	}
	if err := host.removeWorktree(ctx, repo, stray); !errors.Is(err, ErrWorktreeCleanupFailed) {
		t.Fatalf("removeWorktree(non-host dir) = %v; want ErrWorktreeCleanupFailed", err)
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatalf("removeWorktree removed a non-host-created directory: %v", err)
	}
}
