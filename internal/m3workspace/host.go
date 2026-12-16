// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Host owns the per-task detached Git worktree lifecycle (grill decision D1) and
// the single-repository candidate boundary (D3). It creates one worktree per
// task at a resolved baseline commit and removes it when the task closes. It
// never commits and never pushes: the only Git subcommands it runs are the
// compiled host lifecycle set in hostGitSubcommands.
//
// Out of scope here by design: front review, fixed verification, review
// decisions, process cleanup and Client presentation. Those are separate M3
// slices and consume this package's worktree, write-set and candidate facts.
type Host struct {
	base string
	git  gitRunner
	now  func() time.Time
}

// NewHost validates the host-injected worktree base directory. Every worktree
// for every task is created below this directory; a model or request can never
// supply or widen it.
func NewHost(worktreeBase string) (*Host, error) {
	if strings.TrimSpace(worktreeBase) == "" {
		return nil, fmt.Errorf("%w: worktree base is empty", ErrHostInvalid)
	}
	if !filepath.IsAbs(worktreeBase) {
		return nil, fmt.Errorf("%w: worktree base must be absolute", ErrHostInvalid)
	}
	resolved, err := filepath.EvalSymlinks(worktreeBase)
	if err != nil {
		return nil, fmt.Errorf("%w: worktree base cannot be resolved", ErrHostInvalid)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("%w: worktree base cannot be inspected", ErrHostInvalid)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: worktree base is not a directory", ErrHostInvalid)
	}
	bin, err := gitAvailable()
	if err != nil {
		return nil, err
	}
	return &Host{base: filepath.Clean(resolved), git: gitRunner{bin: bin}, now: time.Now}, nil
}

// TaskSpec is the host configuration of one M3 task. All fields are host
// configuration: a request or the model can never supply or widen them.
type TaskSpec struct {
	// TaskID identifies the task. It is used only to name the worktree
	// directory; it is not a path.
	TaskID string
	// TargetRepo is the absolute path of one target Git work tree root. M3
	// candidates are single-repository: there is exactly one target repo.
	TargetRepo string
	// BaselineCommit is the commit the worktree is detached at. It may be a
	// full or unambiguous abbreviated SHA or a commit-ish; the resolved full SHA
	// becomes the recorded baseline.
	BaselineCommit string
	// WriteSet is the per-task write-set manifest bound to this worktree.
	WriteSet WriteSet
	// WriteSetDigest is the optional persisted digest of WriteSet (task.opened).
	// Reattach refuses a manifest whose digest does not equal it; Open ignores
	// it because it derives the digest from WriteSet itself.
	WriteSetDigest string
}

// Task is one live task workspace: a detached worktree at the recorded baseline,
// the enforced write-set manifest, the write tool table and the violation
// record. It is the only object that can write inside the worktree.
type Task struct {
	host         *Host
	id           string
	repoReal     string
	baseline     string
	worktreeDir  string
	worktreeReal string
	writeSet     WriteSet
	writeSetHash string

	mu         sync.Mutex
	violations []Violation
	closed     bool
}

// Open validates the task specification, resolves the baseline commit, creates
// one detached worktree below the host base and verifies it is really detached
// at that baseline. A failed open leaves no worktree behind.
func (h *Host) Open(ctx context.Context, spec TaskSpec) (*Task, error) {
	taskID := strings.TrimSpace(spec.TaskID)
	if !ValidTaskID(taskID) {
		return nil, fmt.Errorf("%w: task id must be 1-%d characters of [A-Za-z0-9._-]", ErrTaskSpecInvalid, maxTaskIDBytes)
	}
	if err := spec.WriteSet.Validate(); err != nil {
		return nil, err
	}
	repoReal, err := h.resolveTargetRepo(ctx, spec.TargetRepo)
	if err != nil {
		return nil, err
	}
	if pathWithin(repoReal, h.base) {
		return nil, fmt.Errorf("%w: worktree base must not be inside the target repository", ErrHostInvalid)
	}
	baseline, err := h.resolveBaseline(ctx, repoReal, spec.BaselineCommit)
	if err != nil {
		return nil, err
	}
	worktreeDir, err := os.MkdirTemp(h.base, "m3-"+taskID+"-")
	if err != nil {
		return nil, fmt.Errorf("%w: worktree directory cannot be reserved", ErrWorktreeCreateFailed)
	}
	if err := os.Remove(worktreeDir); err != nil {
		return nil, fmt.Errorf("%w: worktree directory cannot be prepared", ErrWorktreeCreateFailed)
	}
	if _, err := h.git.run(ctx, repoReal, "worktree", "add", "--detach", "--quiet", worktreeDir, baseline); err != nil {
		h.removeWorktree(ctx, repoReal, worktreeDir)
		return nil, fmt.Errorf("%w: %v", ErrWorktreeCreateFailed, err)
	}
	cleanupOnError := func() {
		h.removeWorktree(ctx, repoReal, worktreeDir)
	}
	worktreeReal, err := filepath.EvalSymlinks(worktreeDir)
	if err != nil {
		cleanupOnError()
		return nil, fmt.Errorf("%w: worktree path cannot be resolved", ErrWorktreeCreateFailed)
	}
	head, err := h.git.run(ctx, worktreeDir, "rev-parse", "HEAD")
	if err != nil {
		cleanupOnError()
		return nil, fmt.Errorf("%w: worktree HEAD cannot be read", ErrWorktreeCreateFailed)
	}
	if strings.TrimSpace(head) != baseline {
		cleanupOnError()
		return nil, fmt.Errorf("%w: worktree HEAD %s is not the baseline %s", ErrWorktreeHEADChanged, boundedMessage(head), baseline)
	}
	if symbolic, symbolicErr := h.git.run(ctx, worktreeDir, "symbolic-ref", "-q", "HEAD"); symbolicErr == nil && strings.TrimSpace(symbolic) != "" {
		cleanupOnError()
		return nil, fmt.Errorf("%w: worktree must be detached", ErrWorktreeCreateFailed)
	}
	return &Task{
		host:         h,
		id:           taskID,
		repoReal:     repoReal,
		baseline:     baseline,
		worktreeDir:  worktreeDir,
		worktreeReal: filepath.Clean(worktreeReal),
		writeSet:     spec.WriteSet.Clone(),
		writeSetHash: spec.WriteSet.Digest(),
	}, nil
}

// resolveTargetRepo validates that target is the root of a real Git work tree and
// returns its resolved real path.
func (h *Host) resolveTargetRepo(ctx context.Context, target string) (string, error) {
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("%w: target repository is empty", ErrTargetRepoInvalid)
	}
	if !filepath.IsAbs(target) {
		return "", fmt.Errorf("%w: target repository must be absolute", ErrTargetRepoInvalid)
	}
	repoReal, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", fmt.Errorf("%w: target repository cannot be resolved", ErrTargetRepoInvalid)
	}
	info, err := os.Stat(repoReal)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: target repository is not a directory", ErrTargetRepoInvalid)
	}
	out, err := h.git.run(ctx, repoReal, "rev-parse", "--show-toplevel")
	if err != nil || strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("%w: target is not inside a git work tree", ErrTargetRepoInvalid)
	}
	top, err := filepath.EvalSymlinks(cleanGitPath(out))
	if err != nil || !strings.EqualFold(top, filepath.Clean(repoReal)) {
		return "", fmt.Errorf("%w: target must be the work tree root itself", ErrTargetRepoInvalid)
	}
	return filepath.Clean(repoReal), nil
}

// resolveBaseline resolves one baseline commit-ish to the full recorded SHA.
func (h *Host) resolveBaseline(ctx context.Context, repo, commit string) (string, error) {
	if strings.TrimSpace(commit) == "" {
		return "", fmt.Errorf("%w: baseline commit is empty", ErrBaselineInvalid)
	}
	out, err := h.git.run(ctx, repo, "rev-parse", "--verify", "--quiet", strings.TrimSpace(commit)+"^{commit}")
	if err != nil || strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("%w: %q is not a commit in the target repository", ErrBaselineInvalid, boundedMessage(commit))
	}
	resolved := strings.ToLower(strings.TrimSpace(out))
	if len(resolved) != 40 && len(resolved) != 64 {
		return "", fmt.Errorf("%w: resolved baseline is not a full commit id", ErrBaselineInvalid)
	}
	return resolved, nil
}

// removeWorktree removes one worktree registration and its directory. Git's own
// removal is attempted first; if it fails, a direct directory removal plus a
// worktree prune is used. The final on-disk and registration state decides
// success, so a fallback that actually cleaned everything up is not reported as
// a failure and a retry of Close is meaningful.
func (h *Host) removeWorktree(ctx context.Context, repo, directory string) error {
	if err := h.validateRemovalTarget(repo, directory); err != nil {
		return err
	}
	var problems []error
	if _, err := h.git.run(ctx, repo, "worktree", "remove", "--force", directory); err != nil {
		if removeErr := os.RemoveAll(directory); removeErr != nil {
			problems = append(problems, removeErr)
		}
		if _, pruneErr := h.git.run(ctx, repo, "worktree", "prune"); pruneErr != nil {
			problems = append(problems, pruneErr)
		}
	}
	if _, err := os.Stat(directory); err == nil {
		if removeErr := os.RemoveAll(directory); removeErr != nil {
			problems = append(problems, removeErr)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		problems = append(problems, err)
	}
	registered, err := h.worktreeList(ctx, repo)
	if err != nil {
		return errors.Join(append(problems, err)...)
	}
	if containsRegisteredPath(registered, directory) {
		if _, pruneErr := h.git.run(ctx, repo, "worktree", "prune"); pruneErr != nil {
			problems = append(problems, pruneErr)
		}
		if registered, err = h.worktreeList(ctx, repo); err != nil {
			problems = append(problems, err)
		} else if containsRegisteredPath(registered, directory) {
			problems = append(problems, fmt.Errorf("worktree %s is still registered", boundedMessage(directory)))
		}
	}
	return errors.Join(problems...)
}

// validateRemovalTarget refuses to remove anything that is not a worktree
// directory created by this host under its base. In particular the target
// repository root (a main worktree), the base itself, paths outside the base
// and arbitrary directories are never touched by the fallback RemoveAll.
func (h *Host) validateRemovalTarget(repo, directory string) error {
	if strings.TrimSpace(directory) == "" || !filepath.IsAbs(directory) {
		return fmt.Errorf("%w: refusing to remove a non-absolute worktree path", ErrWorktreeCleanupFailed)
	}
	clean := filepath.Clean(directory)
	repoClean := filepath.Clean(repo)
	if strings.EqualFold(clean, repoClean) {
		return fmt.Errorf("%w: refusing to remove the target repository root", ErrWorktreeCleanupFailed)
	}
	if !pathWithin(h.base, clean) || strings.EqualFold(clean, h.base) {
		return fmt.Errorf("%w: refusing to remove a path outside the host worktree base", ErrWorktreeCleanupFailed)
	}
	if !strings.HasPrefix(filepath.Base(clean), "m3-") {
		return fmt.Errorf("%w: refusing to remove a directory not created by this host", ErrWorktreeCleanupFailed)
	}
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		real = filepath.Clean(real)
		if strings.EqualFold(real, repoClean) || !pathWithin(h.base, real) || strings.EqualFold(real, h.base) {
			return fmt.Errorf("%w: refusing to remove a path that resolves to the repository root or outside the host base", ErrWorktreeCleanupFailed)
		}
	}
	return nil
}

// containsRegisteredPath compares Git-printed worktree paths with one host path.
func containsRegisteredPath(registered []string, target string) bool {
	want := cleanGitPath(target)
	for _, entry := range registered {
		if strings.EqualFold(cleanGitPath(entry), want) {
			return true
		}
	}
	return false
}

// Close removes the detached worktree and its registration. It is idempotent.
// It first verifies that the worktree HEAD is still the baseline commit: M3
// never commits, so a moved HEAD is a host-detected violation, not a cleanup
// detail. Nothing is committed or pushed by Close.
func (t *Task) Close(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	var problems []error
	if _, err := os.Stat(t.worktreeDir); err == nil {
		if head, headErr := t.host.git.run(ctx, t.worktreeDir, "rev-parse", "HEAD"); headErr != nil {
			problems = append(problems, fmt.Errorf("worktree HEAD cannot be read: %w", headErr))
		} else if strings.TrimSpace(head) != t.baseline {
			problems = append(problems, fmt.Errorf("%w: worktree HEAD is %s, baseline is %s", ErrWorktreeHEADChanged, boundedMessage(head), t.baseline))
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		problems = append(problems, err)
	}
	if err := t.host.removeWorktree(ctx, t.repoReal, t.worktreeDir); err != nil {
		problems = append(problems, err)
	}
	if len(problems) > 0 {
		// Keep the task open so a failed cleanup can be retried instead of
		// silently reporting success.
		return fmt.Errorf("%w: %v", ErrWorktreeCleanupFailed, errors.Join(problems...))
	}
	t.closed = true
	return nil
}

// ID returns the task identifier.
func (t *Task) ID() string { return t.id }

// BaselineCommit returns the resolved full baseline commit SHA.
func (t *Task) BaselineCommit() string { return t.baseline }

// TargetRepo returns the resolved target repository root.
func (t *Task) TargetRepo() string { return t.repoReal }

// Worktree returns the detached worktree directory.
func (t *Task) Worktree() string { return t.worktreeReal }

// WriteSet returns a detached copy of the enforced manifest.
func (t *Task) WriteSet() WriteSet { return t.writeSet.Clone() }

// WriteSetDigest returns the versioned digest of the enforced manifest.
func (t *Task) WriteSetDigest() string { return t.writeSetHash }

// Tools returns the compiled M3 write tool table bound to this task.
func (t *Task) Tools() *WriteTable { return &WriteTable{task: t} }

// Violations returns a copy of the structured policy refusals observed so far.
func (t *Task) Violations() []Violation {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Violation(nil), t.violations...)
}

// FileVersion returns the canonical object version token of one write-set path.
// It is a host API (for example to seed a patch precondition), not a model tool.
func (t *Task) FileVersion(rel string) (string, error) {
	if err := t.ensureOpen(); err != nil {
		return "", err
	}
	resolved, _, toolErr := t.resolveWritePath("file_version", rel)
	if toolErr != nil {
		return "", toolErr
	}
	info, err := os.Lstat(resolved)
	if errors.Is(err, fs.ErrNotExist) {
		return versionTokenAbsent, nil
	}
	if err != nil {
		return "", newToolError(CodeWriteFailed, "path could not be inspected")
	}
	if !info.Mode().IsRegular() {
		return "", newToolError(CodeNotAFile, "path is not a regular file")
	}
	content, err := os.ReadFile(resolved)
	if err != nil {
		return "", newToolError(CodeWriteFailed, "path could not be read")
	}
	return contentVersion(content), nil
}

// ensureOpen refuses operations on a closed task.
func (t *Task) ensureOpen() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ErrTaskClosed
	}
	return nil
}

// recordViolation appends one structured policy refusal.
func (t *Task) recordViolation(operation, path string, code ErrorCode, message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordViolationLocked(operation, path, code, message)
}

// recordViolationLocked appends one violation; the caller holds t.mu.
func (t *Task) recordViolationLocked(operation, path string, code ErrorCode, message string) {
	now := time.Now
	if t.host != nil && t.host.now != nil {
		now = t.host.now
	}
	t.violations = append(t.violations, Violation{
		TaskID:    t.id,
		Operation: operation,
		Path:      boundedMessage(path),
		Code:      code,
		Message:   boundedMessage(message),
		At:        now().UTC().Format(time.RFC3339Nano),
	})
}
