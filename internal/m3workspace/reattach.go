// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Reattach binds a new owner process to an existing detached worktree created
// by Open, using only the persisted task locator. It validates every invariant
// that makes the worktree the same task workspace before returning a live
// Task: the locator is a resolved path below the host base, it is a registered
// worktree of the resolved target repository, HEAD is detached at the resolved
// baseline commit and the write-set digest matches. It never creates, removes
// or modifies a worktree, directory or Git registration; every failure returns
// a bounded sentinel wrapped in ErrWorktreeReattachFailed.
func (h *Host) Reattach(ctx context.Context, spec TaskSpec, worktreeDir string) (*Task, error) {
	taskID := strings.TrimSpace(spec.TaskID)
	if !ValidTaskID(taskID) {
		return nil, fmt.Errorf("%w: %w: task id is invalid", ErrWorktreeReattachFailed, ErrTaskSpecInvalid)
	}
	if err := spec.WriteSet.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrWorktreeReattachFailed, ErrWriteSetInvalid, err)
	}
	repoReal, err := h.resolveTargetRepo(ctx, spec.TargetRepo)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrWorktreeReattachFailed, ErrTargetRepoMismatch, err)
	}
	locator, realPath, err := h.reattachWorktreePath(ctx, repoReal, worktreeDir)
	if err != nil {
		return nil, err
	}
	if err := h.ensureLinkedWorktree(ctx, repoReal, realPath); err != nil {
		return nil, err
	}
	baseline, err := h.resolveBaseline(ctx, repoReal, spec.BaselineCommit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, err)
	}
	head, err := h.git.run(ctx, realPath, "rev-parse", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("%w: %w: worktree HEAD cannot be read", ErrWorktreeReattachFailed, ErrWorktreeHEADChanged)
	}
	if !strings.EqualFold(strings.TrimSpace(head), baseline) {
		return nil, fmt.Errorf("%w: %w: worktree HEAD is not the baseline commit", ErrWorktreeReattachFailed, ErrWorktreeHEADChanged)
	}
	if symbolic, symbolicErr := h.git.run(ctx, realPath, "symbolic-ref", "-q", "HEAD"); symbolicErr == nil &&
		strings.TrimSpace(symbolic) != "" {
		return nil, fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeNotDetached)
	}
	digest := spec.WriteSet.Digest()
	if spec.WriteSetDigest == "" || spec.WriteSetDigest != digest {
		return nil, fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWriteSetMismatch)
	}
	return &Task{
		host: h, id: taskID, repoReal: repoReal, baseline: baseline,
		worktreeDir: locator, worktreeReal: realPath,
		writeSet: spec.WriteSet.Clone(), writeSetHash: digest,
	}, nil
}

// reattachWorktreePath validates the lexical/resolved locator against the host
// worktree base and Git's worktree registration of the target repository. It
// returns the canonical locator and resolved real path.
func (h *Host) reattachWorktreePath(ctx context.Context, repoReal, worktreeDir string) (string, string, error) {
	if strings.TrimSpace(worktreeDir) == "" {
		return "", "", fmt.Errorf("%w: %w: persisted worktree locator is empty", ErrWorktreeReattachFailed, ErrWorktreeMissing)
	}
	if !filepath.IsAbs(worktreeDir) {
		return "", "", fmt.Errorf("%w: %w: worktree locator is not absolute", ErrWorktreeReattachFailed, ErrWorktreeOutsideBase)
	}
	locator := filepath.Clean(worktreeDir)
	if !pathWithin(h.base, locator) || strings.EqualFold(locator, h.base) {
		return "", "", fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeOutsideBase)
	}
	info, err := os.Stat(locator)
	if err != nil || !info.IsDir() {
		return "", "", fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeMissing)
	}
	realPath, err := filepath.EvalSymlinks(locator)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeMissing)
	}
	realPath = filepath.Clean(realPath)
	// Open persists the resolved worktree path (Task.Worktree). A locator that
	// still resolves through a symlink or short path is not that canonical path
	// and is refused instead of silently binding a different directory.
	if !pathWithin(h.base, realPath) || !strings.EqualFold(realPath, locator) {
		return "", "", fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeOutsideBase)
	}
	registered, err := h.worktreeList(ctx, repoReal)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, err)
	}
	if !containsRegisteredPath(registered, realPath) {
		return "", "", fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeNotRegistered)
	}
	return locator, realPath, nil
}

// ensureLinkedWorktree refuses the target repository's main worktree and any
// path whose git dir is not a linked-worktree metadata dir distinct from the
// shared common dir. Reattach may only bind worktrees a Host.Open created.
func (h *Host) ensureLinkedWorktree(ctx context.Context, repoReal, realPath string) error {
	if strings.EqualFold(filepath.Clean(realPath), filepath.Clean(repoReal)) {
		return fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeNotLinked)
	}
	gitDirRaw, err := h.git.run(ctx, realPath, "rev-parse", "--git-dir")
	if err != nil {
		return fmt.Errorf("%w: %w: worktree git dir cannot be read", ErrWorktreeReattachFailed, ErrWorktreeNotLinked)
	}
	commonRaw, err := h.git.run(ctx, realPath, "rev-parse", "--git-common-dir")
	if err != nil {
		return fmt.Errorf("%w: %w: worktree common git dir cannot be read", ErrWorktreeReattachFailed, ErrWorktreeNotLinked)
	}
	gitDir := resolveGitPath(realPath, gitDirRaw)
	commonDir := resolveGitPath(realPath, commonRaw)
	if strings.EqualFold(gitDir, commonDir) {
		return fmt.Errorf("%w: %w", ErrWorktreeReattachFailed, ErrWorktreeNotLinked)
	}
	return nil
}

// resolveGitPath resolves a Git-printed path relative to base and returns its
// cleaned real path when it exists.
func resolveGitPath(base, raw string) string {
	path := filepath.FromSlash(strings.TrimSpace(raw))
	if path == "" {
		return ""
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	return filepath.Clean(path)
}
