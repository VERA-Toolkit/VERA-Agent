// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// ErrorCode is the bounded, machine-readable code carried by an M3 tool error.
// Tool results never carry operating-system or Git text as a code; the code is a
// small compiled value the host and the record layer can switch on.
type ErrorCode string

const (
	// CodeInvalidArguments refuses a call whose parameters do not match the
	// compiled narrow parameter shape or violate a bound.
	CodeInvalidArguments ErrorCode = "invalid_arguments"
	// CodeUnknownTool refuses a call whose name is not one of the compiled M3
	// write tools.
	CodeUnknownTool ErrorCode = "unknown_tool"
	// CodeDeniedTool refuses a product-level denied capability (git, commit,
	// push, deploy, network write, shell). It is never registered.
	CodeDeniedTool ErrorCode = "denied_tool"
	// CodePathOutsideRoot refuses an absolute, drive-prefixed or ".." path.
	CodePathOutsideRoot ErrorCode = "path_outside_root"
	// CodeSymlinkEscape refuses a path whose resolved real path leaves the
	// detached worktree.
	CodeSymlinkEscape ErrorCode = "symlink_escape"
	// CodeSecretPath refuses a path matched by the hard secret policy. It can
	// never be overridden by a write-set allow rule.
	CodeSecretPath ErrorCode = "secret_path"
	// CodeExcludedPath refuses a generated, cache or VCS path. Manifest
	// exclusions and the compiled default exclusions use this code.
	CodeExcludedPath ErrorCode = "excluded_path"
	// CodeWriteSetViolation refuses a path that the task write-set manifest does
	// not allow.
	CodeWriteSetViolation ErrorCode = "write_set_violation"
	// CodeStaleVersion refuses a write whose object version token does not match
	// the current content; the file is left untouched.
	CodeStaleVersion ErrorCode = "stale_version"
	// CodeNotFound reports a path that does not exist.
	CodeNotFound ErrorCode = "not_found"
	// CodeAlreadyExists reports a create whose target already exists.
	CodeAlreadyExists ErrorCode = "already_exists"
	// CodePatchMismatch refuses a patch whose anchor text does not occur exactly
	// once; the file is left untouched.
	CodePatchMismatch ErrorCode = "patch_mismatch"
	// CodeNotAFile reports a path that is a directory or a symlink.
	CodeNotAFile ErrorCode = "not_a_file"
	// CodeWriteFailed reports a failure that is not a policy refusal; the
	// operating-system text stays out of the canonical message.
	CodeWriteFailed ErrorCode = "write_failed"
	// CodeOutputNotCanonical refuses to return an output that cannot be encoded
	// as the compiled canonical result shape.
	CodeOutputNotCanonical ErrorCode = "output_not_canonical"
)

// maxErrorMessageBytes bounds every canonical tool error message.
const maxErrorMessageBytes = 200

// ToolError is the canonical, bounded error payload of one M3 write tool call.
// Message is deterministic text produced by this package; it never includes the
// absolute worktree path or operating-system error text.
type ToolError struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

// Error implements error.
func (e *ToolError) Error() string {
	if e == nil {
		return "m3workspace: <nil>"
	}
	return string(e.Code) + ": " + e.Message
}

// newToolError builds a bounded canonical tool error.
func newToolError(code ErrorCode, format string, args ...any) *ToolError {
	return &ToolError{Code: code, Message: boundedMessage(fmt.Sprintf(format, args...))}
}

// boundedMessage strips control characters and bounds a canonical message.
func boundedMessage(message string) string {
	bounded := boundToken(message, maxErrorMessageBytes)
	if bounded == "" {
		return "tool call failed"
	}
	return bounded
}

// boundToken keeps at most maxBytes bytes of printable text. It is the one
// bounding helper for model-influenced strings that become canonical fields.
func boundToken(text string, maxBytes int) string {
	bounded := make([]rune, 0, maxBytes)
	used := 0
	for _, character := range text {
		if character == '\n' || character == '\r' || character == '\t' {
			character = ' '
		}
		if character < 0x20 || character == 0x7f {
			continue
		}
		size := utf8.RuneLen(character)
		if used+size > maxBytes {
			break
		}
		bounded = append(bounded, character)
		used += size
	}
	return string(bounded)
}

// Violation is one structured record of a refused operation: a write-set or
// security refusal that the host observed. It is the "越界拒绝留痕" fact the
// candidate manifest and the task report carry. Task IDs, operations and codes
// are host-produced; Path is the model-supplied relative path.
type Violation struct {
	TaskID    string    `json:"task_id"`
	Operation string    `json:"operation"`
	Path      string    `json:"path"`
	Code      ErrorCode `json:"code"`
	Message   string    `json:"message"`
	At        string    `json:"at"`
}

// Host-side configuration and lifecycle errors. They describe the host, not a
// model tool call, so they are ordinary errors, never canonical tool results.
var (
	// ErrHostInvalid means the host worktree base is not an absolute existing
	// directory or no real git executable is available.
	ErrHostInvalid = errors.New("m3workspace: host configuration is invalid")
	// ErrTaskSpecInvalid means a task specification is incomplete or malformed.
	ErrTaskSpecInvalid = errors.New("m3workspace: task specification is invalid")
	// ErrTargetRepoInvalid means the target is not a usable git work tree root.
	ErrTargetRepoInvalid = errors.New("m3workspace: target repository is not a usable git work tree")
	// ErrBaselineInvalid means the baseline commit cannot be resolved in the
	// target repository.
	ErrBaselineInvalid = errors.New("m3workspace: baseline commit cannot be resolved")
	// ErrWriteSetInvalid means the task write-set manifest is malformed.
	ErrWriteSetInvalid = errors.New("m3workspace: write-set manifest is invalid")
	// ErrWorktreeCreateFailed means the detached worktree could not be created.
	ErrWorktreeCreateFailed = errors.New("m3workspace: detached worktree could not be created")
	// ErrWorktreeHEADChanged means the worktree HEAD moved away from the
	// baseline commit. M3 never commits on its own, so this is a host-detected
	// violation of the no-automatic-commit boundary.
	ErrWorktreeHEADChanged = errors.New("m3workspace: worktree HEAD moved away from the baseline commit")
	// ErrWorktreeCleanupFailed means the worktree could not be removed and its
	// registration could not be cleared.
	ErrWorktreeCleanupFailed = errors.New("m3workspace: worktree cleanup failed")
	// ErrTaskClosed means the task workspace has already been closed.
	ErrTaskClosed = errors.New("m3workspace: task workspace is closed")
	// ErrCandidateInvalid means the candidate would contain changes outside the
	// task write set, so the host refuses to publish a diff.
	ErrCandidateInvalid = errors.New("m3workspace: candidate contains changes outside the write set")
	// ErrCandidateTooLarge means the candidate diff exceeds the compiled bound.
	ErrCandidateTooLarge = errors.New("m3workspace: candidate diff exceeds the compiled bound")
	// ErrGitlinkInCandidate means the candidate contains a submodule gitlink
	// change. A main-repository gitlink bump is never part of an M3 candidate.
	ErrGitlinkInCandidate = errors.New("m3workspace: candidate contains a gitlink change")
	// ErrWorktreeReattachFailed is the bounded parent class of every failed
	// Reattach validation. Recovery refuses to reattach and never creates,
	// deletes or modifies a worktree on failure.
	ErrWorktreeReattachFailed = errors.New("m3workspace: detached worktree could not be reattached")
	// ErrWorktreeMissing means the persisted worktree locator does not exist.
	ErrWorktreeMissing = errors.New("m3workspace: persisted worktree directory is missing")
	// ErrWorktreeOutsideBase means the locator is not a resolved path below the
	// host worktree base (including a symlink escape).
	ErrWorktreeOutsideBase = errors.New("m3workspace: persisted worktree is outside the host worktree base")
	// ErrWorktreeNotRegistered means the directory is not a registered Git
	// worktree of the persisted target repository.
	ErrWorktreeNotRegistered = errors.New("m3workspace: persisted worktree is not registered with the target repository")
	// ErrWorktreeNotDetached means the worktree HEAD is on a branch, not detached.
	ErrWorktreeNotDetached = errors.New("m3workspace: persisted worktree is not detached")
	// ErrWorktreeNotLinked means the persisted path is the target repository's
	// main worktree (or another non-linked worktree), never a worktree created
	// by Host.Open; reattach refuses it so Close can never remove the repo root.
	ErrWorktreeNotLinked = errors.New("m3workspace: persisted worktree is not a linked worktree")
	// ErrTargetRepoMismatch means the persisted task target repository does not
	// match the host configuration.
	ErrTargetRepoMismatch = errors.New("m3workspace: persisted target repository does not match the host configuration")
	// ErrWriteSetMismatch means the persisted write-set digest does not match the
	// write-set manifest supplied to Reattach.
	ErrWriteSetMismatch = errors.New("m3workspace: persisted write-set digest does not match")
)
