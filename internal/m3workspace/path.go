// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	// maxRelativePathBytes bounds one model-supplied path.
	maxRelativePathBytes = 4096
	// maxWriteBytes bounds the content of one write tool call.
	maxWriteBytes = 1 << 20
	// maxCandidateDiffBytes bounds the real Git diff a candidate may carry.
	maxCandidateDiffBytes = 4 << 20
	// versionTokenAbsent is the object version token of a path that does not
	// exist. It is the create precondition.
	versionTokenAbsent = "absent"
	// versionTokenPrefix is the canonical content-token prefix.
	versionTokenPrefix = "sha256:"
)

// normalizeRelativePath validates one model-supplied path and returns its
// cleaned slash form. It is the same shape the M2 read seam enforces: relative
// only, no drive/UNC prefix, no "..", no ":" and no NUL.
func normalizeRelativePath(input string) (string, *ToolError) {
	if input == "" {
		return "", newToolError(CodeInvalidArguments, "path must not be empty")
	}
	if len(input) > maxRelativePathBytes {
		return "", newToolError(CodeInvalidArguments, "path is too long")
	}
	if strings.ContainsRune(input, 0) {
		return "", newToolError(CodeInvalidArguments, "path must not contain NUL")
	}
	slashed := strings.ReplaceAll(input, "\\", "/")
	if strings.HasPrefix(slashed, "/") || isWindowsDrivePath(slashed) {
		return "", newToolError(CodePathOutsideRoot, "path must be relative to the worktree root")
	}
	cleaned := path.Clean(slashed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", newToolError(CodePathOutsideRoot, "path must stay inside the worktree root")
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", newToolError(CodeInvalidArguments, "path must not contain ':'")
	}
	return cleaned, nil
}

// normalizeVersionToken validates one object version token. The compiled
// vocabulary is "absent" or "sha256:<64 lowercase hex>"; anything else is an
// invalid argument, never an implicit match.
func normalizeVersionToken(token string) (string, *ToolError) {
	if token == "" {
		return "", newToolError(CodeInvalidArguments, "expected_version is required")
	}
	if token == versionTokenAbsent {
		return token, nil
	}
	if !strings.HasPrefix(token, versionTokenPrefix) {
		return "", newToolError(CodeInvalidArguments, "expected_version must be \"absent\" or a sha256 content token")
	}
	digest := strings.TrimPrefix(token, versionTokenPrefix)
	if len(digest) != sha256.Size*2 {
		return "", newToolError(CodeInvalidArguments, "expected_version content token is malformed")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", newToolError(CodeInvalidArguments, "expected_version content token is malformed")
	}
	return versionTokenPrefix + strings.ToLower(digest), nil
}

// contentVersion returns the canonical content token of one file body.
func contentVersion(content []byte) string {
	sum := sha256.Sum256(content)
	return versionTokenPrefix + hex.EncodeToString(sum[:])
}

// resolveWritePath applies the full M3 write boundary to one model-supplied
// path: relative-shape validation, the write-set manifest decision, lexical
// containment under the detached worktree, and a real-path check so a symlink
// cannot escape the worktree or alias a second allowed path. A policy refusal is
// recorded as a structured violation before it is returned.
func (t *Task) resolveWritePath(operation, input string) (string, string, *ToolError) {
	cleaned, err := normalizeRelativePath(input)
	if err != nil {
		t.recordViolation(operation, boundedMessage(input), err.Code, err.Message)
		return "", "", err
	}
	if code, message := t.writeSet.Denial(cleaned); code != "" {
		err := newToolError(code, "%s", message)
		t.recordViolation(operation, cleaned, code, message)
		return "", "", err
	}
	candidate := filepath.Join(t.worktreeReal, filepath.FromSlash(cleaned))
	info, statErr := os.Lstat(candidate)
	if statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			err := newToolError(CodeSymlinkEscape, "path is a symlink; writes must target a regular file")
			t.recordViolation(operation, cleaned, err.Code, err.Message)
			return "", "", err
		}
		resolved, resolveErr := filepath.EvalSymlinks(candidate)
		if resolveErr != nil {
			return "", "", t.pathFailure(operation, cleaned, resolveErr)
		}
		if !pathWithin(t.worktreeReal, resolved) {
			err := newToolError(CodeSymlinkEscape, "path resolves outside the detached worktree")
			t.recordViolation(operation, cleaned, err.Code, err.Message)
			return "", "", err
		}
		if resolvedRel := relativeSlash(t.worktreeReal, resolved); resolvedRel != cleaned {
			err := newToolError(CodeSymlinkEscape, "path resolves through a symlink to a different worktree path")
			t.recordViolation(operation, cleaned, err.Code, err.Message)
			return "", "", err
		}
		return resolved, cleaned, nil
	}
	if !errors.Is(statErr, fs.ErrNotExist) {
		return "", "", t.pathFailure(operation, cleaned, statErr)
	}
	parent := filepath.Dir(candidate)
	parentResolved, parentErr := filepath.EvalSymlinks(parent)
	if parentErr != nil {
		if errors.Is(parentErr, fs.ErrNotExist) {
			return "", "", newToolError(CodeWriteFailed, "parent directory does not exist")
		}
		return "", "", t.pathFailure(operation, cleaned, parentErr)
	}
	if !pathWithin(t.worktreeReal, parentResolved) {
		err := newToolError(CodeSymlinkEscape, "parent directory resolves outside the detached worktree")
		t.recordViolation(operation, cleaned, err.Code, err.Message)
		return "", "", err
	}
	// A parent directory that resolves through a symlink to a different
	// worktree path would alias one allowed path onto another location.
	if parentRel := relativeSlash(t.worktreeReal, parentResolved); parentRel != path.Dir(cleaned) {
		err := newToolError(CodeSymlinkEscape, "parent directory resolves through a symlink to a different worktree path")
		t.recordViolation(operation, cleaned, err.Code, err.Message)
		return "", "", err
	}
	return filepath.Join(parentResolved, filepath.Base(candidate)), cleaned, nil
}

// pathFailure maps an operating-system path resolution failure onto a canonical
// tool error without copying OS text.
func (t *Task) pathFailure(operation, rel string, err error) *ToolError {
	if errors.Is(err, fs.ErrPermission) {
		return newToolError(CodeWriteFailed, "path is not accessible")
	}
	return newToolError(CodeWriteFailed, "path could not be resolved")
}

// pathWithin reports whether candidate is root itself or below it.
func pathWithin(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// relativeSlash returns the slash-form path of candidate below root.
func relativeSlash(root, candidate string) string {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}
