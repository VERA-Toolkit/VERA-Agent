// SPDX-License-Identifier: Apache-2.0

package buildartifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

type loadedManifest struct {
	Manifest  m3workspace.CandidateManifest
	Canonical []byte
	SHA256    string
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isLowerHexSHA256(value string) bool {
	return lowerHexSHA256Pattern.MatchString(value)
}

// loadManifest strictly decodes one candidate manifest and re-encodes the
// canonical bytes the product candidate key covers.
func loadManifest(path string) (loadedManifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return loadedManifest{}, fmt.Errorf("%w: manifest cannot be read: %v", ErrManifestInvalid, err)
	}
	if len(raw) == 0 {
		return loadedManifest{}, fmt.Errorf("%w: manifest is empty", ErrManifestInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var manifest m3workspace.CandidateManifest
	if err := dec.Decode(&manifest); err != nil {
		return loadedManifest{}, fmt.Errorf("%w: manifest cannot be decoded: %v", ErrManifestInvalid, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return loadedManifest{}, fmt.Errorf("%w: manifest must be one JSON object", ErrManifestInvalid)
	}
	if err := validateManifest(manifest); err != nil {
		return loadedManifest{}, err
	}
	canonical, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return loadedManifest{}, fmt.Errorf("%w: manifest cannot be canonicalised", ErrManifestInvalid)
	}
	return loadedManifest{Manifest: manifest, Canonical: canonical, SHA256: sha256HexBytes(canonical)}, nil
}

func validateManifest(manifest m3workspace.CandidateManifest) error {
	if manifest.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema version %d", ErrManifestInvalid, manifest.SchemaVersion)
	}
	if strings.TrimSpace(manifest.TaskID) == "" || strings.TrimSpace(manifest.BaselineCommit) == "" || strings.TrimSpace(manifest.RepoRef) == "" {
		return fmt.Errorf("%w: task, baseline or repo reference is missing", ErrManifestInvalid)
	}
	if !sourceRevisionPattern.MatchString(manifest.BaselineCommit) {
		return fmt.Errorf("%w: baseline commit is not a full lowercase commit id", ErrManifestInvalid)
	}
	if !manifest.SingleRepo || manifest.GitlinkBumpIncluded {
		return fmt.Errorf("%w: candidate must be single-repository without a gitlink bump", ErrManifestInvalid)
	}
	if len(manifest.Violations) != 0 {
		return fmt.Errorf("%w: candidate carries recorded violations", ErrManifestInvalid)
	}
	if !isSHA256Digest(manifest.WriteSetDigest) || !isLowerHexSHA256(manifest.DiffSHA256) {
		return fmt.Errorf("%w: write-set or diff digest is malformed", ErrManifestInvalid)
	}
	return nil
}

func isSHA256Digest(value string) bool {
	return strings.HasPrefix(value, "sha256:") && isLowerHexSHA256(strings.TrimPrefix(value, "sha256:"))
}

// verifyCleanBaseline requires the scratch baseline repository to be at the
// manifest commit with no tracked, untracked or staged worktree changes.
func verifyCleanBaseline(ctx context.Context, repo, baseline string) error {
	head, err := gitReadOutput(ctx, repo, "rev-parse", "HEAD")
	if err != nil {
		return fmt.Errorf("%w: repository HEAD cannot be read", ErrBaselineInvalid)
	}
	if strings.TrimSpace(head) != baseline {
		return fmt.Errorf("%w: repository HEAD is not the manifest baseline", ErrBaselineInvalid)
	}
	status, err := gitReadOutput(ctx, repo, "status", "--porcelain=v1", "--untracked-files=all")
	if err != nil {
		return fmt.Errorf("%w: repository status cannot be read", ErrBaselineInvalid)
	}
	if strings.TrimSpace(status) != "" {
		return fmt.Errorf("%w: repository worktree is not clean", ErrBaselineInvalid)
	}
	return nil
}

// gitReadOutput runs a read-only Git command with optional index locks disabled.
func gitReadOutput(ctx context.Context, dir string, args ...string) (string, error) {
	full := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// readActualDiff returns the actual candidate diff only when its digest and
// length are exactly those bound by the manifest.
func readActualDiff(manifest m3workspace.CandidateManifest, path string) ([]byte, error) {
	diff, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: diff cannot be read: %v", ErrDiffMismatch, err)
	}
	if len(diff) != manifest.DiffBytes || sha256HexBytes(diff) != manifest.DiffSHA256 {
		return nil, fmt.Errorf("%w: actual diff digest or length differs", ErrDiffMismatch)
	}
	return diff, nil
}

func boundedOutput(data []byte) string {
	text := strings.TrimSpace(string(data))
	if len(text) > maxToolOutput {
		return text[:maxToolOutput] + "..."
	}
	return text
}

func sameOrWithin(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
