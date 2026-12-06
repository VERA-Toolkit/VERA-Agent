// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Candidate is the single-repository change candidate of one task (grill
// decisions D2/D3): the recorded baseline commit, the real Git diff against that
// baseline, the changed files with their object version tokens, and the manifest
// that binds them. It never contains a main-repository gitlink bump: the host
// refuses a gitlink change outright, and the target repository is exactly one.
type Candidate struct {
	TaskID         string
	BaselineCommit string
	// RepoRef is the non-secret base name of the target repository, recorded
	// instead of an absolute host path.
	RepoRef string
	// Files are the changed files in path order.
	Files []CandidateFile
	// Diff is the real git diff of the detached worktree against the baseline.
	Diff string
	// DiffSHA256 is the lowercase hex SHA-256 of Diff.
	DiffSHA256 string
	// ManifestJSON is the canonical candidate manifest that binds baseline,
	// write-set digest, changed versions, diff digest and observed violations.
	ManifestJSON []byte
}

// CandidateFile is one changed file of a candidate.
type CandidateFile struct {
	Path string `json:"path"`
	// Status is one of added, modified, deleted.
	Status string `json:"status"`
	// Version is the object version token after the change; "absent" means the
	// file no longer exists.
	Version string `json:"version"`
}

// candidateManifestSchemaVersion is the compiled candidate manifest schema
// version. A consumer that does not recognise the version refuses to bind.
const candidateManifestSchemaVersion = 1

// CandidateManifest is the durable, JSON-encoded candidate fact. It is a
// document, not a live handle: consumers compare the baseline commit, write-set
// digest and diff digest to decide whether their own result still binds.
type CandidateManifest struct {
	SchemaVersion       int             `json:"schema_version"`
	TaskID              string          `json:"task_id"`
	RepoRef             string          `json:"repo_ref"`
	BaselineCommit      string          `json:"baseline_commit"`
	SingleRepo          bool            `json:"single_repo"`
	GitlinkBumpIncluded bool            `json:"gitlink_bump_included"`
	WriteSetDigest      string          `json:"write_set_digest"`
	WriteSetAllow       []string        `json:"write_set_allow"`
	WriteSetExclude     []string        `json:"write_set_exclude,omitempty"`
	DefaultExcluded     []string        `json:"default_excluded"`
	Files               []CandidateFile `json:"files"`
	DiffSHA256          string          `json:"diff_sha256"`
	DiffBytes           int             `json:"diff_bytes"`
	Violations          []Violation     `json:"violations,omitempty"`
}

// statusEntry is one parsed porcelain status record.
type statusEntry struct {
	xy        string
	path      string
	untracked bool
	ignored   bool
}

// Candidate computes the single-repository candidate from the live worktree. It
// refuses to publish a candidate when any change is outside the write set or when
// the diff contains a submodule gitlink. Generated and cache paths are excluded
// by the write-set policy before they can reach the diff.
func (t *Task) Candidate(ctx context.Context) (*Candidate, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, ErrTaskClosed
	}
	head, err := t.host.git.run(ctx, t.worktreeDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("%w: worktree HEAD cannot be read", ErrCandidateInvalid)
	}
	if strings.TrimSpace(head) != t.baseline {
		return nil, fmt.Errorf("%w: worktree HEAD is %s, baseline is %s", ErrWorktreeHEADChanged, boundedMessage(head), t.baseline)
	}
	statusOut, err := t.host.git.run(ctx, t.worktreeDir, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching")
	if err != nil {
		return nil, fmt.Errorf("%w: worktree status cannot be read", ErrCandidateInvalid)
	}
	accepted := make([]statusEntry, 0)
	outside := make([]string, 0)
	for _, entry := range parseStatusEntries(statusOut) {
		cleaned, terr := normalizeRelativePath(filepath.ToSlash(entry.path))
		if terr != nil {
			t.recordViolationLocked("candidate", entry.path, terr.Code, terr.Message)
			outside = append(outside, boundedMessage(entry.path))
			continue
		}
		if code, message := t.writeSet.Denial(cleaned); code != "" {
			t.recordViolationLocked("candidate", cleaned, code, message)
			outside = append(outside, cleaned)
			continue
		}
		entry.path = cleaned
		accepted = append(accepted, entry)
	}
	if len(outside) > 0 {
		return nil, fmt.Errorf("%w: %d path(s) outside the write set: %s", ErrCandidateInvalid, len(outside), strings.Join(firstBounded(outside, 5), ", "))
	}
	if err := t.intentToAdd(ctx, accepted); err != nil {
		return nil, err
	}
	rawDiff, err := t.host.git.run(ctx, t.worktreeDir, "diff", "--raw", "--no-renames", "--no-color", t.baseline, "--")
	if err != nil {
		return nil, fmt.Errorf("%w: worktree raw diff cannot be read", ErrCandidateInvalid)
	}
	if rawDiffRecordsGitlink(rawDiff) {
		return nil, fmt.Errorf("%w: a submodule gitlink change is not an M3 candidate", ErrGitlinkInCandidate)
	}
	diff, err := t.host.git.run(ctx, t.worktreeDir, "diff", "--no-color", "--no-ext-diff", t.baseline, "--")
	if err != nil {
		return nil, fmt.Errorf("%w: worktree diff cannot be read", ErrCandidateInvalid)
	}
	if len(diff) > maxCandidateDiffBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds %d", ErrCandidateTooLarge, len(diff), maxCandidateDiffBytes)
	}
	if diff != "" && !strings.HasSuffix(diff, "\n") {
		diff += "\n"
	}
	files := make([]CandidateFile, 0, len(accepted))
	for _, entry := range accepted {
		file, fileErr := t.candidateFile(entry)
		if fileErr != nil {
			return nil, fileErr
		}
		files = append(files, file)
	}
	sort.Slice(files, func(a, b int) bool { return files[a].Path < files[b].Path })
	diffDigest := sha256Hex([]byte(diff))
	manifest := CandidateManifest{
		SchemaVersion:       candidateManifestSchemaVersion,
		TaskID:              t.id,
		RepoRef:             filepath.Base(t.repoReal),
		BaselineCommit:      t.baseline,
		SingleRepo:          true,
		GitlinkBumpIncluded: false,
		WriteSetDigest:      t.writeSetHash,
		WriteSetAllow:       append([]string(nil), t.writeSet.Allow...),
		WriteSetExclude:     append([]string(nil), t.writeSet.Exclude...),
		DefaultExcluded:     append([]string(nil), defaultExcludedRules...),
		Files:               files,
		DiffSHA256:          diffDigest,
		DiffBytes:           len(diff),
		Violations:          append([]Violation(nil), t.violations...),
	}
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: candidate manifest cannot be encoded", ErrCandidateInvalid)
	}
	return &Candidate{
		TaskID:         t.id,
		BaselineCommit: t.baseline,
		RepoRef:        filepath.Base(t.repoReal),
		Files:          files,
		Diff:           diff,
		DiffSHA256:     diffDigest,
		ManifestJSON:   manifestJSON,
	}, nil
}

// gitlinkMode is the Git file mode of a submodule gitlink entry.
const gitlinkMode = "160000"

// rawDiffRecordsGitlink reports whether a "git diff --raw" document records an
// entry whose old or new file mode is the submodule gitlink mode. It parses the
// structured metadata Git emits before the tab of each raw record
// (:<oldmode> <newmode> <oldsha> <newsha> <status>) instead of matching the mode
// digits anywhere in the text, so a path or content that merely contains
// "160000" is not mistaken for a gitlink.
func rawDiffRecordsGitlink(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, ":") {
			continue
		}
		metadata, _, _ := strings.Cut(line[1:], "\t")
		fields := strings.Fields(metadata)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == gitlinkMode || fields[1] == gitlinkMode {
			return true
		}
	}
	return false
}

// intentToAdd marks accepted untracked files as intent-to-add so the real diff
// includes newly created files. Ignored files that an explicit exact allow rule
// admitted need "-f". The worktree is disposable, so index bookkeeping is a host
// operation, not a candidate change.
func (t *Task) intentToAdd(ctx context.Context, entries []statusEntry) error {
	for _, entry := range entries {
		if !entry.untracked {
			continue
		}
		args := []string{"add", "-N"}
		if entry.ignored {
			args = append(args, "-f")
		}
		args = append(args, "--", entry.path)
		if _, err := t.host.git.run(ctx, t.worktreeDir, args...); err != nil {
			return fmt.Errorf("%w: newly created path cannot be staged for diff", ErrCandidateInvalid)
		}
	}
	return nil
}

// candidateFile builds one changed-file fact from the live worktree.
func (t *Task) candidateFile(entry statusEntry) (CandidateFile, error) {
	status := candidateStatus(entry.xy)
	version := versionTokenAbsent
	if status != "deleted" {
		content, err := os.ReadFile(filepath.Join(t.worktreeReal, filepath.FromSlash(entry.path)))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return CandidateFile{}, fmt.Errorf("%w: changed path %s does not exist", ErrCandidateInvalid, boundedMessage(entry.path))
			}
			return CandidateFile{}, fmt.Errorf("%w: changed path %s cannot be read", ErrCandidateInvalid, boundedMessage(entry.path))
		}
		version = contentVersion(content)
	}
	return CandidateFile{Path: entry.path, Status: status, Version: version}, nil
}

// candidateStatus maps a porcelain status pair onto the candidate vocabulary.
func candidateStatus(xy string) string {
	switch {
	case xy == "??" || xy == "!!":
		return "added"
	case strings.Contains(xy, "D"):
		return "deleted"
	case strings.Contains(xy, "A"):
		return "added"
	default:
		return "modified"
	}
}

// parseStatusEntries parses "git status --porcelain=v1 -z" output. Rename and
// copy records carry an extra NUL-separated origin path, which is skipped.
func parseStatusEntries(out string) []statusEntry {
	fields := strings.Split(out, "\x00")
	entries := make([]statusEntry, 0, len(fields))
	for index := 0; index < len(fields); index++ {
		field := fields[index]
		if len(field) < 4 {
			continue
		}
		xy := field[:2]
		path := field[3:]
		entry := statusEntry{xy: xy, path: path}
		switch xy {
		case "??":
			entry.untracked = true
		case "!!":
			entry.untracked = true
			entry.ignored = true
		}
		if xy[0] == 'R' || xy[0] == 'C' {
			index++
		}
		entries = append(entries, entry)
	}
	return entries
}

// sha256Hex returns the lowercase hex SHA-256 of body.
func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// firstBounded returns at most limit values for a bounded error message.
func firstBounded(values []string, limit int) []string {
	if len(values) <= limit {
		return values
	}
	return values[:limit]
}
