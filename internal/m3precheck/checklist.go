// SPDX-License-Identifier: Apache-2.0

package m3precheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// Stable checklist IDs. They are the compiled vocabulary consumers switch on, so
// an item cannot be renamed without a schema change.
const (
	CheckCandidateLive    = "candidate_live"
	CheckManifestDocument = "manifest_document"
	CheckBaselineBound    = "baseline_bound"
	CheckWriteSetBound    = "write_set_bound"
	CheckDiffBound        = "diff_bound"
	CheckManifestRepro    = "manifest_reproducible"
	CheckFilesInWriteSet  = "files_in_write_set"
	CheckNoGitlink        = "no_gitlink"
	CheckDiffPresent      = "diff_present"
	CheckFilesConsistent  = "files_consistent"
)

// Request is one host precheck request. Task and Candidate are required; the
// reviewer seam is required because D4 mandates the semantic half.
type Request struct {
	Task      *m3workspace.Task
	Candidate *m3workspace.Candidate
	Reviewer  SemanticModel
	// Now is the host clock seam for tests; nil means time.Now.
	Now func() time.Time
}

// Run executes the deterministic checklist and, only when every mechanical item
// passes, the read-only semantic review. It returns a result bound to the
// candidate key; the caller must compare that key with the live candidate before
// using the outcome.
func Run(ctx context.Context, req Request) (*Result, error) {
	if req.Task == nil || req.Candidate == nil {
		return nil, ErrRequestInvalid
	}
	if req.Reviewer == nil {
		return nil, ErrReviewerMissing
	}
	now := time.Now
	if req.Now != nil {
		now = req.Now
	}
	result := &Result{
		SchemaVersion: schemaVersion,
		TaskID:        req.Task.ID(),
		Candidate:     req.Candidate.Key(),
		Checklist:     make([]CheckItem, 0, 10),
	}

	manifest, manifestErr := req.Candidate.Manifest()
	live, liveErr := req.Task.Candidate(ctx)

	add := func(id string, status ItemStatus, detail string) {
		result.Checklist = append(result.Checklist, CheckItem{ID: id, Status: status, Detail: detail})
	}

	// candidate_live: the host can recompute the candidate from the live detached
	// worktree. This is the one item that proves the evidence is not stale.
	if liveErr != nil {
		add(CheckCandidateLive, ItemFail, candidateErrorCode(liveErr))
	} else {
		add(CheckCandidateLive, ItemPass, "live_candidate_recomputed")
	}

	// manifest_document: the published manifest is a schema-current document with
	// the single-repository fact. The gitlink fact is checked separately below.
	if manifestErr != nil {
		add(CheckManifestDocument, ItemFail, manifestErrorCode(manifestErr))
	} else if detail := manifestDocumentFailure(req.Task, req.Candidate, manifest); detail != "" {
		add(CheckManifestDocument, ItemFail, detail)
	} else {
		add(CheckManifestDocument, ItemPass, "manifest_schema_current")
	}

	// baseline_bound: the manifest baseline is the task baseline and the
	// candidate baseline.
	if manifestErr != nil {
		add(CheckBaselineBound, ItemSkip, "manifest_unavailable")
	} else if manifest.BaselineCommit != req.Task.BaselineCommit() || req.Candidate.BaselineCommit != manifest.BaselineCommit {
		add(CheckBaselineBound, ItemFail, "baseline_mismatch")
	} else {
		add(CheckBaselineBound, ItemPass, "baseline_bound")
	}

	// write_set_bound: the manifest records exactly the enforced write set.
	if manifestErr != nil {
		add(CheckWriteSetBound, ItemSkip, "manifest_unavailable")
	} else if detail := writeSetBoundFailure(req.Task, manifest); detail != "" {
		add(CheckWriteSetBound, ItemFail, detail)
	} else {
		add(CheckWriteSetBound, ItemPass, "write_set_bound")
	}

	// diff_bound: the diff digest and byte count agree with the manifest and the
	// real worktree diff bytes.
	if manifestErr != nil {
		add(CheckDiffBound, ItemSkip, "manifest_unavailable")
	} else if detail := diffBoundFailure(req.Candidate, manifest); detail != "" {
		add(CheckDiffBound, ItemFail, detail)
	} else {
		add(CheckDiffBound, ItemPass, "diff_bound")
	}

	// manifest_reproducible: recomputing the candidate from the live worktree
	// yields byte-identical manifest bytes. A changed worktree fails here, which
	// is what invalidates an old precheck.
	if liveErr != nil {
		add(CheckManifestRepro, ItemSkip, "live_candidate_unavailable")
	} else if !bytes.Equal(live.ManifestJSON, req.Candidate.ManifestJSON) {
		add(CheckManifestRepro, ItemFail, "candidate_changed")
	} else {
		add(CheckManifestRepro, ItemPass, "live_worktree_matches")
	}

	// files_in_write_set: every changed path is allowed by the enforced write set,
	// and a default-excluded generated/cache path is never present.
	if manifestErr != nil {
		add(CheckFilesInWriteSet, ItemSkip, "manifest_unavailable")
	} else if detail := filesWriteSetFailure(req.Task, manifest.Files); detail != "" {
		add(CheckFilesInWriteSet, ItemFail, detail)
	} else {
		add(CheckFilesInWriteSet, ItemPass, "files_in_write_set")
	}

	// no_gitlink: the candidate manifest records the structured gitlink fact. A
	// gitlink-mode change is never part of an M3 candidate; no substring of the
	// diff text is treated as evidence, so a path or a changed line that merely
	// mentions "160000" or "Subproject commit" is not a false positive.
	if manifestErr != nil {
		add(CheckNoGitlink, ItemSkip, "manifest_unavailable")
	} else if manifest.GitlinkBumpIncluded {
		add(CheckNoGitlink, ItemFail, "gitlink_bump_included")
	} else {
		add(CheckNoGitlink, ItemPass, "no_gitlink")
	}

	// diff_present: there is a change to review.
	if strings.TrimSpace(req.Candidate.Diff) == "" {
		add(CheckDiffPresent, ItemFail, "empty_diff")
	} else {
		add(CheckDiffPresent, ItemPass, "diff_present")
	}

	// files_consistent: the candidate file facts and manifest file facts are the
	// same canonical records with a valid status and version token.
	if manifestErr != nil {
		add(CheckFilesConsistent, ItemSkip, "manifest_unavailable")
	} else if detail := filesConsistentFailure(req.Candidate.Files, manifest.Files); detail != "" {
		add(CheckFilesConsistent, ItemFail, detail)
	} else {
		add(CheckFilesConsistent, ItemPass, "files_consistent")
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	failures := failedItems(result.Checklist)
	if len(failures) > 0 {
		result.Semantic = SemanticFact{Status: SemanticNotRun, Detail: "deterministic_checklist_failed"}
		result.Outcome = OutcomeFailed
		result.Reasons = failures
		result.finalize(now())
		return result, nil
	}

	semantic := reviewSemantic(ctx, req.Reviewer, req.Candidate, manifest)
	result.Semantic = semantic
	switch semantic.Status {
	case SemanticUnknown:
		result.Outcome = OutcomeUnknown
		result.Reasons = append(result.Reasons, semantic.Detail)
	case SemanticReviewed:
		blocking := blockingFindings(semantic.Findings)
		switch {
		case semantic.Verdict == VerdictAccept && len(blocking) == 0:
			result.Outcome = OutcomePassed
		case semantic.Verdict == VerdictAccept:
			result.Outcome = OutcomeNeedsHuman
			result.Reasons = append(result.Reasons, "semantic_blocking_findings")
		case semantic.Verdict == VerdictReject:
			result.Outcome = OutcomeFailed
			result.Reasons = append(result.Reasons, "semantic_reject")
		default:
			result.Outcome = OutcomeNeedsHuman
			result.Reasons = append(result.Reasons, "semantic_needs_human")
		}
	default:
		result.Outcome = OutcomeUnknown
		result.Reasons = append(result.Reasons, "semantic_not_reviewed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result.finalize(now())
	return result, nil
}

// manifestDocumentFailure returns a bounded failure code, or "" when the decoded
// manifest is schema-current and bound to this task.
func manifestDocumentFailure(task *m3workspace.Task, candidate *m3workspace.Candidate, manifest m3workspace.CandidateManifest) string {
	switch {
	case manifest.TaskID != task.ID():
		return "task_id_mismatch"
	case manifest.RepoRef == "" || manifest.RepoRef != candidate.RepoRef:
		return "repo_ref_mismatch"
	case !manifest.SingleRepo:
		return "not_single_repo"
	case manifest.WriteSetDigest == "":
		return "write_set_digest_missing"
	case manifest.DiffSHA256 == "":
		return "diff_digest_missing"
	}
	return ""
}

// writeSetBoundFailure returns a bounded failure code when the manifest does not
// record the enforced write set.
func writeSetBoundFailure(task *m3workspace.Task, manifest m3workspace.CandidateManifest) string {
	writeSet := task.WriteSet()
	if err := writeSet.Validate(); err != nil {
		return "enforced_write_set_invalid"
	}
	if manifest.WriteSetDigest != task.WriteSetDigest() {
		return "write_set_digest_mismatch"
	}
	if !sameStringSet(manifest.WriteSetAllow, writeSet.Allow) {
		return "write_set_allow_mismatch"
	}
	if !sameStringSet(manifest.WriteSetExclude, writeSet.Exclude) {
		return "write_set_exclude_mismatch"
	}
	return ""
}

// diffBoundFailure returns a bounded failure code when the diff facts disagree.
func diffBoundFailure(candidate *m3workspace.Candidate, manifest m3workspace.CandidateManifest) string {
	digest := sha256Hex([]byte(candidate.Diff))
	switch {
	case candidate.DiffSHA256 != digest:
		return "candidate_diff_digest_mismatch"
	case manifest.DiffSHA256 != digest:
		return "manifest_diff_digest_mismatch"
	case manifest.DiffBytes != len(candidate.Diff):
		return "manifest_diff_bytes_mismatch"
	}
	return ""
}

// filesWriteSetFailure returns a bounded failure code when a changed path is not
// writable under the enforced write set.
func filesWriteSetFailure(task *m3workspace.Task, files []m3workspace.CandidateFile) string {
	writeSet := task.WriteSet()
	for _, file := range files {
		code, _ := writeSet.Denial(file.Path)
		switch code {
		case "":
		case m3workspace.CodeExcludedPath:
			return "generated_or_excluded_path"
		case m3workspace.CodeSecretPath:
			return "secret_path"
		case m3workspace.CodeWriteSetViolation:
			return "path_outside_write_set"
		default:
			return "path_refused"
		}
	}
	return ""
}

// filesConsistentFailure returns a bounded failure code when the candidate file
// facts and the manifest file facts are not the same canonical records.
func filesConsistentFailure(candidateFiles, manifestFiles []m3workspace.CandidateFile) string {
	if len(candidateFiles) != len(manifestFiles) {
		return "file_count_mismatch"
	}
	for index, candidateFile := range candidateFiles {
		manifestFile := manifestFiles[index]
		if candidateFile != manifestFile {
			return "file_record_mismatch"
		}
		switch candidateFile.Status {
		case "added", "modified", "deleted":
		default:
			return "file_status_invalid"
		}
		if candidateFile.Path == "" {
			return "file_path_missing"
		}
		if candidateFile.Status == "deleted" {
			if candidateFile.Version != "absent" {
				return "deleted_version_invalid"
			}
			continue
		}
		if !validContentVersion(candidateFile.Version) {
			return "file_version_invalid"
		}
	}
	return ""
}

// validContentVersion accepts the compiled "sha256:<64 lowercase hex>" token.
func validContentVersion(version string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(version, prefix) || len(version) != len(prefix)+sha256.Size*2 {
		return false
	}
	digest := strings.TrimPrefix(version, prefix)
	if _, err := hex.DecodeString(digest); err != nil {
		return false
	}
	return strings.ToLower(digest) == digest
}

// failedItems returns the IDs of failed checklist items in canonical order.
func failedItems(items []CheckItem) []string {
	var failed []string
	for _, item := range items {
		if item.Status == ItemFail {
			failed = append(failed, item.ID)
		}
	}
	return failed
}

// blockingFindings returns the findings that block acceptance.
func blockingFindings(findings []Finding) []Finding {
	var blocking []Finding
	for _, finding := range findings {
		if finding.Blocking {
			blocking = append(blocking, finding)
		}
	}
	return blocking
}

// sameStringSet compares two string sets order-insensitively.
func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[string]int, len(left))
	for _, value := range left {
		counts[value]++
	}
	for _, value := range right {
		counts[value]--
		if counts[value] < 0 {
			return false
		}
	}
	for _, count := range counts {
		if count != 0 {
			return false
		}
	}
	return true
}

// candidateErrorCode maps a live-candidate error onto a bounded code without
// forwarding operating-system or Git text.
func candidateErrorCode(err error) string {
	switch {
	case errors.Is(err, m3workspace.ErrTaskClosed):
		return "task_closed"
	case errors.Is(err, m3workspace.ErrCandidateTooLarge):
		return "candidate_too_large"
	case errors.Is(err, m3workspace.ErrGitlinkInCandidate):
		return "gitlink_in_candidate"
	case errors.Is(err, m3workspace.ErrWorktreeHEADChanged):
		return "worktree_head_changed"
	case errors.Is(err, m3workspace.ErrCandidateInvalid):
		return "candidate_invalid"
	default:
		return "candidate_unavailable"
	}
}

// manifestErrorCode maps a manifest decode error onto a bounded code.
func manifestErrorCode(err error) string {
	if errors.Is(err, m3workspace.ErrCandidateInvalid) {
		return "manifest_invalid"
	}
	return "manifest_unavailable"
}

// sha256Hex returns the lowercase hex SHA-256 of body.
func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
