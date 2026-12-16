// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"encoding/json"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// Evidence class statuses. They are the same closed vocabulary the review
// decision seam uses.
const (
	EvidenceStatusPresent = "present"
	EvidenceStatusStale   = "stale"
	EvidenceStatusMissing = "missing"
	EvidenceStatusUnknown = "unknown"
)

// Materialized limit facts reported by the limits_uncovered evidence class.
// They mirror the compiled bounds of m3workspace.maxCandidateDiffBytes (4 MiB),
// m3workspace.maxWriteBytes (1 MiB) and m3verify.maxEntries (2); the m3 package
// tests pin the enforcement side and the host-wire test pins these literals.
const (
	CandidateDiffBytesLimit = 4 << 20
	WriteContentBytesLimit  = 1 << 20
	VerifyEntriesLimit      = 2
)

// EvidenceClass is one bounded evidence class read view.
type EvidenceClass struct {
	Status string `json:"status"`
	// Digest is the recorded document digest for a persisted M3 document. The
	// derived classes carry no canonical document digest.
	Digest  string `json:"digest,omitempty"`
	Content any    `json:"content,omitempty"`
}

// EvidenceView is the bounded five-class evidence read assembled from the live
// candidate and the latest append-only evidence records of the task generation.
type EvidenceView struct {
	TaskID    string                   `json:"task_id"`
	Candidate CandidateKey             `json:"candidate"`
	Classes   map[string]EvidenceClass `json:"classes"`
}

// CandidateEvidence is the candidate_baseline_diff class content. It does not
// embed the full diff text: the class stays a bounded document.
type CandidateEvidence struct {
	Candidate  CandidateKey                  `json:"candidate"`
	Manifest   m3workspace.CandidateManifest `json:"manifest"`
	DiffSHA256 string                        `json:"diff_sha256"`
	DiffBytes  int                           `json:"diff_bytes"`
	Files      []m3workspace.CandidateFile   `json:"files"`
}

// VerificationTermination is one recorded process-tree termination fact of the
// latest verification attempt.
type VerificationTermination struct {
	Entry       string               `json:"entry"`
	Status      m3verify.EntryStatus `json:"status"`
	Termination m3verify.Termination `json:"termination"`
}

// UnknownCleanupEvidence is the unknown_cleanup_cost class content.
type UnknownCleanupEvidence struct {
	Unresolved  []m3verify.Unresolved     `json:"unresolved"`
	Termination []VerificationTermination `json:"termination"`
}

// LimitsFacts is the limits_uncovered class facts block.
type LimitsFacts struct {
	CandidateDiffBytesMax int    `json:"candidate_diff_bytes_max"`
	WriteContentBytesMax  int    `json:"write_content_bytes_max"`
	VerifyEntriesMax      int    `json:"verify_entries_max"`
	WriteSetDigest        string `json:"write_set_digest"`
	WriteSetAllowCount    int    `json:"write_set_allow_count"`
	WriteSetExcludeCount  int    `json:"write_set_exclude_count"`
	VerifyManifestSHA256  string `json:"verify_manifest_sha256"`
	VerifyEntryCount      int    `json:"verify_entry_count"`
}

// LimitsUncoveredContent is the limits_uncovered class content.
type LimitsUncoveredContent struct {
	Limits    LimitsFacts `json:"limits"`
	Uncovered []string    `json:"uncovered"`
}

// evidenceInput is the one read view the five class builders share.
type evidenceInput struct {
	task         Task
	live         *m3workspace.Candidate
	liveOK       bool
	liveKey      CandidateKey
	precheck     *m3precheck.Result
	verification *m3verify.Result
	unresolved   []m3verify.Unresolved
	manifest     m3verify.Manifest
}

// assembleEvidence builds the five evidence classes. It is a pure read view:
// it never runs a precheck, verification or semantic model.
func assembleEvidence(input evidenceInput) EvidenceView {
	if input.liveOK && input.live != nil {
		input.liveKey = input.live.Key()
	}
	classes := map[string]EvidenceClass{
		string(m3review.EvidenceCandidateBaselineDiff): candidateEvidenceClass(input),
		string(m3review.EvidencePrecheck): boundResultClass(
			input.precheck,
			func(result *m3precheck.Result) string { return result.ResultSHA256 },
			func(result *m3precheck.Result) bool { return result.Binds(input.liveKey) },
			input.liveOK,
		),
		string(m3review.EvidenceVerification):       verificationEvidenceClass(input),
		string(m3review.EvidenceUnknownCleanupCost): unknownCleanupEvidenceClass(input),
		string(m3review.EvidenceLimitsUncovered):    limitsEvidenceClass(input),
	}
	return EvidenceView{TaskID: input.task.TaskID, Candidate: input.liveKey, Classes: classes}
}

// candidateEvidenceClass builds the candidate_baseline_diff class: the live
// candidate is the binding fact, and a failed recompute is unknown.
func candidateEvidenceClass(input evidenceInput) EvidenceClass {
	if !input.liveOK || input.live == nil {
		return EvidenceClass{Status: EvidenceStatusUnknown}
	}
	manifest, err := input.live.Manifest()
	if err != nil {
		return EvidenceClass{Status: EvidenceStatusUnknown}
	}
	return EvidenceClass{
		Status: EvidenceStatusPresent,
		Digest: "sha256:" + input.liveKey.ManifestSHA256,
		Content: CandidateEvidence{
			Candidate:  input.liveKey,
			Manifest:   manifest,
			DiffSHA256: input.live.DiffSHA256,
			DiffBytes:  len(input.live.Diff),
			Files:      input.live.Files,
		},
	}
}

// boundResultClass renders one candidate-bound result class.
func boundResultClass[T any](result *T, digestOf func(*T) string, binds func(*T) bool, liveOK bool) EvidenceClass {
	class := EvidenceClass{Status: EvidenceStatusMissing}
	if result == nil {
		return class
	}
	class = EvidenceClass{Status: EvidenceStatusStale, Digest: digestOf(result), Content: result}
	switch {
	case !liveOK:
		class.Status = EvidenceStatusUnknown
	case binds(result):
		class.Status = EvidenceStatusPresent
	}
	return class
}

// verificationEvidenceClass renders the verification class. A recorded attempt
// that never bound a candidate is unknown rather than stale: it cannot be
// compared with the live candidate.
func verificationEvidenceClass(input evidenceInput) EvidenceClass {
	if result := input.verification; result != nil && result.Candidate.Zero() {
		return EvidenceClass{Status: EvidenceStatusUnknown, Digest: result.ResultSHA256, Content: result}
	}
	return boundResultClass(input.verification,
		func(result *m3verify.Result) string { return result.ResultSHA256 },
		func(result *m3verify.Result) bool { return result.Binds(input.liveKey) },
		input.liveOK,
	)
}

// unknownCleanupEvidenceClass builds the unknown_cleanup_cost class: this task's
// unresolved responsibility objects plus the termination evidence of the latest
// verification.
func unknownCleanupEvidenceClass(input evidenceInput) EvidenceClass {
	objects := input.unresolved
	if objects == nil {
		objects = []m3verify.Unresolved{}
	}
	terminations := make([]VerificationTermination, 0, VerifyEntriesLimit)
	if input.verification != nil {
		for _, entry := range input.verification.Entries {
			if entry.Termination != nil {
				terminations = append(terminations, VerificationTermination{
					Entry:       entry.Name,
					Status:      entry.Status,
					Termination: *entry.Termination,
				})
			}
		}
	}
	if len(objects) == 0 && len(terminations) == 0 {
		return EvidenceClass{Status: EvidenceStatusMissing}
	}
	return EvidenceClass{
		Status:  EvidenceStatusPresent,
		Content: UnknownCleanupEvidence{Unresolved: objects, Termination: terminations},
	}
}

// limitsEvidenceClass builds the limits_uncovered class. It is present only
// when every input binds the live candidate and nothing is left uncovered. A
// missing input wins over a failed live recompute.
func limitsEvidenceClass(input evidenceInput) EvidenceClass {
	uncovered := uncoveredFacts(input.precheck, input.verification)
	status := EvidenceStatusPresent
	switch {
	case input.precheck == nil || input.verification == nil:
		status = EvidenceStatusMissing
	case !input.liveOK:
		status = EvidenceStatusUnknown
	case input.verification.Candidate.Zero():
		status = EvidenceStatusUnknown
	case !input.precheck.Binds(input.liveKey) || !input.verification.Binds(input.liveKey):
		status = EvidenceStatusStale
	case len(uncovered) > 0:
		status = EvidenceStatusUnknown
	}
	writeSet := input.task.WriteSet
	return EvidenceClass{
		Status: status,
		Content: LimitsUncoveredContent{
			Limits: LimitsFacts{
				CandidateDiffBytesMax: CandidateDiffBytesLimit,
				WriteContentBytesMax:  WriteContentBytesLimit,
				VerifyEntriesMax:      VerifyEntriesLimit,
				WriteSetDigest:        input.task.WriteSetDigest,
				WriteSetAllowCount:    len(writeSet.Allow),
				WriteSetExcludeCount:  len(writeSet.Exclude),
				VerifyManifestSHA256:  input.manifest.Digest(),
				VerifyEntryCount:      len(input.manifest.Entries),
			},
			Uncovered: uncovered,
		},
	}
}

// uncoveredFacts derives the uncovered facts from the recorded results: failed
// precheck items, a semantic needs_human/unknown half, and verification not_run
// reasons.
func uncoveredFacts(precheck *m3precheck.Result, verification *m3verify.Result) []string {
	uncovered := make([]string, 0, 4)
	if precheck != nil {
		if precheck.Outcome != m3precheck.OutcomePassed {
			for _, reason := range precheck.Reasons {
				if reason != "" {
					uncovered = append(uncovered, "precheck:"+reason)
				}
			}
		}
		if precheck.Semantic.Status == m3precheck.SemanticUnknown {
			uncovered = append(uncovered, "semantic:unknown")
		}
		if precheck.Semantic.Status == m3precheck.SemanticReviewed && precheck.Semantic.Verdict == m3precheck.VerdictNeedsHuman {
			uncovered = append(uncovered, "semantic:needs_human")
		}
	}
	if verification != nil {
		for _, entry := range verification.Entries {
			if entry.Status == m3verify.EntryNotRun {
				reason := entry.Reason
				if reason == "" {
					reason = "not_run"
				}
				uncovered = append(uncovered, "verify:"+entry.Name+":"+reason)
			}
		}
		if verification.Outcome == m3verify.OutcomeNotRun && len(verification.Entries) == 0 {
			for _, reason := range verification.Reasons {
				if reason != "" {
					uncovered = append(uncovered, "verify:"+reason)
				}
			}
		}
	}
	return dedupe(uncovered)
}

// dedupe keeps the first occurrence of every value.
func dedupe(values []string) []string {
	if len(values) < 2 {
		return values
	}
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// decodeEvidenceDocument unmarshals one persisted evidence document. The store
// only ever persists JSON produced by the module, so a failure here is an
// integrity error rather than a caller error.
func decodeEvidenceDocument(record EvidenceRecord, into any) error {
	if err := json.Unmarshal(record.Document, into); err != nil {
		return ErrStoreCorrupt
	}
	return nil
}
