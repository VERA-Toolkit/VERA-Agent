// SPDX-License-Identifier: Apache-2.0

package m3precheck

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// runPrecheck runs the precheck against the candidate with a fake semantic
// model and fails the test on an unexpected host error.
func runPrecheck(t *testing.T, task *m3workspace.Task, candidate *m3workspace.Candidate, reviewer SemanticModel) *Result {
	t.Helper()
	result, err := Run(context.Background(), Request{Task: task, Candidate: candidate, Reviewer: reviewer})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.SchemaVersion != schemaVersion {
		t.Fatalf("schema version = %d", result.SchemaVersion)
	}
	if result.Candidate.Zero() {
		t.Fatal("result carries no candidate key")
	}
	if result.ResultSHA256 == "" {
		t.Fatal("result carries no digest")
	}
	return result
}

func TestPrecheckPassesWithFakeModel(t *testing.T) {
	task, candidate := markdownCandidate(t)
	reviewer := NewFakeSemanticModel(VerdictAccept)

	result := runPrecheck(t, task, candidate, reviewer)

	if result.Outcome != OutcomePassed || !result.Passed() {
		t.Fatalf("outcome = %s, reasons = %v", result.Outcome, result.Reasons)
	}
	if !result.BindsCandidate(candidate) {
		t.Fatal("result does not bind its candidate")
	}
	if result.Semantic.Status != SemanticReviewed || result.Semantic.Verdict != VerdictAccept {
		t.Fatalf("semantic fact: %+v", result.Semantic)
	}
	if result.Semantic.Model != "same-model:fake" {
		t.Fatalf("semantic model = %q", result.Semantic.Model)
	}
	if result.Semantic.RequestSHA256 == "" {
		t.Fatal("semantic request digest is empty")
	}
	if reviewer.Calls() != 1 {
		t.Fatalf("semantic reviewer calls = %d", reviewer.Calls())
	}
	requests := reviewer.Requests()
	if len(requests) != 1 {
		t.Fatalf("requests = %d", len(requests))
	}
	if requests[0].Candidate != candidate.Key() {
		t.Fatal("review request is not bound to the candidate key")
	}
	if len(requests[0].Files) != 2 || requests[0].Diff == "" {
		t.Fatalf("review request evidence: files=%d diff=%q", len(requests[0].Files), requests[0].Diff)
	}
	if len(result.Checklist) != 10 {
		t.Fatalf("checklist items = %d", len(result.Checklist))
	}
	for _, item := range result.Checklist {
		if item.Status != ItemPass {
			t.Fatalf("checklist item %s = %s (%s)", item.ID, item.Status, item.Detail)
		}
	}

	// Precheck never executes candidate content: the added script would create
	// this marker if it were run.
	if _, err := os.Stat(filepath.Join(task.Worktree(), "run-me.sh")); err != nil {
		t.Fatalf("candidate script missing: %v", err)
	}
	if _, err := os.Stat("/tmp/m3-precheck-marker"); err == nil {
		t.Fatal("precheck executed candidate content")
	}

	// The JSON document carries its own digest and can be decoded again.
	document, err := result.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var decoded Result
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if decoded.ResultSHA256 != result.ResultSHA256 || decoded.Outcome != result.Outcome {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
}

func TestPrecheckReviewRequestIsDocumentOnly(t *testing.T) {
	// The semantic seam must not expose any execution handle. This is a
	// structural assertion over the request type.
	allowed := map[string]bool{"TaskID": true, "Candidate": true, "Manifest": true, "Files": true, "Diff": true}
	requestType := reflect.TypeOf(ReviewRequest{})
	if requestType.NumField() != len(allowed) {
		t.Fatalf("ReviewRequest has %d fields, want %d", requestType.NumField(), len(allowed))
	}
	for index := 0; index < requestType.NumField(); index++ {
		field := requestType.Field(index)
		if !allowed[field.Name] {
			t.Fatalf("ReviewRequest exposes unexpected field %q", field.Name)
		}
	}
}

func TestPrecheckFailsWhenCandidateChanged(t *testing.T) {
	task, candidate := markdownCandidate(t)
	// Change the live worktree after the candidate was published: the published
	// manifest no longer reproduces from the worktree.
	executeTool(t, task, m3workspace.ToolCreateFile, `{"path":"second.txt","content":"changed after candidate\n","expected_version":"absent"}`)
	reviewer := NewFakeSemanticModel(VerdictAccept)

	result := runPrecheck(t, task, candidate, reviewer)

	if result.Outcome != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed", result.Outcome)
	}
	repro := result.findItem(CheckManifestRepro)
	if repro == nil || repro.Status != ItemFail || repro.Detail != "candidate_changed" {
		t.Fatalf("manifest_reproducible item: %+v", repro)
	}
	if result.Semantic.Status != SemanticNotRun {
		t.Fatalf("semantic status = %s, want not_run", result.Semantic.Status)
	}
	if reviewer.Calls() != 0 {
		t.Fatalf("semantic reviewer was called %d times for an invalid candidate", reviewer.Calls())
	}
}

func TestPrecheckChecklistIsRepeatable(t *testing.T) {
	task, candidate := markdownCandidate(t)
	reviewer := NewFakeSemanticModel(VerdictAccept)

	first := runPrecheck(t, task, candidate, reviewer)
	second := runPrecheck(t, task, candidate, reviewer)

	if first.Outcome != second.Outcome {
		t.Fatalf("outcome changed between runs: %s != %s", first.Outcome, second.Outcome)
	}
	if len(first.Checklist) != len(second.Checklist) {
		t.Fatalf("checklist length changed: %d != %d", len(first.Checklist), len(second.Checklist))
	}
	for index := range first.Checklist {
		if first.Checklist[index] != second.Checklist[index] {
			t.Fatalf("checklist item %d changed between runs: %+v != %+v", index, first.Checklist[index], second.Checklist[index])
		}
	}
	if reviewer.Calls() != 2 {
		t.Fatalf("semantic reviewer calls = %d", reviewer.Calls())
	}
}

func TestPrecheckResultStalesWithNewCandidate(t *testing.T) {
	task, candidate := markdownCandidate(t)
	result := runPrecheck(t, task, candidate, NewFakeSemanticModel(VerdictAccept))
	if !result.BindsCandidate(candidate) {
		t.Fatal("fresh result does not bind its candidate")
	}

	executeTool(t, task, m3workspace.ToolCreateFile, `{"path":"second.txt","content":"next candidate\n","expected_version":"absent"}`)
	next, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate (next): %v", err)
	}
	if result.BindsCandidate(next) {
		t.Fatal("old precheck still binds the new candidate")
	}
	if !result.Stale(next) {
		t.Fatal("old precheck is not reported stale for the new candidate")
	}
	if result.Binds(m3workspace.CandidateKey{}) {
		t.Fatal("result binds a zero key")
	}
}

func TestPrecheckSemanticVerdicts(t *testing.T) {
	cases := []struct {
		name     string
		response ReviewResponse
		err      error
		outcome  Outcome
		reasons  []string
	}{
		{
			name:     "reject",
			response: ReviewResponse{Model: "same-model:fake", Verdict: VerdictReject, Findings: []Finding{{Code: "unsafe_change", Message: "blocking", Blocking: true}}},
			outcome:  OutcomeFailed,
			reasons:  []string{"semantic_reject"},
		},
		{
			name:     "needs human",
			response: ReviewResponse{Model: "same-model:fake", Verdict: VerdictNeedsHuman, Findings: []Finding{{Code: "needs_context", Message: "human", Blocking: true}}},
			outcome:  OutcomeNeedsHuman,
			reasons:  []string{"semantic_needs_human"},
		},
		{
			name:     "accept with blocking finding",
			response: ReviewResponse{Model: "same-model:fake", Verdict: VerdictAccept, Findings: []Finding{{Code: "blocking", Message: "cannot happen", Blocking: true}}},
			outcome:  OutcomeNeedsHuman,
			reasons:  []string{"semantic_blocking_findings"},
		},
		{
			name:    "model failure is unknown",
			err:     errors.New("provider unavailable"),
			outcome: OutcomeUnknown,
			reasons: []string{"semantic_call_failed"},
		},
		{
			name:     "missing model reference is unknown",
			response: ReviewResponse{Verdict: VerdictAccept},
			outcome:  OutcomeUnknown,
			reasons:  []string{"semantic_model_not_recorded"},
		},
	}
	// One real repository backs every semantic case: the precheck does not mutate
	// the worktree, so repeating it against the same candidate is sound.
	task, candidate := markdownCandidate(t)
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			reviewer := &FakeSemanticModel{Response: testCase.response, Err: testCase.err}
			result := runPrecheck(t, task, candidate, reviewer)
			if result.Outcome != testCase.outcome {
				t.Fatalf("outcome = %s, want %s (reasons %v)", result.Outcome, testCase.outcome, result.Reasons)
			}
			sort.Strings(result.Reasons)
			if !reflect.DeepEqual(result.Reasons, testCase.reasons) {
				t.Fatalf("reasons = %v, want %v", result.Reasons, testCase.reasons)
			}
		})
	}
}

func TestPrecheckRefusesMissingRequest(t *testing.T) {
	if _, err := Run(context.Background(), Request{}); !errors.Is(err, ErrRequestInvalid) {
		t.Fatalf("nil request error = %v", err)
	}
	task, candidate := markdownCandidate(t)
	if _, err := Run(context.Background(), Request{Task: task, Candidate: candidate}); !errors.Is(err, ErrReviewerMissing) {
		t.Fatalf("missing reviewer error = %v", err)
	}
}

func TestPrecheckRefusesGeneratedArtifact(t *testing.T) {
	// A candidate whose only change is a compiled artifact outside the explicit
	// write set cannot even be published by m3workspace; this test asserts the
	// precheck's write-set item agrees when the manifest is tampered with to add a
	// default-excluded path.
	task, candidate := markdownCandidate(t)
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(candidate.ManifestJSON, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	manifest.Files = append(manifest.Files, m3workspace.CandidateFile{Path: "build/app.exe", Status: "added", Version: "sha256:" + "0" + "000000000000000000000000000000000000000000000000000000000000000"})
	tampered, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	candidate.ManifestJSON = tampered
	reviewer := NewFakeSemanticModel(VerdictAccept)
	result := runPrecheck(t, task, candidate, reviewer)
	if result.Outcome != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed", result.Outcome)
	}
	if item := result.findItem(CheckFilesInWriteSet); item == nil || item.Status != ItemFail {
		t.Fatalf("files_in_write_set item: %+v", item)
	}
	if reviewer.Calls() != 0 {
		t.Fatalf("semantic reviewer calls = %d", reviewer.Calls())
	}
}

// TestPrecheckNoGitlinkUsesStructuredFact proves no_gitlink is driven by the
// structured manifest fact, not by a substring of the diff text: a candidate
// whose changed path and content mention "160000"/"Subproject commit" passes.
func TestPrecheckNoGitlinkUsesStructuredFact(t *testing.T) {
	task, candidate := gitlinkTextCandidate(t)
	reviewer := NewFakeSemanticModel(VerdictAccept)
	result := runPrecheck(t, task, candidate, reviewer)
	if result.Outcome != OutcomePassed {
		t.Fatalf("outcome = %s, reasons = %v", result.Outcome, result.Reasons)
	}
	item := result.findItem(CheckNoGitlink)
	if item == nil || item.Status != ItemPass || item.Detail != "no_gitlink" {
		t.Fatalf("no_gitlink item = %+v", item)
	}
	if reviewer.Calls() != 1 {
		t.Fatalf("semantic reviewer calls = %d", reviewer.Calls())
	}
}

// TestPrecheckNoGitlinkFailsForStructuredGitlinkFact proves the opposite direction:
// a manifest that records a gitlink bump fails no_gitlink even though the diff
// text alone cannot prove it.
func TestPrecheckNoGitlinkFailsForStructuredGitlinkFact(t *testing.T) {
	task, candidate := markdownCandidate(t)
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(candidate.ManifestJSON, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.GitlinkBumpIncluded {
		t.Fatal("fixture manifest already records a gitlink bump")
	}
	manifest.GitlinkBumpIncluded = true
	tampered, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	candidate.ManifestJSON = tampered
	reviewer := NewFakeSemanticModel(VerdictAccept)
	result := runPrecheck(t, task, candidate, reviewer)
	if result.Outcome != OutcomeFailed {
		t.Fatalf("outcome = %s, want failed", result.Outcome)
	}
	item := result.findItem(CheckNoGitlink)
	if item == nil || item.Status != ItemFail || item.Detail != "gitlink_bump_included" {
		t.Fatalf("no_gitlink item = %+v", item)
	}
	if reviewer.Calls() != 0 {
		t.Fatalf("semantic reviewer calls = %d", reviewer.Calls())
	}
}
