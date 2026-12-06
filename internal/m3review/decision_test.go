// SPDX-License-Identifier: Apache-2.0

package m3review

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// manifestFixture builds one canonical candidate manifest document and the key
// it binds. diffSeed changes the diff digest, so two seeds are two candidates.
func manifestFixture(t *testing.T, taskID, diffSeed string) ([]byte, m3workspace.CandidateKey) {
	t.Helper()
	manifest := m3workspace.CandidateManifest{
		SchemaVersion:       1,
		TaskID:              taskID,
		RepoRef:             "vera-agent",
		BaselineCommit:      strings.Repeat("a1", 20),
		SingleRepo:          true,
		GitlinkBumpIncluded: false,
		WriteSetDigest:      "sha256:" + strings.Repeat("ab", 32),
		WriteSetAllow:       []string{"internal/**"},
		DefaultExcluded:     []string{"build/**"},
		Files: []m3workspace.CandidateFile{{
			Path:    "internal/x.go",
			Status:  "modified",
			Version: "sha256:" + strings.Repeat("cd", 32),
		}},
		DiffSHA256: sha256Hex([]byte("diff-" + diffSeed)),
		DiffBytes:  len("diff-" + diffSeed),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal candidate manifest: %v", err)
	}
	candidate := m3workspace.Candidate{
		TaskID:         manifest.TaskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   raw,
	}
	if key := candidate.Key(); key.Zero() {
		t.Fatal("fixture candidate key is zero")
	} else {
		return raw, key
	}
	return raw, candidate.Key()
}

// evidenceFixture returns one reference in every mandatory class.
func evidenceFixture() []EvidenceRef {
	return []EvidenceRef{
		{Kind: EvidenceCandidateBaselineDiff, Ref: "candidate:manifest"},
		{Kind: EvidencePrecheck, Ref: "precheck:result"},
		{Kind: EvidenceVerification, Ref: "verification:run"},
		{Kind: EvidenceUnknownCleanupCost, Ref: "unresolved:registry"},
		{Kind: EvidenceLimitsUncovered, Ref: "limits:uncovered"},
	}
}

var decisionTime = time.Date(2026, 12, 6, 10, 0, 0, 123456789, time.UTC)

func newAcceptRecord(t *testing.T, taskID, diffSeed string) Record {
	t.Helper()
	raw, _ := manifestFixture(t, taskID, diffSeed)
	record, err := NewRecord(CreateRequest{
		OperationID:       "op-" + taskID + "-" + diffSeed,
		CandidateManifest: raw,
		Evidence:          evidenceFixture(),
		Decision:          DecisionAccept,
		Reason:            "reviewed the five mandatory evidence classes",
		Actor:             "dev:local",
	}, decisionTime)
	if err != nil {
		t.Fatalf("NewRecord(accept): %v", err)
	}
	return record
}

func TestNewRecordBindsCanonicalManifest(t *testing.T) {
	raw, key := manifestFixture(t, "task-1", "one")
	record, err := NewRecord(CreateRequest{
		OperationID:       "op-1",
		CandidateManifest: raw,
		Evidence:          evidenceFixture(),
		Decision:          DecisionAccept,
		Actor:             "dev:local",
	}, decisionTime)
	if err != nil {
		t.Fatalf("NewRecord: %v", err)
	}
	if record.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %d; want %d", record.SchemaVersion, SchemaVersion)
	}
	if record.Candidate != key {
		t.Fatalf("candidate key = %+v; want %+v", record.Candidate, key)
	}
	if got := sha256Hex(record.CandidateManifest); got != key.ManifestSHA256 {
		t.Fatalf("candidate manifest digest = %s; want %s", got, key.ManifestSHA256)
	}
	if string(record.CandidateManifest) != string(raw) {
		t.Fatal("stored candidate manifest is not the canonical document")
	}
	if record.DecisionID == "" || !isUUID(record.DecisionID) {
		t.Fatalf("decision id = %q; want a uuid", record.DecisionID)
	}
	if record.DecidedAt != "2026-12-06T10:00:00.123456Z" {
		t.Fatalf("decided_at = %q; want the microsecond-normalized time", record.DecidedAt)
	}
	if err := record.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !record.Binds(key) || !record.BindsCandidate(mustCandidate(t, raw)) {
		t.Fatal("record does not bind the candidate it was created for")
	}
}

func TestAcceptRequiresFiveEvidenceClasses(t *testing.T) {
	raw, _ := manifestFixture(t, "task-1", "one")
	cases := []struct {
		name     string
		evidence []EvidenceRef
	}{
		{name: "missing verification", evidence: []EvidenceRef{
			{Kind: EvidenceCandidateBaselineDiff, Ref: "a"},
			{Kind: EvidencePrecheck, Ref: "b"},
			{Kind: EvidenceUnknownCleanupCost, Ref: "d"},
			{Kind: EvidenceLimitsUncovered, Ref: "e"},
		}},
		{name: "unknown class", evidence: []EvidenceRef{
			{Kind: "diff", Ref: "a"},
			{Kind: EvidenceCandidateBaselineDiff, Ref: "a"},
			{Kind: EvidencePrecheck, Ref: "b"},
			{Kind: EvidenceVerification, Ref: "c"},
			{Kind: EvidenceUnknownCleanupCost, Ref: "d"},
			{Kind: EvidenceLimitsUncovered, Ref: "e"},
		}},
		{name: "duplicate reference", evidence: []EvidenceRef{
			{Kind: EvidenceCandidateBaselineDiff, Ref: "a"},
			{Kind: EvidenceCandidateBaselineDiff, Ref: "a"},
			{Kind: EvidencePrecheck, Ref: "b"},
			{Kind: EvidenceVerification, Ref: "c"},
			{Kind: EvidenceUnknownCleanupCost, Ref: "d"},
			{Kind: EvidenceLimitsUncovered, Ref: "e"},
		}},
		{name: "empty reference", evidence: []EvidenceRef{
			{Kind: EvidenceCandidateBaselineDiff, Ref: " "},
			{Kind: EvidencePrecheck, Ref: "b"},
			{Kind: EvidenceVerification, Ref: "c"},
			{Kind: EvidenceUnknownCleanupCost, Ref: "d"},
			{Kind: EvidenceLimitsUncovered, Ref: "e"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRecord(CreateRequest{
				OperationID:       "op-1",
				CandidateManifest: raw,
				Evidence:          tc.evidence,
				Decision:          DecisionAccept,
				Actor:             "dev:local",
			}, decisionTime)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("NewRecord = %v; want ErrInvalid", err)
			}
		})
	}
}

func TestRejectRequiresReason(t *testing.T) {
	raw, _ := manifestFixture(t, "task-1", "one")
	_, err := NewRecord(CreateRequest{
		OperationID:       "op-1",
		CandidateManifest: raw,
		Decision:          DecisionReject,
		Actor:             "dev:local",
	}, decisionTime)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewRecord = %v; want ErrInvalid", err)
	}
	record, err := NewRecord(CreateRequest{
		OperationID:       "op-2",
		CandidateManifest: raw,
		Decision:          DecisionReject,
		Reason:            "the diff exceeds the declared write set",
		Actor:             "dev:local",
	}, decisionTime)
	if err != nil {
		t.Fatalf("NewRecord(reject): %v", err)
	}
	if record.Decision != DecisionReject || record.Reason == "" {
		t.Fatalf("reject record = %+v; want the decision and reason recorded", record)
	}
	if len(record.Evidence) != 0 {
		t.Fatalf("reject evidence = %v; want none required", record.Evidence)
	}
}

func TestCandidateChangeMakesDecisionStale(t *testing.T) {
	record := newAcceptRecord(t, "task-1", "one")
	_, changedKey := manifestFixture(t, "task-1", "two")

	if !record.Binds(record.Candidate) {
		t.Fatal("record does not bind its own candidate")
	}
	if record.Stale(record.Candidate) {
		t.Fatal("record is stale for the candidate it was created for")
	}
	if !record.Stale(changedKey) {
		t.Fatal("record is not stale for a changed candidate")
	}
	if record.Binds(changedKey) || record.BindsCandidate(mustCandidate(t, mustManifest(t, "task-1", "two"))) {
		t.Fatal("record binds a changed candidate")
	}
	if record.Stale(m3workspace.CandidateKey{}) {
		t.Fatal("a zero current key must not be reported as staleness")
	}
}

func TestNewRecordRejectsNonCanonicalCandidates(t *testing.T) {
	raw, _ := manifestFixture(t, "task-1", "one")

	withGitlink := func() []byte {
		var manifest m3workspace.CandidateManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatalf("decode fixture: %v", err)
		}
		manifest.GitlinkBumpIncluded = true
		body, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		return body
	}
	unknownField := func() []byte {
		var document map[string]any
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatalf("decode fixture: %v", err)
		}
		document["surprise"] = true
		body, err := json.Marshal(document)
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		return body
	}

	for name, manifest := range map[string][]byte{
		"gitlink bump":     withGitlink(),
		"unknown field":    unknownField(),
		"empty manifest":   nil,
		"trailing garbage": append(append([]byte(nil), raw...), []byte("{}")...),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewRecord(CreateRequest{
				OperationID:       "op-1",
				CandidateManifest: manifest,
				Evidence:          evidenceFixture(),
				Decision:          DecisionAccept,
				Actor:             "dev:local",
			}, decisionTime)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("NewRecord = %v; want ErrInvalid", err)
			}
		})
	}
}

func TestRequestDigestIsStableAcrossDecisionIDs(t *testing.T) {
	raw, _ := manifestFixture(t, "task-1", "one")
	first, err := NewRecord(CreateRequest{
		OperationID:       "op-1",
		CandidateManifest: raw,
		Evidence:          evidenceFixture(),
		Decision:          DecisionAccept,
		Actor:             "dev:local",
	}, decisionTime)
	if err != nil {
		t.Fatalf("NewRecord(first): %v", err)
	}
	second, err := NewRecord(CreateRequest{
		OperationID:       "op-1",
		CandidateManifest: raw,
		Evidence:          evidenceFixture(),
		Decision:          DecisionAccept,
		Actor:             "dev:local",
	}, decisionTime.Add(time.Second))
	if err != nil {
		t.Fatalf("NewRecord(second): %v", err)
	}
	if first.RequestSHA256 != second.RequestSHA256 {
		t.Fatalf("request digest changed: %s != %s", first.RequestSHA256, second.RequestSHA256)
	}
	if first.RecordSHA256 == second.RecordSHA256 {
		t.Fatal("record digest did not change with the decision id and time")
	}
}

// TestDecisionHasNoCommitOrPublishCapability proves the product boundary of an
// accept decision: the M3 product surface registers no commit/push/deploy/network
// write capability, so recording a decision cannot reach one by construction.
func TestDecisionHasNoCommitOrPublishCapability(t *testing.T) {
	capabilities := m3workspace.ProductCapabilities()
	if capabilities.AutoCommit || capabilities.AutoPush {
		t.Fatalf("product capabilities = %+v; want auto_commit=false and auto_push=false", capabilities)
	}
	if len(capabilities.NetworkWriteTools) != 0 {
		t.Fatalf("network write tools = %v; want none", capabilities.NetworkWriteTools)
	}
	for _, name := range []string{"git", "git_commit", "git_push", "commit", "push", "deploy", "release", "publish", "network_write"} {
		if !m3workspace.IsDeniedTool(name) {
			t.Fatalf("%q is not a denied product capability", name)
		}
	}
	for _, tool := range capabilities.WriteTools {
		if m3workspace.IsDeniedTool(tool) {
			t.Fatalf("write tool %q is also a denied capability", tool)
		}
	}

	// The host's complete Git subcommand set contains only read and worktree
	// lifecycle plumbing. There is no commit, push, fetch, merge or deploy in the
	// product at all, so recording an accept decision cannot reach one.
	hostGit := make(map[string]bool, len(capabilities.HostGitOperations))
	for _, operation := range capabilities.HostGitOperations {
		hostGit[operation] = true
	}
	for _, want := range []string{"add", "diff", "prune", "rev-parse", "status", "symbolic-ref", "worktree"} {
		if !hostGit[want] {
			t.Fatalf("host Git operations %v are missing %q", capabilities.HostGitOperations, want)
		}
	}
	if len(hostGit) != 7 {
		t.Fatalf("host Git operations = %v; want exactly the seven read/lifecycle subcommands", capabilities.HostGitOperations)
	}
	for _, forbidden := range []string{"commit", "push", "fetch", "pull", "merge", "rebase", "checkout", "reset", "tag", "branch", "submodule", "deploy"} {
		if hostGit[forbidden] {
			t.Fatalf("host Git operations include %q; accepting a decision must not be able to run it", forbidden)
		}
	}
}

// mustCandidate builds the live candidate value from canonical manifest bytes.
func mustCandidate(t *testing.T, raw []byte) *m3workspace.Candidate {
	t.Helper()
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	return &m3workspace.Candidate{
		TaskID:         manifest.TaskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   raw,
	}
}

func mustManifest(t *testing.T, taskID, diffSeed string) []byte {
	t.Helper()
	raw, _ := manifestFixture(t, taskID, diffSeed)
	return raw
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
