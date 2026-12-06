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

// evidenceFixture returns one reference and its content in every mandatory
// class.
func evidenceFixture() []EvidenceRef {
	return []EvidenceRef{
		{Kind: EvidenceCandidateBaselineDiff, Ref: "candidate:manifest", Content: "candidate manifest: task-1 baseline a1 diff sha256:cd"},
		{Kind: EvidencePrecheck, Ref: "precheck:result", Content: "mechanical precheck: 12 passed, semantic review: clear"},
		{Kind: EvidenceVerification, Ref: "verification:run", Content: "fixed verification: 8 steps passed"},
		{Kind: EvidenceUnknownCleanupCost, Ref: "unresolved:registry", Content: "unknown responsibilities: none; cleanup: clean; cost: 3 tool calls"},
		{Kind: EvidenceLimitsUncovered, Ref: "limits:uncovered", Content: "limits: write set enforced; uncovered: none"},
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
	fixture := evidenceFixture()
	without := func(kind EvidenceKind) []EvidenceRef {
		out := make([]EvidenceRef, 0, len(fixture))
		for _, ref := range fixture {
			if ref.Kind != kind {
				out = append(out, ref)
			}
		}
		return out
	}
	withContent := func(kind EvidenceKind, content string) []EvidenceRef {
		out := append([]EvidenceRef(nil), fixture...)
		for i := range out {
			if out[i].Kind == kind {
				out[i].Content = content
				break
			}
		}
		return out
	}
	cases := []struct {
		name     string
		evidence []EvidenceRef
	}{
		{name: "missing verification", evidence: without(EvidenceVerification)},
		{name: "missing verification content", evidence: withContent(EvidenceVerification, "")},
		{name: "blank verification content", evidence: withContent(EvidenceVerification, "   ")},
		{name: "unknown class", evidence: append([]EvidenceRef{{Kind: "diff", Ref: "a"}}, fixture...)},
		{name: "duplicate reference", evidence: append(append([]EvidenceRef(nil), fixture...), EvidenceRef{
			Kind: EvidenceCandidateBaselineDiff, Ref: "candidate:manifest", Content: "different content, same reference",
		})},
		{name: "empty reference", evidence: append([]EvidenceRef{{Kind: EvidenceCandidateBaselineDiff, Ref: " 	"}}, without(EvidenceCandidateBaselineDiff)...)},
		{name: "class content over the per-class bound", evidence: withContent(EvidencePrecheck, strings.Repeat("x", MaxEvidenceContentBytes+1))},
		{name: "total content over the total bound", evidence: []EvidenceRef{
			{Kind: EvidenceCandidateBaselineDiff, Ref: "a", Content: strings.Repeat("a", MaxEvidenceContentBytes)},
			{Kind: EvidencePrecheck, Ref: "b", Content: strings.Repeat("b", MaxEvidenceContentBytes)},
			{Kind: EvidenceVerification, Ref: "c", Content: strings.Repeat("c", MaxEvidenceContentBytes)},
			{Kind: EvidenceUnknownCleanupCost, Ref: "d", Content: strings.Repeat("d", MaxEvidenceContentBytes)},
			{Kind: EvidenceLimitsUncovered, Ref: "e", Content: strings.Repeat("e", MaxEvidenceContentTotalBytes-4*MaxEvidenceContentBytes+1)},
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

// TestEvidenceContentBoundsAreInclusiveAndBounded pins the fail-closed packet
// bounds: a decision exactly at each bound is accepted, and one byte over is
// refused. Content is review packet text, so it must be storable and visible,
// but never unbounded.
func TestEvidenceContentBoundsAreInclusiveAndBounded(t *testing.T) {
	raw, _ := manifestFixture(t, "task-1", "one")
	classBound := make([]EvidenceRef, 0, len(evidenceKinds))
	for _, kind := range evidenceKinds {
		classBound = append(classBound, EvidenceRef{Kind: kind, Ref: "ref:" + string(kind), Content: strings.Repeat("x", MaxEvidenceContentBytes)})
	}
	// Five classes each at the per-class bound exceed the total bound.
	if _, err := NewRecord(CreateRequest{
		OperationID:       "op-1",
		CandidateManifest: raw,
		Evidence:          classBound,
		Decision:          DecisionAccept,
		Actor:             "dev:local",
	}, decisionTime); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewRecord(five classes at the class bound) = %v; want ErrInvalid for the total bound", err)
	}

	// Spread the total budget so every class still carries content.
	withinTotal := append([]EvidenceRef(nil), classBound[:3]...)
	halfClass := MaxEvidenceContentBytes / 2
	withinTotal = append(withinTotal,
		EvidenceRef{Kind: EvidenceUnknownCleanupCost, Ref: "ref:unknown", Content: strings.Repeat("u", halfClass)},
		EvidenceRef{Kind: EvidenceLimitsUncovered, Ref: "ref:limits", Content: strings.Repeat("y", halfClass)},
	)
	if total := 3*MaxEvidenceContentBytes + 2*halfClass; total != MaxEvidenceContentTotalBytes {
		t.Fatalf("fixture content total = %d; want the %d-byte total bound", total, MaxEvidenceContentTotalBytes)
	}
	record, err := NewRecord(CreateRequest{
		OperationID:       "op-2",
		CandidateManifest: raw,
		Evidence:          withinTotal,
		Decision:          DecisionAccept,
		Actor:             "dev:local",
	}, decisionTime)
	if err != nil {
		t.Fatalf("NewRecord(content exactly at the total bound): %v", err)
	}
	if len(record.Evidence) != len(evidenceKinds) {
		t.Fatalf("stored evidence = %d entries; want %d", len(record.Evidence), len(evidenceKinds))
	}

	overTotal := append([]EvidenceRef(nil), withinTotal...)
	overTotal[len(overTotal)-1].Content += "z"
	if _, err := NewRecord(CreateRequest{
		OperationID:       "op-3",
		CandidateManifest: raw,
		Evidence:          overTotal,
		Decision:          DecisionAccept,
		Actor:             "dev:local",
	}, decisionTime); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewRecord(one byte over the total bound) = %v; want ErrInvalid", err)
	}

	// The per-class bound applies to the sum of a class's items, not just one.
	oneOverClass := append([]EvidenceRef(nil), withinTotal...)
	for i := range oneOverClass {
		if oneOverClass[i].Kind == EvidencePrecheck {
			oneOverClass[i].Content = strings.Repeat("q", MaxEvidenceContentBytes+1)
		}
	}
	if _, err := NewRecord(CreateRequest{
		OperationID:       "op-4",
		CandidateManifest: raw,
		Evidence:          oneOverClass,
		Decision:          DecisionAccept,
		Actor:             "dev:local",
	}, decisionTime); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewRecord(one byte over the class bound) = %v; want ErrInvalid", err)
	}
}

// TestValidateRejectsMalformedRecords exercises every Record.Validate refusal
// arm directly: stores call Validate before writing, so a malformed record must
// never become a durable fact.
func TestValidateRejectsMalformedRecords(t *testing.T) {
	valid := newAcceptRecord(t, "task-1", "one")
	clone := func() Record {
		out := valid
		out.Evidence = append([]EvidenceRef(nil), valid.Evidence...)
		out.CandidateManifest = append([]byte(nil), valid.CandidateManifest...)
		return out
	}
	cases := []struct {
		name   string
		mutate func(*Record)
	}{
		{name: "nil record", mutate: func(*Record) {}},
		{name: "wrong schema version", mutate: func(r *Record) { r.SchemaVersion = SchemaVersion + 1 }},
		{name: "missing identifying fields", mutate: func(r *Record) { r.DecisionID = "" }},
		{name: "missing operation id", mutate: func(r *Record) { r.OperationID = "" }},
		{name: "missing actor", mutate: func(r *Record) { r.Actor = "" }},
		{name: "missing decided_at", mutate: func(r *Record) { r.DecidedAt = "" }},
		{name: "zero candidate", mutate: func(r *Record) { r.Candidate = m3workspace.CandidateKey{} }},
		{name: "candidate manifest digest mismatch", mutate: func(r *Record) { r.Candidate.ManifestSHA256 = strings.Repeat("0", 64) }},
		{name: "candidate key mismatch", mutate: func(r *Record) { r.Candidate.TaskID = "another-task" }},
		{name: "invalid decision", mutate: func(r *Record) { r.Decision = "maybe" }},
		{name: "reject without reason", mutate: func(r *Record) { r.Decision = DecisionReject; r.Reason = " " }},
		{name: "missing digests", mutate: func(r *Record) { r.RequestSHA256 = "" }},
		{name: "missing record digest", mutate: func(r *Record) { r.RecordSHA256 = "" }},
		{name: "record digest mismatch", mutate: func(r *Record) { r.RecordSHA256 = "sha256:" + strings.Repeat("0", 64) }},
		{name: "accept evidence content removed", mutate: func(r *Record) { r.Evidence[1].Content = ""; r.RecordSHA256 = r.digest() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := clone()
			tc.mutate(&record)
			var err error
			if tc.name == "nil record" {
				var nilRecord *Record
				err = nilRecord.Validate()
			} else {
				err = record.Validate()
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate = %v; want ErrInvalid", err)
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
