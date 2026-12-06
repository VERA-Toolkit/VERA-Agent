// SPDX-License-Identifier: Apache-2.0

// Package storecontract is the shared, dialect-parameterised contract test for
// review decision persistence. Both the PostgreSQL authority and the single-user
// SQLite bootstrap backend run this same suite, so a dialect drift in
// idempotency, ordering, time precision or scope isolation fails a test instead
// of surfacing in the review face.
//
// It is test-support code: no production package imports it.
package storecontract

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// OpenFunc returns a fresh review store for one subtest. The test closes it
// automatically when the owning test ends.
type OpenFunc func(t *testing.T) m3review.Store

// Run executes the full review-decision dialect contract against open.
func Run(t *testing.T, open OpenFunc) {
	t.Helper()

	t.Run("accept decision persists and reads back by candidate", func(t *testing.T) {
		store := openStore(t, open)
		scope := uniqueScope(t)
		record := newRecord(t, "op-accept", "task-1", "one", m3review.DecisionAccept, "", baseTime)

		saved, replayed, err := store.CreateDecision(context.Background(), scope, record)
		if err != nil {
			t.Fatalf("CreateDecision: %v", err)
		}
		if replayed {
			t.Fatal("CreateDecision replayed a brand new operation")
		}
		assertRecordEqual(t, "persisted", saved, record)

		got, found, err := store.LatestDecisionByCandidate(context.Background(), scope,
			record.Candidate.TaskID, record.Candidate.ManifestSHA256)
		if err != nil {
			t.Fatalf("LatestDecisionByCandidate: %v", err)
		}
		if !found {
			t.Fatal("LatestDecisionByCandidate = not found; want the persisted decision")
		}
		assertRecordEqual(t, "read back", got, record)
		if len(got.Evidence) != 5 || got.Evidence[0].Content == "" {
			t.Fatalf("read back evidence = %+v; want the five classes with their content", got.Evidence)
		}
	})

	t.Run("replaying an operation returns the original decision", func(t *testing.T) {
		store := openStore(t, open)
		scope := uniqueScope(t)
		first := newRecord(t, "op-replay", "task-1", "one", m3review.DecisionAccept, "", baseTime)
		if _, _, err := store.CreateDecision(context.Background(), scope, first); err != nil {
			t.Fatalf("CreateDecision(first): %v", err)
		}

		// A retry carries the same operation id and facts but a new decision id
		// and time; the store must return the durable first decision, not insert a
		// second row.
		retry := newRecord(t, "op-replay", "task-1", "one", m3review.DecisionAccept, "", baseTime.Add(time.Second))
		replayed, isReplay, err := store.CreateDecision(context.Background(), scope, retry)
		if err != nil {
			t.Fatalf("CreateDecision(retry): %v", err)
		}
		if !isReplay {
			t.Fatal("CreateDecision retry = not replayed; want the existing decision")
		}
		assertRecordEqual(t, "replayed", replayed, first)

		decisions, err := store.ListDecisionsByTask(context.Background(), scope, first.Candidate.TaskID, 0)
		if err != nil {
			t.Fatalf("ListDecisionsByTask: %v", err)
		}
		if len(decisions) != 1 {
			t.Fatalf("decision rows = %d; want exactly 1 after a replay", len(decisions))
		}
	})

	t.Run("reusing an operation id for different facts is a conflict", func(t *testing.T) {
		store := openStore(t, open)
		scope := uniqueScope(t)
		first := newRecord(t, "op-conflict", "task-1", "one", m3review.DecisionAccept, "", baseTime)
		if _, _, err := store.CreateDecision(context.Background(), scope, first); err != nil {
			t.Fatalf("CreateDecision(first): %v", err)
		}
		changedReason := newRecord(t, "op-conflict", "task-1", "one", m3review.DecisionAccept, "different reason", baseTime)
		_, _, err := store.CreateDecision(context.Background(), scope, changedReason)
		if !errors.Is(err, m3review.ErrConflict) {
			t.Fatalf("CreateDecision(different facts) = %v; want ErrConflict", err)
		}
	})

	t.Run("reject decision persists and lists newest first", func(t *testing.T) {
		store := openStore(t, open)
		scope := uniqueScope(t)
		accept := newRecord(t, "op-accept", "task-list", "one", m3review.DecisionAccept, "", baseTime)
		reject := newRecord(t, "op-reject", "task-list", "two", m3review.DecisionReject, "the diff exceeds the write set", baseTime.Add(time.Second))
		for _, record := range []m3review.Record{accept, reject} {
			if _, _, err := store.CreateDecision(context.Background(), scope, record); err != nil {
				t.Fatalf("CreateDecision(%s): %v", record.Decision, err)
			}
		}

		latest, found, err := store.LatestDecisionByCandidate(context.Background(), scope,
			reject.Candidate.TaskID, reject.Candidate.ManifestSHA256)
		if err != nil || !found {
			t.Fatalf("LatestDecisionByCandidate(reject) = found=%v err=%v; want found", found, err)
		}
		assertRecordEqual(t, "reject read back", latest, reject)

		decisions, err := store.ListDecisionsByTask(context.Background(), scope, accept.Candidate.TaskID, 0)
		if err != nil {
			t.Fatalf("ListDecisionsByTask: %v", err)
		}
		if len(decisions) != 2 {
			t.Fatalf("decision history length = %d; want 2", len(decisions))
		}
		assertRecordEqual(t, "newest decision", decisions[0], reject)
		assertRecordEqual(t, "oldest decision", decisions[1], accept)

		page, err := store.ListDecisionsByTask(context.Background(), scope, accept.Candidate.TaskID, 1)
		if err != nil {
			t.Fatalf("ListDecisionsByTask(limit=1): %v", err)
		}
		if len(page) != 1 || page[0].DecisionID != reject.DecisionID {
			t.Fatalf("bounded page = %+v; want only the newest decision", page)
		}
	})

	t.Run("a changed candidate never returns the old decision", func(t *testing.T) {
		store := openStore(t, open)
		scope := uniqueScope(t)
		record := newRecord(t, "op-change", "task-change", "one", m3review.DecisionAccept, "", baseTime)
		if _, _, err := store.CreateDecision(context.Background(), scope, record); err != nil {
			t.Fatalf("CreateDecision: %v", err)
		}
		_, changedKey := manifestFixture(t, "task-change", "two")
		if changedKey == record.Candidate {
			t.Fatal("fixture candidates are not distinct")
		}
		if !record.Stale(changedKey) {
			t.Fatal("the old decision is not stale for the changed candidate")
		}

		got, found, err := store.LatestDecisionByCandidate(context.Background(), scope,
			changedKey.TaskID, changedKey.ManifestSHA256)
		if err != nil {
			t.Fatalf("LatestDecisionByCandidate(changed): %v", err)
		}
		if found {
			t.Fatalf("old decision was returned for the changed candidate: %+v", got)
		}

		// The unchanged candidate still reads back.
		unchanged, found, err := store.LatestDecisionByCandidate(context.Background(), scope,
			record.Candidate.TaskID, record.Candidate.ManifestSHA256)
		if err != nil || !found {
			t.Fatalf("LatestDecisionByCandidate(unchanged) = found=%v err=%v; want found", found, err)
		}
		assertRecordEqual(t, "unchanged candidate", unchanged, record)
	})

	t.Run("review decisions are scoped", func(t *testing.T) {
		store := openStore(t, open)
		scope := uniqueScope(t)
		other := uniqueScope(t)
		record := newRecord(t, "op-scope", "task-scope", "one", m3review.DecisionAccept, "", baseTime)
		if _, _, err := store.CreateDecision(context.Background(), scope, record); err != nil {
			t.Fatalf("CreateDecision: %v", err)
		}

		if _, found, err := store.LatestDecisionByCandidate(context.Background(), other,
			record.Candidate.TaskID, record.Candidate.ManifestSHA256); err != nil {
			t.Fatalf("LatestDecisionByCandidate(other scope): %v", err)
		} else if found {
			t.Fatal("a decision leaked into another access scope")
		}
		if decisions, err := store.ListDecisionsByTask(context.Background(), other, record.Candidate.TaskID, 0); err != nil {
			t.Fatalf("ListDecisionsByTask(other scope): %v", err)
		} else if len(decisions) != 0 {
			t.Fatalf("decision history in another scope = %d rows; want 0", len(decisions))
		}
	})

	t.Run("invalid store requests are refused", func(t *testing.T) {
		store := openStore(t, open)
		scope := uniqueScope(t)
		record := newRecord(t, "op-invalid", "task-invalid", "one", m3review.DecisionAccept, "", baseTime)

		if _, _, err := store.CreateDecision(context.Background(), "", record); !errors.Is(err, m3review.ErrStoreInvalid) {
			t.Fatalf("CreateDecision(empty scope) = %v; want ErrStoreInvalid", err)
		}
		if _, _, err := store.LatestDecisionByCandidate(context.Background(), scope, "", "abc"); !errors.Is(err, m3review.ErrStoreInvalid) {
			t.Fatalf("LatestDecisionByCandidate(empty task) = %v; want ErrStoreInvalid", err)
		}
		if _, err := store.ListDecisionsByTask(context.Background(), scope, record.Candidate.TaskID, -1); !errors.Is(err, m3review.ErrStoreInvalid) {
			t.Fatalf("ListDecisionsByTask(limit=-1) = %v; want ErrStoreInvalid", err)
		}
		if _, err := store.ListDecisionsByTask(context.Background(), scope, record.Candidate.TaskID, m3review.MaxDecisionListLimit+1); !errors.Is(err, m3review.ErrStoreInvalid) {
			t.Fatalf("ListDecisionsByTask(limit too large) = %v; want ErrStoreInvalid", err)
		}
	})
}

// openStore opens one store for a subtest and closes it when the subtest ends
// (when the concrete backend owns a resource).
func openStore(t *testing.T, open OpenFunc) m3review.Store {
	t.Helper()
	store := open(t)
	if store == nil {
		t.Fatal("store factory returned nil")
	}
	t.Cleanup(func() {
		if closer, ok := store.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}
	})
	return store
}

var baseTime = time.Date(2026, 12, 6, 11, 0, 0, 123456789, time.UTC)

// FixtureRecord returns one valid accept decision bound to a fixture candidate.
// It is exported for backend-specific durability tests that need a valid record
// without re-deriving the shared fixture.
func FixtureRecord(t *testing.T, operationID, taskID, diffSeed string) m3review.Record {
	t.Helper()
	return newRecord(t, operationID, taskID, diffSeed, m3review.DecisionAccept, "", baseTime)
}

// NewScope returns a fresh unique access scope so parallel test runs sharing one
// database cannot read each other's decisions.
func NewScope(t *testing.T) sessioninput.Scope {
	t.Helper()
	return uniqueScope(t)
}

// newRecord materialises one review decision bound to a fixture candidate.
func newRecord(t *testing.T, operationID, taskID, diffSeed string, decision m3review.Decision, reason string, now time.Time) m3review.Record {
	t.Helper()
	raw, _ := manifestFixture(t, taskID, diffSeed)
	evidence := fiveEvidence()
	if decision == m3review.DecisionReject {
		evidence = nil
	}
	if strings.TrimSpace(reason) == "" && decision == m3review.DecisionAccept {
		reason = "reviewed the five mandatory evidence classes"
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID:       operationID,
		CandidateManifest: raw,
		Evidence:          evidence,
		Decision:          decision,
		Reason:            reason,
		Actor:             "dev:contract",
	}, now)
	if err != nil {
		t.Fatalf("m3review.NewRecord: %v", err)
	}
	return record
}

func fiveEvidence() []m3review.EvidenceRef {
	return []m3review.EvidenceRef{
		{Kind: m3review.EvidenceCandidateBaselineDiff, Ref: "candidate:manifest", Content: "candidate baseline and diff reviewed"},
		{Kind: m3review.EvidencePrecheck, Ref: "precheck:result", Content: "mechanical and semantic precheck clear"},
		{Kind: m3review.EvidenceVerification, Ref: "verification:run", Content: "step-by-step verification passed"},
		{Kind: m3review.EvidenceUnknownCleanupCost, Ref: "unresolved:registry", Content: "no unknown responsibility; cleanup complete"},
		{Kind: m3review.EvidenceLimitsUncovered, Ref: "limits:uncovered", Content: "limits enforced; no uncovered item"},
	}
}

// manifestFixture builds one canonical candidate manifest and the key it binds.
func manifestFixture(t *testing.T, taskID, diffSeed string) ([]byte, m3workspace.CandidateKey) {
	t.Helper()
	diff := []byte("diff-" + diffSeed)
	sum := sha256.Sum256(diff)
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
		DiffSHA256: hex.EncodeToString(sum[:]),
		DiffBytes:  len(diff),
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
	key := candidate.Key()
	if key.Zero() {
		t.Fatal("fixture candidate key is zero")
	}
	return raw, key
}

func assertRecordEqual(t *testing.T, label string, got, want m3review.Record) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s record = %+v; want %+v", label, got, want)
	}
}

func uniqueScope(t *testing.T) sessioninput.Scope {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("random scope: %v", err)
	}
	return sessioninput.Scope("review-scope-" + hex.EncodeToString(b[:]))
}
