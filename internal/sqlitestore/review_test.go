// SPDX-License-Identifier: Apache-2.0

package sqlitestore_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review/storecontract"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

// TestSQLiteReviewContract runs the shared review-decision dialect contract
// against the single-user SQLite bootstrap backend. It needs no external
// service, so it always runs.
func TestSQLiteReviewContract(t *testing.T) {
	storecontract.Run(t, func(t *testing.T) m3review.Store {
		t.Helper()
		store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
		if err != nil {
			t.Fatalf("sqlitestore.Open: %v", err)
		}
		return store
	})
}

// TestReviewDecisionSurvivesReopen creates one decision, closes the file and
// reads it back from a reopened database handle. It proves the decision is a
// durable fact on the bootstrap path as well.
func TestReviewDecisionSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	ctx := context.Background()
	scope := storecontract.NewScope(t)
	record := storecontract.FixtureRecord(t, "op-reopen", "task-reopen", "seed")

	first, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatalf("sqlitestore.Open(first): %v", err)
	}
	if _, _, err := first.CreateDecision(ctx, scope, record); err != nil {
		t.Fatalf("CreateDecision: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := sqlitestore.Open(path)
	if err != nil {
		t.Fatalf("sqlitestore.Open(second): %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	got, found, err := second.LatestDecisionByCandidate(ctx, scope,
		record.Candidate.TaskID, record.Candidate.ManifestSHA256)
	if err != nil {
		t.Fatalf("LatestDecisionByCandidate after reopen: %v", err)
	}
	if !found {
		t.Fatal("decision is not readable after reopening the bootstrap database")
	}
	if got.DecisionID != record.DecisionID || got.RecordSHA256 != record.RecordSHA256 {
		t.Fatalf("reopened decision = (%s,%s); want (%s,%s)",
			got.DecisionID, got.RecordSHA256, record.DecisionID, record.RecordSHA256)
	}
}
