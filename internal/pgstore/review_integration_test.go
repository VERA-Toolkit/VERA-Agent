// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review/storecontract"
)

// TestReviewStoreContractPostgres runs the same review-decision dialect
// contract as the SQLite bootstrap backend against real PostgreSQL. It is
// skipped with an explicit reason when VERA_TEST_PG_DSN is unset; a green run
// without that variable proves nothing about PostgreSQL behavior.
func TestReviewStoreContractPostgres(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)

	storecontract.Run(t, func(t *testing.T) m3review.Store {
		t.Helper()
		return connectPool(t, dsn).NewStore()
	})
}

// TestReviewDecisionSurvivesReconnect creates one decision through a pool and
// reads it back through a fresh pool. It proves the decision is a durable
// PostgreSQL fact rather than process-local state, which is the "readable after
// restart" requirement of the review decision.
func TestReviewDecisionSurvivesReconnect(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)

	ctx := context.Background()
	scope := storecontract.NewScope(t)
	record := storecontract.FixtureRecord(t, "op-reconnect", "task-reconnect", "seed")

	first := connectPool(t, dsn)
	if _, _, err := first.NewStore().CreateDecision(ctx, scope, record); err != nil {
		t.Fatalf("CreateDecision: %v", err)
	}
	first.Close()

	second := connectPool(t, dsn)
	got, found, err := second.NewStore().LatestDecisionByCandidate(ctx, scope,
		record.Candidate.TaskID, record.Candidate.ManifestSHA256)
	if err != nil {
		t.Fatalf("LatestDecisionByCandidate after reconnect: %v", err)
	}
	if !found {
		t.Fatal("decision is not readable after a pool reconnect")
	}
	if got.DecisionID != record.DecisionID || got.RecordSHA256 != record.RecordSHA256 {
		t.Fatalf("reconnected decision = (%s,%s); want (%s,%s)",
			got.DecisionID, got.RecordSHA256, record.DecisionID, record.RecordSHA256)
	}
}
