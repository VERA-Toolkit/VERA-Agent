// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// TestJournalPGAppRoleGrants exercises the restricted app role against the
// journal tables when VERA_TEST_PG_APP_DSN is configured. It proves the
// documented minimal grants are sufficient for owner/open/write/finish/read and
// that journal_facts and journal_ops stay append-only for that role.
func TestJournalPGAppRoleGrants(t *testing.T) {
	appDSN := os.Getenv("VERA_TEST_PG_APP_DSN")
	if appDSN == "" {
		t.Skipf("SKIP (PostgreSQL integration): VERA_TEST_PG_APP_DSN is not set; restricted app-role journal grants are NOT verified by this run")
	}
	admin, _, clock := ej1Setup(t)
	ctx := context.Background()
	appPool, err := NewPool(appDSN)
	if err != nil {
		t.Fatalf("NewPool(app): %v", err)
	}
	t.Cleanup(appPool.Close)
	if err := appPool.Connect(ctx); err != nil {
		t.Fatalf("Connect(app): %v", err)
	}
	js := NewJournal(appPool, WithJournalClock(clock.Now),
		WithProjector(realAuditProjector(appPool)),
		WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js.Close() })
	at := clock.Now()
	scope := ej1Scope(t)
	fence, err := js.AcquireOwner(ctx, scope)
	if err != nil {
		t.Fatalf("app role AcquireOwner failed (check journal_owners grants): %v", err)
	}
	stream := mustStart(t, js, newStartSpec(scope, fence, at))
	ref := journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	mustStreaming(t, js, fence, ref, at)
	mustRecord(t, js, fence, ref, "dispatch", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: at, Payload: map[string]any{"attempt": 1},
	})
	if _, err := js.Finish(ctx, fence, ref, journal.Outcome{Terminal: journal.TerminalCompleted, Reason: "done", OpKey: "fin"}); err != nil {
		t.Fatalf("app role Finish failed (check journal_streams/facts/outbox/ops grants): %v", err)
	}
	if view, err := js.Get(ctx, ref); err != nil || view.State != journal.StateCompleted {
		t.Fatalf("app role Get = %+v, %v", view, err)
	}
	if facts, err := js.Facts(ctx, ref, 0); err != nil || len(facts) != 5 {
		t.Fatalf("app role Facts = %d facts, %v; want 5", len(facts), err)
	}
	if report := drainAll(t, js); report.Delivered != 4 || report.Failed != 0 {
		t.Fatalf("app role Drain report = %+v; want 4 delivered", report)
	}
	if got := countJournalRows(t, admin, `SELECT count(*) FROM signal.signal_log WHERE trace_id=$1::uuid`, stream.TraceID); got != 4 {
		t.Fatalf("app role signal_log rows = %d; want 4", got)
	}
	if got := countJournalRows(t, admin, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, stream.ID); got == 0 {
		t.Fatal("app role did not write journal_ops")
	}
	beforeFacts := countJournalRows(t, admin, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID)
	beforeOps := countJournalRows(t, admin, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, stream.ID)
	denied := []struct {
		name string
		sql  string
	}{
		{"UPDATE journal_facts", `UPDATE agent.journal_facts SET payload = '{}'::jsonb WHERE stream_id = $1::uuid`},
		{"DELETE FROM journal_facts", `DELETE FROM agent.journal_facts WHERE stream_id = $1::uuid`},
		{"UPDATE journal_ops", `UPDATE agent.journal_ops SET request_sha256 = 'x' WHERE stream_id = $1::uuid`},
		{"DELETE FROM journal_ops", `DELETE FROM agent.journal_ops WHERE stream_id = $1::uuid`},
	}
	for _, tc := range denied {
		_, err := appPool.pool.Exec(ctx, tc.sql, stream.ID)
		if err == nil {
			t.Fatalf("app role %s succeeded; append-only table must deny it", tc.name)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("app role %s error = %v; want SQLSTATE 42501 permission denied", tc.name, err)
		}
	}
	if got := countJournalRows(t, admin, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid`, stream.ID); got != beforeFacts {
		t.Fatalf("denied facts writes changed row count: %d -> %d", beforeFacts, got)
	}
	if got := countJournalRows(t, admin, `SELECT count(*) FROM agent.journal_ops WHERE stream_id=$1::uuid`, stream.ID); got != beforeOps {
		t.Fatalf("denied ops writes changed row count: %d -> %d", beforeOps, got)
	}
}
