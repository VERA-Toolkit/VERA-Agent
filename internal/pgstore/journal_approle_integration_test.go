// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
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

	// EJ-3: the ControlledChange PostgreSQL adapter writes cc_tasks/cc_evidence/
	// cc_review_bindings in the same transaction as the task case facts under the
	// same restricted app role (INSERT/UPDATE cc_tasks, INSERT cc_evidence and
	// cc_review_bindings grants).
	cs, err := NewChangeStore(appPool, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore(app): %v", err)
	}
	taskID := "task-approle-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-app\n")
	ws := &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: cs, Workspace: ws, Prechecker: ccTestPrechecker{}, Verifier: ccTestVerifier{},
		Reviews: appPool.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService(app ChangeStore): %v", err)
	}
	task, err := svc.Open(ctx, controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ej1UUID(t),
	})
	if err != nil {
		t.Fatalf("app role ChangeStore Open: %v", err)
	}
	jobID := ej1UUID(t)
	if _, err := svc.BeginTurn(ctx, taskID, jobID, "op-approle-1"); err != nil {
		t.Fatalf("app role ChangeStore BeginTurn: %v", err)
	}
	if gate, err := svc.EndRun(ctx, taskID, jobID, controlledchange.RunEnd{Kind: controlledchange.RunEndCompleted}); err != nil || gate.Status != controlledchange.GateAwaitingReview {
		t.Fatalf("app role ChangeStore EndRun = %+v, %v", gate, err)
	}
	if _, err := svc.Decide(ctx, controlledchange.DecideRequest{
		Scope: sessioninput.Scope(scope), OperationID: "op-approle-review",
		CandidateManifest: candidate.ManifestJSON, Decision: m3review.DecisionAccept,
		Reason: "app role review", Actor: "reviewer",
	}); err != nil {
		t.Fatalf("app role ChangeStore Decide: %v", err)
	}
	if err := svc.Close(ctx, taskID); err != nil {
		t.Fatalf("app role ChangeStore Close: %v", err)
	}
	if got := countJournalRows(t, admin, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1 AND generation=$2 AND state='closed'`, taskID, task.Generation); got != 1 {
		t.Fatalf("app role closed cc_tasks rows = %d; want 1", got)
	}
	if got := countJournalRows(t, admin, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); got != 2 {
		t.Fatalf("app role cc_evidence rows = %d; want 2", got)
	}
	if got := countJournalRows(t, admin, `SELECT count(*) FROM agent.cc_review_bindings WHERE task_id=$1`, taskID); got != 1 {
		t.Fatalf("app role cc_review_bindings rows = %d; want 1", got)
	}
	// cc_evidence is append-only for the app role as well.
	if _, err := appPool.pool.Exec(ctx, `UPDATE agent.cc_evidence SET kind = kind WHERE task_id = $1`, taskID); err == nil {
		t.Fatal("app role UPDATE cc_evidence succeeded; evidence rows must be append-only")
	} else {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("app role UPDATE cc_evidence error = %v; want SQLSTATE 42501 permission denied", err)
		}
	}
}
