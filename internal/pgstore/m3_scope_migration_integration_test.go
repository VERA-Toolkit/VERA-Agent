package pgstore

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestJournalPGM3ScopeMigrationFreshV12 runs the complete migration chain on a
// brand-new database (v11 original DDL followed by v12) and confirms the final
// schema is the scoped v12 shape.
func TestJournalPGM3ScopeMigrationFreshV12(t *testing.T) {
	ctx := context.Background()
	p := freshBackfillTestDB(t, testDSN(t))
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("Migrate fresh database: %v", err)
	}
	var version int
	if err := p.pool.QueryRow(ctx, `SELECT max(version) FROM agent.schema_migrations`).Scan(&version); err != nil || version != 12 {
		t.Fatalf("fresh schema version = %d, %v; want 12", version, err)
	}
	for _, tc := range []struct {
		table      string
		constraint string
		want       string
	}{
		{"cc_tasks", "cc_tasks_pkey", "PRIMARY KEY (scope, task_id, generation)"},
		{"cc_evidence", "cc_evidence_pkey", "PRIMARY KEY (scope, task_id, generation, sequence)"},
		{"cc_review_bindings", "cc_review_bindings_op_uq", "UNIQUE (scope, task_id, generation, operation_id)"},
	} {
		var def string
		if err := p.pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
			WHERE conrelid=('agent.'||$1)::regclass AND conname=$2`, tc.table, tc.constraint).Scan(&def); err != nil {
			t.Fatalf("read fresh constraint %s: %v", tc.constraint, err)
		}
		if !strings.Contains(def, tc.want) {
			t.Fatalf("fresh constraint %s = %s; want %s", tc.constraint, def, tc.want)
		}
	}
}

// TestJournalPGM3ScopeMigrationFromV11 proves the v12 upgrade path from a real
// old v11 database (original unscoped cc_* DDL, with existing domain rows):
// Migrate applies v12 in place, preserves every old row, backfills scope from
// the owning cc_tasks(task_id,generation), installs the scoped PK/UQ/index
// definitions and leaves a re-run idempotent. It runs in its own throwaway
// database so it can never race other PG-gated tests.
func TestJournalPGM3ScopeMigrationFromV11(t *testing.T) {
	ctx := context.Background()
	p := freshBackfillTestDB(t, testDSN(t))
	migrateUpTo(t, p, 11)
	var version int
	if err := p.pool.QueryRow(ctx, `SELECT max(version) FROM agent.schema_migrations`).Scan(&version); err != nil || version != 11 {
		t.Fatalf("fixture version = %d, %v; want old v11", version, err)
	}
	const (
		taskID = "legacy-scope-task"
		scopeA = "legacy-scope-a"
		scopeB = "legacy-scope-b"
	)
	traceID := ej1UUID(t)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.journal_traces (trace_id, next_ordinal, created_at) VALUES ($1::uuid, 1, now())`, traceID); err != nil {
		t.Fatalf("seed legacy journal_traces: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_tasks
		(task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest,
		 tiers, trace_id, opened_at, closed_at, close_reason, latest_run_id, latest_operation_id, gate, state)
		VALUES
		($1, 1, $2, '/legacy/repo-a', 'refs/heads/main', 'legacy-base-a', 'legacy-ws-a',
		 'legacy-tiers', $4::uuid, $5, $6, 'legacy close', '', '', '{"status":"awaiting_review"}'::jsonb, 'closed'),
		($1, 2, $3, '/legacy/repo-b', 'refs/heads/main', 'legacy-base-b', 'legacy-ws-b',
		 'legacy-tiers', $4::uuid, $7, NULL, '', '', '', '{"status":"running"}'::jsonb, 'open')`,
		taskID, scopeA, scopeB, traceID, now.Add(-2*time.Hour), now.Add(-time.Hour), now.Add(-30*time.Minute)); err != nil {
		t.Fatalf("seed legacy v11 cc_tasks: %v", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_evidence
		(task_id, generation, sequence, kind, record_sha256, record, recorded_at)
		VALUES
		($1, 1, 1, 'precheck', 'legacy-sha-a-prek', '{"legacy":"a-prek","document":{"outcome":"passed"}}', $2),
		($1, 1, 2, 'verification', 'legacy-sha-a-ver', '{"legacy":"a-ver","document":{"outcome":"passed"}}', $2),
		($1, 2, 1, 'precheck', 'legacy-sha-b-prek', '{"legacy":"b-prek","document":{"outcome":"failed"}}', $3)`,
		taskID, now.Add(-2*time.Hour), now.Add(-30*time.Minute)); err != nil {
		t.Fatalf("seed legacy v11 cc_evidence: %v", err)
	}
	bindA := `{"decision_id":"` + ej1UUID(t) + `","task_id":"` + taskID + `","generation":1,"operation_id":"legacy-op"}`
	bindB := `{"decision_id":"` + ej1UUID(t) + `","task_id":"` + taskID + `","generation":2,"operation_id":"legacy-op"}`
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_review_bindings
		(decision_id, task_id, generation, operation_id, record_sha256, binding, recorded_at)
		VALUES ($1::uuid, $3, 1, 'legacy-op', 'legacy-bind-sha-a', $4::jsonb, $5),
		       ($2::uuid, $3, 2, 'legacy-op', 'legacy-bind-sha-b', $6::jsonb, $5)`,
		ej1UUID(t), ej1UUID(t), taskID, bindA, now.Add(-time.Hour), bindB); err != nil {
		t.Fatalf("seed legacy v11 cc_review_bindings: %v", err)
	}
	// Guard the fixture itself: old v11 must still have the unscoped shape.
	var oldPK string
	if err := p.pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conrelid='agent.cc_tasks'::regclass AND conname='cc_tasks_pkey'`).Scan(&oldPK); err != nil {
		t.Fatalf("read old v11 cc_tasks PK: %v", err)
	}
	if !strings.Contains(oldPK, "(task_id, generation)") || strings.Contains(oldPK, "scope") {
		t.Fatalf("fixture cc_tasks PK = %s; want old v11 (task_id, generation)", oldPK)
	}
	var oldEvidenceCols int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_schema='agent' AND table_name='cc_evidence' AND column_name='scope'`).Scan(&oldEvidenceCols); err != nil || oldEvidenceCols != 0 {
		t.Fatalf("fixture cc_evidence scope columns = %d, %v; want 0 (old v11)", oldEvidenceCols, err)
	}

	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("Migrate old v11 -> v12: %v", err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate (idempotent re-run) old v11 -> v12: %v", err)
	}
	if err := p.pool.QueryRow(ctx, `SELECT max(version), count(*) FROM agent.schema_migrations`).Scan(&version, new(int)); err != nil || version != 12 {
		t.Fatalf("schema after upgrade = %d, %v; want 12", version, err)
	}
	var appliedTwelve int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM agent.schema_migrations WHERE version=12`).Scan(&appliedTwelve); err != nil || appliedTwelve != 1 {
		t.Fatalf("v12 migration records = %d, %v; want 1", appliedTwelve, err)
	}
	// All old rows preserved with their payload/state intact.
	assertCount := func(query string, want int, args ...any) {
		t.Helper()
		var n int
		if err := p.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("count query %q: %v", query, err)
		}
		if n != want {
			t.Fatalf("count %q = %d; want %d", query, n, want)
		}
	}
	assertCount(`SELECT count(*) FROM agent.cc_tasks`, 2)
	assertCount(`SELECT count(*) FROM agent.cc_evidence`, 3)
	assertCount(`SELECT count(*) FROM agent.cc_review_bindings`, 2)
	var baseline string
	var state string
	if err := p.pool.QueryRow(ctx, `SELECT baseline_commit, state FROM agent.cc_tasks WHERE task_id=$1 AND generation=2`, taskID).Scan(&baseline, &state); err != nil || baseline != "legacy-base-b" || state != "open" {
		t.Fatalf("legacy cc_tasks row after upgrade = baseline %q state %q err %v; want legacy-base-b/open", baseline, state, err)
	}
	// Scope backfilled from the owning cc_tasks row (same task id, two scopes).
	for _, tc := range []struct {
		generation int64
		scope      string
	}{
		{1, scopeA}, {2, scopeB},
	} {
		assertCount(`SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1 AND generation=$2 AND scope=$3`, 2-int(tc.generation)+1, taskID, tc.generation, tc.scope)
		assertCount(`SELECT count(*) FROM agent.cc_review_bindings WHERE task_id=$1 AND generation=$2 AND scope=$3`, 1, taskID, tc.generation, tc.scope)
	}
	var recordText, recordSHA string
	if err := p.pool.QueryRow(ctx, `SELECT record, record_sha256 FROM agent.cc_evidence WHERE task_id=$1 AND generation=1 AND sequence=1`, taskID).Scan(&recordText, &recordSHA); err != nil ||
		!strings.Contains(recordText, `"legacy":"a-prek"`) || recordSHA != "legacy-sha-a-prek" {
		t.Fatalf("legacy evidence document after upgrade = %q / %q, %v; want preserved exact text+sha", recordText, recordSHA, err)
	}
	var bindScope, bindText string
	if err := p.pool.QueryRow(ctx, `SELECT scope, binding::text FROM agent.cc_review_bindings WHERE task_id=$1 AND generation=2`, taskID).Scan(&bindScope, &bindText); err != nil ||
		bindScope != scopeB || !strings.Contains(bindText, `"operation_id": "legacy-op"`) && !strings.Contains(bindText, `"operation_id":"legacy-op"`) {
		t.Fatalf("legacy review binding after upgrade = scope %q binding %s err %v; want scope-b + preserved binding", bindScope, bindText, err)
	}
	// New scoped constraint/index definitions are installed.
	for _, tc := range []struct {
		table      string
		constraint string
		want       string
	}{
		{"cc_tasks", "cc_tasks_pkey", "PRIMARY KEY (scope, task_id, generation)"},
		{"cc_evidence", "cc_evidence_pkey", "PRIMARY KEY (scope, task_id, generation, sequence)"},
		{"cc_evidence", "cc_evidence_record_uq", "UNIQUE (scope, task_id, generation, record_sha256)"},
		{"cc_review_bindings", "cc_review_bindings_op_uq", "UNIQUE (scope, task_id, generation, operation_id)"},
	} {
		var def string
		if err := p.pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
			WHERE conrelid=('agent.'||$1)::regclass AND conname=$2`, tc.table, tc.constraint).Scan(&def); err != nil {
			t.Fatalf("read upgraded constraint %s: %v", tc.constraint, err)
		}
		if !strings.Contains(def, tc.want) {
			t.Fatalf("upgraded constraint %s = %s; want %s", tc.constraint, def, tc.want)
		}
	}
	var openIndexDef, bindingIndexDef string
	if err := p.pool.QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname='agent' AND indexname='cc_tasks_open_uq'`).Scan(&openIndexDef); err != nil ||
		!strings.Contains(openIndexDef, "(scope, task_id)") || !strings.Contains(openIndexDef, "WHERE") {
		t.Fatalf("upgraded cc_tasks_open_uq = %s, %v; want unique (scope, task_id) WHERE open", openIndexDef, err)
	}
	if err := p.pool.QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname='agent' AND indexname='cc_review_bindings_task_idx'`).Scan(&bindingIndexDef); err != nil ||
		!strings.Contains(bindingIndexDef, "(scope, task_id, generation)") {
		t.Fatalf("upgraded cc_review_bindings_task_idx = %s, %v; want (scope, task_id, generation)", bindingIndexDef, err)
	}
	// Scoped keys are effective on the upgraded tables (same task id/gen in two
	// scopes; same operation id in two scopes), while same-scope duplicates are
	// still rejected.
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_tasks
		(task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, gate, state)
		SELECT task_id, generation, $2, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, gate, 'open'
		FROM agent.cc_tasks WHERE task_id=$1 AND generation=2 AND scope=$3`, taskID, scopeA, scopeB); err != nil {
		t.Fatalf("insert same task/gen in another scope after v12 = %v; want allowed by scoped PK/open UQ", err)
	}
	// Same-scope PK duplicate (closed row: open-UQ does not apply).
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_tasks
		(task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, closed_at, close_reason, gate, state)
		SELECT task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, closed_at, close_reason, gate, state
		FROM agent.cc_tasks WHERE task_id=$1 AND generation=1 AND scope=$2`, taskID, scopeA); err == nil {
		t.Fatal("duplicate same-scope cc_tasks PK insert succeeded; want rejection")
	}
	// New open generation for the same (scope, task_id) trips the scoped open UQ.
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_tasks
		(task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, gate, state)
		SELECT task_id, 3, scope, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, gate, 'open'
		FROM agent.cc_tasks WHERE task_id=$1 AND generation=2 AND scope=$2`, taskID, scopeA); err == nil {
		t.Fatal("second open row for the same (scope, task_id) succeeded; want scoped open-UQ rejection")
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_evidence
		(scope, task_id, generation, sequence, kind, record_sha256, record, recorded_at)
		VALUES ($1, $2, 2, 1, 'precheck', 'new-a-evidence', '{"new":"a"}', now())`, scopeA, taskID); err != nil {
		t.Fatalf("insert same evidence sequence under another scope after v12 = %v; want allowed by scoped PK", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_evidence
		(scope, task_id, generation, sequence, kind, record_sha256, record, recorded_at)
		VALUES ($1, $2, 2, 2, 'precheck', 'new-a-evidence', '{"new":"a"}', now())`, scopeA, taskID); err == nil {
		t.Fatal("same-scope duplicate evidence record_sha insert succeeded; want scoped record-UQ rejection")
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_evidence
		(scope, task_id, generation, sequence, kind, record_sha256, record, recorded_at)
		VALUES ($1, $2, 1, 3, 'precheck', 'legacy-sha-a-prek', '{"new":"b"}', now())`, scopeB, taskID); err != nil {
		t.Fatalf("insert same evidence record_sha under another scope after v12 = %v; want allowed by scoped record UQ", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_evidence
		(scope, task_id, generation, sequence, kind, record_sha256, record, recorded_at)
		VALUES ($1, $2, 2, 1, 'precheck', 'legacy-sha-dup-seq', '{"new":"c"}', now())`, scopeB, taskID); err == nil {
		t.Fatal("duplicate same-scope cc_evidence PK insert succeeded; want rejection")
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_review_bindings
		(decision_id, scope, task_id, generation, operation_id, record_sha256, binding, recorded_at)
		VALUES ($1::uuid, $2, $3, 2, 'legacy-op', 'new-binding-sha', '{}'::jsonb, now())`, ej1UUID(t), scopeA, taskID); err != nil {
		t.Fatalf("insert same review operation id under another scope after v12 = %v; want allowed by scoped op UQ", err)
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO agent.cc_review_bindings
		(decision_id, scope, task_id, generation, operation_id, record_sha256, binding, recorded_at)
		VALUES ($1::uuid, $2, $3, 2, 'legacy-op', 'new-binding-sha-2', '{}'::jsonb, now())`, ej1UUID(t), scopeB, taskID); err == nil {
		t.Fatal("same-scope duplicate review operation id insert succeeded; want scoped op-UQ rejection")
	}
	// ON CONFLICT (scope, task_id, generation) is a valid arbiter (no 42P10).
	const conflictTask = "legacy-on-conflict-task"
	insertTask := `INSERT INTO agent.cc_tasks
		(task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, closed_at, state)
		VALUES ($1, 1, $2, '/legacy/repo', 'refs/heads/main', 'base', 'ws', 'tiers', $3::uuid, now(), now(), 'closed')
		ON CONFLICT (scope, task_id, generation) DO NOTHING`
	if _, err := p.pool.Exec(ctx, insertTask, conflictTask, scopeA, traceID); err != nil {
		t.Fatalf("ON CONFLICT (scope,task_id,generation) insert on upgraded table: %v", err)
	}
	if _, err := p.pool.Exec(ctx, insertTask, conflictTask, scopeA, traceID); err != nil {
		t.Fatalf("ON CONFLICT (scope,task_id,generation) duplicate insert on upgraded table: %v", err)
	}
}
