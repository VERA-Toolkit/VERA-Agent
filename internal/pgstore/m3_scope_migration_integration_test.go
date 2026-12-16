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
	if err := p.pool.QueryRow(ctx, `SELECT max(version) FROM agent.schema_migrations`).Scan(&version); err != nil || version != SchemaVersion {
		t.Fatalf("fresh schema version = %d, %v; want %d", version, err, SchemaVersion)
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
	if err := p.pool.QueryRow(ctx, `SELECT max(version), count(*) FROM agent.schema_migrations`).Scan(&version, new(int)); err != nil || version != SchemaVersion {
		t.Fatalf("schema after upgrade = %d, %v; want %d", version, err, SchemaVersion)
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

	t.Run("orphan_rows_recovered_or_quarantined", func(t *testing.T) {
		// Old v11 had no FK from cc_evidence/cc_review_bindings to cc_tasks, so a
		// journal_traces TRUNCATE ... CASCADE (or direct cc_tasks cleanup) can
		// leave orphan domain rows with zero cc_tasks rows. v12 must upgrade
		// successfully: recover scope from surviving evidence.recorded /
		// review.decided case facts when possible, otherwise preserve the row
		// under a non-empty per-task quarantine scope; never drop rows.
		op := freshBackfillTestDB(t, testDSN(t))
		migrateUpTo(t, op, 11)
		octx := context.Background()
		now := time.Now().UTC().Truncate(time.Microsecond)
		trace := ej1UUID(t)
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.journal_traces (trace_id, next_ordinal, created_at) VALUES ($1::uuid, 1, $2)`, trace, now); err != nil {
			t.Fatalf("seed orphan fixture trace: %v", err)
		}
		const (
			recoverTask = "orphan-recover-task"
			lostTask    = "orphan-lost-task"
			recoverOp   = "op-orphan-recover"
			lostOp      = "op-orphan-lost"
		)
		recoverDecision := ej1UUID(t)
		stream := ej1UUID(t)
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.journal_streams
			(stream_id, kind, scope, external_key, trace_id, state, last_seq, owner_epoch,
			 created_at, started_at, request_sha256)
			VALUES ($1::uuid, 'case', $2, $3, $4::uuid, '', 2, 1, $5, $5, 'legacy-request-sha')`,
			stream, "recovered-fact-scope", "task:"+recoverTask+":gen:1", trace, now); err != nil {
			t.Fatalf("seed orphan fixture case stream: %v", err)
		}
		evidencePayload := `{"task_id":"` + recoverTask + `","generation":1,"sequence":1,"kind":"precheck",` +
			`"digest":"legacy-digest","record_sha256":"orphan-recover-ev-sha","recorded_at":"2026-01-01T00:00:00Z"}`
		reviewPayload := `{"schema_version":1,"task_id":"` + recoverTask + `","generation":1,"operation_id":"` + recoverOp + `",` +
			`"decision_id":"` + recoverDecision + `","record_sha256":"orphan-recover-bind-sha","bound":true}`
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.journal_facts (stream_id, seq, fact_id, kind, at, payload, evidence)
			VALUES ($1::uuid, 1, $2, 'evidence.recorded', $3, $4::jsonb, '[]'::jsonb),
			       ($1::uuid, 2, $5, 'review.decided', $3, $6::jsonb, '[]'::jsonb)`,
			stream, "legacy-fact-ev-"+ej1UUID(t), now, evidencePayload, "legacy-fact-rv-"+ej1UUID(t), reviewPayload); err != nil {
			t.Fatalf("seed orphan fixture facts: %v", err)
		}
		// Old-v11-shaped rows (no scope column): one recoverable pair (facts
		// survived) and one unattributable pair (neither cc_tasks nor facts).
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.cc_evidence
			(task_id, generation, sequence, kind, record_sha256, record, recorded_at)
			VALUES ($1, 1, 1, 'precheck', 'orphan-recover-ev-sha', '{"legacy":"recover-ev"}', $3),
			       ($2, 1, 1, 'verification', 'orphan-lost-ev-sha', '{"legacy":"lost-ev"}', $3)`,
			recoverTask, lostTask, now); err != nil {
			t.Fatalf("seed orphan cc_evidence: %v", err)
		}
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.cc_review_bindings
			(decision_id, task_id, generation, operation_id, record_sha256, binding, recorded_at)
			VALUES ($1::uuid, $2, 1, $3, 'orphan-recover-bind-sha', $4::jsonb, $7),
			       ($5::uuid, $6, 1, $8, 'orphan-lost-bind-sha', '{"task_id":"orphan-lost-task","generation":1}'::jsonb, $7)`,
			recoverDecision, recoverTask, recoverOp,
			`{"decision_id":"`+recoverDecision+`","task_id":"`+recoverTask+`","generation":1,"operation_id":"`+recoverOp+`"}`,
			ej1UUID(t), lostTask, now, lostOp); err != nil {
			t.Fatalf("seed orphan cc_review_bindings: %v", err)
		}
		var orphanTasks int
		if err := op.pool.QueryRow(octx, `SELECT count(*) FROM agent.cc_tasks`).Scan(&orphanTasks); err != nil || orphanTasks != 0 {
			t.Fatalf("orphan fixture cc_tasks rows = %d, %v; want 0", orphanTasks, err)
		}
		if err := op.Migrate(octx); err != nil {
			t.Fatalf("Migrate old v11 with orphan evidence/bindings to v12: %v", err)
		}
		if err := op.Migrate(octx); err != nil {
			t.Fatalf("second Migrate on orphan-upgraded database: %v", err)
		}
		var version int
		if err := op.pool.QueryRow(octx, `SELECT max(version) FROM agent.schema_migrations`).Scan(&version); err != nil || version != SchemaVersion {
			t.Fatalf("orphan upgrade schema version = %d, %v; want %d", version, err, SchemaVersion)
		}
		var evCount, bindCount, taskCount int
		if err := op.pool.QueryRow(octx, `SELECT count(*) FROM agent.cc_evidence`).Scan(&evCount); err != nil || evCount != 2 {
			t.Fatalf("evidence rows after orphan upgrade = %d, %v; want both preserved (2)", evCount, err)
		}
		if err := op.pool.QueryRow(octx, `SELECT count(*) FROM agent.cc_review_bindings`).Scan(&bindCount); err != nil || bindCount != 2 {
			t.Fatalf("review binding rows after orphan upgrade = %d, %v; want both preserved (2)", bindCount, err)
		}
		if err := op.pool.QueryRow(octx, `SELECT count(*) FROM agent.cc_tasks`).Scan(&taskCount); err != nil || taskCount != 0 {
			t.Fatalf("cc_tasks rows after orphan upgrade = %d, %v; want 0 (no invented tasks)", taskCount, err)
		}
		for _, tc := range []struct {
			table string
			where string
			args  []any
			scope string
			sha   string
		}{
			{"agent.cc_evidence", `task_id=$1 AND record_sha256='orphan-recover-ev-sha'`, []any{recoverTask}, "recovered-fact-scope", "orphan-recover-ev-sha"},
			{"agent.cc_review_bindings", `task_id=$1 AND operation_id=$2`, []any{recoverTask, recoverOp}, "recovered-fact-scope", "orphan-recover-bind-sha"},
			{"agent.cc_evidence", `task_id=$1 AND record_sha256='orphan-lost-ev-sha'`, []any{lostTask}, "legacy-orphan:" + lostTask, "orphan-lost-ev-sha"},
			{"agent.cc_review_bindings", `task_id=$1 AND operation_id=$2`, []any{lostTask, lostOp}, "legacy-orphan:" + lostTask, "orphan-lost-bind-sha"},
		} {
			var scope, sha string
			if err := op.pool.QueryRow(octx, `SELECT scope, record_sha256 FROM `+tc.table+` WHERE `+tc.where, tc.args...).Scan(&scope, &sha); err != nil {
				t.Fatalf("read orphan row from %s (%s): %v", tc.table, tc.where, err)
			}
			if scope != tc.scope || sha != tc.sha {
				t.Fatalf("%s orphan row (%s) = scope %q sha %q; want scope %q sha %q", tc.table, tc.where, scope, sha, tc.scope, tc.sha)
			}
		}
		// A quarantined orphan does not reserve its task id in a real scope: new
		// post-upgrade data under a normal scope works normally (new task row,
		// evidence and review binding).
		const newScope = "post-orphan-upgrade-scope"
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.cc_tasks
			(task_id, generation, scope, target_repo, repo_ref, baseline_commit, write_set_digest, tiers, trace_id, opened_at, gate, state)
			VALUES ($1, 1, $2, '/repo/new', 'refs/heads/main', 'base-new', 'ws-new', 'tiers', $3::uuid, $4, '{}'::jsonb, 'open')`,
			lostTask, newScope, trace, now); err != nil {
			t.Fatalf("insert new cc_tasks after orphan upgrade: %v", err)
		}
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.cc_evidence
			(scope, task_id, generation, sequence, kind, record_sha256, record, recorded_at)
			VALUES ($1, $2, 1, 1, 'precheck', 'post-orphan-ev-sha', '{"new":"after-orphans"}', $3)`,
			newScope, lostTask, now); err != nil {
			t.Fatalf("insert new evidence in a normal scope after orphan upgrade: %v", err)
		}
		if _, err := op.pool.Exec(octx, `INSERT INTO agent.cc_review_bindings
			(decision_id, scope, task_id, generation, operation_id, record_sha256, binding, recorded_at)
			VALUES ($1::uuid, $2, $3, 1, 'op-post-orphan', 'post-orphan-bind-sha', '{}'::jsonb, $4)`,
			ej1UUID(t), newScope, lostTask, now); err != nil {
			t.Fatalf("insert new review binding in a normal scope after orphan upgrade: %v", err)
		}
		var scopedEvidence int
		if err := op.pool.QueryRow(octx, `SELECT count(*) FROM agent.cc_evidence WHERE scope=$1 AND task_id=$2`, "legacy-orphan:"+lostTask, lostTask).Scan(&scopedEvidence); err != nil || scopedEvidence != 1 {
			t.Fatalf("quarantined evidence rows = %d, %v; want the old lost row still isolated under the quarantine scope", scopedEvidence, err)
		}
		// Re-running Migrate after new post-upgrade data remains a no-op.
		if err := op.Migrate(octx); err != nil {
			t.Fatalf("Migrate after post-orphan new data: %v", err)
		}
		var evFinal, bindFinal int
		if err := op.pool.QueryRow(octx, `SELECT count(*) FROM agent.cc_evidence`).Scan(&evFinal); err != nil || evFinal != 3 {
			t.Fatalf("final evidence rows = %d, %v; want 3", evFinal, err)
		}
		if err := op.pool.QueryRow(octx, `SELECT count(*) FROM agent.cc_review_bindings`).Scan(&bindFinal); err != nil || bindFinal != 3 {
			t.Fatalf("final review binding rows = %d, %v; want 3", bindFinal, err)
		}
	})
}
