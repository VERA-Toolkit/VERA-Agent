// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

func TestInputRowReceiptRoundTripNewSession(t *testing.T) {
	id := sessioninput.Identity{Version: "agent-session-input-v1", Scope: "scope-a", Kind: "session-input", ID: "op-1"}
	binding := sessioninput.ContentBinding{
		Target:  sessioninput.NewSessionTarget(),
		Premise: sessioninput.Premise{Shape: sessioninput.PremiseShapeFrozenBasis, Basis: "basis-1"},
		Content: sessioninput.Content{Kind: sessioninput.ContentKindBody, Text: "hello"},
	}
	sessionID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	raw, err := parseSessionID(sessioninput.SessionRef(sessionID))
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	accepted := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sessionCreated := accepted.Add(-time.Minute)

	row := inputRow{
		originalOperationID: encodeIdentity(id),
		intent:              "new_session",
		sessionID:           pgtype.UUID{Bytes: raw, Valid: true},
		premiseShape:        int16(binding.Premise.Shape),
		premiseBasis:        string(binding.Premise.Basis),
		contentKind:         int16(binding.Content.Kind),
		contentText:         pgtype.Text{String: binding.Content.Text, Valid: true},
		acceptedAt:          accepted,
		sessionTitle:        "Session f47ac10b",
		sessionCreatedAt:    sessionCreated,
	}

	got, err := row.receipt()
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	want := sessioninput.Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          sessioninput.SessionRef(sessionID),
		SessionTitle:     "Session f47ac10b",
		SessionCreatedAt: sessionCreated,
		AcceptedAt:       accepted,
	}
	if got != want {
		t.Fatalf("receipt mismatch:\n got=%+v\nwant=%+v", got, want)
	}
}

func TestInputRowReceiptRoundTripExistingSession(t *testing.T) {
	id := sessioninput.Identity{Version: "agent-session-input-v1", Scope: "scope-b", Kind: "session-input", ID: "op-2"}
	target, err := sessioninput.ExistingSessionTarget("f47ac10b-58cc-4372-a567-0e02b2c3d479")
	if err != nil {
		t.Fatalf("ExistingSessionTarget: %v", err)
	}
	binding := sessioninput.ContentBinding{
		Target:  target,
		Premise: sessioninput.Premise{Shape: sessioninput.PremiseShapeFrozenBasis, Basis: "basis-2"},
		Content: sessioninput.Content{Kind: sessioninput.ContentKindReference, Ref: "content-9"},
	}
	raw, err := parseSessionID(sessioninput.SessionRef("f47ac10b-58cc-4372-a567-0e02b2c3d479"))
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	accepted := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	expired := accepted.Add(time.Hour)

	row := inputRow{
		originalOperationID: encodeIdentity(id),
		intent:              "existing",
		sessionID:           pgtype.UUID{Bytes: raw, Valid: true},
		premiseShape:        int16(binding.Premise.Shape),
		premiseBasis:        string(binding.Premise.Basis),
		contentKind:         int16(binding.Content.Kind),
		contentRef:          pgtype.Text{String: string(binding.Content.Ref), Valid: true},
		acceptedAt:          accepted,
		expiredAt:           pgtype.Timestamptz{Time: expired, Valid: true},
		sessionTitle:        "Session f47ac10b",
		sessionCreatedAt:    accepted,
	}

	got, err := row.receipt()
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	want := sessioninput.Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          "f47ac10b-58cc-4372-a567-0e02b2c3d479",
		SessionTitle:     "Session f47ac10b",
		SessionCreatedAt: accepted,
		AcceptedAt:       accepted,
		ExpiredAt:        expired,
	}
	if got != want {
		t.Fatalf("receipt mismatch:\n got=%+v\nwant=%+v", got, want)
	}
	if !got.Expired() {
		t.Fatal("Expired() = false for a row with expired_at")
	}
}

func TestInputRowReceiptRejectsCorruptRows(t *testing.T) {
	raw, err := parseSessionID("f47ac10b-58cc-4372-a567-0e02b2c3d479")
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	base := inputRow{
		originalOperationID: encodeIdentity(sessioninput.Identity{Version: "v", Scope: "s", Kind: "k", ID: "i"}),
		intent:              "new_session",
		sessionID:           pgtype.UUID{Bytes: raw, Valid: true},
		premiseShape:        int16(sessioninput.PremiseShapeFrozenBasis),
		premiseBasis:        "basis",
		contentKind:         int16(sessioninput.ContentKindBody),
		contentText:         pgtype.Text{String: "hello", Valid: true},
		acceptedAt:          time.Now().UTC(),
		sessionTitle:        "Session f47ac10b",
	}

	cases := []struct {
		name   string
		mutate func(*inputRow)
	}{
		{"bad identity", func(r *inputRow) { r.originalOperationID = `["only","two"]` }},
		{"bad intent", func(r *inputRow) { r.intent = "nonsense" }},
		{"bad premise shape", func(r *inputRow) { r.premiseShape = 0 }},
		{"empty premise basis", func(r *inputRow) { r.premiseBasis = "" }},
		{"bad content kind", func(r *inputRow) { r.contentKind = 0 }},
		{"body missing text", func(r *inputRow) { r.contentText = pgtype.Text{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := base
			tc.mutate(&row)
			if _, err := row.receipt(); err == nil {
				t.Fatalf("receipt() succeeded; want error")
			}
		})
	}
}

func TestSessionTitleFormat(t *testing.T) {
	re := regexp.MustCompile(`^Session [0-9a-f]{8}$`)
	for i := 0; i < 64; i++ {
		raw, err := newUUIDv4()
		if err != nil {
			t.Fatalf("newUUIDv4: %v", err)
		}
		title := sessionTitle(raw)
		if !re.MatchString(title) {
			t.Fatalf("sessionTitle(%x) = %q; want ^Session [0-9a-f]{8}$", raw, title)
		}
		if want := "Session " + formatUUID(raw)[:8]; title != want {
			t.Fatalf("sessionTitle = %q; want %q (first eight lowercase hex digits)", title, want)
		}
	}
}

func TestSchemaVersionAndMigrations(t *testing.T) {
	if SchemaVersion != 13 {
		t.Fatalf("SchemaVersion = %d; want 13", SchemaVersion)
	}
	var v2, v3, v4, v5, v6, v7, v9, v10, v11, v12, v13 *migration
	for i := range migrations {
		switch migrations[i].version {
		case 2:
			v2 = &migrations[i]
		case 3:
			v3 = &migrations[i]
		case 4:
			v4 = &migrations[i]
		case 5:
			v5 = &migrations[i]
		case 6:
			v6 = &migrations[i]
		case 7:
			v7 = &migrations[i]
		case 9:
			v9 = &migrations[i]
		case 10:
			v10 = &migrations[i]
		case 11:
			v11 = &migrations[i]
		case 12:
			v12 = &migrations[i]
		case 13:
			v13 = &migrations[i]
		}
	}
	if v2 == nil {
		t.Fatal("v2 migration not found")
	}
	if v3 == nil {
		t.Fatal("v3 migration not found")
	}
	if v4 == nil {
		t.Fatal("v4 migration not found")
	}
	if migrations[len(migrations)-1].version != 13 {
		t.Fatalf("last migration version = %d; want 13", migrations[len(migrations)-1].version)
	}

	joinedV2 := strings.Join(v2.statements, "\n")
	for _, want := range []string{
		"agent.inputs",
		"original_operation_id",
		"intent",
		"session_id",
		"premise_shape",
		"premise_basis",
		"content_kind",
		"content_text",
		"content_ref",
		"accepted_at",
		"new_session",
		"existing",
	} {
		if !strings.Contains(joinedV2, want) {
			t.Fatalf("v2 migration missing %q:\n%s", want, joinedV2)
		}
	}

	joinedV3 := strings.Join(v3.statements, "\n")
	for _, want := range []string{
		"ALTER TABLE agent.sessions ADD COLUMN scope text",
		"agent_sessions_scope_created_idx",
		"created_at DESC",
		"session_id DESC",
		"WHERE scope IS NOT NULL",
	} {
		if !strings.Contains(joinedV3, want) {
			t.Fatalf("v3 migration missing %q:\n%s", want, joinedV3)
		}
	}
	// v3 is append-only: it adds a nullable column and an index; it must not
	// rewrite existing rows or drop/alter existing columns.
	for _, forbidden := range []string{"UPDATE ", "DELETE ", "DROP ", "ALTER COLUMN", "SET NOT NULL", "ADD COLUMN scope text NOT NULL"} {
		if strings.Contains(strings.ToUpper(joinedV3), forbidden) {
			t.Fatalf("v3 migration contains %q:\n%s", forbidden, joinedV3)
		}
	}

	joinedV4 := strings.Join(v4.statements, "\n")
	for _, want := range []string{
		"ALTER TABLE agent.sessions ADD COLUMN title text NOT NULL DEFAULT ''",
		"UPDATE agent.sessions SET title = 'Session ' || left(session_id::text, 8) WHERE title = ''",
		"ALTER TABLE agent.sessions ALTER COLUMN title DROP DEFAULT",
		"agent_sessions_title_chk",
		"CHECK (title <> '')",
		"ALTER TABLE agent.inputs ADD COLUMN expired_at timestamptz",
	} {
		if !strings.Contains(joinedV4, want) {
			t.Fatalf("v4 migration missing %q:\n%s", want, joinedV4)
		}
	}
	// v4 marks expiry instead of deleting admission facts. It does drop the
	// temporary '' default after backfilling, but must not drop tables/columns.
	for _, forbidden := range []string{"DELETE ", "DROP TABLE", "DROP COLUMN", "CREATE TABLE"} {
		if strings.Contains(strings.ToUpper(joinedV4), forbidden) {
			t.Fatalf("v4 migration contains %q:\n%s", forbidden, joinedV4)
		}
	}

	if v5 == nil {
		t.Fatal("v5 migration not found")
	}
	joinedV5 := strings.Join(v5.statements, "\n")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS agent.turns",
		"CREATE TABLE IF NOT EXISTS agent.messages",
		"CREATE TABLE IF NOT EXISTS agent.run_events",
		"CREATE TABLE IF NOT EXISTS agent.run_stops",
		"agent_turns_input_uq UNIQUE (session_id, input_operation_id)",
		"agent_turns_request_uq UNIQUE (scope, request_operation_id)",
		"PRIMARY KEY (run_id, seq)",
	} {
		if !strings.Contains(joinedV5, want) {
			t.Fatalf("v5 migration missing %q:\n%s", want, joinedV5)
		}
	}
	// v5 is append-only: it creates new tables and touches nothing that existed
	// before it.
	for _, forbidden := range []string{"DELETE ", "DROP ", "ALTER TABLE AGENT.SESSIONS", "ALTER TABLE AGENT.INPUTS", "TRUNCATE"} {
		if strings.Contains(strings.ToUpper(joinedV5), forbidden) {
			t.Fatalf("v5 migration contains %q:\n%s", forbidden, joinedV5)
		}
	}

	if v6 == nil {
		t.Fatal("v6 migration not found")
	}
	joinedV6 := strings.Join(v6.statements, "\n")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS agent.review_decisions",
		"candidate_manifest text NOT NULL",
		"evidence jsonb NOT NULL",
		"agent_review_decisions_operation_uq UNIQUE (scope, operation_id)",
		"agent_review_decisions_decision_chk CHECK (decision IN ('accept','reject'))",
		"agent_review_decisions_task_idx",
		"agent_review_decisions_candidate_idx",
	} {
		if !strings.Contains(joinedV6, want) {
			t.Fatalf("v6 migration missing %q:\n%s", want, joinedV6)
		}
	}
	// v6 is append-only: it creates one new table and touches nothing that
	// existed before it.
	for _, forbidden := range []string{"DELETE ", "DROP ", "ALTER TABLE AGENT.SESSIONS", "ALTER TABLE AGENT.INPUTS", "ALTER TABLE AGENT.TURNS", "TRUNCATE"} {
		if strings.Contains(strings.ToUpper(joinedV6), forbidden) {
			t.Fatalf("v6 migration contains %q:\n%s", forbidden, joinedV6)
		}
	}

	if v7 == nil {
		t.Fatal("v7 migration not found")
	}
	joinedV7 := strings.Join(v7.statements, "\n")
	for _, want := range []string{
		"CREATE SCHEMA IF NOT EXISTS signal",
		"CREATE TABLE IF NOT EXISTS signal.signal_log",
		"PARTITION BY RANGE (timestamp)",
		"PRIMARY KEY (signal_id, timestamp)",
		"prev_hash bytea",
		"curr_hash bytea",
		"idx_signal_log_trace",
	} {
		if !strings.Contains(joinedV7, want) {
			t.Fatalf("v7 migration missing %q:\n%s", want, joinedV7)
		}
	}
	// v7 is append-only: it creates a new schema and a new table (plus their
	// indexes/comments). It must not touch any pre-existing table.
	for _, forbidden := range []string{"DELETE ", "DROP ", "ALTER TABLE AGENT.", "ALTER TABLE SIGNAL.", "TRUNCATE"} {
		if strings.Contains(strings.ToUpper(joinedV7), forbidden) {
			t.Fatalf("v7 migration contains %q:\n%s", forbidden, joinedV7)
		}
	}

	if v9 == nil {
		t.Fatal("v9 migration not found")
	}
	joinedV9 := strings.Join(v9.statements, "\n")
	for _, want := range []string{
		"ADD COLUMN title_source text NOT NULL DEFAULT 'server'",
		"ADD COLUMN title_version integer NOT NULL DEFAULT 0",
		"ADD COLUMN title_updated_at timestamptz NOT NULL DEFAULT now()",
		"UPDATE agent.sessions SET title_updated_at = created_at",
		"agent_sessions_title_source_chk",
		"CHECK (title_source IN ('server','auto','llm','user'))",
		"agent_sessions_title_version_chk",
		"CHECK (title_version >= 0)",
		"CHECK (title <> '' AND char_length(title) <= 80)",
		"COMMENT ON COLUMN agent.sessions.title_source",
	} {
		if !strings.Contains(joinedV9, want) {
			t.Fatalf("v9 migration missing %q:\n%s", want, joinedV9)
		}
	}
	// v9 backfills in place but never deletes or drops data.
	for _, forbidden := range []string{"DELETE ", "DROP TABLE", "DROP COLUMN", "TRUNCATE"} {
		if strings.Contains(strings.ToUpper(joinedV9), forbidden) {
			t.Fatalf("v9 migration contains %q:\n%s", forbidden, joinedV9)
		}
	}

	if v10 == nil {
		t.Fatal("v10 migration not found")
	}
	joinedV10 := strings.Join(v10.statements, "\n")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS agent.journal_owners",
		"CREATE TABLE IF NOT EXISTS agent.journal_traces",
		"CREATE TABLE IF NOT EXISTS agent.journal_streams",
		"CREATE TABLE IF NOT EXISTS agent.journal_facts",
		"CREATE TABLE IF NOT EXISTS agent.journal_ops",
		"CREATE TABLE IF NOT EXISTS agent.journal_outbox",
		"journal_one_terminal_fact_uq",
		"WHERE kind IN ('run.completed','run.stopped','run.failed','run.unknown')",
		"journal_stream_terminal_fk",
		"FOREIGN KEY (stream_id, terminal_seq) REFERENCES agent.journal_facts (stream_id, seq)",
		"journal_stream_terminal_chk",
		"CHECK ((state IN ('completed','stopped','failed','unknown')) = (terminal_seq IS NOT NULL))",
		"journal_run_input_uq",
		"journal_run_request_uq",
		"journal_case_external_uq",
		"WHERE kind = 'run'",
		"WHERE kind = 'case'",
		"journal_outbox_pending_idx",
	} {
		if !strings.Contains(joinedV10, want) {
			t.Fatalf("v10 migration missing %q:\n%s", want, joinedV10)
		}
	}
	// v10 is pure addition: it creates new journal tables/constraints and
	// must not touch any pre-existing table.
	for _, forbidden := range []string{"DELETE FROM", "DROP TABLE", "DROP COLUMN", "TRUNCATE", "ALTER TABLE AGENT.TURNS", "ALTER TABLE AGENT.SESSIONS", "ALTER TABLE SIGNAL."} {
		if strings.Contains(strings.ToUpper(joinedV10), forbidden) {
			t.Fatalf("v10 migration contains %q:\n%s", forbidden, joinedV10)
		}
	}

	if v11 == nil {
		t.Fatal("v11 migration not found")
	}
	joinedV11 := strings.Join(v11.statements, "\n")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS agent.cc_tasks",
		"CREATE TABLE IF NOT EXISTS agent.cc_evidence",
		"CREATE TABLE IF NOT EXISTS agent.cc_review_bindings",
		"cc_tasks_open_uq",
		// v11 is the original unscoped DDL: old v11 databases must stay
		// upgradable by v12, so v11 itself must never be rewritten in place.
		"PRIMARY KEY (task_id, generation)",
		"ON agent.cc_tasks (task_id) WHERE state = 'open'",
		"PRIMARY KEY (task_id, generation, sequence)",
		"UNIQUE (task_id, generation, record_sha256)",
		"UNIQUE (task_id, generation, operation_id)",
	} {
		if !strings.Contains(joinedV11, want) {
			t.Fatalf("v11 migration missing %q:\n%s", want, joinedV11)
		}
	}
	for _, forbidden := range []string{"DELETE FROM", "DROP TABLE", "DROP COLUMN", "TRUNCATE", "ALTER TABLE AGENT.TURNS", "ALTER TABLE AGENT.REVIEW_DECISIONS", "ALTER TABLE AGENT.JOURNAL", "ALTER TABLE SIGNAL."} {
		if strings.Contains(strings.ToUpper(joinedV11), forbidden) {
			t.Fatalf("v11 migration contains %q:\n%s", forbidden, joinedV11)
		}
	}
	for _, forbidden := range []string{"PRIMARY KEY (scope", "UNIQUE (scope", "cc_evidence_scope_chk", "cc_review_bindings_scope_chk", "DROP CONSTRAINT", "ADD COLUMN"} {
		if strings.Contains(joinedV11, forbidden) {
			t.Fatalf("v11 migration was rewritten with scope DDL %q (old v11 databases would become unupgradable):\n%s", forbidden, joinedV11)
		}
	}

	if v12 == nil {
		t.Fatal("v12 migration not found")
	}
	joinedV12 := strings.Join(v12.statements, "\n")
	for _, want := range []string{
		"ALTER TABLE agent.cc_tasks DROP CONSTRAINT IF EXISTS cc_tasks_pkey",
		"ADD CONSTRAINT cc_tasks_pkey PRIMARY KEY (scope, task_id, generation)",
		"CREATE UNIQUE INDEX cc_tasks_open_uq ON agent.cc_tasks (scope, task_id) WHERE state = 'open'",
		"ALTER TABLE agent.cc_evidence ADD COLUMN IF NOT EXISTS scope text",
		"UPDATE agent.cc_evidence e SET scope = t.scope FROM agent.cc_tasks t",
		"f.kind = 'evidence.recorded'",
		"JOIN agent.journal_streams s ON s.stream_id = f.stream_id",
		"UPDATE agent.cc_evidence SET scope = 'legacy-orphan:' || task_id WHERE scope IS NULL",
		"ALTER TABLE agent.cc_evidence ALTER COLUMN scope SET NOT NULL",
		"ADD CONSTRAINT cc_evidence_scope_chk CHECK (scope <> '')",
		"ADD CONSTRAINT cc_evidence_pkey PRIMARY KEY (scope, task_id, generation, sequence)",
		"ADD CONSTRAINT cc_evidence_record_uq UNIQUE (scope, task_id, generation, record_sha256)",
		"ALTER TABLE agent.cc_review_bindings ADD COLUMN IF NOT EXISTS scope text",
		"UPDATE agent.cc_review_bindings b SET scope = t.scope FROM agent.cc_tasks t",
		"f.kind = 'review.decided'",
		"f.payload->>'decision_id' = b.decision_id::text",
		"UPDATE agent.cc_review_bindings SET scope = 'legacy-orphan:' || task_id WHERE scope IS NULL",
		"ALTER TABLE agent.cc_review_bindings ALTER COLUMN scope SET NOT NULL",
		"ADD CONSTRAINT cc_review_bindings_scope_chk CHECK (scope <> '')",
		"ADD CONSTRAINT cc_review_bindings_op_uq UNIQUE (scope, task_id, generation, operation_id)",
		"CREATE INDEX cc_review_bindings_task_idx ON agent.cc_review_bindings (scope, task_id, generation)",
	} {
		if !strings.Contains(joinedV12, want) {
			t.Fatalf("v12 migration missing %q:\n%s", want, joinedV12)
		}
	}
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "TRUNCATE", "DELETE FROM"} {
		if strings.Contains(strings.ToUpper(joinedV12), forbidden) {
			t.Fatalf("v12 migration destructively contains %q (old v11 data must be preserved):\n%s", forbidden, joinedV12)
		}
	}
	if v13 == nil {
		t.Fatal("v13 migration not found")
	}
	joinedV13 := strings.Join(v13.statements, "\n")
	for _, want := range []string{
		"ALTER TABLE agent.journal_traces ADD COLUMN IF NOT EXISTS parent_signal_id uuid",
	} {
		if !strings.Contains(joinedV13, want) {
			t.Fatalf("v13 migration missing %q:\n%s", want, joinedV13)
		}
	}
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "TRUNCATE", "DELETE FROM", "NOT NULL", "UPDATE "} {
		if strings.Contains(strings.ToUpper(joinedV13), forbidden) {
			t.Fatalf("v13 migration must be a pure nullable addition; contains %q:\n%s", forbidden, joinedV13)
		}
	}
}

// TestExecLayerMigrationShape pins the v8 bootstrap exec schema: the doc19 §七
// tables with the §六 bootstrap deltas (no cross-schema foreign key, no
// duplicate (plan_id, seq) index) and no destructive statement.
func TestExecLayerMigrationShape(t *testing.T) {
	var v8 *migration
	for i := range migrations {
		if migrations[i].version == 8 {
			v8 = &migrations[i]
		}
	}
	if v8 == nil {
		t.Fatal("v8 migration not found")
	}
	joinedV8 := strings.Join(v8.statements, "\n")
	for _, want := range []string{
		"CREATE SCHEMA IF NOT EXISTS exec",
		"CREATE TABLE IF NOT EXISTS exec.task_plans",
		"CREATE TABLE IF NOT EXISTS exec.task_steps",
		"project_id uuid NOT NULL",
		"project_task_id uuid",
		"owner_subject_id text NOT NULL",
		"assignee_id uuid",
		"goal text NOT NULL",
		"status text NOT NULL DEFAULT 'draft'",
		"created_at timestamptz NOT NULL DEFAULT now()",
		"updated_at timestamptz NOT NULL DEFAULT now()",
		"REFERENCES exec.task_plans(plan_id)",
		"seq integer NOT NULL",
		"description text NOT NULL",
		"status text NOT NULL DEFAULT 'pending'",
		"result jsonb",
		"UNIQUE (plan_id, seq)",
		"exec_task_steps_plan_seq_uq",
	} {
		if !strings.Contains(joinedV8, want) {
			t.Fatalf("v8 migration missing %q:\n%s", want, joinedV8)
		}
	}
	// The UNIQUE (plan_id, seq) constraint already builds the (plan_id, seq)
	// index, so v8 must not declare a second explicit one.
	if strings.Contains(joinedV8, "exec_task_steps_plan_idx") {
		t.Fatalf("v8 migration declares a redundant (plan_id, seq) index:\n%s", joinedV8)
	}
	// Bootstrap boundary (doc19 §六): the agent library has no
	// projects/project_tasks/subjects tables, so v8 must not declare a
	// cross-schema foreign key. Only the intra-schema step -> plan reference is
	// enforced. Comments are excluded because they quote the §七 references.
	var v8DDL, v8Exec strings.Builder
	for _, stmt := range v8.statements {
		upper := strings.ToUpper(strings.TrimSpace(stmt))
		if strings.HasPrefix(upper, "COMMENT") {
			continue
		}
		v8Exec.WriteString(stmt)
		v8Exec.WriteString("\n")
		if strings.HasPrefix(upper, "CREATE TABLE") {
			v8DDL.WriteString(stmt)
			v8DDL.WriteString("\n")
		}
	}
	for _, forbidden := range []string{"REFERENCES PROJECTS", "REFERENCES PROJECT_TASKS", "REFERENCES SUBJECTS", "REFERENCES PUBLIC."} {
		if strings.Contains(strings.ToUpper(v8DDL.String()), forbidden) {
			t.Fatalf("v8 migration declares an unenforceable cross-schema reference %q:\n%s", forbidden, v8DDL.String())
		}
	}
	if !strings.Contains(v8DDL.String(), "REFERENCES exec.task_plans(plan_id)") {
		t.Fatalf("v8 migration is missing the enforced intra-schema step -> plan reference:\n%s", v8DDL.String())
	}
	// v8 is append-only: it must not delete, drop, truncate or alter anything.
	for _, forbidden := range []string{"DELETE ", "DROP ", "TRUNCATE", "ALTER TABLE AGENT.", "ALTER TABLE SIGNAL.", "ALTER TABLE EXEC.", "ALTER COLUMN"} {
		if strings.Contains(strings.ToUpper(v8Exec.String()), forbidden) {
			t.Fatalf("v8 migration contains %q:\n%s", forbidden, v8Exec.String())
		}
	}
}

// Expire must be a single UPDATE that marks expired_at; it must never delete an
// admission fact (the P7 anti-replay semantics depend on the row surviving).
// The scoped form must keep its scope predicate, otherwise a caller that asks
// for one scope would silently sweep the whole table.
func TestExpireStatementNeverDeletes(t *testing.T) {
	for name, stmt := range map[string]string{
		"expireInputsSQL":        expireInputsSQL,
		"expireInputsInScopeSQL": expireInputsInScopeSQL,
	} {
		upper := strings.ToUpper(stmt)
		if !strings.Contains(upper, "UPDATE AGENT.INPUTS") {
			t.Fatalf("%s is not an UPDATE on agent.inputs: %s", name, stmt)
		}
		if !strings.Contains(upper, "EXPIRED_AT") {
			t.Fatalf("%s does not set expired_at: %s", name, stmt)
		}
		for _, forbidden := range []string{"DELETE", "DROP", "TRUNCATE"} {
			if strings.Contains(upper, forbidden) {
				t.Fatalf("%s contains %s: %s", name, forbidden, stmt)
			}
		}
	}
	if upper := strings.ToUpper(expireInputsInScopeSQL); !strings.Contains(upper, "S.SCOPE = $2") {
		t.Fatalf("scoped expire statement has no scope predicate: %s", expireInputsInScopeSQL)
	}
	for name, stmt := range map[string]string{
		"findInputSQL":       findInputSQL,
		"insertInputSQL":     insertInputSQL,
		"insertSessionSQL":   insertSessionSQL,
		"sessionExistsSQL":   sessionExistsSQL,
		"getSessionSQL":      getSessionSQL,
		"listFirstSQL":       listSessionsFirstSQL,
		"listAfterSQL":       listSessionsAfterSQL,
		"sessionFactsSQL":    sessionFactsSQL,
		"emptySessionSQL":    insertEmptySessionSQL,
		"findByOperationSQL": findSessionByOperationSQL,
	} {
		if strings.Contains(strings.ToUpper(stmt), "DELETE") {
			t.Fatalf("%s contains DELETE: %s", name, stmt)
		}
	}
}

// Check must stay read-only: startup never creates or mutates schema. This is
// asserted structurally against the only SQL string Check issues.
func TestCheckQueryHasNoDDL(t *testing.T) {
	upper := strings.ToUpper(checkVersionSQL)
	for _, kw := range []string{"CREATE", "ALTER", "DROP", "INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
		if strings.Contains(upper, kw) {
			t.Fatalf("Check query contains %s; startup must have zero DDL: %s", kw, checkVersionSQL)
		}
	}
	if !strings.Contains(upper, "SELECT") {
		t.Fatalf("Check query is not a SELECT: %s", checkVersionSQL)
	}
}
