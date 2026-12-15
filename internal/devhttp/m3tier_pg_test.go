// SPDX-License-Identifier: Apache-2.0

package devhttp

// The PostgreSQL-gated end-to-end proof of the execution-policy tier declarations: one
// real host startup, one real task open and one real policy decision, followed
// by a direct read-back of signal.signal_log. It is gated on VERA_TEST_PG_DSN
// like the other PG legs: without the DSN it SKIPs explicitly (never PASS), and
// a green in-memory run is not evidence for the durable path.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// observingPolicyAudit forwards every event to the real durable sink and keeps
// a copy of the events the sink accepted. The recorded event ids are then
// matched against the signal_log rows actually stored in PostgreSQL.
type observingPolicyAudit struct {
	inner execpolicy.AuditSink

	mu     sync.Mutex
	events []execpolicy.AuditEvent
}

func (o *observingPolicyAudit) Record(ctx context.Context, event execpolicy.AuditEvent) error {
	if err := o.inner.Record(ctx, event); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, event)
	return nil
}

func (o *observingPolicyAudit) snapshot() []execpolicy.AuditEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]execpolicy.AuditEvent(nil), o.events...)
}

// storedPolicyRow is one decoded signal.signal_log row.
type storedPolicyRow struct {
	signalID   string
	traceID    string
	traceSeq   int32
	channel    string
	source     string
	topic      string
	priority   string
	payload    map[string]any
	payloadRaw string
	createdAt  time.Time
}

// queryPolicyRows reads all rows matching a WHERE clause ordered by trace_seq.
func queryPolicyRows(t *testing.T, reader *pgxpool.Pool, where string, args ...any) []storedPolicyRow {
	t.Helper()
	rows, err := reader.Query(context.Background(), `SELECT signal_id::text, trace_id::text, trace_seq,
			channel_type, source, COALESCE(topic,''), priority, convert_from(payload, 'UTF8'), created_at
		FROM signal.signal_log
		WHERE `+where+`
		ORDER BY trace_seq ASC, created_at ASC`, args...)
	if err != nil {
		t.Fatalf("query policy audit rows: %v", err)
	}
	defer rows.Close()
	stored := make([]storedPolicyRow, 0)
	for rows.Next() {
		var row storedPolicyRow
		if err := rows.Scan(&row.signalID, &row.traceID, &row.traceSeq, &row.channel, &row.source,
			&row.topic, &row.priority, &row.payloadRaw, &row.createdAt); err != nil {
			t.Fatalf("scan policy audit row: %v", err)
		}
		if err := json.Unmarshal([]byte(row.payloadRaw), &row.payload); err != nil {
			t.Fatalf("decode policy audit payload: %v", err)
		}
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate policy audit rows: %v", err)
	}
	return stored
}

// tierAuditSnapshot is the recorded event set of one startup and one task open,
// split into the two declarations and the task decisions.
type tierAuditSnapshot struct {
	hostDeclaration *execpolicy.AuditEvent
	taskDeclaration *execpolicy.AuditEvent
	decisions       []execpolicy.AuditEvent
}

// collectTierAuditEvents splits the recorded events by role and refuses zero or
// duplicate declarations for the startup and for the task scope.
func collectTierAuditEvents(t *testing.T, events []execpolicy.AuditEvent, taskScope string) tierAuditSnapshot {
	t.Helper()
	snapshot := tierAuditSnapshot{decisions: make([]execpolicy.AuditEvent, 0)}
	hostCount, taskCount := 0, 0
	for index := range events {
		event := &events[index]
		if isPolicyTierDeclaration(*event) {
			switch event.Scope {
			case policyHostScope:
				hostCount++
				if snapshot.hostDeclaration == nil {
					snapshot.hostDeclaration = event
				}
			case taskScope:
				taskCount++
				if snapshot.taskDeclaration == nil {
					snapshot.taskDeclaration = event
				}
			}
			continue
		}
		if event.Scope == taskScope {
			snapshot.decisions = append(snapshot.decisions, *event)
		}
	}
	if hostCount != 1 {
		t.Fatalf("host-scope tier declarations recorded = %d; want 1", hostCount)
	}
	if taskCount != 1 {
		t.Fatalf("task-scope tier declarations recorded = %d; want 1", taskCount)
	}
	if len(snapshot.decisions) == 0 {
		t.Fatal("no policy decision was audited through the durable sink")
	}
	return snapshot
}

// assertHostTierDeclaration checks the startup declaration read back from
// signal.signal_log by its recorded signal id.
func assertHostTierDeclaration(t *testing.T, reader *pgxpool.Pool, decl *execpolicy.AuditEvent, wantToken string) {
	t.Helper()
	if decl.Scope != policyHostScope || decl.Tiers.String() != wantToken {
		t.Fatalf("host declaration scope=%q tiers=%q; want scope %q and tiers %q",
			decl.Scope, decl.Tiers.String(), policyHostScope, wantToken)
	}
	hostRows := queryPolicyRows(t, reader, `signal_id = $1::uuid`, decl.EventID)
	if len(hostRows) != 1 {
		t.Fatalf("host declaration rows for recorded signal id = %d; want 1", len(hostRows))
	}
	hostRow := hostRows[0]
	if hostRow.signalID != decl.EventID || hostRow.channel != "agent" || hostRow.source != "vera-agent" ||
		hostRow.topic != policyAuditTopic || hostRow.priority != "P1" {
		t.Fatalf("host declaration envelope mismatch: channel=%q source=%q topic=%q priority=%q",
			hostRow.channel, hostRow.source, hostRow.topic, hostRow.priority)
	}
	if hostRow.traceSeq != 1 {
		t.Fatalf("host declaration trace_seq = %d; want 1 (first row of its host trace)", hostRow.traceSeq)
	}
	if hostRow.payload["event"] != policyTierDeclaredEvent || hostRow.payload["status"] != policyTierDeclaredStatus ||
		hostRow.payload["scope"] != policyHostScope || hostRow.payload["tiers"] != wantToken ||
		hostRow.payload["audit_event_id"] != decl.EventID {
		t.Fatalf("host declaration payload fields mismatch: keys=%d event=%v status=%v tiersMatch=%t idMatch=%t",
			len(hostRow.payload), hostRow.payload["event"], hostRow.payload["status"],
			hostRow.payload["tiers"] == wantToken, hostRow.payload["audit_event_id"] == decl.EventID)
	}
	for _, forbidden := range []string{"decision", "code", "axis", "tool", "enforcement"} {
		if _, present := hostRow.payload[forbidden]; present {
			t.Fatalf("host declaration carries forbidden decision field %q", forbidden)
		}
	}
}

// assertTaskDeclarationRow checks the first task-scope row: the task-bound
// declaration on the same trace as every later decision.
func assertTaskDeclarationRow(t *testing.T, first storedPolicyRow, scope string, decl *execpolicy.AuditEvent, viewTiers, wantToken string) {
	t.Helper()
	if first.traceSeq != 1 {
		t.Fatalf("task declaration trace_seq = %d; want 1 (before the first decision)", first.traceSeq)
	}
	if first.payload["event"] != policyTierDeclaredEvent || first.payload["status"] != policyTierDeclaredStatus ||
		first.payload["scope"] != scope || first.payload["tiers"] != wantToken ||
		first.payload["audit_event_id"] != decl.EventID || first.signalID != decl.EventID {
		t.Fatalf("task declaration fields mismatch: keys=%d trace_seq=%d event=%v status=%v tiersMatch=%t idMatch=%t",
			len(first.payload), first.traceSeq, first.payload["event"], first.payload["status"],
			first.payload["tiers"] == wantToken, first.payload["audit_event_id"] == decl.EventID && first.signalID == decl.EventID)
	}
	if first.channel != "agent" || first.source != "vera-agent" || first.topic != policyAuditTopic || first.priority != "P1" {
		t.Fatalf("task declaration envelope mismatch: channel=%q source=%q topic=%q priority=%q",
			first.channel, first.source, first.topic, first.priority)
	}
	for _, forbidden := range []string{"decision", "code", "axis", "tool", "enforcement"} {
		if _, present := first.payload[forbidden]; present {
			t.Fatalf("task declaration carries forbidden decision field %q", forbidden)
		}
	}
	if first.payload["tiers"] != viewTiers {
		t.Fatalf("task view tiers = %q; stored binding tiers = %v; want identical", viewTiers, first.payload["tiers"])
	}
}

// assertDecisionRows checks every task decision row against its recorded event.
func assertDecisionRows(t *testing.T, taskRows []storedPolicyRow, first storedPolicyRow, decisions []execpolicy.AuditEvent, scope, wantToken string, tiers execpolicy.Tiers, wantEnforcement string) {
	t.Helper()
	for index, decision := range decisions {
		row := taskRows[index+1]
		if row.signalID != decision.EventID || row.payload["audit_event_id"] != decision.EventID {
			t.Fatalf("decision row %d signal/audit id mismatch", index)
		}
		if row.traceID != first.traceID {
			t.Fatalf("decision row %d trace differs from the task declaration trace", index)
		}
		if row.traceSeq != int32(index+2) {
			t.Fatalf("decision row %d trace_seq = %d; want %d (after the declaration at 1)", index, row.traceSeq, index+2)
		}
		if row.payload["event"] != policyAuditEvent || row.payload["decision"] != string(execpolicy.DecisionAllow) {
			t.Fatalf("decision row %d payload event/decision = %v/%v; want %s/%s", index,
				row.payload["event"], row.payload["decision"], policyAuditEvent, execpolicy.DecisionAllow)
		}
		if row.payload["tool"] != "read_file" || row.payload["target"] != "" || row.payload["scope"] != scope {
			t.Fatalf("decision row %d payload tool/target/scope differ from the bounded expected values", index)
		}
		if row.payload["tiers"] != wantToken || decision.Tiers != tiers {
			t.Fatalf("decision row %d tiers = %v; want the same token %q", index, row.payload["tiers"], wantToken)
		}
		if row.payload["enforcement"] != wantEnforcement || decision.Enforcement != wantEnforcement {
			t.Fatalf("decision row %d enforcement = %v; want the unchanged enforcement statement %q", index, row.payload["enforcement"], wantEnforcement)
		}
		for _, key := range []string{"status", "code", "axis", "escalation", "audit_event_id"} {
			if _, present := row.payload[key]; !present {
				t.Fatalf("decision row %d is missing existing key %q", index, key)
			}
		}
		if len(row.payload) != 12 {
			t.Fatalf("decision row %d payload keys = %d; want the existing 11 keys plus tiers", index, len(row.payload))
		}
		if !row.createdAt.After(first.createdAt) && !row.createdAt.Equal(first.createdAt) {
			t.Fatalf("decision row %d created_at %s precedes the declaration %s", index, row.createdAt, first.createdAt)
		}
	}
}

// TestM3TierDeclarationsPostgres proves the durable read-back: the host startup
// declaration row, the task-bound declaration row (same task trace, trace_seq 1
// before the first decision) and every decision row of the task carry the same
// canonical tiers token, and the task view tiers matches the stored binding.
func TestM3TierDeclarationsPostgres(t *testing.T) {
	pool, reader := newSignalChainDatabase(t)
	tiers := execpolicy.Tiers{
		File:    execpolicy.FileWorkspaceWrite,
		Network: execpolicy.NetworkNone,
		Process: execpolicy.ProcessSharedHost,
	}
	wantToken := tiers.String()
	if wantToken != "file=workspace-write network=none process=shared-host" {
		t.Fatalf("tiers token = %q; want the canonical literal", wantToken)
	}
	durable := NewSignalPolicyAudit(pool)
	if durable == nil {
		t.Fatal("NewSignalPolicyAudit returned nil for a live pool")
	}
	audit := &observingPolicyAudit{inner: durable}
	call := m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"})
	model := m3RunToolModel(t, []runflow.ToolCall{call}, "done")
	env := newM3PolicyRunTestEnv(t, model, nil, &tiers, audit)
	taskID := fmt.Sprintf("task-tier-pg-%d", time.Now().UnixNano())
	scope := "m3-task/" + taskID
	opened := m3HostOpen(t, env.handler, "", taskID, env.baseline, []string{"readme.txt"})
	if got := m3StringField(t, opened["task"].(map[string]any), "tiers"); got != wantToken {
		t.Fatalf("open response task tiers = %q; want %q", got, wantToken)
	}
	found := decodeBody(t, do(t, env.handler, http.MethodGet, "/m3/tasks/"+taskID, ""))
	viewTiers := m3StringField(t, found["task"].(map[string]any), "tiers")
	if viewTiers != wantToken {
		t.Fatalf("GET task view tiers = %q; want %q", viewTiers, wantToken)
	}
	started := m3RunStart(t, env.handler, taskID, "turn-1", "read the file")
	waitM3RunGate(t, env.handler, taskID, runIDOf(t, started))
	snapshot := collectTierAuditEvents(t, audit.snapshot(), scope)
	assertHostTierDeclaration(t, reader, snapshot.hostDeclaration, wantToken)
	if !snapshot.decisions[0].At.After(snapshot.taskDeclaration.At) && !snapshot.decisions[0].At.Equal(snapshot.taskDeclaration.At) {
		t.Fatalf("decision time %s precedes task declaration time %s", snapshot.decisions[0].At, snapshot.taskDeclaration.At)
	}
	// All rows of the task scope, ordered by trace_seq: the first is the task
	// declaration and every later row is a decision on the same trace.
	taskRows := queryPolicyRows(t, reader, `convert_from(payload, 'UTF8')::jsonb->>'scope' = $1`, scope)
	if len(taskRows) != 1+len(snapshot.decisions) {
		t.Fatalf("task-scope rows = %d; want 1 declaration + %d decisions", len(taskRows), len(snapshot.decisions))
	}
	first := taskRows[0]
	assertTaskDeclarationRow(t, first, scope, snapshot.taskDeclaration, viewTiers, wantToken)
	wantEnforcement := execpolicy.EnforcementStatement(tiers, false)
	assertDecisionRows(t, taskRows, first, snapshot.decisions, scope, wantToken, tiers, wantEnforcement)
}

// TestM3TierDeclarationFailClosedPostgres proves with a real PostgreSQL pool
// that a declaration write failure closes startup and task open: a closed pool
// makes every Append fail, so NewHandler is refused at startup and, when the
// pool is closed after startup, task open answers 503 with no task published and
// no declaration row stored. Process-local task state is unchanged: the task
// table is never persisted.
func TestM3TierDeclarationFailClosedPostgres(t *testing.T) {
	pool, reader := newSignalChainDatabase(t)
	dsn := signalChainDSN(t)
	ctx := context.Background()

	// Startup fail-closed with a real, closed PostgreSQL pool.
	closed, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	closed.Close()
	cfg := newM3TierTestConfig(t, nil, NewSignalPolicyAudit(closed))
	if _, err := NewHandler(cfg); err == nil {
		t.Fatal("NewHandler succeeded with a closed PostgreSQL pool; want startup fail-closed on the tier declaration")
	}

	// Task open fail-closed: startup declaration succeeds on a live pool, then
	// the pool becomes unusable before the task declaration.
	live, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New(live): %v", err)
	}
	negCfg, negBase := newM3TierTestConfigWithBase(t, nil, NewSignalPolicyAudit(live))
	handler, err := NewHandler(negCfg)
	if err != nil {
		live.Close()
		t.Fatalf("NewHandler(live pool): %v", err)
	}
	baseline := m3Git(t, negCfg.M3.TargetRepo, "rev-parse", "HEAD")
	live.Close()
	taskID := fmt.Sprintf("task-tier-pg-fail-%d", time.Now().UnixNano())
	rec := do(t, handler, http.MethodPost, "/m3/tasks", m3HostOpenBody(t, taskID, baseline, []string{"readme.txt"}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("open with closed PostgreSQL pool = %d; want 503 unknown/storage", rec.Code)
	}
	body := decodeBody(t, rec)
	if body["outcome"] != "unknown" || m3StringField(t, body, "kind") != "m3-task" || m3StringField(t, body, "stage") != "storage" {
		t.Fatal("open failure body does not match unknown/m3-task/storage")
	}
	rec = do(t, handler, http.MethodGet, "/m3/tasks/"+taskID, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET failed-open task = %d; want 404 unknown_task (no task published)", rec.Code)
	}
	if entries, err := os.ReadDir(negBase); err != nil {
		t.Fatalf("read worktree base: %v", err)
	} else if len(entries) != 0 {
		t.Fatalf("worktrees left after the failed open = %d; want 0 (cleaned up)", len(entries))
	}
	rows := queryPolicyRows(t, reader, `convert_from(payload, 'UTF8')::jsonb->>'scope' = $1`, "m3-task/"+taskID)
	if len(rows) != 0 {
		t.Fatalf("stored rows for failed-open task %s = %d; want 0", taskID, len(rows))
	}
	_ = pool
}
