// SPDX-License-Identifier: Apache-2.0

package devhttp

// The PostgreSQL-gated end-to-end proof of the execution-policy audit sink
// (#468): one real append through NewSignalPolicyAudit and a direct read-back of
// signal.signal_log. It is gated on VERA_TEST_PG_DSN like the other PG legs
// (newSignalChainDatabase migrates/ensures partitions and SKIPs explicitly
// without the DSN). The CI "PostgreSQL-gated tests" job runs this test and fails
// the job on a SKIP or a missing PASS, so the durable path is real evidence, not
// a payload-unit-test claim.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
)

// storedDecision is one decoded execution-policy audit row.
type storedDecision struct {
	signalID string
	traceID  string
	traceSeq int32
	channel  string
	source   string
	topic    string
	priority string
	payload  map[string]any
}

func signalPolicyAuditEvents(tiers execpolicy.Tiers, statement, scope string) []execpolicy.AuditEvent {
	return []execpolicy.AuditEvent{
		{
			Code: execpolicy.CodeApprovalRequired, Axis: execpolicy.AxisPolicy,
			Action: "create_file", Target: "src/a.go", Scope: scope,
			Decision: execpolicy.DecisionSuspend, Escalation: true,
			Tiers: tiers, Enforcement: statement,
		},
		{
			Code: execpolicy.CodeForbiddenWriteDomain, Axis: execpolicy.AxisFile,
			Action: "patch_file", Target: "docs/plan.md", Scope: scope,
			Decision: execpolicy.DecisionDeny, Tiers: tiers, Enforcement: statement,
		},
		{
			Action: "read_file", Target: "readme.txt", Scope: scope,
			Decision: execpolicy.DecisionAllow, Tiers: tiers, Enforcement: statement,
		},
	}
}

func queryAuditDecisionRows(t *testing.T, reader *pgxpool.Pool, scope string) []storedDecision {
	t.Helper()
	ctx := context.Background()
	rows, err := reader.Query(ctx, `SELECT signal_id::text, trace_id::text, trace_seq,
			channel_type, source, COALESCE(topic,''), priority, convert_from(payload, 'UTF8')
		FROM signal.signal_log
		WHERE convert_from(payload, 'UTF8')::jsonb->>'scope' = $1
		ORDER BY trace_seq ASC`, scope)
	if err != nil {
		t.Fatalf("query policy audit rows: %v", err)
	}
	defer rows.Close()
	stored := make([]storedDecision, 0, 3)
	for rows.Next() {
		var row storedDecision
		var raw string
		if err := rows.Scan(&row.signalID, &row.traceID, &row.traceSeq, &row.channel, &row.source,
			&row.topic, &row.priority, &raw); err != nil {
			t.Fatalf("scan policy audit row: %v", err)
		}
		if err := json.Unmarshal([]byte(raw), &row.payload); err != nil {
			t.Fatalf("decode policy audit payload: %v", err)
		}
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate policy audit rows: %v", err)
	}
	return stored
}

func assertSignalPolicyAuditRows(t *testing.T, stored []storedDecision, eventIDs []string, statement string, tiers execpolicy.Tiers, scope string) {
	t.Helper()
	wantDecisions := []string{"suspend", "deny", "allow"}
	wantCodes := []string{"APPROVAL_REQUIRED", "FORBIDDEN_WRITE_DOMAIN", ""}
	for index, row := range stored {
		if row.signalID != eventIDs[index] {
			t.Fatalf("row %d signal_id = %s; want the audit event id %s", index, row.signalID, eventIDs[index])
		}
		if row.payload["audit_event_id"] != eventIDs[index] {
			t.Fatalf("row %d audit_event_id field does not match the recorded event", index)
		}
		if row.traceSeq != int32(index+1) {
			t.Fatalf("row %d trace_seq = %d; want %d", index, row.traceSeq, index+1)
		}
		if row.traceID != stored[0].traceID {
			t.Fatalf("row %d trace_id = %s; want the single policy trace %s", index, row.traceID, stored[0].traceID)
		}
		if row.channel != "agent" || row.source != "vera-agent" || row.topic != policyAuditTopic || row.priority != "P1" {
			t.Fatalf("row %d envelope mismatch: channel=%q source=%q topic=%q priority=%q",
				index, row.channel, row.source, row.topic, row.priority)
		}
		if decision, _ := row.payload["decision"].(string); decision != wantDecisions[index] {
			t.Fatalf("row %d decision = %q; want %q", index, decision, wantDecisions[index])
		}
		if code, _ := row.payload["code"].(string); code != wantCodes[index] {
			t.Fatalf("row %d code = %q; want %q", index, code, wantCodes[index])
		}
		enforcement, _ := row.payload["enforcement"].(string)
		if enforcement != statement || !strings.Contains(enforcement, "file=partial") || !strings.Contains(enforcement, "process=partial") {
			t.Fatalf("row %d enforcement = %q; want %q", index, enforcement, statement)
		}
		if row.payload["scope"] != scope {
			t.Fatalf("row %d scope = %v; want %s", index, row.payload["scope"], scope)
		}
		if got := row.payload["tiers"]; got != tiers.String() {
			t.Fatalf("row %d tiers = %v; want the canonical token %q", index, got, tiers.String())
		}
	}
}

// TestSignalPolicyAuditPostgres writes one suspend, one deny and one allow
// decision through the durable sink and reads the rows back.
func TestSignalPolicyAuditPostgres(t *testing.T) {
	pool, reader := newSignalChainDatabase(t)
	ctx := context.Background()
	sink := NewSignalPolicyAudit(pool)
	if sink == nil {
		t.Fatal("NewSignalPolicyAudit returned nil for a live pool")
	}
	tiers := execpolicy.TaskContractTiers()
	statement := execpolicy.EnforcementStatement(tiers, true)
	// A unique scope per run keeps the read-back independent of earlier runs on
	// the same one-off database: the query filters by scope, the policy sink
	// assigns one trace per scope, and no row from another run can match.
	scope := fmt.Sprintf("m3-task/pg-audit-%d", time.Now().UnixNano())
	events := signalPolicyAuditEvents(tiers, statement, scope)
	eventIDs := make([]string, 0, len(events))
	for index := range events {
		eventID, err := execpolicy.NewEventID()
		if err != nil {
			t.Fatalf("NewEventID: %v", err)
		}
		events[index].EventID = eventID
		events[index].At = time.Now().UTC()
		eventIDs = append(eventIDs, eventID)
		if err := sink.Record(ctx, events[index]); err != nil {
			t.Fatalf("Record(%s): %v", events[index].Code, err)
		}
	}
	stored := queryAuditDecisionRows(t, reader, scope)
	if len(stored) != len(events) {
		t.Fatalf("stored policy audit rows = %d; want %d", len(stored), len(events))
	}
	assertSignalPolicyAuditRows(t, stored, eventIDs, statement, tiers, scope)
}
