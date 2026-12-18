// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// TestPGModelRepliedDiagnosticsRoundTrip drives the real managed-call adapter
// over the deterministic fake Router into the real PostgreSQL ExecutionJournal:
// an unsupported_response_field failure persists only the bounded diagnostics
// metadata on the non-wire model.replied fact-plane, the pure-read history
// returns it from a fresh service, and the audit projection, signal_log,
// run_events and raw provider detail never receive it.
func TestPGModelRepliedDiagnosticsRoundTrip(t *testing.T) {
	testDSN(t)
	p, js, _, fence, scope := ej2Setup(t)
	session := ej2SeedSession(t, p, scope)
	path := "$.choices[0].message.server_tool_calls"
	sha := strings.Repeat("a", 64)
	router := managedtest.New()
	t.Cleanup(router.Close)
	router.Configure(managedtest.Scenario{
		ProjectionVersion: 2, Terminal: "failed", FailureCode: "unsupported_response_field",
		Diagnostics: []managedtest.ScenarioDiagnostic{{Path: path, Length: 12, SHA256: sha}},
	})
	adapter, err := managedcall.NewAdapter(managedcall.Config{
		BaseURL: router.URL, Credential: "test-credential", Model: "deepseek-flash",
	})
	if err != nil {
		t.Fatalf("managedcall.NewAdapter: %v", err)
	}
	cfg := runflow.Config{
		Journal: js, Fence: fence, Reader: p.NewStore(), Model: adapter, Now: time.Now,
	}
	svc, err := runflow.NewService(cfg)
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	input := ej2AdmittedInput(t, sessioninput.Scope(scope), session, "pg-diag-input-1")
	result, err := svc.StartTurn(context.Background(), sessioninput.Scope(scope), session, "pg-diag-request-1", input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	view := ej2WaitTerminal(t, svc, sessioninput.Scope(scope), result.Turn.RunID)
	if view.Turn.State != runflow.StateFailed {
		t.Fatalf("turn state = %s; want failed", view.Turn.State)
	}
	want := []runflow.ModelDiagnostic{{Path: path, Length: 12, SHA256: sha}}
	assertPGDiagnosticsHistory(t, svc, scope, result.Turn.RunID, want)

	// A fresh service over the same PostgreSQL authority (no live state) reads
	// the same diagnostics back from the durable fact plane.
	readerSvc, err := runflow.NewService(cfg)
	if err != nil {
		t.Fatalf("second runflow.NewService: %v", err)
	}
	t.Cleanup(readerSvc.Close)
	assertPGDiagnosticsHistory(t, readerSvc, scope, result.Turn.RunID, want)

	runID := string(result.Turn.RunID)
	assertPGDiagnosticsFact(t, p, runID, path, sha)
	assertPGDiagnosticsNotAudited(t, p, js, runID, path, sha)
}

func assertPGDiagnosticsHistory(t *testing.T, svc *runflow.Service, scope string,
	runID runflow.RunID, want []runflow.ModelDiagnostic,
) {
	t.Helper()
	history, err := svc.ReadModelHistory(context.Background(), sessioninput.Scope(scope), runID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if history.Legacy || len(history.Rounds) != 1 {
		t.Fatalf("history = %+v; want one non-legacy controlled round", history)
	}
	round := history.Rounds[0]
	if round.Status != runflow.SignalStatusFailed || round.Reason != "unsupported_response_field" ||
		round.HistoryStatus != runflow.HistoryStatusIncomplete || !reflect.DeepEqual(round.Diagnostics, want) {
		t.Fatalf("round = %+v; want failed unsupported_response_field round with %+v", round, want)
	}
	if !history.BindingPresent || history.Binding.RequestedModel != "deepseek-flash" {
		t.Fatalf("history binding = %+v; want the routed deepseek-flash binding", history.Binding)
	}
}

func assertPGDiagnosticsFact(t *testing.T, p *Pool, runID, path, sha string) {
	t.Helper()
	ctx := context.Background()
	var raw string
	if err := p.pool.QueryRow(ctx, `SELECT payload::text FROM agent.journal_facts f
		JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.run_id = $1::uuid AND s.kind = 'run' AND f.kind = 'model.replied'`,
		runID).Scan(&raw); err != nil {
		t.Fatalf("query model.replied fact: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("decode model.replied payload: %v", err)
	}
	if payload["status"] != "failed" || payload["reason"] != "unsupported_response_field" {
		t.Fatalf("model.replied = %v; want failed/unsupported_response_field", payload)
	}
	entries, ok := payload["diagnostics"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("model.replied diagnostics = %v; want one entry", payload["diagnostics"])
	}
	entry, ok := entries[0].(map[string]any)
	if !ok || len(entry) != 3 || entry["path"] != path || entry["length"] != float64(12) || entry["sha256"] != sha {
		t.Fatalf("diagnostic entry = %v; want exact path/length/sha256 metadata", entries[0])
	}
	var allFacts string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(f.payload::text, ''), '')
		FROM agent.journal_facts f JOIN agent.journal_streams s ON s.stream_id = f.stream_id
		WHERE s.run_id = $1::uuid`, runID).Scan(&allFacts); err != nil {
		t.Fatalf("query all journal facts: %v", err)
	}
	if strings.Contains(allFacts, "fake provider failure detail") {
		t.Fatalf("journal fact-plane leaked the raw provider detail: %s", allFacts)
	}
}

func assertPGDiagnosticsNotAudited(t *testing.T, p *Pool, js *JournalStore, runID, path, sha string) {
	t.Helper()
	ctx := context.Background()
	drained := false
	for i := 0; i < 100; i++ {
		report, err := js.Drain(ctx, 50)
		if err != nil {
			t.Fatalf("Drain outbox: %v", err)
		}
		if report.Attempted == 0 {
			drained = true
			break
		}
	}
	if !drained {
		t.Fatal("outbox drain did not settle")
	}
	var traceID string
	if err := p.pool.QueryRow(ctx, `SELECT trace_id::text FROM agent.journal_streams
		WHERE run_id = $1::uuid AND kind = 'run'`, runID).Scan(&traceID); err != nil {
		t.Fatalf("query run trace id: %v", err)
	}
	var outboxText, signalText, runEventsText string
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(signal_payload::text, ''), '')
		FROM agent.journal_outbox WHERE trace_id = $1::uuid`, traceID).Scan(&outboxText); err != nil {
		t.Fatalf("query outbox payloads: %v", err)
	}
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(convert_from(payload, 'UTF8'), ''), '')
		FROM signal.signal_log WHERE trace_id = $1::uuid`, traceID).Scan(&signalText); err != nil {
		t.Fatalf("query signal_log payloads: %v", err)
	}
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(string_agg(payload::text, ''), '')
		FROM agent.run_events WHERE run_id = $1::uuid`, runID).Scan(&runEventsText); err != nil {
		t.Fatalf("query run_events payloads: %v", err)
	}
	if !strings.Contains(signalText, "provider_reply") || !strings.Contains(signalText, "turn_failed") {
		t.Fatalf("signal_log lacks the failed provider_reply/turn_failed audit rows: %s", signalText)
	}
	if !strings.Contains(runEventsText, `"outcome": "failed"`) ||
		!strings.Contains(runEventsText, `"reason": "unsupported_response_field"`) {
		t.Fatalf("run_events lacks the failed turn facts: %s", runEventsText)
	}
	for name, text := range map[string]string{
		"outbox": outboxText, "signal_log": signalText, "run_events": runEventsText,
	} {
		for _, forbidden := range []string{
			"diagnostics", path, sha, "fake provider failure detail", "server_tool_calls",
		} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("%s leaked %q: %s", name, forbidden, text)
			}
		}
	}
}
