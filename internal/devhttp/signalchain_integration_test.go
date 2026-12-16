// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runsignals"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// This file is the S3 acceptance proof (#377): one real M2 run over the real
// development HTTP turn route, the real runflow service, the real read-only tool
// seam and the real append-only signal_log writer, followed by a direct read-back
// of signal.signal_log. It is PostgreSQL-gated: without VERA_TEST_PG_DSN it
// skips explicitly, because a green in-memory run proves nothing about the real
// chain, partition or payload guard.

const signalChainDSNEnv = "VERA_TEST_PG_DSN"

// signalChainDSN skips with an explicit reason when the PostgreSQL test DSN is
// absent. A green run without it is reported as SKIP, never as acceptance.
func signalChainDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv(signalChainDSNEnv)
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL signal chain integration): %s is not set; the real signal.signal_log chain is NOT verified by this run", signalChainDSNEnv)
	}
	return dsn
}

// newSignalChainDatabase migrates the real Agent schema and ensures the current
// and next month partitions. Both are maintenance actions (the same ones
// vera-agent-maintain performs); the production host never migrates or creates
// partitions at startup, and this test does not exercise that path. It returns
// the writer/run pool and a separate read pool.
func newSignalChainDatabase(t *testing.T) (*pgstore.Pool, *pgxpool.Pool) {
	t.Helper()
	dsn := signalChainDSN(t)
	ctx := context.Background()

	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	if err := pool.Connect(ctx); err != nil {
		pool.Close()
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := pool.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if _, err := signallog.EnsurePartitions(ctx, pool, time.Now()); err != nil {
		t.Fatalf("EnsurePartitions: %v", err)
	}

	reader, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New(reader): %v", err)
	}
	t.Cleanup(reader.Close)
	return pool, reader
}

// seedSignalSession creates the session row a durable turn references (agent.turns
// has a foreign key to agent.sessions). The admission read-back the turn-start
// route consumes is the development test gate, so this only needs to satisfy the
// durable write path. It is idempotent so the same one-off database can be used
// by a re-run.
func seedSignalSession(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	var sessionID pgtype.UUID
	if err := sessionID.Scan(string(testSession)); err != nil {
		t.Fatalf("scan test session id: %v", err)
	}
	_, err := pool.Exec(context.Background(), `INSERT INTO agent.sessions
			(session_id, original_operation_id, created_at, scope, title)
		VALUES ($1, 'signal-chain-seed', now(), $2, 'Signal chain test')
		ON CONFLICT DO NOTHING`, sessionID, string(testScope))
	if err != nil {
		t.Fatalf("seed session: %v", err)
	}
}

// uniqueOperationID keeps one test invocation distinct from an earlier one on the
// same database: agent.turns is unique per (session, input operation).
func uniqueOperationID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
}

// recordingSignalSink wraps the production runsignals adapter. It only observes
// the drafts (so the test can bind one trace id to its run); every append still
// goes through the real writer.
type recordingSignalSink struct {
	inner runflow.SignalSink

	mu       sync.Mutex
	traceIDs []runflow.TraceID
}

func (r *recordingSignalSink) Emit(ctx context.Context, draft runflow.SignalDraft) (runflow.SignalID, error) {
	r.mu.Lock()
	r.traceIDs = append(r.traceIDs, draft.TraceID)
	r.mu.Unlock()
	return r.inner.Emit(ctx, draft)
}

// uniqueTrace returns the single trace id this run emitted. A second distinct
// trace id means one run split its chain, which AC1 forbids.
func (r *recordingSignalSink) uniqueTrace(t *testing.T) signallog.UUID {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.traceIDs) == 0 {
		t.Fatal("the run emitted no signal")
	}
	first := r.traceIDs[0]
	for i, traceID := range r.traceIDs {
		if traceID != first {
			t.Fatalf("signal %d trace id = %q; want the one trace %q", i, traceID, first)
		}
	}
	trace, err := signallog.ParseUUID(string(first))
	if err != nil {
		t.Fatalf("traced id %q is not a uuid: %v", first, err)
	}
	return trace
}

// newPGSignalEnv assembles the real HTTP host over the real runflow service with
// the PostgreSQL run store and the production signal adapter injected.
func newPGSignalEnv(t *testing.T, runs runflow.Store, model runflow.Model, seam ToolSeam, sink runflow.SignalSink) *runFlowEnv {
	t.Helper()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	svc, err := runflow.NewService(runflow.Config{
		Store:            runs,
		Model:            model,
		Counters:         runflow.Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ToolExecutor:     seam.Executor,
		ToolPermit:       seam.Permit,
		ToolDefinitions:  seam.Definitions,
		Capability:       seam.Capability,
		CapabilityCaller: seam.CapabilityCaller,
		Signals:          sink,
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	srv := httptest.NewUnstartedServer(nil)
	host := srv.Listener.Addr().String()
	handler, err := NewHandler(Config{
		Enabled:       true,
		Gate:          newToolE2EGate(t),
		Runs:          svc,
		InstanceID:    testInstance,
		HostAllowlist: []string{host},
		Access:        NewAccessFile(writeAccessFile(t, testScope, time.Now().Add(time.Hour))),
		Counters:      Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		SchemaVersion: testSchemaVersion,
		Source:        pgstore.SourceLabel,
	})
	if err != nil {
		srv.Close()
		svc.Close()
		t.Fatalf("NewHandler: %v", err)
	}
	srv.Config.Handler = handler
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		svc.Close()
	})
	return &runFlowEnv{t: t, srv: srv, svc: svc, modelCalls: modelCalls, toolCalls: toolCalls}
}

// storedTraceSignal is one persisted signal_signal_log row of a trace.
type storedTraceSignal struct {
	signalID    signallog.UUID
	parent      *signallog.UUID
	traceSeq    int32
	channelType string
	source      string
	destination string
	topic       string
	priority    string
	payload     []byte
}

// readTraceSignals reads one trace in performed sequence order.
func readTraceSignals(t *testing.T, pool *pgxpool.Pool, trace signallog.UUID) []storedTraceSignal {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT signal_id, parent_signal_id, trace_seq,
			channel_type, source, COALESCE(destination, ''), COALESCE(topic, ''), priority, payload
		FROM signal.signal_log WHERE trace_id = $1 ORDER BY trace_seq ASC`,
		pgtype.UUID{Bytes: [16]byte(trace), Valid: true})
	if err != nil {
		t.Fatalf("read signal trace: %v", err)
	}
	defer rows.Close()
	var signals []storedTraceSignal
	for rows.Next() {
		var (
			signalID pgtype.UUID
			parent   pgtype.UUID
			row      storedTraceSignal
		)
		if err := rows.Scan(&signalID, &parent, &row.traceSeq,
			&row.channelType, &row.source, &row.destination, &row.topic, &row.priority,
			&row.payload); err != nil {
			t.Fatalf("scan signal row: %v", err)
		}
		row.signalID = signallog.UUID(signalID.Bytes)
		if parent.Valid {
			p := signallog.UUID(parent.Bytes)
			row.parent = &p
		}
		signals = append(signals, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate signal trace: %v", err)
	}
	return signals
}

// signalPayloadKeyWhitelist mirrors the closed ADR-062 audit-metadata whitelist
// owned by internal/signallog. The test restates it on purpose: the assertion is
// about what the run actually emitted, not about the guard agreeing with itself.
var signalPayloadKeyWhitelist = map[string]bool{
	"event": true, "status": true, "state": true, "reason": true, "outcome": true, "kind": true,
	"content_sha256": true, "content_length": true, "digest": true, "length": true, "media_type": true,
	"prompt_tokens": true, "completion_tokens": true, "total_tokens": true,
	"tool": true, "tool_call_id": true, "model": true, "attempt": true, "duration_ms": true,
	"signal_id": true, "trace_id": true, "channel_type": true, "source": true,
	"destination": true, "topic": true, "priority": true,
}

// secretShapedTokens is the obvious-secret scan the writer applies; the test
// re-checks that no audited payload carries one.
var secretShapedTokens = []string{
	"sk-", "bearer ", "password=", "passwd=", "secret=", "api_key=", "apikey=", "authorization:", "-----begin",
}

// assertSignalPayloads proves AC3's payload half: only flat whitelisted audit
// metadata is present, and no body/secret text from the run is echoed.
func assertSignalPayloads(t *testing.T, signals []storedTraceSignal, forbidden []string) {
	t.Helper()
	for i, signal := range signals {
		var payload map[string]any
		if err := json.Unmarshal(signal.payload, &payload); err != nil {
			t.Fatalf("signal %d payload is not a JSON object: %v", i, err)
		}
		for key := range payload {
			if !signalPayloadKeyWhitelist[key] {
				t.Fatalf("signal %d payload key %q is not audit metadata", i, key)
			}
		}
		raw := strings.ToLower(string(signal.payload))
		for _, text := range forbidden {
			if text != "" && strings.Contains(raw, strings.ToLower(text)) {
				t.Fatalf("signal %d payload carries body text %q: %s", i, text, signal.payload)
			}
		}
		for _, token := range secretShapedTokens {
			if strings.Contains(raw, token) {
				t.Fatalf("signal %d payload carries secret-shaped token %q", i, token)
			}
		}
		if strings.Contains(raw, "passed") {
			t.Fatalf("signal %d payload carries a passed-like value: %s", i, signal.payload)
		}
	}
}

// assertSignalChain proves AC1 on the persisted rows: one linear chain with
// trace_seq 1..N and a reconstructable parent link.
func assertSignalChain(t *testing.T, signals []storedTraceSignal) []string {
	t.Helper()
	if len(signals) < 4 {
		t.Fatalf("trace has %d signals; want at least 4", len(signals))
	}
	events := make([]string, 0, len(signals))
	for i, signal := range signals {
		if signal.traceSeq != int32(i+1) {
			t.Fatalf("signal %d trace_seq = %d; want %d (no gap allowed)", i, signal.traceSeq, i+1)
		}
		if i == 0 {
			if signal.parent != nil {
				t.Fatalf("first signal parent = %s; want NULL (chain start)", signal.parent)
			}
		} else if signal.parent == nil || *signal.parent != signals[i-1].signalID {
			t.Fatalf("signal %d parent = %v; want the previous signal %s", i, signal.parent, signals[i-1].signalID)
		}
		if signal.channelType != runflow.SignalChannelAgent {
			t.Fatalf("signal %d channel_type = %q; want %q", i, signal.channelType, runflow.SignalChannelAgent)
		}
		if signal.priority != "P0" && signal.priority != "P1" && signal.priority != "P2" && signal.priority != "P3" {
			t.Fatalf("signal %d priority = %q; want one of P0/P1/P2/P3", i, signal.priority)
		}
		switch signal.source {
		case runflow.SignalSourceClient, runflow.SignalSourceAgent, runflow.SignalSourceRouter:
		default:
			t.Fatalf("signal %d source = %q; want a bounded source constant", i, signal.source)
		}
		switch signal.destination {
		case runflow.SignalDestinationAgent, runflow.SignalDestinationRouter, runflow.SignalDestinationClient:
		default:
			t.Fatalf("signal %d destination = %q; want a bounded destination constant", i, signal.destination)
		}
		switch signal.topic {
		case runflow.SignalTopicInput, runflow.SignalTopicTurn, runflow.SignalTopicModel:
		default:
			t.Fatalf("signal %d topic = %q; want a bounded topic constant", i, signal.topic)
		}
		var payload map[string]any
		if err := json.Unmarshal(signal.payload, &payload); err != nil {
			t.Fatalf("signal %d payload: %v", i, err)
		}
		event, _ := payload["event"].(string)
		events = append(events, event)
	}
	return events
}

func wantSignalEventSequence(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("signal events = %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("signal events = %v; want %v", got, want)
		}
	}
}

// signalPayloadOf returns the decoded payload of the signal whose event name is
// event, together with its position.
func signalPayloadOf(t *testing.T, signals []storedTraceSignal, event string) map[string]any {
	t.Helper()
	for _, signal := range signals {
		var payload map[string]any
		if err := json.Unmarshal(signal.payload, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload["event"] == event {
			return payload
		}
	}
	t.Fatalf("no signal with event %q in the trace", event)
	return nil
}

// TestM2RunEmitsOneCompleteSignalChain is AC1's positive proof over the real M2
// tool loop: one trace, contiguous trace_seq, one parent-linked chain and a
// completion terminal signal.
func TestM2RunEmitsOneCompleteSignalChain(t *testing.T) {
	writerPool, reader := newSignalChainDatabase(t)
	seedSignalSession(t, reader)
	root := e2eToolRoot(t)
	seam := mustToolSeam(t, root)
	model := newE2EModel(
		e2eToolStep(e2eReadCall("call-read", "a.txt")),
		e2eTextStep("answer-from-the-model"),
	)
	sink := &recordingSignalSink{inner: runsignals.New(signallog.NewWriter(writerPool))}
	env := newPGSignalEnv(t, writerPool.NewStore(), model, seam, sink)

	runID := env.startTurn(uniqueOperationID("input-success"))
	env.waitState(runID, "completed")

	trace := sink.uniqueTrace(t)
	signals := readTraceSignals(t, reader, trace)
	events := assertSignalChain(t, signals)
	wantSignalEventSequence(t, events,
		runflow.SignalEventClientInputAccepted,
		runflow.SignalEventTurnStarted,
		runflow.SignalEventRouterDispatch,
		runflow.SignalEventProviderReply,
		runflow.SignalEventRouterDispatch,
		runflow.SignalEventProviderReply,
		runflow.SignalEventTurnCompleted,
	)
	assertSignalPayloads(t, signals, []string{"admitted input text", "answer-from-the-model", "alpha hello"})

	terminal := signalPayloadOf(t, signals, runflow.SignalEventTurnCompleted)
	if terminal["status"] != runflow.SignalStatusCompleted {
		t.Fatalf("turn_completed status = %v; want %q", terminal["status"], runflow.SignalStatusCompleted)
	}
	reply := signalPayloadOf(t, signals, runflow.SignalEventProviderReply)
	if reply["attempt"] != float64(1) {
		t.Fatalf("first provider_reply attempt = %v; want 1", reply["attempt"])
	}

	// The M2 tool loop really ran: two model rounds and one executed tool call.
	if got := env.toolCalls.Load(); got != 1 {
		t.Fatalf("tool calls = %d; want 1", got)
	}
	if got := env.modelCalls.Load(); got != 2 {
		t.Fatalf("model calls = %d; want 2", got)
	}
}

// TestM2RunFailureWritesFailureSignals is AC2's proof: a fake Router failure
// ends the trace with turn_failed/failed, carries no passed status and never
// synthesizes a completion signal.
func TestM2RunFailureWritesFailureSignals(t *testing.T) {
	writerPool, reader := newSignalChainDatabase(t)
	seedSignalSession(t, reader)
	root := e2eToolRoot(t)
	seam := mustToolSeam(t, root)
	model := newE2EModel(func(_ runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
		return runflow.GenerateResult{}, runflow.NewModelFailure("router_dispatch_failed", nil)
	})
	sink := &recordingSignalSink{inner: runsignals.New(signallog.NewWriter(writerPool))}
	env := newPGSignalEnv(t, writerPool.NewStore(), model, seam, sink)

	runID := env.startTurn(uniqueOperationID("input-failure"))
	env.waitState(runID, "failed")

	trace := sink.uniqueTrace(t)
	signals := readTraceSignals(t, reader, trace)
	events := assertSignalChain(t, signals)
	wantSignalEventSequence(t, events,
		runflow.SignalEventClientInputAccepted,
		runflow.SignalEventTurnStarted,
		runflow.SignalEventRouterDispatch,
		runflow.SignalEventProviderReply,
		runflow.SignalEventTurnFailed,
	)
	assertSignalPayloads(t, signals, []string{"admitted input text"})

	reply := signalPayloadOf(t, signals, runflow.SignalEventProviderReply)
	if reply["status"] != runflow.SignalStatusFailed {
		t.Fatalf("provider_reply status = %v; want %q", reply["status"], runflow.SignalStatusFailed)
	}
	terminal := signalPayloadOf(t, signals, runflow.SignalEventTurnFailed)
	if terminal["status"] != runflow.SignalStatusFailed {
		t.Fatalf("turn_failed status = %v; want %q", terminal["status"], runflow.SignalStatusFailed)
	}
	if terminal["reason"] == nil || terminal["reason"] == "" {
		t.Fatalf("turn_failed reason = %v; want the bounded failure reason", terminal["reason"])
	}
	for _, signal := range signals {
		var payload map[string]any
		if err := json.Unmarshal(signal.payload, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload["event"] == runflow.SignalEventTurnCompleted || payload["status"] == runflow.SignalStatusCompleted {
			t.Fatalf("a failed run wrote a completion signal: %s", signal.payload)
		}
	}

	// The persisted run fact agrees with the trace: failed, not completed.
	status, body := env.call(http.MethodGet, "/runs/"+runID, "")
	if status != http.StatusOK {
		t.Fatalf("GET run = %d; want 200", status)
	}
	if turn, ok := body["turn"].(map[string]any); !ok || turn["state"] != "failed" {
		t.Fatalf("run body = %v; want state failed", body)
	}
}
