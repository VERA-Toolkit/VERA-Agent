// SPDX-License-Identifier: Apache-2.0

package pgstore_test

// TestJournalPGM2CutoverParity exercises the M2/M1 HTTP wire against a real
// PostgreSQL journal-backed run service and proves the cutover parity:
//
//   - the HTTP turn/run wire, SSE replay and history stay byte-shape compatible
//     with the M1 seam fixtures (turn.started seq 1, contiguous event seqs,
//     terminal event last, message text/digest metadata);
//   - the legacy mirror (agent.turns/messages/run_events/run_stops) is written
//     in the journal transaction and is row-for-row equivalent to the journal
//     facts / events the service reads back;
//   - the outbox dispatcher projects the committed audit signals with fixed
//     ids/timestamps and a linear parent chain, and message deltas never enter
//     the audit chain or run_events;
//   - a duplicate start replays the original turn (no second stream/model call)
//     and a reused operation id for a different input is the closed conflict;
//   - Stop requested while streaming is mirrored and ends stopped; the journal
//     facts, legacy mirror and audit chain agree;
//   - a fresh owner/service after restart reads the terminal history back and
//     Recover leaves terminal streams untouched;
//   - the legacy Store/SignalSink path still compiles and completes a turn in
//     the same process (M3/group keep their old path until their migrations).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/journalaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const parityInstanceID = "ej2-parity"

type parityClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *parityClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *parityClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// parityModel answers immediately with a deterministic answer unless the input
// operation is the stop-blocked one, in which case it waits for the accepted
// Stop signal and returns ErrStopRequested (no completion).
type parityModel struct {
	calls        atomic.Int64
	blockInputOp string
	started      chan struct{}
	startedOnce  sync.Once
	wantStop     atomic.Bool
}

func (m *parityModel) ModelIdentity() runflow.ModelIdentity {
	return runflow.ModelIdentity{RequestedModel: "parity-test-model", Protocol: runflow.ModelProtocolOpenAIChat}
}

func (m *parityModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.calls.Add(1)
	if m.blockInputOp != "" && req.InputOperationID == m.blockInputOp {
		if m.started != nil {
			m.startedOnce.Do(func() { close(m.started) })
		}
		select {
		case <-req.Stop:
			m.wantStop.Store(true)
			return runflow.GenerateResult{}, runflow.ErrStopRequested
		case <-time.After(5 * time.Second):
			return runflow.GenerateResult{}, runflow.NewModelFailure("stop_not_delivered", nil)
		}
	}
	text := "assistant reply for " + req.InputOperationID
	if err := emit("assistant "); err != nil {
		return runflow.GenerateResult{Text: text}, err
	}
	if err := emit("reply for " + req.InputOperationID); err != nil {
		return runflow.GenerateResult{Text: text}, err
	}
	return runflow.GenerateResult{Text: text}, nil
}

func paritySkipUnlessDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("VERA_TEST_PG_DSN")
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL journal M2 parity): VERA_TEST_PG_DSN is not set; real HTTP+PG behavior is NOT verified by this run")
	}
	return dsn
}

func parityUUID(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 16)
	// crypto/rand is overkill for a test-unique id; time + counter avoid
	// collisions across runs in the same database.
	now := time.Now().UnixNano()
	for i := range raw {
		raw[i] = byte((now >> (uint(i%8) * 8)) ^ int64(i*37) ^ int64(parityCounter.Add(1)))
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

var parityCounter atomic.Int64

func parityEnsurePartition(t *testing.T, p *pgstore.Pool, at time.Time) {
	t.Helper()
	u := at.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	name := fmt.Sprintf("signal_log_%04d_%02d", start.Year(), int(start.Month()))
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatalf("begin partition DDL: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE TABLE IF NOT EXISTS signal.%s PARTITION OF signal.signal_log
		FOR VALUES FROM ('%s') TO ('%s')`, name, start.Format(time.RFC3339), end.Format(time.RFC3339))); err != nil {
		t.Fatalf("ensure partition %s: %v", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit partition DDL: %v", err)
	}
}

// paritySeedSession creates a session through the real session-input store and
// returns its receipt; parityBindInput binds one more admitted input to it.
func paritySeedSession(t *testing.T, store *pgstore.Store, scope sessioninput.Scope, opID, text string) sessioninput.Receipt {
	t.Helper()
	ctx := context.Background()
	var receipt sessioninput.Receipt
	err := store.Tx(ctx, func(tx sessioninput.Tx) error {
		premise, err := sessioninput.FrozenBasisPremise("basis-parity")
		if err != nil {
			return err
		}
		content, err := sessioninput.BodyContent(text)
		if err != nil {
			return err
		}
		receipt, err = tx.CreateSession(ctx, sessioninput.Identity{
			Version: sessioninput.SupportedContractVersion, Scope: scope,
			Kind: sessioninput.OperationKindSessionInput, ID: sessioninput.OperationID(opID),
		}, sessioninput.ContentBinding{
			Target: sessioninput.NewSessionTarget(), Premise: premise, Content: content,
		}, time.Now().UTC())
		return err
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return receipt
}

func parityBindInput(t *testing.T, store *pgstore.Store, scope sessioninput.Scope, session sessioninput.SessionRef, opID, text string) {
	t.Helper()
	ctx := context.Background()
	err := store.Tx(ctx, func(tx sessioninput.Tx) error {
		premise, err := sessioninput.FrozenBasisPremise("basis-parity")
		if err != nil {
			return err
		}
		content, err := sessioninput.BodyContent(text)
		if err != nil {
			return err
		}
		target, err := sessioninput.ExistingSessionTarget(session)
		if err != nil {
			return err
		}
		_, err = tx.BindSession(ctx, sessioninput.Identity{
			Version: sessioninput.SupportedContractVersion, Scope: scope,
			Kind: sessioninput.OperationKindSessionInput, ID: sessioninput.OperationID(opID),
		}, session, sessioninput.ContentBinding{Target: target, Premise: premise, Content: content}, time.Now().UTC())
		return err
	})
	if err != nil {
		t.Fatalf("bind input: %v", err)
	}
}

func parityStartHandler(t *testing.T, p *pgstore.Pool, accessPath string, runs devhttp.RunFlow) *httptest.Server {
	t.Helper()
	gate, err := pgstore.NewSessionInputGate(p, nil, devhttp.AccessBasisVerifier)
	if err != nil {
		t.Fatalf("NewSessionInputGate: %v", err)
	}
	srv := httptest.NewUnstartedServer(nil)
	host := srv.Listener.Addr().String()
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          gate,
		Runs:          runs,
		InstanceID:    parityInstanceID,
		HostAllowlist: []string{host},
		Access:        devhttp.NewAccessFile(accessPath),
		SchemaVersion: 4,
		Source:        pgstore.SourceLabel,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	srv.Config.Handler = handler
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func parityCall(t *testing.T, client *http.Client, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(devhttp.InstanceHeader, parityInstanceID)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("decode %s %s: %v (body=%s)", method, url, err, raw)
		}
	}
	return resp.StatusCode, doc
}

func parityWaitRunState(t *testing.T, client *http.Client, baseURL, runID, want string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last map[string]any
	for time.Now().Before(deadline) {
		status, doc := parityCall(t, client, http.MethodGet, baseURL+"/runs/"+runID, nil)
		if status != http.StatusOK {
			t.Fatalf("GET /runs/%s = %d %v", runID, status, doc)
		}
		last = doc
		if turn, ok := doc["turn"].(map[string]any); ok && turn["state"] == want {
			return doc
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("run %s did not reach %s; last=%v", runID, want, last)
	return nil
}

func parityDrainAll(t *testing.T, js *pgstore.JournalStore) {
	t.Helper()
	for i := 0; i < 100; i++ {
		report, err := js.Drain(context.Background(), 50)
		if err != nil {
			t.Fatalf("Drain: %v", err)
		}
		if report.Attempted == 0 {
			return
		}
	}
	t.Fatal("outbox drain did not settle")
}

type parityAuditRow struct {
	signalID string
	parent   string
	traceSeq int32
	ts       time.Time
	payload  map[string]any
}

func paritySignals(t *testing.T, p *pgstore.Pool, traceID string) []parityAuditRow {
	t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT signal_id::text, COALESCE(parent_signal_id::text, ''), trace_seq,
		timestamp, payload FROM signal.signal_log WHERE trace_id = $1::uuid ORDER BY trace_seq ASC`, traceID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []parityAuditRow
	for rows.Next() {
		var (
			row     parityAuditRow
			payload []byte
		)
		if err := rows.Scan(&row.signalID, &row.parent, &row.traceSeq, &row.ts, &payload); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(payload, &row.payload); err != nil {
			t.Fatalf("decode audit payload: %v", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func parityQueryStrings(t *testing.T, p *pgstore.Pool, query string, args ...any) []string {
	t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		t.Fatalf("query %s: %v", query, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		out = append(out, value)
	}
	return out
}

func parityQueryInt(t *testing.T, p *pgstore.Pool, query string, args ...any) int {
	t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var n int
	if err := tx.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("query %s: %v", query, err)
	}
	return n
}

func TestJournalPGM2CutoverParity(t *testing.T) {
	dsn := paritySkipUnlessDSN(t)
	ctx := context.Background()
	p, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer p.Close()
	if err := p.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := p.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	parityEnsurePartition(t, p, now)
	store := p.NewStore()
	scope := sessioninput.Scope("ej2-parity-" + parityUUID(t))

	// Scope owner and journal adapter with mirror + real projector.
	js := pgstore.NewJournal(p,
		pgstore.WithOwnerHealthInterval(20*time.Millisecond),
		pgstore.WithOutboxBackoff(func(int) time.Duration { return 0 }),
		pgstore.WithLegacyMirror(),
		pgstore.WithProjector(journalaudit.New(signallog.NewWriter(p))),
	)
	fence, err := js.AcquireOwner(ctx, string(scope))
	if err != nil {
		t.Fatalf("AcquireOwner: %v", err)
	}
	if fence.Epoch != 1 {
		t.Fatalf("first owner epoch = %d; want 1", fence.Epoch)
	}

	// Seed a session with two admitted inputs through the real session-input store.
	sessionReceipt := paritySeedSession(t, store, scope, "parity-input-1-"+parityUUID(t), "admitted input text")
	session := sessionReceipt.Session
	firstInputOp := sessionReceipt.Identity.ID
	secondInputOp := sessioninput.OperationID("parity-input-2-" + parityUUID(t))
	parityBindInput(t, store, scope, session, string(secondInputOp), "second admitted input")

	accessPath := filepath.Join(t.TempDir(), "access.json")
	accessJSON, _ := json.Marshal(map[string]string{
		"subject": "dev:local", "scope": string(scope),
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	if err := os.WriteFile(accessPath, accessJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	model := &parityModel{blockInputOp: string(secondInputOp), started: make(chan struct{})}
	svc, err := runflow.NewService(runflow.Config{
		Journal: js, Fence: fence, Reader: store, Model: model,
	})
	if err != nil {
		t.Fatalf("NewService (journal): %v", err)
	}
	srv := parityStartHandler(t, p, accessPath, svc)
	client := srv.Client()
	baseURL := srv.URL

	// --- Start one normal turn over HTTP; assert wire + mirror + journal parity.
	startOpID := "parity-request-1-" + parityUUID(t)
	status, body := parityCall(t, client, http.MethodPost,
		baseURL+"/sessions/"+string(session)+"/turns",
		map[string]any{"operation_id": startOpID, "input_operation_id": string(firstInputOp)})
	if status != http.StatusCreated || body["outcome"] != "started" {
		t.Fatalf("POST turns = %d %v; want 201 started", status, body)
	}
	turnDoc := body["turn"].(map[string]any)
	runID := turnDoc["run_id"].(string)
	turnID := turnDoc["turn_id"].(string)
	if turnDoc["state"] != "turn-started" {
		t.Fatalf("started turn state = %v; want turn-started", turnDoc["state"])
	}
	expectedText := "assistant reply for " + string(firstInputOp)
	final := parityWaitRunState(t, client, baseURL, runID, "completed")
	turnDoc = final["turn"].(map[string]any)
	if turnDoc["turn_id"] != turnID || turnDoc["summary"] != expectedText || turnDoc["ended_at"] == nil {
		t.Fatalf("completed turn doc = %v; want summary %q and ended_at", turnDoc, expectedText)
	}
	messages := final["messages"].([]any)
	if len(messages) != 1 {
		t.Fatalf("messages = %d; want 1", len(messages))
	}
	msg := messages[0].(map[string]any)
	if msg["state"] != "completed" || msg["text"] != expectedText || msg["digest"] != runflow.DigestText(expectedText) ||
		int(msg["length"].(float64)) != len(expectedText) {
		t.Fatalf("message = %v; want completed text/digest/length", msg)
	}

	// SSE replay over HTTP: a terminal run is a static replay ending immediately.
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/runs/"+runID+"/events", nil)
	req.Header.Set(devhttp.InstanceHeader, parityInstanceID)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET events: %v", err)
	}
	rawSSE, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET events status = %d; want 200 body=%s", resp.StatusCode, rawSSE)
	}
	var sseEvents []map[string]any
	for _, block := range strings.Split(string(rawSSE), "\n\n") {
		for _, line := range strings.Split(block, "\n") {
			if strings.HasPrefix(line, "data: ") {
				var doc map[string]any
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &doc); err != nil {
					t.Fatalf("decode SSE data %q: %v", line, err)
				}
				sseEvents = append(sseEvents, doc)
			}
		}
	}

	// Service-level event replay must agree with the SSE frames and the mirror.
	stream, err := svc.OpenStream(ctx, scope, runflow.RunID(runID), 0, false)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	events := stream.Events
	if len(events) == 0 || len(events) != len(sseEvents) {
		t.Fatalf("events = %d, SSE frames = %d; want equal and non-empty", len(events), len(sseEvents))
	}
	assertContiguousEvents(t, events, runID, turnID, string(firstInputOp))

	eventTypes := make([]string, 0, len(events))
	for i, ev := range events {
		eventTypes = append(eventTypes, string(ev.Type))
		sseEv := sseEvents[i]
		if sseEv["type"] != string(ev.Type) || int(sseEv["seq"].(float64)) != int(ev.Seq) || sseEv["event_id"] != ev.EventID {
			t.Fatalf("SSE frame %d = %v; want service event %s seq %d", i, sseEv, ev.Type, ev.Seq)
		}
	}
	if eventTypes[0] != "turn.started" || eventTypes[len(eventTypes)-1] != "turn.completed" {
		t.Fatalf("event types = %v; want turn.started ... turn.completed", eventTypes)
	}
	if countString(eventTypes, "message.delta") < 2 || countString(eventTypes, "message.started") != 1 ||
		countString(eventTypes, "message.completed") != 1 {
		t.Fatalf("event types = %v; want message started/deltas/completed", eventTypes)
	}
	// The terminal event carries outcome + reason (fixture payload shape).
	var terminalPayload map[string]any
	if err := json.Unmarshal(events[len(events)-1].Payload, &terminalPayload); err != nil {
		t.Fatal(err)
	}
	if terminalPayload["outcome"] != "completed" || terminalPayload["reason"] != "completed" {
		t.Fatalf("terminal payload = %s; want outcome completed reason completed", events[len(events)-1].Payload)
	}
	// message.completed wire payload carries only message metadata, no body.
	for _, ev := range events {
		if ev.Type == runflow.EventMessageCompleted {
			var p map[string]any
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if _, leaked := p["text"]; leaked || len(p) != 3 {
				t.Fatalf("message.completed wire payload = %s; want exactly message_id/digest/length", ev.Payload)
			}
		}
	}
	// The legacy mirror rows must be row-for-row equivalent to these events.
	eventRows := parityQueryInt(t, p, `SELECT count(*) FROM agent.run_events WHERE run_id = $1::uuid`, runID)
	if eventRows != len(events) {
		t.Fatalf("legacy run_events = %d; service events = %d (no extra events for non-wire facts)", eventRows, len(events))
	}
	mirrorTypes := parityQueryStrings(t, p, `SELECT type FROM agent.run_events WHERE run_id = $1::uuid ORDER BY seq ASC`, runID)
	if !reflect.DeepEqual(mirrorTypes, eventTypes) {
		t.Fatalf("mirror event types = %v; service events = %v", mirrorTypes, eventTypes)
	}
	mirrorPayloads := parityQueryStrings(t, p, `SELECT payload::text FROM agent.run_events WHERE run_id = $1::uuid ORDER BY seq ASC`, runID)
	for i, raw := range mirrorPayloads {
		var mirrorPayload, servicePayload any
		if err := json.Unmarshal([]byte(raw), &mirrorPayload); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(events[i].Payload, &servicePayload); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(mirrorPayload, servicePayload) {
			t.Fatalf("mirror event %d payload = %v; service payload = %v", i, mirrorPayload, servicePayload)
		}
	}
	if got := parityQueryInt(t, p, `SELECT last_seq FROM agent.turns WHERE run_id = $1::uuid`, runID); got != len(events) {
		t.Fatalf("legacy turns.last_seq = %d; want %d", got, len(events))
	}
	if got := parityQueryStrings(t, p, `SELECT state || '|' || summary FROM agent.turns WHERE run_id = $1::uuid`, runID); len(got) != 1 ||
		got[0] != "completed|"+expectedText {
		t.Fatalf("legacy turn row = %v; want completed with summary", got)
	}
	if got := parityQueryStrings(t, p, `SELECT state || '|' || text || '|' || digest FROM agent.messages WHERE run_id = $1::uuid`, runID); len(got) != 1 ||
		got[0] != "completed|"+expectedText+"|"+runflow.DigestText(expectedText) {
		t.Fatalf("legacy message row = %v; want completed text/digest", got)
	}

	// Journal fact parity: state, one terminal fact, terminal_seq, outbox set.
	streamRef := journal.StreamRef{Kind: journal.KindRun, ID: parityStreamID(t, p, runID)}
	view, err := js.Get(ctx, streamRef)
	if err != nil {
		t.Fatalf("journal Get: %v", err)
	}
	if view.State != journal.StateCompleted || view.Summary != expectedText || view.TerminalSeq == 0 || view.OwnerEpoch != fence.Epoch {
		t.Fatalf("journal stream = %+v; want completed terminal owned by fence", view)
	}
	facts, err := js.Facts(ctx, streamRef, 0)
	if err != nil {
		t.Fatalf("journal Facts: %v", err)
	}
	if int64(len(facts)) != view.LastSeq {
		t.Fatalf("facts = %d; stream.last_seq = %d", len(facts), view.LastSeq)
	}
	// Fact seqs are contiguous and the terminal fact is the one Finish wrote.
	terminalFacts := 0
	nonWire := 0
	for i, fact := range facts {
		if fact.Seq != int64(i+1) {
			t.Fatalf("fact seq gap at %d: %d", i, fact.Seq)
		}
		if journal.IsTerminalFact(fact.Kind) {
			terminalFacts++
			if fact.Seq != view.TerminalSeq || fact.Kind != journal.FactRunCompleted {
				t.Fatalf("terminal fact = seq %d kind %s; want completed at terminal_seq %d", fact.Seq, fact.Kind, view.TerminalSeq)
			}
		}
		if !journalSpecWireVisible(fact.Kind) {
			nonWire++
		}
	}
	if terminalFacts != 1 {
		t.Fatalf("terminal facts = %d; want exactly 1", terminalFacts)
	}
	if nonWire == 0 {
		t.Fatal("expected non-wire facts (input.accepted/model.*/tool intent) to exist in the journal")
	}
	// delta facts exist in the fact-plane but never produced outbox rows or
	// run_events: count them and confirm the outbox count equals audited facts.
	deltaFacts := 0
	audited := 0
	for _, fact := range facts {
		if fact.Kind == journal.FactMessageDelta {
			deltaFacts++
		}
		spec, _ := journal.Spec(fact.Kind)
		if spec.Audit != nil {
			audited++
		}
	}
	if deltaFacts == 0 {
		t.Fatal("no message.delta fact recorded in the fact-plane")
	}
	outboxCount := parityQueryInt(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id = $1::uuid`, streamRef.ID)
	if outboxCount != audited {
		t.Fatalf("outbox rows = %d; audited facts = %d (delta facts must not be projected)", outboxCount, audited)
	}
	if got := parityQueryInt(t, p, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id = $1::uuid AND fact_seq IN (
		SELECT seq FROM agent.journal_facts WHERE stream_id = $1::uuid AND kind = 'message.delta')`, streamRef.ID); got != 0 {
		t.Fatalf("delta facts projected to outbox: %d; want 0", got)
	}

	// Drain the outbox; the projected audit chain uses fixed ids/timestamps and
	// a linear parent chain, with no delta/body text and no terminal duplicate.
	parityDrainAll(t, js)
	outboxRows := parityOutbox(t, p, streamRef.ID)
	if len(outboxRows) != outboxCount {
		t.Fatalf("outbox after drain = %d; want %d", len(outboxRows), outboxCount)
	}
	for _, row := range outboxRows {
		if row.deliveredAt == "" {
			t.Fatalf("outbox row %s still undelivered after drain", row.outboxID)
		}
	}
	signals := paritySignals(t, p, view.TraceID)
	if len(signals) != outboxCount {
		t.Fatalf("signal_log rows = %d; outbox rows = %d", len(signals), outboxCount)
	}
	var signalEvents []string
	parent := ""
	for i, signal := range signals {
		row := outboxRows[i]
		if signal.signalID != row.signalID || !signal.ts.Equal(row.signalTS) || signal.parent != parent {
			t.Fatalf("signal %d = %+v; want outbox signal %s ts %s parent %q", i, signal, row.signalID, row.signalTS, parent)
		}
		if int(signal.traceSeq) != i+1 {
			t.Fatalf("signal %d trace_seq = %d; want %d", i, signal.traceSeq, i+1)
		}
		event, _ := signal.payload["event"].(string)
		signalEvents = append(signalEvents, event)
		var outboxPayload any
		if err := json.Unmarshal(row.payload, &outboxPayload); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(signal.payload, outboxPayload) {
			t.Fatalf("signal %d payload differs from the frozen outbox payload", i)
		}
		encoded, _ := json.Marshal(signal.payload)
		if strings.Contains(string(encoded), expectedText) || strings.Contains(string(encoded), "admitted input text") {
			t.Fatalf("audit payload leaked body text: %s", encoded)
		}
		parent = signal.signalID
	}
	wantSignals := []string{"client_input_accepted", "turn_started", "router_dispatch", "provider_reply", "message_completed", "turn_completed"}
	if !reflect.DeepEqual(signalEvents, wantSignals) {
		t.Fatalf("audit events = %v; want %v", signalEvents, wantSignals)
	}
	reply := signals[3].payload
	if reply["status"] != "received" || int(reply["attempt"].(float64)) != 1 ||
		int(reply["content_length"].(float64)) != len(expectedText) || reply["content_sha256"] != runflow.DigestText(expectedText) {
		t.Fatalf("provider_reply payload = %v; want bounded reply metadata", reply)
	}
	if int(signals[4].payload["content_length"].(float64)) != len(expectedText) ||
		signals[4].payload["content_sha256"] != runflow.DigestText(expectedText) {
		t.Fatalf("message_completed payload = %v; want length/digest metadata", signals[4].payload)
	}

	// --- Idempotent replay: same start request ⇒ 200 replayed, no second stream.
	callsBefore := model.calls.Load()
	status, body = parityCall(t, client, http.MethodPost,
		baseURL+"/sessions/"+string(session)+"/turns",
		map[string]any{"operation_id": startOpID, "input_operation_id": string(firstInputOp)})
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed POST turns = %d %v; want 200 replayed", status, body)
	}
	replayedTurn := body["turn"].(map[string]any)
	if replayedTurn["turn_id"] != turnID || replayedTurn["run_id"] != runID || replayedTurn["state"] != "completed" {
		t.Fatalf("replayed turn = %v; want the original completed turn", replayedTurn)
	}
	if got := parityQueryInt(t, p, `SELECT count(*) FROM agent.journal_streams WHERE scope = $1 AND kind = 'run'`, string(scope)); got != 1 {
		t.Fatalf("journal run streams after replay = %d; want 1", got)
	}
	if got := parityQueryInt(t, p, `SELECT count(*) FROM agent.turns WHERE scope = $1`, string(scope)); got != 1 {
		t.Fatalf("legacy turns after replay = %d; want 1", got)
	}
	if model.calls.Load() != callsBefore {
		t.Fatal("a replayed start called the model again")
	}

	// Same turn-start operation id with a different admitted input ⇒ conflict.
	status, body = parityCall(t, client, http.MethodPost,
		baseURL+"/sessions/"+string(session)+"/turns",
		map[string]any{"operation_id": startOpID, "input_operation_id": string(secondInputOp)})
	if status != http.StatusConflict {
		t.Fatalf("conflicting POST turns = %d %v; want 409", status, body)
	}
	if refusal := body["refusal"].(map[string]any); refusal["reason"] != "operation_mismatch" {
		t.Fatalf("conflict refusal = %v; want operation_mismatch", refusal)
	}

	// --- Stop flow on a streaming run: stopping is mirrored, then stopped.
	stopReqOp := "parity-request-stop-" + parityUUID(t)
	status, body = parityCall(t, client, http.MethodPost,
		baseURL+"/sessions/"+string(session)+"/turns",
		map[string]any{"operation_id": stopReqOp, "input_operation_id": string(secondInputOp)})
	if status != http.StatusCreated || body["outcome"] != "started" {
		t.Fatalf("POST stop run = %d %v; want 201 started", status, body)
	}
	stopRunID := body["turn"].(map[string]any)["run_id"].(string)
	select {
	case <-model.started:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked model was not called")
	}
	status, body = parityCall(t, client, http.MethodPost, baseURL+"/runs/"+stopRunID+"/stop",
		map[string]any{"operation_id": "parity-stop-op-" + parityUUID(t)})
	if status != http.StatusAccepted {
		t.Fatalf("POST stop = %d %v; want 202", status, body)
	}
	if body["outcome"] != "stop-requested" || body["run"].(map[string]any)["state"] != "stopping" {
		t.Fatalf("stop receipt = %v; want stop-requested with state stopping", body)
	}
	// The stopping event is visible in the legacy read model immediately.
	status, body = parityCall(t, client, http.MethodGet, baseURL+"/runs/"+stopRunID, nil)
	if status != http.StatusOK || body["turn"].(map[string]any)["state"] != "stopping" {
		t.Fatalf("GET run after stop = %d %v; want stopping", status, body)
	}
	parityWaitRunState(t, client, baseURL, stopRunID, "stopped")
	if !model.wantStop.Load() {
		t.Fatal("model did not observe the accepted Stop signal")
	}
	stopStream := (func() runflow.Stream {
		st, err := svc.OpenStream(ctx, scope, runflow.RunID(stopRunID), 0, false)
		if err != nil {
			t.Fatalf("OpenStream(stopped): %v", err)
		}
		return st
	})()
	var stopTypes []string
	for _, ev := range stopStream.Events {
		stopTypes = append(stopTypes, string(ev.Type))
	}
	if countString(stopTypes, "turn.stopping") != 1 || stopTypes[len(stopTypes)-1] != "turn.stopped" {
		t.Fatalf("stopped run events = %v; want one turn.stopping then terminal turn.stopped", stopTypes)
	}
	for _, ev := range stopStream.Events {
		if ev.Type == runflow.EventTurnStopping {
			var p map[string]any
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if p["outcome"] != "stopping" {
				t.Fatalf("turn.stopping payload = %s; want outcome stopping", ev.Payload)
			}
		}
		if ev.Type == runflow.EventTurnStopped {
			var p map[string]any
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if p["outcome"] != "stopped" || p["reason"] != "stopped" {
				t.Fatalf("turn.stopped payload = %s; want outcome stopped reason stopped", ev.Payload)
			}
		}
	}
	stopStreamRef := journal.StreamRef{Kind: journal.KindRun, ID: parityStreamID(t, p, stopRunID)}
	stopView, err := js.Get(ctx, stopStreamRef)
	if err != nil || stopView.State != journal.StateStopped {
		t.Fatalf("journal stopped stream = %+v, %v; want stopped", stopView, err)
	}
	mirrorStopTypes := parityQueryStrings(t, p, `SELECT type FROM agent.run_events WHERE run_id = $1::uuid ORDER BY seq ASC`, stopRunID)
	if !reflect.DeepEqual(mirrorStopTypes, stopTypes) {
		t.Fatalf("mirror stopped events = %v; service = %v", mirrorStopTypes, stopTypes)
	}
	if got := parityQueryStrings(t, p, `SELECT outcome FROM agent.run_stops WHERE run_id = $1::uuid`, stopRunID); len(got) != 1 || got[0] != "stop-requested" {
		t.Fatalf("legacy run_stops = %v; want one stop-requested row", got)
	}
	if got := parityQueryInt(t, p, `SELECT count(*) FROM agent.journal_ops WHERE stream_id = $1::uuid AND op_kind = 'stop'`, stopStreamRef.ID); got != 1 {
		t.Fatalf("journal stop ops = %d; want 1", got)
	}
	parityDrainAll(t, js)
	stopSignals := paritySignals(t, p, stopView.TraceID)
	var stopAudit []string
	for _, signal := range stopSignals {
		event, _ := signal.payload["event"].(string)
		stopAudit = append(stopAudit, event)
	}
	wantStopAudit := []string{"client_input_accepted", "turn_started", "router_dispatch", "turn_stopping", "provider_reply", "turn_interrupted"}
	if !reflect.DeepEqual(stopAudit, wantStopAudit) {
		t.Fatalf("stopped run audit events = %v; want %v", stopAudit, wantStopAudit)
	}
	if stopSignals[4].payload["status"] != "interrupted" || stopSignals[4].payload["reason"] != "stopped" {
		t.Fatalf("interrupted provider_reply payload = %v; want interrupted/stopped", stopSignals[4].payload)
	}
	for _, signal := range stopSignals {
		if signal.payload["event"] == "turn_completed" || signal.payload["status"] == "completed" {
			t.Fatalf("stopped run fabricated a completed audit signal: %v", signal.payload)
		}
	}

	// --- Restart read-back: a fresh owner (next epoch) and fresh service read
	// the same terminal history back; Recover leaves terminal streams untouched.
	srv.Close()
	svc.Close()
	if err := js.Close(); err != nil {
		t.Fatalf("close journal owner: %v", err)
	}
	js2 := pgstore.NewJournal(p,
		pgstore.WithOwnerHealthInterval(20*time.Millisecond),
		pgstore.WithOutboxBackoff(func(int) time.Duration { return 0 }),
		pgstore.WithLegacyMirror(),
		pgstore.WithProjector(journalaudit.New(signallog.NewWriter(p))),
	)
	t.Cleanup(func() { _ = js2.Close() })
	fence2, err := js2.AcquireOwner(ctx, string(scope))
	if err != nil {
		t.Fatalf("second AcquireOwner: %v", err)
	}
	if fence2.Epoch <= fence.Epoch {
		t.Fatalf("second owner epoch = %d; want > %d", fence2.Epoch, fence.Epoch)
	}
	svc2, err := runflow.NewService(runflow.Config{
		Journal: js2, Fence: fence2, Reader: store, Model: &parityModel{},
	})
	if err != nil {
		t.Fatalf("NewService after restart: %v", err)
	}
	t.Cleanup(svc2.Close)
	if recovered, err := svc2.Recover(ctx, scope); err != nil || recovered != 0 {
		t.Fatalf("Recover after restart = %d, %v; want 0 terminal streams recovered", recovered, err)
	}
	reloaded, err := svc2.GetRun(ctx, scope, runflow.RunID(runID))
	if err != nil {
		t.Fatalf("GetRun after restart: %v", err)
	}
	if reloaded.Turn.State != runflow.StateCompleted || reloaded.Turn.Summary != expectedText || len(reloaded.Messages) != 1 ||
		reloaded.Messages[0].Text != expectedText {
		t.Fatalf("reloaded turn after restart = %+v; want the completed history", reloaded)
	}
	reloadedStopped, err := svc2.GetRun(ctx, scope, runflow.RunID(stopRunID))
	if err != nil || reloadedStopped.Turn.State != runflow.StateStopped {
		t.Fatalf("reloaded stopped turn = %+v, %v; want stopped", reloadedStopped, err)
	}
	replayAfterRestart, err := svc2.OpenStream(ctx, scope, runflow.RunID(runID), 0, false)
	if err != nil || len(replayAfterRestart.Events) != len(events) {
		t.Fatalf("replay after restart = %d events, %v; want %d", len(replayAfterRestart.Events), err, len(events))
	}
	streamAfterRestart, err := js2.Get(ctx, streamRef)
	if err != nil || streamAfterRestart.State != journal.StateCompleted || streamAfterRestart.TerminalSeq != view.TerminalSeq {
		t.Fatalf("terminal stream after restart = %+v, %v; want unchanged completed", streamAfterRestart, err)
	}

	// --- Legacy Store/SignalSink path still works in the same process (M3/group
	// keep their old path until their own migrations).
	legacyScope := sessioninput.Scope("ej2-legacy-" + parityUUID(t))
	legacyReceipt := paritySeedSession(t, store, legacyScope, "legacy-input-"+parityUUID(t), "legacy admitted input")
	legacySvc, err := runflow.NewService(runflow.Config{Store: store, Model: runflow.NewFakeModel()})
	if err != nil {
		t.Fatalf("NewService (legacy Store): %v", err)
	}
	t.Cleanup(legacySvc.Close)
	legacyContent, _ := sessioninput.BodyContent("legacy admitted input")
	legacyInput := runflow.AdmittedInput{
		OperationID: string(legacyReceipt.Identity.ID), Scope: legacyScope,
		Session: legacyReceipt.Session, Content: legacyContent,
	}
	startedLegacy, err := legacySvc.StartTurn(ctx, legacyScope, legacyReceipt.Session,
		"legacy-request-"+parityUUID(t), legacyInput)
	if err != nil {
		t.Fatalf("legacy StartTurn: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		legacyView, gerr := legacySvc.GetRun(ctx, legacyScope, startedLegacy.Turn.RunID)
		if gerr != nil {
			t.Fatalf("legacy GetRun: %v", gerr)
		}
		if legacyView.Turn.State.Terminal() {
			if legacyView.Turn.State != runflow.StateCompleted {
				t.Fatalf("legacy turn state = %s; want completed", legacyView.Turn.State)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("legacy Store turn did not complete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := parityQueryInt(t, p, `SELECT count(*) FROM agent.journal_streams WHERE run_id = $1::uuid AND kind = 'run'`, string(startedLegacy.Turn.RunID)); got != 0 {
		t.Fatalf("legacy Store path created %d journal stream rows; want 0", got)
	}
}

func countString(values []string, want string) int {
	n := 0
	for _, value := range values {
		if value == want {
			n++
		}
	}
	return n
}

func journalSpecWireVisible(kind journal.FactKind) bool {
	spec, ok := journal.Spec(kind)
	return ok && spec.WireVisible && spec.WireEvent != ""
}

func parityStreamID(t *testing.T, p *pgstore.Pool, runID string) string {
	t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id string
	if err := tx.QueryRow(ctx, `SELECT stream_id::text FROM agent.journal_streams WHERE kind = 'run' AND run_id = $1::uuid`, runID).Scan(&id); err != nil {
		t.Fatalf("find journal stream for run %s: %v", runID, err)
	}
	return id
}

type parityOutboxRow struct {
	outboxID    string
	signalID    string
	signalTS    time.Time
	payload     []byte
	deliveredAt string
}

func parityOutbox(t *testing.T, p *pgstore.Pool, streamID string) []parityOutboxRow {
	t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT outbox_id::text, signal_id::text, signal_ts, signal_payload::text,
		COALESCE(delivered_at::text, '') FROM agent.journal_outbox WHERE stream_id = $1::uuid ORDER BY ordinal ASC`, streamID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []parityOutboxRow
	for rows.Next() {
		var row parityOutboxRow
		var payload string
		if err := rows.Scan(&row.outboxID, &row.signalID, &row.signalTS, &payload, &row.deliveredAt); err != nil {
			t.Fatal(err)
		}
		row.payload = []byte(payload)
		out = append(out, row)
	}
	return out
}

// assertContiguousEvents checks the M1 seam wire invariants of one completed
// turn: seq 1..N, event ids runID:seq, matching turn id, turn.started payload
// shape at seq 1, terminal event last, and no event after the terminal one.
func assertContiguousEvents(t *testing.T, events []runflow.Event, runID, turnID, inputOp string) {
	t.Helper()
	for i, ev := range events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("event seq gap at %d: %d", i, ev.Seq)
		}
		if ev.EventID != runflow.NewEventID(runflow.RunID(runID), ev.Seq) {
			t.Fatalf("event %d id = %s; want runID:seq", i, ev.EventID)
		}
		if string(ev.RunID) != runID || string(ev.TurnID) != turnID {
			t.Fatalf("event %d ids = %s/%s; want %s/%s", i, ev.RunID, ev.TurnID, runID, turnID)
		}
		terminal := ev.Type.Terminal()
		if terminal && i != len(events)-1 {
			t.Fatalf("terminal event at %d is not last", i)
		}
	}
	var started map[string]any
	if err := json.Unmarshal(events[0].Payload, &started); err != nil {
		t.Fatal(err)
	}
	if events[0].Type != runflow.EventTurnStarted || started["turn_id"] != turnID || started["run_id"] != runID ||
		started["input_operation_id"] != inputOp || started["session_id"] == "" {
		t.Fatalf("turn.started event = %s %s", events[0].Type, events[0].Payload)
	}
}

// parityCompactor derives a deterministic segment after a short delay so the
// journal audit projection can be checked for duration_ms parity with the
// legacy signal chain (or fails after the same delay for the failure arm).
type parityCompactor struct {
	fail  bool
	delay time.Duration
}

func (c parityCompactor) Compact(_ context.Context, snapshot runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	if c.fail {
		return nil, fmt.Errorf("parity compactor refused after delay")
	}
	kind, version := "parity-test", "v1"
	return &runflow.DerivedSegment{
		ID:                runflow.DerivedSegmentID(snapshot, kind, version),
		Kind:              kind,
		Version:           version,
		GovernanceVersion: snapshot.GovernanceVersion,
		BasePrefixHash:    snapshot.PrefixHash,
		Text:              "derived note for parity",
		CreatedAt:         time.Now().UTC(),
	}, nil
}

// TestJournalPGCompactionAuditParity proves the journal-backed compaction audit
// signal keeps the bounded duration_ms metadata of the legacy signal chain,
// while the wire event payload stays exactly the old shape (no duration_ms, no
// derived summary text in the audit projection).
func TestJournalPGCompactionAuditParity(t *testing.T) {
	dsn := paritySkipUnlessDSN(t)
	ctx := context.Background()
	p, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer p.Close()
	if err := p.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	parityEnsurePartition(t, p, time.Now().UTC())
	store := p.NewStore()
	scope := sessioninput.Scope("ej2-compact-" + parityUUID(t))
	js := pgstore.NewJournal(p,
		pgstore.WithOwnerHealthInterval(20*time.Millisecond),
		pgstore.WithOutboxBackoff(func(int) time.Duration { return 0 }),
		pgstore.WithLegacyMirror(),
		pgstore.WithProjector(journalaudit.New(signallog.NewWriter(p))),
	)
	t.Cleanup(func() { _ = js.Close() })
	fence, err := js.AcquireOwner(ctx, string(scope))
	if err != nil {
		t.Fatalf("AcquireOwner: %v", err)
	}

	runArm := func(t *testing.T, fail bool) {
		t.Helper()
		receipt := paritySeedSession(t, store, scope, "compact-input-"+parityUUID(t), "admitted input text")
		content, _ := sessioninput.BodyContent("admitted input text")
		svc, err := runflow.NewService(runflow.Config{
			Journal: js, Fence: fence, Reader: store, Model: &parityModel{},
			Compaction: &runflow.CompactionConfig{
				Compactor:      parityCompactor{fail: fail, delay: 15 * time.Millisecond},
				ThresholdBytes: 1, GovernanceVersion: "dev-context-v1",
			},
		})
		if err != nil {
			t.Fatalf("NewService(compaction): %v", err)
		}
		t.Cleanup(svc.Close)
		input := runflow.AdmittedInput{
			OperationID: string(receipt.Identity.ID), Scope: scope,
			Session: receipt.Session, Content: content,
		}
		started, err := svc.StartTurn(ctx, scope, receipt.Session, "compact-request-"+parityUUID(t), input)
		if err != nil {
			t.Fatalf("StartTurn: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			view, err := svc.GetRun(ctx, scope, started.Turn.RunID)
			if err != nil {
				t.Fatalf("GetRun: %v", err)
			}
			if view.Turn.State.Terminal() {
				if view.Turn.State != runflow.StateCompleted {
					t.Fatalf("state = %s; want completed (compaction outcome never rewrites terminal)", view.Turn.State)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("compaction turn did not terminate")
			}
			time.Sleep(5 * time.Millisecond)
		}
		stream, err := svc.OpenStream(ctx, scope, started.Turn.RunID, 0, false)
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		eventType := runflow.EventContextCompacted
		auditEvent := "context_compacted"
		if fail {
			eventType, auditEvent = runflow.EventContextCompactionFailed, "context_compaction_failed"
		}
		var wirePayload map[string]any
		for _, ev := range stream.Events {
			if ev.Type != eventType {
				continue
			}
			if err := json.Unmarshal(ev.Payload, &wirePayload); err != nil {
				t.Fatal(err)
			}
		}
		if wirePayload == nil {
			t.Fatalf("events did not contain %s", eventType)
		}
		if _, leaked := wirePayload["duration_ms"]; leaked {
			t.Fatalf("wire %s payload leaked fact-plane duration_ms: %v", eventType, wirePayload)
		}
		if fail {
			if len(wirePayload) != 2 || wirePayload["outcome"] != "failed" || wirePayload["reason"] != "compaction_failed" {
				t.Fatalf("wire failure payload = %v; want exactly outcome=failed reason=compaction_failed", wirePayload)
			}
		} else if wirePayload["outcome"] != "compacted" || wirePayload["prefix_hash"] == nil || wirePayload["segment"] == nil {
			t.Fatalf("wire applied payload = %v; want legacy compacted record fields", wirePayload)
		}
		traceID := parityStreamTrace(t, p, string(started.Turn.RunID))
		parityDrainAll(t, js)
		signals := paritySignals(t, p, traceID)
		var audit map[string]any
		for _, signal := range signals {
			if signal.payload["event"] == auditEvent {
				audit = signal.payload
			}
		}
		if audit == nil {
			t.Fatalf("audit signal %s not projected; signals=%v", auditEvent, signals)
		}
		rawDuration, ok := audit["duration_ms"].(float64)
		if !ok || rawDuration < 10 {
			t.Fatalf("%s audit duration_ms = %v; want the measured compactor elapsed ms (>=10)", auditEvent, audit["duration_ms"])
		}
		if audit["session_id"] != string(receipt.Session) {
			t.Fatalf("%s audit session_id = %v; want %s", auditEvent, audit["session_id"], receipt.Session)
		}
		encoded, _ := json.Marshal(audit)
		if strings.Contains(string(encoded), "derived note for parity") {
			t.Fatalf("%s audit payload leaked derived summary text: %s", auditEvent, encoded)
		}
		if !fail {
			if audit["kind"] != "parity-test" || audit["status"] != "completed" {
				t.Fatalf("context_compacted audit payload = %v; want kind/status metadata", audit)
			}
			if audit["content_length"] == nil || audit["content_sha256"] == nil {
				t.Fatalf("context_compacted audit payload missing content metadata: %v", audit)
			}
		} else if audit["status"] != "failed" || audit["reason"] != "compaction_failed" {
			t.Fatalf("context_compaction_failed audit payload = %v; want failed/compaction_failed", audit)
		}
	}
	t.Run("applied", func(t *testing.T) { runArm(t, false) })
	t.Run("failed", func(t *testing.T) { runArm(t, true) })
}

func parityStreamTrace(t *testing.T, p *pgstore.Pool, runID string) string {
	t.Helper()
	ctx := context.Background()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var traceID string
	if err := tx.QueryRow(ctx, `SELECT trace_id::text FROM agent.journal_streams WHERE kind = 'run' AND run_id = $1::uuid`, runID).Scan(&traceID); err != nil {
		t.Fatalf("find trace for run %s: %v", runID, err)
	}
	return traceID
}
