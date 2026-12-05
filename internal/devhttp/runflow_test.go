// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// runFlowEnv is an in-process end-to-end environment: the real development
// handler in front of the real runflow service, a durable in-memory store, a
// deterministic fake model and an admitted-input gate.
type runFlowEnv struct {
	t          *testing.T
	srv        *httptest.Server
	svc        *runflow.Service
	store      *runflow.MemoryStore
	modelCalls *atomic.Int64
	toolCalls  *atomic.Int64
}

// testAdmittedReceipt returns the admission read-back the turn-start route
// consumes. The turn carries the admitted input value verbatim from this receipt
// and never re-admits the content.
func testAdmittedReceipt(t *testing.T, q sessioninput.Query) sessioninput.LookupResult {
	t.Helper()
	content, err := sessioninput.BodyContent("admitted input text")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	return sessioninput.Found{Receipt: sessioninput.Receipt{
		Identity: q.Identity,
		Session:  testSession,
		Binding: sessioninput.ContentBinding{
			Target:  sessioninput.NewSessionTarget(),
			Content: content,
		},
	}}
}

func newRunFlowEnv(t *testing.T, model runflow.Model, replayLimit int) *runFlowEnv {
	t.Helper()
	return newRunFlowEnvWithGate(t, model, replayLimit, &fakeGate{
		lookupFn: func(_ context.Context, _ sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
			return testAdmittedReceipt(t, q), nil
		},
	})
}

func newRunFlowEnvWithGate(t *testing.T, model runflow.Model, replayLimit int, gate Gate) *runFlowEnv {
	t.Helper()
	memory := runflow.NewMemoryStore()
	return newRunFlowEnvWithStore(t, memory, memory, model, replayLimit, gate)
}

// newRunFlowEnvWithStore is newRunFlowEnvWithGate with an injectable runflow.Store
// seam. memory stays the plain store used by the test's own read assertions.
func newRunFlowEnvWithStore(t *testing.T, durable runflow.Store, memory *runflow.MemoryStore, model runflow.Model, replayLimit int, gate Gate) *runFlowEnv {
	t.Helper()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	svc, err := runflow.NewService(runflow.Config{
		Store:       durable,
		Model:       model,
		Router:      runflow.NewFakeRouter(),
		Counters:    runflow.Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ReplayLimit: replayLimit,
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	srv := httptest.NewUnstartedServer(nil)
	host := srv.Listener.Addr().String()
	handler, err := NewHandler(Config{
		Enabled:       true,
		Gate:          gate,
		Runs:          svc,
		InstanceID:    testInstance,
		HostAllowlist: []string{host},
		Access:        NewAccessFile(writeAccessFile(t, testScope, time.Now().Add(time.Hour))),
		Counters:      Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		SchemaVersion: testSchemaVersion,
		Source:        "agent-postgres",
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	srv.Config.Handler = handler
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		svc.Close()
	})
	return &runFlowEnv{t: t, srv: srv, svc: svc, store: memory, modelCalls: modelCalls, toolCalls: toolCalls}
}

// request sends one request with the instance header and returns the response.
func (e *runFlowEnv) request(method, path, body string, setup ...func(*http.Request)) *http.Response {
	e.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, reader)
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	req.Header.Set(InstanceHeader, testInstance)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, fn := range setup {
		fn(req)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func (e *runFlowEnv) call(method, path, body string) (int, map[string]any) {
	e.t.Helper()
	resp := e.request(method, path, body)
	defer resp.Body.Close()
	return resp.StatusCode, decodeResponse(e.t, resp)
}

// decodeResponse decodes one JSON response body.
func decodeResponse(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode body %q: %v", string(raw), err)
	}
	return body
}

// startTurn creates one turn over HTTP and returns its run id.
func (e *runFlowEnv) startTurn(inputOperationID string) string {
	e.t.Helper()
	status, body := e.call(http.MethodPost, "/sessions/"+string(testSession)+"/turns",
		fmt.Sprintf(`{"operation_id":"request-%s","input_operation_id":%q}`, inputOperationID, inputOperationID))
	if status != http.StatusCreated {
		e.t.Fatalf("POST turns status = %d; want 201; body=%v", status, body)
	}
	if body["outcome"] != "started" {
		e.t.Fatalf("POST turns outcome = %v; want started", body["outcome"])
	}
	return string(object(e.t, body, "turn")["run_id"].(string))
}

// waitState polls GET /runs/{id} until the run reaches want or fails.
func (e *runFlowEnv) waitState(runID, want string) map[string]any {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		status, body := e.call(http.MethodGet, "/runs/"+runID, "")
		if status != http.StatusOK {
			e.t.Fatalf("GET run status = %d; want 200; body=%v", status, body)
		}
		turn := object(e.t, body, "turn")
		if turn["state"] == want {
			return body
		}
		time.Sleep(2 * time.Millisecond)
	}
	_, body := e.call(http.MethodGet, "/runs/"+runID, "")
	e.t.Fatalf("run did not reach %q in time: %v", want, body)
	return nil
}

type sseEvent struct {
	ID   int64
	Type string
	Data map[string]any
}

// readSSE reads one SSE response to completion and parses its frames.
func readSSE(t *testing.T, resp *http.Response) []sseEvent {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d; want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE content type = %q; want text/event-stream", ct)
	}
	var (
		events []sseEvent
		cur    sseEvent
	)
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if cur.Type != "" {
				events = append(events, cur)
			}
			cur = sseEvent{}
		case strings.HasPrefix(line, ":"):
			// comment/heartbeat; never an event, never a seq
		case strings.HasPrefix(line, "id: "):
			id, err := strconv.ParseInt(strings.TrimPrefix(line, "id: "), 10, 64)
			if err != nil {
				t.Fatalf("SSE id %q: %v", line, err)
			}
			cur.ID = id
		case strings.HasPrefix(line, "event: "):
			cur.Type = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &cur.Data); err != nil {
				t.Fatalf("SSE data %q: %v", line, err)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("SSE read: %v", err)
	}
	return events
}

func terminalEvents(events []sseEvent) []sseEvent {
	out := make([]sseEvent, 0, 1)
	for _, ev := range events {
		if runflow.EventType(ev.Type).Terminal() {
			out = append(out, ev)
		}
	}
	return out
}

func hasSSEType(events []sseEvent, want string) bool {
	for _, ev := range events {
		if ev.Type == want {
			return true
		}
	}
	return false
}

func TestRunFlowHTTPStartReplayAndHistory(t *testing.T) {
	env := newRunFlowEnv(t, runflow.NewFakeModel(), 0)

	status, body := env.call(http.MethodPost, "/sessions/"+string(testSession)+"/turns",
		`{"operation_id":"request-1","input_operation_id":"input-1"}`)
	if status != http.StatusCreated {
		t.Fatalf("start status = %d; want 201; body=%v", status, body)
	}
	if body["outcome"] != "started" {
		t.Fatalf("outcome = %v; want started", body["outcome"])
	}
	turn := object(t, body, "turn")
	runID := turn["run_id"].(string)
	if turn["turn_id"] == "" || turn["session_id"] != string(testSession) || turn["input_operation_id"] != "input-1" {
		t.Fatalf("turn doc = %v", turn)
	}
	if turn["state"] != "turn-started" {
		t.Fatalf("initial state = %v; want turn-started", turn["state"])
	}
	if turn["ended_at"] != nil || turn["summary"] != "" {
		t.Fatalf("active turn ended_at/summary = %v/%v; want null/empty", turn["ended_at"], turn["summary"])
	}

	// The same input replayed through a different turn-start operation returns
	// the original turn with 200 replayed and calls no second model.
	status, replay := env.call(http.MethodPost, "/sessions/"+string(testSession)+"/turns",
		`{"operation_id":"request-1b","input_operation_id":"input-1"}`)
	if status != http.StatusOK || replay["outcome"] != "replayed" {
		t.Fatalf("replay = %d %v; want 200 replayed", status, replay)
	}
	if got := object(t, replay, "turn")["run_id"]; got != runID {
		t.Fatalf("replay run = %v; want %s", got, runID)
	}
	if got := env.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls after replay = %d; want 1", got)
	}

	found := env.waitState(runID, "completed")
	if got := object(t, found, "turn")["state"]; got != "completed" {
		t.Fatalf("state = %v; want completed", got)
	}
	msgs := found["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("messages = %d; want 1", len(msgs))
	}
	msg := msgs[0].(map[string]any)
	if msg["role"] != "assistant" || msg["state"] != "completed" || msg["text"] == "" || msg["digest"] == "" {
		t.Fatalf("message doc = %v", msg)
	}
	if msg["completed_at"] == nil {
		t.Fatalf("completed message completed_at = nil")
	}

	// History lists the durable turn and message.
	status, history := env.call(http.MethodGet, "/sessions/"+string(testSession)+"/turns", "")
	if status != http.StatusOK || history["outcome"] != "listed" {
		t.Fatalf("history = %d %v; want 200 listed", status, history)
	}
	items := history["turns"].([]any)
	if len(items) != 1 || history["has_more"] != false {
		t.Fatalf("history turns/has_more = %d/%v; want 1/false", len(items), history["has_more"])
	}
	if history["next_cursor"] != nil {
		t.Fatalf("next_cursor = %v; want null", history["next_cursor"])
	}
	historyTurn := object(t, items[0].(map[string]any), "turn")
	if historyTurn["run_id"] != runID || historyTurn["state"] != "completed" {
		t.Fatalf("history turn = %v", historyTurn)
	}

	// The event stream is a static replay of persisted events with contiguous
	// seq and exactly one terminal event, which is last.
	resp := env.request(http.MethodGet, "/runs/"+runID+"/events", "")
	events := readSSE(t, resp)
	if len(events) == 0 {
		t.Fatal("no SSE events")
	}
	for i, ev := range events {
		if ev.ID != int64(i+1) {
			t.Fatalf("event[%d] id = %d; want %d", i, ev.ID, i+1)
		}
		if ev.Data["seq"] != float64(i+1) {
			t.Fatalf("event[%d] data seq = %v", i, ev.Data["seq"])
		}
		if ev.Data["event_id"] != fmt.Sprintf("%s:%d", runID, i+1) {
			t.Fatalf("event[%d] event_id = %v", i, ev.Data["event_id"])
		}
		if ev.Data["run_id"] != runID {
			t.Fatalf("event[%d] run_id = %v", i, ev.Data["run_id"])
		}
	}
	terminals := terminalEvents(events)
	if len(terminals) != 1 || terminals[0].Type != "turn.completed" {
		t.Fatalf("terminals = %v; want exactly [turn.completed]", terminals)
	}
	if last := events[len(events)-1]; last.Type != "turn.completed" {
		t.Fatalf("last event = %s; want turn.completed", last.Type)
	}
	for _, want := range []string{"turn.started", "message.started", "message.delta", "message.completed"} {
		if !hasSSEType(events, want) {
			t.Fatalf("missing event type %s", want)
		}
	}
	if msg := events[1].Data["payload"].(map[string]any); msg["message_id"] == nil {
		t.Fatalf("message.started payload = %v", msg)
	}

	// Reads never call a model or a tool.
	if got := env.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls after reads = %d; want 1", got)
	}
	if got := env.toolCalls.Load(); got != 0 {
		t.Fatalf("tool calls = %d; want 0", got)
	}
	status, health := env.call(http.MethodGet, "/health", "")
	if status != http.StatusOK || health["model_calls"] != float64(1) || health["tool_calls"] != float64(0) {
		t.Fatalf("health = %d %v; want model_calls=1 tool_calls=0", status, health)
	}
}

func TestRunFlowAPIAlias(t *testing.T) {
	env := newRunFlowEnv(t, runflow.NewFakeModel(), 0)
	resp := env.request(http.MethodPost, "/api/sessions/"+string(testSession)+"/turns",
		`{"operation_id":"request-1","input_operation_id":"input-1"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api turns status = %d; want 201", resp.StatusCode)
	}
}

func TestTurnRequiresAdmittedInput(t *testing.T) {
	gate := &fakeGate{lookupFn: func(_ context.Context, _ sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
		return sessioninput.Gap{Reason: sessioninput.GapReasonUnknown, Scope: sessioninput.GapScopeRecord}, nil
	}}
	env := newRunFlowEnvWithGate(t, runflow.NewFakeModel(), 0, gate)

	status, body := env.call(http.MethodPost, "/sessions/"+string(testSession)+"/turns",
		`{"operation_id":"request-1","input_operation_id":"input-unknown"}`)
	assertRefused(t, recorderFromBody(t, status, body), status, "conflict", "input_not_admitted")

	status, history := env.call(http.MethodGet, "/sessions/"+string(testSession)+"/turns", "")
	if status != http.StatusOK || len(history["turns"].([]any)) != 0 {
		t.Fatalf("history after refused turn = %d %v; want empty listed", status, history)
	}
	if got := env.modelCalls.Load(); got != 0 {
		t.Fatalf("model calls = %d; want 0", got)
	}
}

func TestTurnRouteValidation(t *testing.T) {
	env := newRunFlowEnv(t, runflow.NewFakeModel(), 0)
	missingRun := "99999999-9999-4999-8999-999999999999"

	cases := []struct {
		name   string
		method string
		path   string
		body   string
		status int
		code   string
		reason string
	}{
		{"bad session", http.MethodPost, "/sessions/not-a-uuid/turns", `{"operation_id":"r","input_operation_id":"i"}`, 400, "invalid", "invalid_session_id"},
		{"missing fields", http.MethodPost, "/sessions/" + string(testSession) + "/turns", `{"operation_id":"r"}`, 400, "invalid", "missing_field"},
		{"unknown body field", http.MethodPost, "/sessions/" + string(testSession) + "/turns", `{"operation_id":"r","input_operation_id":"i","content_text":"x"}`, 400, "invalid", "unknown_field"},
		{"bad run id", http.MethodGet, "/runs/not-a-uuid", "", 400, "invalid", "invalid_run_id"},
		{"bad stop body", http.MethodPost, "/runs/" + missingRun + "/stop", `{}`, 400, "invalid", "missing_field"},
		{"bad after_seq", http.MethodGet, "/runs/" + missingRun + "/events?after_seq=x", "", 400, "invalid", "invalid_resume_point"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := env.call(tc.method, tc.path, tc.body)
			if status != tc.status || body["outcome"] != "refused" {
				t.Fatalf("%s %s = %d %v; want %d refused", tc.method, tc.path, status, body, tc.status)
			}
			refusal := object(t, body, "refusal")
			if refusal["code"] != tc.code || refusal["reason"] != tc.reason {
				t.Fatalf("refusal = %v; want {%s %s}", refusal, tc.code, tc.reason)
			}
		})
	}

	// A missing run is a normal gap, not an error.
	status, body := env.call(http.MethodGet, "/runs/"+missingRun, "")
	if status != http.StatusOK || body["outcome"] != "gap" {
		t.Fatalf("GET missing run = %d %v; want 200 gap", status, body)
	}
	gap := object(t, body, "gap")
	if gap["reason"] != "unknown" || gap["scope"] != "run" {
		t.Fatalf("gap = %v; want reason=unknown scope=run", gap)
	}
	status, body = env.call(http.MethodPost, "/runs/"+missingRun+"/stop", `{"operation_id":"stop-1"}`)
	if status != http.StatusOK || body["outcome"] != "gap" {
		t.Fatalf("stop missing run = %d %v; want 200 gap", status, body)
	}

	// Conflicting resume sources are a structural error.
	resp := env.request(http.MethodGet, "/runs/"+missingRun+"/events?after_seq=3", "", func(r *http.Request) {
		r.Header.Set("Last-Event-ID", "4")
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("conflicting resume status = %d; want 400", resp.StatusCode)
	}
}

func TestStopHTTPFlow(t *testing.T) {
	env := newRunFlowEnv(t, &runflow.FakeModel{ChunkDelay: 30 * time.Millisecond}, 0)
	runID := env.startTurn("input-1")
	env.waitState(runID, "streaming")

	status, body := env.call(http.MethodPost, "/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	if status != http.StatusAccepted || body["outcome"] != "stop-requested" {
		t.Fatalf("stop = %d %v; want 202 stop-requested", status, body)
	}
	if state := object(t, body, "run")["state"]; state != "stopping" {
		t.Fatalf("state after stop-requested = %v; want stopping", state)
	}

	// The event stream proves the actual stop and never synthesizes completion.
	resp := env.request(http.MethodGet, "/runs/"+runID+"/events", "")
	events := readSSE(t, resp)
	if !hasSSEType(events, "turn.stopping") {
		t.Fatalf("events lack turn.stopping: %v", events)
	}
	terminals := terminalEvents(events)
	if len(terminals) != 1 || terminals[0].Type != "turn.stopped" {
		t.Fatalf("terminals = %v; want exactly [turn.stopped]", terminals)
	}
	if hasSSEType(events, "turn.completed") {
		t.Fatal("stopped run synthesized turn.completed")
	}

	found := env.waitState(runID, "stopped")
	turn := object(t, found, "turn")
	if turn["summary"] == "" {
		t.Fatalf("stopped turn summary = %q; want the produced partial text", turn["summary"])
	}

	// A new stop operation on a stopped run reports stopped without rewriting.
	status, body = env.call(http.MethodPost, "/runs/"+runID+"/stop", `{"operation_id":"stop-2"}`)
	if status != http.StatusOK || body["outcome"] != "stopped" {
		t.Fatalf("late stop = %d %v; want 200 stopped", status, body)
	}
	if state := object(t, body, "run")["state"]; state != "stopped" {
		t.Fatalf("late stop state = %v; want stopped", state)
	}
}

func TestStopAfterCompletedHTTP(t *testing.T) {
	env := newRunFlowEnv(t, runflow.NewFakeModel(), 0)
	runID := env.startTurn("input-1")
	env.waitState(runID, "completed")

	status, body := env.call(http.MethodPost, "/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	if status != http.StatusOK || body["outcome"] != "already-finished" {
		t.Fatalf("stop after completion = %d %v; want 200 already-finished", status, body)
	}
	found := env.waitState(runID, "completed")
	if state := object(t, found, "turn")["state"]; state != "completed" {
		t.Fatalf("state after late stop = %v; want completed", state)
	}
}

func TestSSEResumeUnavailableHTTP(t *testing.T) {
	env := newRunFlowEnv(t, &runflow.FakeModel{ChunkDelay: 25 * time.Millisecond}, 2)
	runID := env.startTurn("input-1")
	env.waitState(runID, "streaming")

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		events, err := env.store.Events(context.Background(), testScope, runflow.RunID(runID), 0)
		if err != nil {
			t.Fatalf("store Events: %v", err)
		}
		if len(events) >= 5 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	resp := env.request(http.MethodGet, "/runs/"+runID+"/events?after_seq=1", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("resume status = %d; want 409", resp.StatusCode)
	}
	body := decodeResponse(t, resp)
	if body["outcome"] != "resume_unavailable" || body["snapshot_required"] != true {
		t.Fatalf("resume body = %v; want resume_unavailable + snapshot_required", body)
	}
	if body["after_seq"] != float64(1) {
		t.Fatalf("resume after_seq = %v; want 1", body["after_seq"])
	}
}

// fakeRunFlow is a RunFlow seam whose StartTurn result is injected. It is used to
// pin the HTTP classification of a storage failure without a real backend and to
// observe the admitted input value the route carries into the turn.
type fakeRunFlow struct {
	startErr   error
	startInput runflow.AdmittedInput

	mu    sync.Mutex
	noted []admittedNote
}

// admittedNote records one NoteAdmittedInput call the host made.
type admittedNote struct {
	scope       sessioninput.Scope
	session     sessioninput.SessionRef
	operationID string
}

func (f *fakeRunFlow) NoteAdmittedInput(scope sessioninput.Scope, session sessioninput.SessionRef, operationID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noted = append(f.noted, admittedNote{scope: scope, session: session, operationID: operationID})
	return 0
}

// notes returns a copy of the recorded epoch notes.
func (f *fakeRunFlow) notes() []admittedNote {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]admittedNote(nil), f.noted...)
}

func (f *fakeRunFlow) StartTurn(_ context.Context, _ sessioninput.Scope, _ sessioninput.SessionRef, _ string, input runflow.AdmittedInput) (runflow.StartResult, error) {
	f.startInput = input
	if f.startErr != nil {
		return runflow.StartResult{}, f.startErr
	}
	return runflow.StartResult{Turn: runflow.Turn{State: runflow.StateTurnStarted}}, nil
}

func (f *fakeRunFlow) GetRun(context.Context, sessioninput.Scope, runflow.RunID) (runflow.TurnView, error) {
	return runflow.TurnView{}, runflow.ErrNotFound
}

func (f *fakeRunFlow) ListTurns(context.Context, sessioninput.Scope, sessioninput.SessionRef, *runflow.Cursor, int) ([]runflow.TurnView, bool, error) {
	return nil, false, nil
}

func (f *fakeRunFlow) Stop(context.Context, sessioninput.Scope, runflow.RunID, string) (runflow.StopReceipt, error) {
	return runflow.StopReceipt{}, runflow.ErrNotFound
}

func (f *fakeRunFlow) OpenStream(context.Context, sessioninput.Scope, runflow.RunID, int64, bool) (runflow.Stream, error) {
	return runflow.Stream{}, runflow.ErrNotFound
}

func newFakeRunHandler(t *testing.T, runs RunFlow) http.Handler {
	t.Helper()
	cfg := validConfig(t, &fakeGate{lookupFn: func(_ context.Context, _ sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
		return testAdmittedReceipt(t, q), nil
	}}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Runs = runs
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h
}

// TestStartTurnFailureClassification is the HTTP-side regression for #253: a
// turn-start commit/storage failure is a 503 unknown/storage, never a 409
// operation_mismatch; only a genuine turn-start operation reuse is a 409.
func TestStartTurnFailureClassification(t *testing.T) {
	const path = "/sessions/" + string(testSession) + "/turns"
	const body = `{"operation_id":"request-1","input_operation_id":"input-1"}`

	t.Run("commit failure is storage unknown", func(t *testing.T) {
		h := newFakeRunHandler(t, &fakeRunFlow{startErr: fmt.Errorf("pgstore: commit turn outcome unknown: connection reset")})
		rec := do(t, h, http.MethodPost, path, body)
		assertUnknown(t, rec, http.StatusServiceUnavailable, "storage")
	})

	t.Run("genuine operation reuse is conflict", func(t *testing.T) {
		h := newFakeRunHandler(t, &fakeRunFlow{startErr: fmt.Errorf("%w: turn-start operation already used for another input", runflow.ErrConflict)})
		rec := do(t, h, http.MethodPost, path, body)
		assertRefused(t, rec, http.StatusConflict, "conflict", "operation_mismatch")
	})
}

// TestStartTurnCarriesAdmittedInputValue pins that the turn-start route takes
// the admitted input value from the admission read-back, never from the request
// body, and that the body cannot replace the admitted content.
func TestStartTurnCarriesAdmittedInputValue(t *testing.T) {
	const path = "/sessions/" + string(testSession) + "/turns"
	runs := &fakeRunFlow{}
	h := newFakeRunHandler(t, runs)

	rec := do(t, h, http.MethodPost, path, `{"operation_id":"request-1","input_operation_id":"input-1"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("start turn = %d; want 201", rec.Code)
	}
	if runs.startInput.OperationID != "input-1" || runs.startInput.Session != testSession {
		t.Fatalf("carried admitted input = %+v; want input-1 of %s", runs.startInput, testSession)
	}
	if runs.startInput.Content.Kind != sessioninput.ContentKindBody || runs.startInput.Content.Text != "admitted input text" {
		t.Fatalf("carried admitted content = %+v; want the admission read-back body", runs.startInput.Content)
	}

	// The request body cannot smuggle replacement content into the turn: any
	// extra field is rejected before the run seam is reached.
	rec = do(t, h, http.MethodPost, path, `{"operation_id":"request-2","input_operation_id":"input-1","content_text":"forged"}`)
	assertRefused(t, rec, http.StatusBadRequest, "invalid", "unknown_field")
}

// delayedEventStore parks the first message.delta after it is committed but
// before the runflow service can publish it. The SSE handler then receives a
// concurrent Stop's later event while the delta is still undelivered, which is
// exactly the commit/publish window #256 closes.
type delayedEventStore struct {
	*runflow.MemoryStore
	deltaCommitted chan struct{}
	releaseDelta   chan struct{}
	once           sync.Once
}

func newDelayedEventStore() *delayedEventStore {
	return &delayedEventStore{
		MemoryStore:    runflow.NewMemoryStore(),
		deltaCommitted: make(chan struct{}),
		releaseDelta:   make(chan struct{}),
	}
}

func (s *delayedEventStore) AppendEvent(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID, draft runflow.EventDraft, transition *runflow.Transition) (runflow.Event, error) {
	ev, err := s.MemoryStore.AppendEvent(ctx, scope, runID, draft, transition)
	if err == nil && ev.Type == runflow.EventMessageDelta {
		s.once.Do(func() {
			close(s.deltaCommitted)
			<-s.releaseDelta
		})
	}
	return ev, err
}

func assertSSEOrder(t *testing.T, events []sseEvent) {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no SSE frames")
	}
	var last int64
	terminals := 0
	for i, ev := range events {
		if ev.ID <= last {
			t.Fatalf("SSE frame[%d] id = %d after %d; real-time delivery must be strictly increasing", i, ev.ID, last)
		}
		last = ev.ID
		if runflow.EventType(ev.Type).Terminal() {
			terminals++
		}
	}
	if terminals != 1 {
		t.Fatalf("terminal SSE frames = %d; want exactly 1", terminals)
	}
	if !runflow.EventType(events[len(events)-1].Type).Terminal() {
		t.Fatalf("last SSE frame = %s; want the terminal event", events[len(events)-1].Type)
	}
}

// TestSSEOrderAcrossCommitAndStop is the end-to-end regression for #256: the SSE
// frames of a live run stay strictly increasing and the terminal event is last
// even when a Stop commits while a delta is between commit and publish.
func TestSSEOrderAcrossCommitAndStop(t *testing.T) {
	durable := newDelayedEventStore()
	env := newRunFlowEnvWithStore(t, durable, durable.MemoryStore, runflow.NewFakeModel(), 0, &fakeGate{
		lookupFn: func(_ context.Context, _ sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
			return testAdmittedReceipt(t, q), nil
		},
	})
	runID := env.startTurn("input-1")

	resp := env.request(http.MethodGet, "/runs/"+runID+"/events", "")
	select {
	case <-durable.deltaCommitted:
	case <-time.After(5 * time.Second):
		t.Fatal("the first message.delta was never committed")
	}

	stopDone := make(chan int)
	go func() {
		req, err := http.NewRequest(http.MethodPost, env.srv.URL+"/runs/"+runID+"/stop", strings.NewReader(`{"operation_id":"stop-1"}`))
		if err != nil {
			stopDone <- 0
			return
		}
		req.Header.Set(InstanceHeader, testInstance)
		req.Header.Set("Content-Type", "application/json")
		resp, err := env.srv.Client().Do(req)
		if err != nil {
			stopDone <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		stopDone <- resp.StatusCode
	}()
	// The fixed service blocks the Stop's commit on the per-run publish lock; the
	// broken one lets it commit and stream turn.stopping while the delta is parked.
	select {
	case <-stopDone:
	case <-time.After(250 * time.Millisecond):
	}
	close(durable.releaseDelta)
	var stopStatus int
	select {
	case stopStatus = <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the parked delta was released")
	}
	if stopStatus != http.StatusAccepted && stopStatus != http.StatusOK {
		t.Fatalf("Stop status = %d; want 202 stop-requested or 200 already-finished", stopStatus)
	}

	// Reading to completion also proves the terminal event closes the stream.
	events := readSSE(t, resp)
	assertSSEOrder(t, events)

	persisted, err := durable.MemoryStore.Events(context.Background(), testScope, runflow.RunID(runID), 0)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(persisted) == 0 || !persisted[len(persisted)-1].Type.Terminal() {
		t.Fatalf("durable log does not end in a terminal event: %v", persisted)
	}
	if want, got := persisted[len(persisted)-1].Type, runflow.EventType(events[len(events)-1].Type); got != want {
		t.Fatalf("SSE terminal = %s; durable terminal = %s", got, want)
	}
}

// recorderFromBody is a small adapter so assertion helpers written for
// httptest.ResponseRecorder can be reused with a decoded body.
func recorderFromBody(t *testing.T, status int, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	rec := httptest.NewRecorder()
	rec.Code = status
	rec.Body.Write(raw)
	return rec
}

// TestAdmitInputNotesNewEpochToRunFlow pins the host wiring for D7: after a
// freshly accepted input admission the host advances the run seam's input epoch,
// so a live run's already-prechecked tool proposals are fenced. A replayed
// admission is not a new input and never fences a live run.
func TestAdmitInputNotesNewEpochToRunFlow(t *testing.T) {
	const opID = "input-2"
	receiptOf := func(req sessioninput.Request) sessioninput.Accepted {
		receipt := testReceipt(t)
		receipt.Identity = req.Identity
		receipt.Binding = req.Binding
		return sessioninput.Accepted{Receipt: receipt}
	}
	body := fmt.Sprintf(`{"contract_version":%q,"operation_id":%q,"premise_basis":"basis-1","content_text":"later input"}`,
		sessioninput.SupportedContractVersion, opID)

	t.Run("fresh admission notes the epoch", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			return receiptOf(req), nil
		}}
		runs := &fakeRunFlow{}
		cfg := validConfig(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
		cfg.Runs = runs
		h, err := NewHandler(cfg)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		rec := do(t, h, http.MethodPost, "/sessions/"+string(testSession)+"/inputs", body)
		if rec.Code != http.StatusOK || decodeBody(t, rec)["outcome"] != "accepted" {
			t.Fatalf("admit = %d %s; want 200 accepted", rec.Code, rec.Body.String())
		}
		notes := runs.notes()
		if len(notes) != 1 {
			t.Fatalf("epoch notes = %+v; want exactly 1", notes)
		}
		if notes[0].scope != testScope || notes[0].session != testSession || notes[0].operationID != opID {
			t.Fatalf("epoch note = %+v; want scope=%s session=%s operation=%s", notes[0], testScope, testSession, opID)
		}
	})

	t.Run("replayed admission does not note", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			accepted := receiptOf(req)
			accepted.Replayed = true
			return accepted, nil
		}}
		runs := &fakeRunFlow{}
		cfg := validConfig(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
		cfg.Runs = runs
		h, err := NewHandler(cfg)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		rec := do(t, h, http.MethodPost, "/sessions/"+string(testSession)+"/inputs", body)
		if rec.Code != http.StatusOK || decodeBody(t, rec)["outcome"] != "replayed" {
			t.Fatalf("admit = %d %s; want 200 replayed", rec.Code, rec.Body.String())
		}
		if notes := runs.notes(); len(notes) != 0 {
			t.Fatalf("replayed admission noted an epoch: %+v", notes)
		}
	})
}
