// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// This file is the M2-C1 host-wiring end-to-end proof (#275): the real
// development HTTP handler in front of the real runflow service and the real
// compiled read-only tool seam, driven by a deterministic fake model that can
// return complete tool proposals. Every production step below crosses the real
// HTTP routes; the test only reads counters and the durable event stream
// afterwards.
//
// The fake model is the test-side model seam; #276 (Router tool_calls
// projection) is deliberately not exercised here.

// e2eStep is one deterministic model round.
type e2eStep func(req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error)

// e2eModel is a deterministic fake model that can return complete tool
// proposals and can block inside Generate so a test interleaves an HTTP input
// admission or Stop at a known point.
type e2eModel struct {
	mu       sync.Mutex
	steps    []e2eStep
	calls    int
	requests []runflow.GenerateRequest
}

func newE2EModel(steps ...e2eStep) *e2eModel { return &e2eModel{steps: steps} }

func (m *e2eModel) ModelIdentity() runflow.ModelIdentity {
	return runflow.ModelIdentity{RequestedModel: "e2e-test-model", Protocol: runflow.ModelProtocolOpenAIChat}
}

func (m *e2eModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.mu.Lock()
	index := m.calls
	m.calls++
	m.requests = append(m.requests, req)
	m.mu.Unlock()
	if index >= len(m.steps) {
		return runflow.GenerateResult{Text: "done"}, nil
	}
	return m.steps[index](req, emit)
}

func (m *e2eModel) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (m *e2eModel) request(index int) runflow.GenerateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests[index]
}

func e2eTextStep(text string) e2eStep {
	return func(_ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if text != "" {
			if err := emit(text); err != nil {
				return runflow.GenerateResult{}, err
			}
		}
		return runflow.GenerateResult{Text: text}, nil
	}
}

func e2eToolStep(calls ...runflow.ToolCall) e2eStep {
	return func(_ runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
		return runflow.GenerateResult{ToolCalls: calls}, nil
	}
}

func e2eReadCall(id, path string) runflow.ToolCall {
	arguments, _ := json.Marshal(map[string]string{"path": path})
	return runflow.ToolCall{ToolCallID: id, Tool: "read_file", Arguments: arguments}
}

// e2eBlockingExecutor blocks the first execution inside Execute, after the
// action admission point has been crossed. It lets a test interleave an HTTP
// Stop or supplementary input exactly at the in-flight edge.
type e2eBlockingExecutor struct {
	inner   runflow.ToolExecutor
	started chan struct{}
	release chan struct{}
	once    sync.Once

	mu    sync.Mutex
	tools []string
}

func newE2EBlockingExecutor(inner runflow.ToolExecutor) *e2eBlockingExecutor {
	return &e2eBlockingExecutor{inner: inner, started: make(chan struct{}), release: make(chan struct{})}
}

func (b *e2eBlockingExecutor) Lookup(tool string) (int, bool) { return b.inner.Lookup(tool) }

func (b *e2eBlockingExecutor) Validate(tool string, arguments json.RawMessage) bool {
	return b.inner.Validate(tool, arguments)
}

// ResolveCapability delegates to the wrapped executor's capability resolver so
// a test wrapper never drops the production tool identity mapping.
func (b *e2eBlockingExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	resolver, ok := b.inner.(runflow.ToolCapabilityResolver)
	if !ok {
		return contracts.CapabilityToolRef{}, "", false
	}
	return resolver.ResolveCapability(tool)
}

func (b *e2eBlockingExecutor) Execute(tool string, arguments json.RawMessage) runflow.ToolExecution {
	b.mu.Lock()
	first := len(b.tools) == 0
	b.tools = append(b.tools, tool)
	b.mu.Unlock()
	if first {
		b.once.Do(func() { close(b.started) })
		<-b.release
	}
	return b.inner.Execute(tool, arguments)
}

func (b *e2eBlockingExecutor) executed() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.tools...)
}

// e2eToolRoot creates one temporary workspace root with readable text files and
// a secret file the compiled policy must never list, search or read.
func e2eToolRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"a.txt":        "alpha hello\n",
		"b.txt":        "beta hello\n",
		"nested/c.txt": "gamma hello\n",
		".env":         "SECRET=1\n",
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("mkdir for %s: %v", name, err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return root
}

func mustToolSeam(t *testing.T, root string) ToolSeam {
	t.Helper()
	authorizer, caller := fixtureToolHostCapability()
	seam, err := BuildToolSeam(ToolHostConfig{WorkspaceRoot: root, Capability: authorizer, CapabilityCaller: caller}, testScope)
	if err != nil {
		t.Fatalf("BuildToolSeam: %v", err)
	}
	if !seam.Enabled() {
		t.Fatal("BuildToolSeam returned a disabled seam for a configured root")
	}
	return seam
}

// newToolE2EGate serves the two read paths this test needs: the admitted-input
// read-back for the turn-start route and a fresh admission for the
// supplementary-input route. Both stay inside the trusted test scope/session.
func newToolE2EGate(t *testing.T) *fakeGate {
	t.Helper()
	admittedReceipt := func(identity sessioninput.Identity) sessioninput.Receipt {
		content, err := sessioninput.BodyContent("admitted input text")
		if err != nil {
			t.Fatalf("BodyContent: %v", err)
		}
		return sessioninput.Receipt{
			Identity: identity,
			Session:  testSession,
			Binding:  sessioninput.ContentBinding{Target: sessioninput.NewSessionTarget(), Content: content},
		}
	}
	return &fakeGate{
		lookupFn: func(_ context.Context, _ sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
			return sessioninput.Found{Receipt: admittedReceipt(q.Identity)}, nil
		},
		admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Accepted{Receipt: sessioninput.Receipt{
				Identity:   req.Identity,
				Session:    testSession,
				Binding:    req.Binding,
				AcceptedAt: time.Now().UTC(),
			}}, nil
		},
	}
}

// newRunFlowEnvWithToolSeam is newRunFlowEnvWithGate plus the M2 read-only tool
// executor/permit injected into the real run service.
func newRunFlowEnvWithToolSeam(t *testing.T, model runflow.Model, executor runflow.ToolExecutor, permit *runflow.ToolPermit, gate Gate) *runFlowEnv {
	t.Helper()
	memory := runflow.NewMemoryStore()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	svc, err := runflow.NewService(runflow.Config{
		Store:            memory,
		Model:            model,
		Counters:         runflow.Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ToolExecutor:     executor,
		ToolPermit:       permit,
		Capability:       &fixtureCapabilityAuthorizer{},
		CapabilityCaller: testTrustedCaller(),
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
		svc.Close()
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

// admitSupplementaryInput admits one more input for an existing session over the
// real HTTP route, which is what advances the run seam's input epoch.
func (e *runFlowEnv) admitSupplementaryInput(session sessioninput.SessionRef, operationID string) (int, map[string]any) {
	e.t.Helper()
	body := fmt.Sprintf(`{"contract_version":%q,"operation_id":%q,"premise_basis":"basis-1","content_text":"supplementary input"}`,
		sessioninput.SupportedContractVersion, operationID)
	return e.call(http.MethodPost, "/sessions/"+string(session)+"/inputs", body)
}

// completedEvents reads the full SSE replay of a finished run over HTTP.
func (e *runFlowEnv) completedEvents(runID string) []sseEvent {
	e.t.Helper()
	resp := e.request(http.MethodGet, "/runs/"+runID+"/events", "")
	return readSSE(e.t, resp)
}

func toolSettledByCallID(t *testing.T, events []sseEvent) map[string]map[string]any {
	t.Helper()
	records := make(map[string]map[string]any)
	for _, ev := range events {
		if ev.Type != string(runflow.EventToolCallSettled) {
			continue
		}
		payload, ok := ev.Data["payload"].(map[string]any)
		if !ok {
			t.Fatalf("tool_call.settled payload = %v; want an object", ev.Data["payload"])
		}
		callID, _ := payload["tool_call_id"].(string)
		if callID == "" {
			t.Fatalf("tool_call.settled payload has no tool_call_id: %v", payload)
		}
		records[callID] = payload
	}
	return records
}

func toolBatchPayloads(t *testing.T, events []sseEvent) []map[string]any {
	t.Helper()
	payloads := make([]map[string]any, 0)
	for _, ev := range events {
		if ev.Type != string(runflow.EventToolBatchSettled) {
			continue
		}
		payload, ok := ev.Data["payload"].(map[string]any)
		if !ok {
			t.Fatalf("tool_batch.settled payload = %v; want an object", ev.Data["payload"])
		}
		payloads = append(payloads, payload)
	}
	return payloads
}

func assertToolDisposition(t *testing.T, record map[string]any, disposition, reason string) {
	t.Helper()
	if record == nil {
		t.Fatalf("missing tool_call.settled record for disposition %s/%s", disposition, reason)
	}
	if record["tool_disposition"] != disposition {
		t.Fatalf("tool disposition = %v; want %s (record %v)", record["tool_disposition"], disposition, record)
	}
	gotReason, _ := record["reason"].(string)
	if gotReason != reason {
		t.Fatalf("tool reason = %q; want %q (record %v)", gotReason, reason, record)
	}
	if disposition == string(runflow.ToolExecuted) {
		return
	}
	result, _ := record["result"].(map[string]any)
	if result == nil || result["error"] == nil {
		t.Fatalf("non-executed record lacks a structured error: %v", record)
	}
	if record["output_ref"] != nil {
		t.Fatalf("non-executed record carries an output ref: %v", record)
	}
}

// TestToolE2EHTTPReadOnlyToolsExecute proves AC2's positive half end to end: a
// fake model proposes list/search/read over the real dev HTTP turn route, the
// real compiled read-only seam executes all three inside the host-injected root,
// and the paired canonical outputs come back to the model.
func TestToolE2EHTTPReadOnlyToolsExecute(t *testing.T) {
	root := e2eToolRoot(t)
	seam := mustToolSeam(t, root)
	model := newE2EModel(
		e2eToolStep(
			runflow.ToolCall{ToolCallID: "call-list", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)},
			runflow.ToolCall{ToolCallID: "call-search", Tool: "search_text", Arguments: json.RawMessage(`{"query":"hello","path":"."}`)},
			runflow.ToolCall{ToolCallID: "call-read", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`)},
		),
		e2eTextStep("answer"),
	)
	env := newRunFlowEnvWithToolSeam(t, model, seam.Executor, seam.Permit, newToolE2EGate(t))
	runID := env.startTurn("input-1")
	env.waitState(runID, "completed")

	if got := env.modelCalls.Load(); got != 2 {
		t.Fatalf("model calls = %d; want 2 (tool round + final)", got)
	}
	if got := env.toolCalls.Load(); got != 3 {
		t.Fatalf("tool calls = %d; want 3", got)
	}
	status, health := env.call(http.MethodGet, "/health", "")
	if status != http.StatusOK || health["tool_calls"] != float64(3) {
		t.Fatalf("health = %d %v; want tool_calls=3", status, health)
	}

	events := env.completedEvents(runID)
	settled := toolSettledByCallID(t, events)
	if len(settled) != 3 {
		t.Fatalf("tool_call.settled records = %d; want 3", len(settled))
	}
	for _, callID := range []string{"call-list", "call-search", "call-read"} {
		assertToolDisposition(t, settled[callID], string(runflow.ToolExecuted), "")
		if settled[callID]["output_ref"] == nil || settled[callID]["output_bytes"] == float64(0) {
			t.Fatalf("%s record lacks an output reference: %v", callID, settled[callID])
		}
		if settled[callID]["permit_version"] != float64(1) {
			t.Fatalf("%s permit_version = %v; want 1", callID, settled[callID]["permit_version"])
		}
	}
	batches := toolBatchPayloads(t, events)
	if len(batches) != 1 || batches[0]["partial"] != false {
		t.Fatalf("tool batches = %v; want one non-partial batch", batches)
	}

	// The model's next round received the paired canonical outputs, so the test
	// can prove list/search/read actually produced their content.
	second := model.request(1)
	if len(second.ToolBatches) != 1 || len(second.ToolBatches[0].Results) != 3 {
		t.Fatalf("second round tool batches = %+v; want one batch of three results", second.ToolBatches)
	}
	outputs := make(map[string]map[string]any, 3)
	for _, result := range second.ToolBatches[0].Results {
		var output map[string]any
		if err := json.Unmarshal(result.Output, &output); err != nil {
			t.Fatalf("decode %s output: %v", result.ToolCallID, err)
		}
		outputs[result.ToolCallID] = output
	}

	entries, _ := outputs["call-list"]["entries"].([]any)
	listed := make(map[string]bool, len(entries))
	for _, entry := range entries {
		item, _ := entry.(map[string]any)
		if path, ok := item["path"].(string); ok {
			listed[path] = true
		}
	}
	for _, want := range []string{"a.txt", "b.txt", "nested"} {
		if !listed[want] {
			t.Fatalf("list_files entries = %v; want %s", listed, want)
		}
	}
	if listed[".env"] {
		t.Fatal("list_files leaked the excluded secret file")
	}

	matches, _ := outputs["call-search"]["matches"].([]any)
	found := false
	for _, match := range matches {
		item, _ := match.(map[string]any)
		text, _ := item["text"].(string)
		if item["path"] == "a.txt" && strings.Contains(text, "hello") {
			found = true
		}
	}
	if !found {
		t.Fatalf("search_text matches = %v; want a hello match in a.txt", matches)
	}

	if got := outputs["call-read"]["content"]; got != "alpha hello\n" {
		t.Fatalf("read_file content = %q; want %q", got, "alpha hello\n")
	}
	if outputs["call-read"]["truncated"] != false {
		t.Fatalf("read_file truncated = %v; want false", outputs["call-read"]["truncated"])
	}

	terminals := terminalEvents(events)
	if len(terminals) != 1 || terminals[0].Type != "turn.completed" {
		t.Fatalf("terminals = %v; want exactly [turn.completed]", terminals)
	}
	if last := events[len(events)-1]; last.Type != "turn.completed" {
		t.Fatalf("last event = %s; want turn.completed", last.Type)
	}
}

// TestToolE2EHTTPRootOutsideSecretAndSymlinkAreRefused proves AC2's negative
// half end to end: an escape path, an absolute path, a secret file and a
// root-escaping symlink are each closed as the honest non-success disposition
// and nothing is executed.
func TestToolE2EHTTPRootOutsideSecretAndSymlinkAreRefused(t *testing.T) {
	root := e2eToolRoot(t)
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside secret\n"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "escape.txt")); err != nil {
		// The root-escaping symlink is part of this acceptance-grade negative
		// case: an environment that cannot create one must skip explicitly
		// instead of passing a silently narrower case.
		t.Skipf("root-escaping symlink case needs symlink support and the host refused to create one: %v", err)
	}
	seam := mustToolSeam(t, root)

	calls := []runflow.ToolCall{
		{ToolCallID: "call-parent", Tool: "read_file", Arguments: json.RawMessage(`{"path":"../outside.txt"}`)},
		{ToolCallID: "call-absolute", Tool: "read_file", Arguments: json.RawMessage(`{"path":"/etc/hosts"}`)},
		{ToolCallID: "call-secret", Tool: "read_file", Arguments: json.RawMessage(`{"path":".env"}`)},
		{ToolCallID: "call-symlink", Tool: "read_file", Arguments: json.RawMessage(`{"path":"escape.txt"}`)},
	}
	model := newE2EModel(e2eToolStep(calls...), e2eTextStep("answer"))
	env := newRunFlowEnvWithToolSeam(t, model, seam.Executor, seam.Permit, newToolE2EGate(t))
	runID := env.startTurn("input-1")
	env.waitState(runID, "completed")

	settled := toolSettledByCallID(t, env.completedEvents(runID))
	for callID, record := range settled {
		if record["tool_disposition"] == string(runflow.ToolExecuted) {
			t.Fatalf("%s was executed; every out-of-policy proposal must be refused", callID)
		}
		if result, _ := record["result"].(map[string]any); result == nil || result["output"] != nil {
			t.Fatalf("%s result = %v; want a structured error and no output", callID, record["result"])
		}
	}
	assertToolDisposition(t, settled["call-parent"], string(runflow.ToolUnavailable), runflow.ToolReasonRootOutside)
	assertToolDisposition(t, settled["call-absolute"], string(runflow.ToolUnavailable), runflow.ToolReasonRootOutside)
	assertToolDisposition(t, settled["call-secret"], string(runflow.ToolDenied), "secret_path")
	assertToolDisposition(t, settled["call-symlink"], string(runflow.ToolUnavailable), runflow.ToolReasonRootOutside)
}

// TestToolE2EHTTPSupplementaryInputExpiresOldProposal proves AC3 end to end: a
// fresh input admitted over the real HTTP route advances the input epoch, so the
// already-prechecked old proposal is closed as expired and never executed, while
// the re-proposed call against the new epoch executes.
func TestToolE2EHTTPSupplementaryInputExpiresOldProposal(t *testing.T) {
	root := e2eToolRoot(t)
	seam := mustToolSeam(t, root)
	executor := newE2EBlockingExecutor(seam.Executor)
	model := newE2EModel(
		e2eToolStep(e2eReadCall("call-1", "a.txt"), e2eReadCall("call-2", "b.txt")),
		e2eToolStep(e2eReadCall("call-3", "b.txt")),
		e2eTextStep("answer"),
	)
	env := newRunFlowEnvWithToolSeam(t, model, executor, seam.Permit, newToolE2EGate(t))
	runID := env.startTurn("input-1")
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first tool call never reached execution")
	}

	status, body := env.admitSupplementaryInput(testSession, "input-2")
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("supplementary input = %d %v; want 200 accepted", status, body)
	}
	close(executor.release)
	env.waitState(runID, "completed")

	events := env.completedEvents(runID)
	settled := toolSettledByCallID(t, events)
	assertToolDisposition(t, settled["call-1"], string(runflow.ToolExecuted), "")
	assertToolDisposition(t, settled["call-2"], string(runflow.ToolExpired), runflow.ToolReasonInputSuperseded)
	assertToolDisposition(t, settled["call-3"], string(runflow.ToolExecuted), "")
	if got := len(executor.executed()); got != 2 {
		t.Fatalf("executor ran %d calls; want 2 (a.txt in flight, b.txt re-proposed)", got)
	}
	if got := env.toolCalls.Load(); got != 2 {
		t.Fatalf("tool calls = %d; want 2", got)
	}
	// The model was told call-2 expired, so it could re-propose against the new
	// input epoch; the re-proposal is a separate call, never a reused approval.
	second := model.request(1)
	if len(second.ToolBatches) != 1 || len(second.ToolBatches[0].Results) != 2 {
		t.Fatalf("second round tool batches = %+v; want one batch of two results", second.ToolBatches)
	}
	if got := second.ToolBatches[0].Results[1]; got.ToolCallID != "call-2" || got.ToolDisposition != runflow.ToolExpired {
		t.Fatalf("model saw %+v for call-2; want expired", got)
	}
}

// TestToolE2EHTTPStopBeforeActionCancels proves AC4's first half end to end: a
// Stop accepted over HTTP before the tool action admission point closes every
// proposal as cancelled and executes nothing; the turn terminates as stopped.
func TestToolE2EHTTPStopBeforeActionCancels(t *testing.T) {
	root := e2eToolRoot(t)
	seam := mustToolSeam(t, root)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	model := newE2EModel(
		func(_ runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
			once.Do(func() { close(started) })
			<-release
			return runflow.GenerateResult{ToolCalls: []runflow.ToolCall{
				e2eReadCall("call-1", "a.txt"),
				e2eReadCall("call-2", "b.txt"),
			}}, nil
		},
		e2eTextStep("answer"),
	)
	env := newRunFlowEnvWithToolSeam(t, model, seam.Executor, seam.Permit, newToolE2EGate(t))
	runID := env.startTurn("input-1")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the model never started")
	}

	status, body := env.call(http.MethodPost, "/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	if status != http.StatusAccepted || body["outcome"] != "stop-requested" {
		t.Fatalf("stop = %d %v; want 202 stop-requested", status, body)
	}
	close(release)
	env.waitState(runID, "stopped")

	if got := env.toolCalls.Load(); got != 0 {
		t.Fatalf("tool calls = %d; want 0 (Stop before the action point)", got)
	}
	events := env.completedEvents(runID)
	settled := toolSettledByCallID(t, events)
	for _, callID := range []string{"call-1", "call-2"} {
		assertToolDisposition(t, settled[callID], string(runflow.ToolCancelled), runflow.ToolReasonStopBeforeAction)
	}
	terminals := terminalEvents(events)
	if len(terminals) != 1 || terminals[0].Type != "turn.stopped" {
		t.Fatalf("terminals = %v; want exactly [turn.stopped]", terminals)
	}
	if hasSSEType(events, "turn.completed") {
		t.Fatal("stopped run synthesized turn.completed")
	}
}

// TestToolE2EHTTPStopDuringExecutionSettlesExecuted proves AC4's second half end
// to end: a Stop accepted while the read-only call is in flight lets that call
// settle honestly as executed, and the turn terminates as stopped without
// rewriting the call as cancelled.
func TestToolE2EHTTPStopDuringExecutionSettlesExecuted(t *testing.T) {
	root := e2eToolRoot(t)
	seam := mustToolSeam(t, root)
	executor := newE2EBlockingExecutor(seam.Executor)
	model := newE2EModel(e2eToolStep(e2eReadCall("call-1", "a.txt")), e2eTextStep("answer"))
	env := newRunFlowEnvWithToolSeam(t, model, executor, seam.Permit, newToolE2EGate(t))
	runID := env.startTurn("input-1")
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the tool call never reached execution")
	}

	status, body := env.call(http.MethodPost, "/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	if status != http.StatusAccepted || body["outcome"] != "stop-requested" {
		t.Fatalf("stop = %d %v; want 202 stop-requested", status, body)
	}
	close(executor.release)
	env.waitState(runID, "stopped")

	events := env.completedEvents(runID)
	settled := toolSettledByCallID(t, events)
	assertToolDisposition(t, settled["call-1"], string(runflow.ToolExecuted), "")
	if got := len(executor.executed()); got != 1 {
		t.Fatalf("executor ran %d calls; want 1", got)
	}
	if got := env.toolCalls.Load(); got != 1 {
		t.Fatalf("tool calls = %d; want 1", got)
	}
	if got := model.callCount(); got != 1 {
		t.Fatalf("model calls = %d; want 1 (Stop ends the loop, no old proposal re-run)", got)
	}
	terminals := terminalEvents(events)
	if len(terminals) != 1 || terminals[0].Type != "turn.stopped" {
		t.Fatalf("terminals = %v; want exactly [turn.stopped]", terminals)
	}
}

// TestToolE2EHTTPMissingToolSeamFailsClosed proves AC1 end to end: without an
// injected workspace root/permit the host closes every tool proposal as
// unavailable and executes nothing, while an M1 text-only turn is unchanged.
func TestToolE2EHTTPMissingToolSeamFailsClosed(t *testing.T) {
	t.Run("no executor and no permit", func(t *testing.T) {
		model := newE2EModel(e2eToolStep(e2eReadCall("call-1", "a.txt")), e2eTextStep("answer"))
		env := newRunFlowEnvWithToolSeam(t, model, nil, nil, newToolE2EGate(t))
		runID := env.startTurn("input-1")
		env.waitState(runID, "completed")

		settled := toolSettledByCallID(t, env.completedEvents(runID))
		assertToolDisposition(t, settled["call-1"], string(runflow.ToolUnavailable), runflow.ToolReasonExecutorUnavailable)
		if got := env.toolCalls.Load(); got != 0 {
			t.Fatalf("tool calls = %d; want 0", got)
		}
		if got := model.callCount(); got != 2 {
			t.Fatalf("model calls = %d; want 2 (refused round then text)", got)
		}
	})

	t.Run("executor without permit", func(t *testing.T) {
		root := e2eToolRoot(t)
		seam := mustToolSeam(t, root)
		model := newE2EModel(e2eToolStep(e2eReadCall("call-1", "a.txt")), e2eTextStep("answer"))
		env := newRunFlowEnvWithToolSeam(t, model, seam.Executor, nil, newToolE2EGate(t))
		runID := env.startTurn("input-1")
		env.waitState(runID, "completed")

		settled := toolSettledByCallID(t, env.completedEvents(runID))
		assertToolDisposition(t, settled["call-1"], string(runflow.ToolUnavailable), runflow.ToolReasonPermitUnavailable)
		if got := env.toolCalls.Load(); got != 0 {
			t.Fatalf("tool calls = %d; want 0", got)
		}
	})

	t.Run("M1 text path unchanged", func(t *testing.T) {
		env := newRunFlowEnvWithToolSeam(t, runflow.NewFakeModel(), nil, nil, newToolE2EGate(t))
		runID := env.startTurn("input-1")
		env.waitState(runID, "completed")

		if got := env.modelCalls.Load(); got != 1 {
			t.Fatalf("model calls = %d; want 1", got)
		}
		if got := env.toolCalls.Load(); got != 0 {
			t.Fatalf("tool calls = %d; want 0", got)
		}
		if records := toolSettledByCallID(t, env.completedEvents(runID)); len(records) != 0 {
			t.Fatalf("text-only turn produced tool records: %v", records)
		}
	})
}
