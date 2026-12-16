// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
)

// scriptedStep is one deterministic model round. It receives the request (so a
// test can assert the paired tool batches) and may block to interleave a Stop or
// a supplementary input.
type scriptedStep func(req GenerateRequest, emit func(string) error) (GenerateResult, error)

type scriptedModel struct {
	mu       sync.Mutex
	steps    []scriptedStep
	calls    int
	requests []GenerateRequest
}

func newScriptedModel(steps ...scriptedStep) *scriptedModel {
	return &scriptedModel{steps: steps}
}

func (m *scriptedModel) Generate(_ context.Context, req GenerateRequest, emit func(string) error) (GenerateResult, error) {
	m.mu.Lock()
	index := m.calls
	m.calls++
	m.requests = append(m.requests, req)
	m.mu.Unlock()
	if index >= len(m.steps) {
		return GenerateResult{Text: "done"}, nil
	}
	return m.steps[index](req, emit)
}

func (m *scriptedModel) ModelIdentity() ModelIdentity {
	return ModelIdentity{RequestedModel: "scripted-test-model", Protocol: ModelProtocolOpenAIChat}
}

func (m *scriptedModel) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (m *scriptedModel) request(index int) GenerateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests[index]
}

func textStep(text string) scriptedStep {
	return func(_ GenerateRequest, emit func(string) error) (GenerateResult, error) {
		if text != "" {
			if err := emit(text); err != nil {
				return GenerateResult{}, err
			}
		}
		return GenerateResult{Text: text}, nil
	}
}

func toolStep(calls ...ToolCall) scriptedStep {
	return func(_ GenerateRequest, _ func(string) error) (GenerateResult, error) {
		return GenerateResult{ToolCalls: calls}, nil
	}
}

func readFileCall(id, path string) ToolCall {
	return ToolCall{ToolCallID: id, Tool: "read_file", Arguments: json.RawMessage(`{"path":"` + path + `"}`)}
}

// newToolHarness wires a run service with the M2-A tools seam and a range
// permit. It uses the real memory store so records are read back from the
// durable event log, never from the execution path.
func newToolHarness(t *testing.T, model Model, executor ToolExecutor, permit *ToolPermit, maxRounds int) *harness {
	t.Helper()
	return newToolHarnessWithStore(t, NewMemoryStore(), model, executor, permit, maxRounds)
}

// newToolHarnessWithStore is newToolHarness with an injectable Store seam: a
// test can wrap MemoryStore to fail a specific durable append.
func newToolHarnessWithStore(t *testing.T, store Store, model Model, executor ToolExecutor, permit *ToolPermit, maxRounds int) *harness {
	t.Helper()
	modelCalls := &atomic.Int64{}
	toolCalls := &atomic.Int64{}
	svc, err := newLegacyServiceForTest(Config{
		Store:         store,
		Model:         model,
		Counters:      Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
		ToolExecutor:  executor,
		ToolPermit:    permit,
		MaxToolRounds: maxRounds,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return &harness{svc: svc, store: store, modelCalls: modelCalls, toolCalls: toolCalls}
}

// readOnlyPermit returns the host range permit over the three M2-A tools.
func readOnlyPermit() *ToolPermit {
	return &ToolPermit{
		Scope:   testScope,
		Version: 1,
		RootRef: "workspace-1",
		Tools:   []string{"list_files", "search_text", "read_file"},
	}
}

// readOnlyExecutor builds the real compiled M2-A table over a temporary root
// containing a.txt, b.txt and nested/.
func readOnlyExecutor(t *testing.T) (ToolExecutor, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha hello"), 0o600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("beta hello"), 0o600); err != nil {
		t.Fatalf("write b.txt: %v", err)
	}
	table, err := tools.NewRoot(root)
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	compiled, err := tools.New(table)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	return NewToolsExecutor(compiled), root
}

func (h *harness) toolCallRecords(t *testing.T, runID RunID) []toolCallRecord {
	t.Helper()
	records := make([]toolCallRecord, 0)
	for _, event := range h.events(t, runID) {
		if event.Type != EventToolCallSettled {
			continue
		}
		var record toolCallRecord
		if err := json.Unmarshal(event.Payload, &record); err != nil {
			t.Fatalf("decode tool call record: %v (payload %s)", err, event.Payload)
		}
		records = append(records, record)
	}
	return records
}

func (h *harness) toolBatchRecords(t *testing.T, runID RunID) []toolBatchRecord {
	t.Helper()
	records := make([]toolBatchRecord, 0)
	for _, event := range h.events(t, runID) {
		if event.Type != EventToolBatchSettled {
			continue
		}
		var record toolBatchRecord
		if err := json.Unmarshal(event.Payload, &record); err != nil {
			t.Fatalf("decode tool batch record: %v", err)
		}
		records = append(records, record)
	}
	return records
}

func toolRecordByCallID(t *testing.T, records []toolCallRecord, callID string) toolCallRecord {
	t.Helper()
	for _, record := range records {
		if record.ToolCallID == callID {
			return record
		}
	}
	t.Fatalf("no tool call record for %q in %+v", callID, records)
	return toolCallRecord{}
}

func TestToolRoundExecutesPermittedReadOnlyCall(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	model := newScriptedModel(
		toolStep(readFileCall("call-1", "a.txt")),
		textStep("answer"),
	)
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	if got := h.toolCalls.Load(); got != 1 {
		t.Fatalf("tool calls = %d; want 1", got)
	}
	if got := h.modelCalls.Load(); got != 2 {
		t.Fatalf("model calls = %d; want 2 (tool round + final)", got)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 1 {
		t.Fatalf("tool call records = %d; want 1", len(records))
	}
	record := records[0]
	if record.ToolDisposition != ToolExecuted || record.Reason != "" {
		t.Fatalf("record = %+v; want executed with no reason", record)
	}
	if record.Tool != "read_file" || record.Fingerprint == "" || record.ProposalVersion == 0 || record.PermitVersion != 1 {
		t.Fatalf("record binding fields = %+v", record)
	}
	if record.OutputRef == "" || record.OutputBytes == 0 {
		t.Fatalf("executed record has no output ref: %+v", record)
	}
	if record.Partial {
		t.Fatal("single-call batch must never be partial")
	}
	if record.Result.ToolCallID != "call-1" || record.Result.ToolDisposition != ToolExecuted {
		t.Fatalf("synthetic result = %+v", record.Result)
	}
	if record.Result.Error != nil {
		t.Fatalf("executed result carries an error: %+v", record.Result)
	}
	if !strings.Contains(string(record.Result.Output), "alpha hello") {
		t.Fatalf("output = %s; want content of a.txt", record.Result.Output)
	}
	batches := h.toolBatchRecords(t, turn.RunID)
	if len(batches) != 1 || batches[0].Partial || batches[0].Executed != 1 || batches[0].Calls != 1 {
		t.Fatalf("batch records = %+v", batches)
	}
	// The next model call receives the paired synthetic result, not a bare
	// success boolean.
	second := model.request(1)
	if len(second.ToolBatches) != 1 || len(second.ToolBatches[0].Results) != 1 {
		t.Fatalf("model tool batches = %+v", second.ToolBatches)
	}
	if got := second.ToolBatches[0].Results[0]; got.ToolCallID != "call-1" || got.ToolDisposition != ToolExecuted {
		t.Fatalf("model paired result = %+v", got)
	}
}

func TestToolPrecheckRefusalsAreDistinct(t *testing.T) {
	read := readFileCall("call-1", "a.txt")
	cases := []struct {
		name        string
		call        ToolCall
		permit      *ToolPermit
		executor    bool
		disposition ToolDisposition
		reason      string
		attempts    int64
	}{
		{name: "tool not permitted", call: read, permit: &ToolPermit{Scope: testScope, Version: 1, Tools: []string{"list_files"}}, executor: true, disposition: ToolDenied, reason: ToolReasonToolNotPermitted},
		{name: "unregistered tool", call: ToolCall{ToolCallID: "call-1", Tool: "write_file", Arguments: json.RawMessage(`{}`)}, permit: readOnlyPermit(), executor: true, disposition: ToolUnavailable, reason: ToolReasonToolUnregistered},
		{name: "invalid arguments", call: ToolCall{ToolCallID: "call-1", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt","offset_bytes":-1}`)}, permit: readOnlyPermit(), executor: true, disposition: ToolDenied, reason: ToolReasonInvalidArguments},
		{name: "outside root", call: readFileCall("call-1", "../escape.txt"), permit: readOnlyPermit(), executor: true, disposition: ToolUnavailable, reason: ToolReasonRootOutside, attempts: 1},
		{name: "permit missing", call: read, permit: nil, executor: true, disposition: ToolUnavailable, reason: ToolReasonPermitUnavailable},
		{name: "executor missing", call: read, permit: readOnlyPermit(), executor: false, disposition: ToolUnavailable, reason: ToolReasonExecutorUnavailable},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var executor ToolExecutor
			if testCase.executor {
				built, _ := readOnlyExecutor(t)
				executor = built
			}
			model := newScriptedModel(toolStep(testCase.call), textStep("answer"))
			h := newToolHarness(t, model, executor, testCase.permit, 0)
			turn := h.start(t, testSession, "request-1", "input-1")
			view := h.waitTerminal(t, turn.RunID)
			if view.Turn.State != StateCompleted {
				t.Fatalf("state = %s; want completed after a refused read", view.Turn.State)
			}
			if got := h.toolCalls.Load(); got != testCase.attempts {
				t.Fatalf("tool calls = %d; want %d", got, testCase.attempts)
			}
			record := toolRecordByCallID(t, h.toolCallRecords(t, turn.RunID), "call-1")
			if record.ToolDisposition != testCase.disposition || record.Reason != testCase.reason {
				t.Fatalf("record = %s/%s; want %s/%s", record.ToolDisposition, record.Reason, testCase.disposition, testCase.reason)
			}
			// The synthetic result never fills a success field.
			payload := rawRecord(t, h, turn.RunID, "call-1")
			result, ok := payload["result"].(map[string]any)
			if !ok {
				t.Fatalf("record result is not an object: %v", payload["result"])
			}
			if _, found := result["output"]; found {
				t.Fatalf("refused result carries output: %v", result)
			}
			if _, found := result["ok"]; found {
				t.Fatalf("refused result carries a success field: %v", result)
			}
			if _, found := result["error"]; !found {
				t.Fatalf("refused result has no structured error: %v", result)
			}
			if _, found := payload["tool_disposition"]; !found {
				t.Fatalf("record has no tool_disposition field: %v", payload)
			}
		})
	}
}

// rawRecord decodes one tool call record payload into a generic map so a test
// can assert which JSON fields exist, not merely what the Go struct holds.
func rawRecord(t *testing.T, h *harness, runID RunID, callID string) map[string]any {
	t.Helper()
	for _, event := range h.events(t, runID) {
		if event.Type != EventToolCallSettled {
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(event.Payload, &payload); err != nil {
			t.Fatalf("decode record payload: %v", err)
		}
		if payload["tool_call_id"] == callID {
			return payload
		}
	}
	t.Fatalf("no record payload for %q", callID)
	return nil
}

func TestApprovalBindsFingerprintAndVersion(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	permit := readOnlyPermit()
	proposal, precheck := legacyPrecheckToolCall(context.Background(), readFileCall("call-1", "a.txt"), executor, permit, testScope, 0, 1, nil)
	if !precheck.Admitted {
		t.Fatalf("precheck = %+v; want admitted", precheck)
	}
	approval := RangeApproval(proposal)
	if !approval.Binds(proposal) {
		t.Fatal("range approval does not bind its own proposal")
	}
	if approval.Fingerprint == "" || approval.ProposalVersion != 1 || approval.PermitVersion != 1 {
		t.Fatalf("approval is not bound to fingerprint/version: %+v", approval)
	}

	changedVersion := proposal
	changedVersion.Version++
	if approval.Binds(changedVersion) {
		t.Fatal("a changed proposal version still binds the old approval")
	}
	changedFingerprint := proposal
	changedFingerprint.Fingerprint = "sha256:changed"
	if approval.Binds(changedFingerprint) {
		t.Fatal("a changed fingerprint still binds the old approval")
	}
	changedPermit := proposal
	changedPermit.PermitVersion++
	if approval.Binds(changedPermit) {
		t.Fatal("a changed permit version still binds the old approval")
	}

	// A bare approved=true cannot substitute for the binding: an allowed
	// decision with a different fingerprint is stale.
	stale := ToolApproval{ToolCallID: proposal.ToolCallID, Fingerprint: "sha256:other", ProposalVersion: proposal.Version, PermitVersion: proposal.PermitVersion, Decision: ToolApprovalAllowed}
	if stale.Binds(proposal) {
		t.Fatal("an approval for another fingerprint binds this proposal")
	}
}

func TestFingerprintTracksArgumentsAndInputEpoch(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	permit := readOnlyPermit()
	first, _ := legacyPrecheckToolCall(context.Background(), ToolCall{ToolCallID: "call-1", Tool: "search_text", Arguments: json.RawMessage(`{"query":"hello","path":"."}`)}, executor, permit, testScope, 0, 1, nil)
	reordered, _ := legacyPrecheckToolCall(context.Background(), ToolCall{ToolCallID: "call-1", Tool: "search_text", Arguments: json.RawMessage(`{"path":".","query":"hello"}`)}, executor, permit, testScope, 0, 2, nil)
	if first.Fingerprint != reordered.Fingerprint {
		t.Fatalf("canonical arguments changed the fingerprint: %s vs %s", first.Fingerprint, reordered.Fingerprint)
	}
	changed, _ := legacyPrecheckToolCall(context.Background(), ToolCall{ToolCallID: "call-1", Tool: "search_text", Arguments: json.RawMessage(`{"query":"other","path":"."}`)}, executor, permit, testScope, 1, 3, nil)
	if changed.Fingerprint == first.Fingerprint {
		t.Fatal("changed arguments or input epoch kept the fingerprint")
	}
	approval := RangeApproval(first)
	if approval.Binds(changed) {
		t.Fatal("an approval from the old input epoch binds a new proposal")
	}
}

// blockingExecutor blocks the first execution until release, so a test can
// interleave a Stop or a supplementary input at the action point.
type blockingExecutor struct {
	inner   ToolExecutor
	started chan struct{}
	release chan struct{}
	once    sync.Once

	mu    sync.Mutex
	tools []string
}

func newBlockingExecutor(inner ToolExecutor) *blockingExecutor {
	return &blockingExecutor{inner: inner, started: make(chan struct{}), release: make(chan struct{})}
}

func (b *blockingExecutor) Lookup(tool string) (int, bool) { return b.inner.Lookup(tool) }

func (b *blockingExecutor) Validate(tool string, arguments json.RawMessage) bool {
	return b.inner.Validate(tool, arguments)
}

func (b *blockingExecutor) Execute(tool string, arguments json.RawMessage) ToolExecution {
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

func (b *blockingExecutor) executed() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.tools...)
}

func TestSupplementaryInputExpiresPrecheckedProposal(t *testing.T) {
	inner, _ := readOnlyExecutor(t)
	executor := newBlockingExecutor(inner)
	model := newScriptedModel(
		toolStep(readFileCall("call-1", "a.txt"), readFileCall("call-2", "b.txt")),
		toolStep(readFileCall("call-3", "b.txt")),
		textStep("answer"),
	)
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")

	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("executor did not start")
	}
	// The second proposal was already prechecked; a new input now arrives
	// before its action admission point.
	if fenced := h.svc.NoteAdmittedInput(testScope, testSession, "input-2"); fenced != 1 {
		t.Fatalf("fenced runs = %d; want 1", fenced)
	}
	close(executor.release)
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}

	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 3 {
		t.Fatalf("records = %d; want 3 (executed, expired, re-proposed)", len(records))
	}
	first := toolRecordByCallID(t, records, "call-1")
	if first.ToolDisposition != ToolExecuted {
		t.Fatalf("in-flight call-1 = %s; want executed", first.ToolDisposition)
	}
	expired := toolRecordByCallID(t, records, "call-2")
	if expired.ToolDisposition != ToolExpired || expired.Reason != ToolReasonInputSuperseded {
		t.Fatalf("call-2 = %s/%s; want expired/%s", expired.ToolDisposition, expired.Reason, ToolReasonInputSuperseded)
	}
	reproposed := toolRecordByCallID(t, records, "call-3")
	if reproposed.ToolDisposition != ToolExecuted {
		t.Fatalf("re-proposed call-3 = %s; want executed against the new input epoch", reproposed.ToolDisposition)
	}
	if got := len(executor.executed()); got != 2 {
		t.Fatalf("executor ran %d calls; want 2 (a.txt in flight, b.txt re-proposed)", got)
	}
	// The model was told the second call expired, so it could re-propose.
	second := model.request(1)
	if len(second.ToolBatches) != 1 || len(second.ToolBatches[0].Results) != 2 {
		t.Fatalf("second request batches = %+v", second.ToolBatches)
	}
	if got := second.ToolBatches[0].Results[1]; got.ToolCallID != "call-2" || got.ToolDisposition != ToolExpired {
		t.Fatalf("model saw %+v for call-2; want expired", got)
	}
}

func TestFirstOutputAfterSupplementInputIsExecuted(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	// Note the supplementary input before the turn starts: the turn's own input
	// is the current epoch, so the proposal is still admitted.
	h.svc.NoteAdmittedInput(testScope, testSession, "input-0")
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	record := toolRecordByCallID(t, h.toolCallRecords(t, turn.RunID), "call-1")
	if record.ToolDisposition != ToolExecuted {
		t.Fatalf("record = %s; want executed", record.ToolDisposition)
	}
}

func TestStopBeforeToolActionCancelsWithoutExecuting(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	model := newScriptedModel(func(_ GenerateRequest, _ func(string) error) (GenerateResult, error) {
		once.Do(func() { close(started) })
		<-release
		return GenerateResult{ToolCalls: []ToolCall{readFileCall("call-1", "a.txt"), readFileCall("call-2", "b.txt")}}, nil
	})
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("model did not start")
	}
	if _, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	close(release)
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateStopped {
		t.Fatalf("state = %s; want stopped", view.Turn.State)
	}
	if got := h.toolCalls.Load(); got != 0 {
		t.Fatalf("tool calls = %d; want 0 (Stop before the action point)", got)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 2 {
		t.Fatalf("records = %d; want 2 cancelled", len(records))
	}
	for _, record := range records {
		if record.ToolDisposition != ToolCancelled || record.Reason != ToolReasonStopBeforeAction {
			t.Fatalf("record = %s/%s; want cancelled/%s", record.ToolDisposition, record.Reason, ToolReasonStopBeforeAction)
		}
		if record.Result.Output != nil || record.Result.Error == nil {
			t.Fatalf("cancelled result = %+v; want structured error and no output", record.Result)
		}
	}
	for _, batch := range h.toolBatchRecords(t, turn.RunID) {
		if batch.Partial {
			t.Fatal("a cancelled batch with no execution is not partial")
		}
	}
	if hasEvent(h.events(t, turn.RunID), EventTurnCompleted) {
		t.Fatal("stopped run synthesized turn.completed")
	}
}

func TestStopDuringToolExecutionSettlesExecutedHonestly(t *testing.T) {
	inner, _ := readOnlyExecutor(t)
	executor := newBlockingExecutor(inner)
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("executor did not start")
	}
	if _, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	close(executor.release)
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateStopped {
		t.Fatalf("state = %s; want stopped", view.Turn.State)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 1 {
		t.Fatalf("records = %d; want 1", len(records))
	}
	if got := records[0].ToolDisposition; got != ToolExecuted {
		t.Fatalf("in-flight call = %s; want executed (never a fake stopped/cancelled)", got)
	}
	if got := len(executor.executed()); got != 1 {
		t.Fatalf("executor ran %d calls; want 1", got)
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d; want 1 (Stop ends the loop, no old proposal re-run)", got)
	}
}

// contextBlockingExecutor is the cancellation-aware counterpart of
// blockingExecutor: it records that the run context reached the execution
// boundary, blocks until the context is cancelled and then reports an executed
// cancelled outcome (the shell-tool shape).
type contextBlockingExecutor struct {
	inner ToolExecutor

	started chan struct{}
	stopped chan struct{}
	start   sync.Once
	stop    sync.Once

	mu    sync.Mutex
	calls int
}

func newContextBlockingExecutor(inner ToolExecutor) *contextBlockingExecutor {
	return &contextBlockingExecutor{inner: inner, started: make(chan struct{}), stopped: make(chan struct{})}
}

func (b *contextBlockingExecutor) Lookup(tool string) (int, bool) { return b.inner.Lookup(tool) }

func (b *contextBlockingExecutor) Validate(tool string, arguments json.RawMessage) bool {
	return b.inner.Validate(tool, arguments)
}

func (b *contextBlockingExecutor) Execute(tool string, arguments json.RawMessage) ToolExecution {
	return b.inner.Execute(tool, arguments)
}

func (b *contextBlockingExecutor) ExecuteContext(ctx context.Context, tool string, _ json.RawMessage) ToolExecution {
	b.mu.Lock()
	b.calls++
	b.mu.Unlock()
	b.start.Do(func() { close(b.started) })
	<-ctx.Done()
	b.stop.Do(func() { close(b.stopped) })
	return ToolExecution{
		Tool:        tool,
		ToolVersion: 1,
		OK:          true,
		Output:      json.RawMessage(`{"code":"cancelled","kill_reason":"cancelled"}`),
	}
}

func (b *contextBlockingExecutor) callCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

// TestStopCancelsInFlightContextToolExecution proves the turn Stop reaches the
// execution boundary (#477): the run context is cancelled while the call is in
// flight, the cancellation-aware executor returns an honest executed cancelled
// outcome, the call is recorded as executed (it did enter the execution
// boundary), no second model round runs, and the turn ends stopped.
func TestStopCancelsInFlightContextToolExecution(t *testing.T) {
	inner, _ := readOnlyExecutor(t)
	executor := newContextBlockingExecutor(inner)
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the cancellation-aware executor did not start")
	}
	stopAt := time.Now()
	if _, err := h.svc.Stop(context.Background(), testScope, turn.RunID, "stop-1"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	view := h.waitTerminal(t, turn.RunID)
	if elapsed := time.Since(stopAt); elapsed > 5*time.Second {
		t.Fatalf("Stop -> terminal = %v; the cancelled call did not abort promptly", elapsed)
	}
	if view.Turn.State != StateStopped {
		t.Fatalf("state = %s; want stopped", view.Turn.State)
	}
	select {
	case <-executor.stopped:
	default:
		t.Fatal("the run context did not reach the execution boundary")
	}
	if got := executor.callCount(); got != 1 {
		t.Fatalf("executor calls = %d; want 1 (the in-flight call aborted, a new one never started)", got)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 1 {
		t.Fatalf("records = %d; want 1", len(records))
	}
	record := records[0]
	if record.ToolDisposition != ToolExecuted || record.Reason != "" {
		t.Fatalf("in-flight call = %s/%s; want executed with no lifecycle reason", record.ToolDisposition, record.Reason)
	}
	if !strings.Contains(string(record.Result.Output), `"code":"cancelled"`) {
		t.Fatalf("output = %s; want the executor's honest cancelled output", record.Result.Output)
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d; want 1 (Stop ends the loop, the shell is not re-run)", got)
	}
}

// TestCloseCancelsInFlightContextToolExecution proves host/service cancellation
// still reaches the execution boundary: Service.Close cancels the run context of
// an in-flight call and waits for the run goroutine, so an aborted long tool can
// never hold the shutdown.
func TestCloseCancelsInFlightContextToolExecution(t *testing.T) {
	inner, _ := readOnlyExecutor(t)
	executor := newContextBlockingExecutor(inner)
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")))
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	h.start(t, testSession, "request-1", "input-1")
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the cancellation-aware executor did not start")
	}
	closed := make(chan struct{})
	go func() {
		h.svc.Close()
		close(closed)
	}()
	select {
	case <-executor.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("service close did not cancel the in-flight execution")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("service close did not return after aborting the in-flight call")
	}
}

type unknownExecutor struct {
	inner ToolExecutor
}

func (u unknownExecutor) Lookup(tool string) (int, bool) { return u.inner.Lookup(tool) }

func (u unknownExecutor) Validate(tool string, arguments json.RawMessage) bool {
	return u.inner.Validate(tool, arguments)
}

func (u unknownExecutor) Execute(string, json.RawMessage) ToolExecution {
	return ToolExecution{Unknown: true}
}

func TestUnknownExecutionIsNeverWashedIntoExecuted(t *testing.T) {
	inner, _ := readOnlyExecutor(t)
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
	h := newToolHarness(t, model, unknownExecutor{inner: inner}, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed with an unknown tool call", view.Turn.State)
	}
	record := toolRecordByCallID(t, h.toolCallRecords(t, turn.RunID), "call-1")
	if record.ToolDisposition != ToolUnknown || record.Reason != ToolReasonResultUnknown {
		t.Fatalf("record = %s/%s; want unknown/%s", record.ToolDisposition, record.Reason, ToolReasonResultUnknown)
	}
	if record.Result.Output != nil || record.Result.Error == nil {
		t.Fatalf("unknown result = %+v; want structured error and no output", record.Result)
	}
}

func TestReplayedProposalIsNotReexecuted(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	model := newScriptedModel(
		toolStep(readFileCall("call-1", "a.txt")),
		toolStep(readFileCall("call-1b", "a.txt")),
		textStep("answer"),
	)
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	if got := h.toolCalls.Load(); got != 1 {
		t.Fatalf("tool calls = %d; want 1 (identical proposal never re-runs)", got)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 2 {
		t.Fatalf("records = %d; want executed + expired", len(records))
	}
	replay := toolRecordByCallID(t, records, "call-1b")
	if replay.ToolDisposition != ToolExpired || replay.Reason != ToolReasonProposalSettled {
		t.Fatalf("replay = %s/%s; want expired/%s", replay.ToolDisposition, replay.Reason, ToolReasonProposalSettled)
	}
}

func TestMixedBatchIsPartialOnlyAtBatchLevel(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	model := newScriptedModel(
		toolStep(
			readFileCall("call-1", "a.txt"),
			readFileCall("call-2", "missing.txt"),
			readFileCall("call-3", "../escape.txt"),
		),
		textStep("answer"),
	)
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != 3 {
		t.Fatalf("records = %d; want 3", len(records))
	}
	for _, record := range records {
		if record.ToolDisposition == ToolPartial {
			t.Fatalf("per-call disposition was partial: %+v", record)
		}
		if !record.Partial {
			t.Fatalf("record %s did not carry the batch partial fact", record.ToolCallID)
		}
	}
	first := toolRecordByCallID(t, records, "call-1")
	if first.ToolDisposition != ToolExecuted {
		t.Fatalf("call-1 = %s; want executed", first.ToolDisposition)
	}
	missing := toolRecordByCallID(t, records, "call-2")
	if missing.ToolDisposition != ToolUnavailable || missing.Reason != ToolReasonTargetUnavailable {
		t.Fatalf("call-2 = %s/%s; want unavailable/%s", missing.ToolDisposition, missing.Reason, ToolReasonTargetUnavailable)
	}
	outside := toolRecordByCallID(t, records, "call-3")
	if outside.ToolDisposition != ToolUnavailable || outside.Reason != ToolReasonRootOutside {
		t.Fatalf("call-3 = %s/%s; want unavailable/%s", outside.ToolDisposition, outside.Reason, ToolReasonRootOutside)
	}
	batches := h.toolBatchRecords(t, turn.RunID)
	if len(batches) != 1 || !batches[0].Partial || batches[0].Executed != 1 || batches[0].Calls != 3 {
		t.Fatalf("batch = %+v; want partial with 1/3 executed", batches)
	}
	if got := batches[0].Dispositions[string(ToolUnavailable)]; got != 2 {
		t.Fatalf("batch unavailable count = %d; want 2", got)
	}
	second := model.request(1)
	if !second.ToolBatches[0].Partial {
		t.Fatal("model did not receive the batch partial fact")
	}
}

func TestToolRoundLimitFailsClosed(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	// Each round proposes a distinct search (distinct canonical arguments, so a
	// distinct fingerprint and a real execution rather than a replayed
	// proposal): the round budget counts rounds that actually executed a call.
	steps := []scriptedStep{
		toolStep(ToolCall{ToolCallID: "call-1", Tool: "search_text", Arguments: json.RawMessage(`{"query":"alpha","path":"."}`)}),
		toolStep(ToolCall{ToolCallID: "call-2", Tool: "search_text", Arguments: json.RawMessage(`{"query":"beta","path":"."}`)}),
		toolStep(ToolCall{ToolCallID: "call-3", Tool: "search_text", Arguments: json.RawMessage(`{"query":"hello","path":"."}`)}),
		toolStep(ToolCall{ToolCallID: "call-4", Tool: "search_text", Arguments: json.RawMessage(`{"query":"missing","path":"."}`)}),
	}
	model := newScriptedModel(steps...)
	h := newToolHarness(t, model, executor, readOnlyPermit(), 2)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed on the round limit", view.Turn.State)
	}
	failed := lastEventOfType(t, h.events(t, turn.RunID), EventTurnFailed)
	if !strings.Contains(string(failed.Payload), ToolReasonRoundLimit) {
		t.Fatalf("failure payload = %s; want reason %s", failed.Payload, ToolReasonRoundLimit)
	}
	if got := len(h.toolCallRecords(t, turn.RunID)); got != 2 {
		t.Fatalf("records = %d; want 2 executed rounds before the bound", got)
	}
	if got := h.modelCalls.Load(); got != 2 {
		t.Fatalf("model calls = %d; want 2", got)
	}
}

// failingToolRecordStore injects a Store failure at the durable tool-round
// record append. Only the two tool-round event types fail, so the turn's earlier
// events and its terminal event still commit.
type failingToolRecordStore struct {
	*MemoryStore
	err error
}

func (s *failingToolRecordStore) AppendEvent(ctx context.Context, scope sessioninput.Scope, runID RunID, draft EventDraft, transition *Transition) (Event, error) {
	if draft.Type == EventToolCallSettled || draft.Type == EventToolBatchSettled {
		return Event{}, s.err
	}
	return s.MemoryStore.AppendEvent(ctx, scope, runID, draft, transition)
}

// TestToolRecordStorageFailureFailsClosed is the negative case for the
// tool_record_storage branch: when the durable tool-round record cannot be
// written, the turn fails instead of reporting a successful tool batch, and the
// model is never called again with a result that was not persisted.
func TestToolRecordStorageFailureFailsClosed(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	model := newScriptedModel(
		toolStep(readFileCall("call-1", "a.txt")),
		textStep("answer"),
	)
	storeErr := errors.New("memory store: tool record commit failed")
	store := &failingToolRecordStore{MemoryStore: NewMemoryStore(), err: storeErr}
	h := newToolHarnessWithStore(t, store, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateFailed {
		t.Fatalf("state = %s; want failed on an unpersisted tool record", view.Turn.State)
	}
	events := h.events(t, turn.RunID)
	failed := lastEventOfType(t, events, EventTurnFailed)
	if !strings.Contains(string(failed.Payload), "tool_record_storage") {
		t.Fatalf("failure payload = %s; want reason tool_record_storage", failed.Payload)
	}
	if hasEvent(events, EventTurnCompleted) {
		t.Fatal("a storage failure synthesized turn.completed")
	}
	if got := h.toolCalls.Load(); got != 1 {
		t.Fatalf("tool calls = %d; want 1 (the action point was crossed)", got)
	}
	if records := h.toolCallRecords(t, turn.RunID); len(records) != 0 {
		t.Fatalf("tool call records = %+v; want none committed", records)
	}
	if batches := h.toolBatchRecords(t, turn.RunID); len(batches) != 0 {
		t.Fatalf("tool batch records = %+v; want no successful batch", batches)
	}
	if got := h.modelCalls.Load(); got != 1 {
		t.Fatalf("model calls = %d; want 1 (no second round on an unpersisted result)", got)
	}
}

func lastEventOfType(t *testing.T, events []Event, want EventType) Event {
	t.Helper()
	for index := len(events) - 1; index >= 0; index-- {
		if events[index].Type == want {
			return events[index]
		}
	}
	t.Fatalf("no %s event", want)
	return Event{}
}

func TestTooManyProposedCallsAreDeniedNotDropped(t *testing.T) {
	executor, _ := readOnlyExecutor(t)
	calls := make([]ToolCall, 0, maxToolCallsPerProposal+2)
	for index := 0; index < maxToolCallsPerProposal+2; index++ {
		calls = append(calls, readFileCall("call-"+string(rune('a'+index)), "a.txt"))
	}
	model := newScriptedModel(toolStep(calls...), textStep("answer"))
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	records := h.toolCallRecords(t, turn.RunID)
	if len(records) != len(calls) {
		t.Fatalf("records = %d; want one per proposed call (%d)", len(records), len(calls))
	}
	for index, record := range records {
		if index >= maxToolCallsPerProposal {
			if record.ToolDisposition != ToolDenied || record.Reason != ToolReasonTooManyCalls {
				t.Fatalf("record[%d] = %s/%s; want denied/%s", index, record.ToolDisposition, record.Reason, ToolReasonTooManyCalls)
			}
			continue
		}
		// The proposal content is identical for every in-bound call, so only
		// the first one executes and the rest are closed as already settled.
		if index == 0 {
			if record.ToolDisposition != ToolExecuted {
				t.Fatalf("record[%d] = %s; want executed", index, record.ToolDisposition)
			}
			continue
		}
		if record.ToolDisposition != ToolExpired || record.Reason != ToolReasonProposalSettled {
			t.Fatalf("record[%d] = %s/%s; want expired/%s", index, record.ToolDisposition, record.Reason, ToolReasonProposalSettled)
		}
	}
}

func TestNoToolEventsOnM1TextPath(t *testing.T) {
	h := newHarness(t, NewFakeModel(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateCompleted {
		t.Fatalf("state = %s; want completed", view.Turn.State)
	}
	for _, event := range h.events(t, turn.RunID) {
		if event.Type == EventToolCallSettled || event.Type == EventToolBatchSettled {
			t.Fatalf("M1 text path emitted tool event %s", event.Type)
		}
	}
	if got := h.toolCalls.Load(); got != 0 {
		t.Fatalf("tool calls = %d; want 0", got)
	}
}

func TestNoteAdmittedInputOnlyFencesMatchingSession(t *testing.T) {
	inner, _ := readOnlyExecutor(t)
	executor := newBlockingExecutor(inner)
	model := newScriptedModel(toolStep(readFileCall("call-1", "a.txt")), textStep("answer"))
	h := newToolHarness(t, model, executor, readOnlyPermit(), 0)
	turn := h.start(t, testSession, "request-1", "input-1")
	select {
	case <-executor.started:
	case <-time.After(5 * time.Second):
		t.Fatal("executor did not start")
	}
	other := sessioninput.SessionRef("22222222-2222-4222-8222-222222222222")
	if fenced := h.svc.NoteAdmittedInput(testScope, other, "input-2"); fenced != 0 {
		t.Fatalf("fenced = %d; want 0 for another session", fenced)
	}
	if fenced := h.svc.NoteAdmittedInput(testScope, testSession, "input-2"); fenced != 1 {
		t.Fatalf("fenced = %d; want 1 for the matching live session", fenced)
	}
	if fenced := h.svc.NoteAdmittedInput(testScope, testSession, "input-1"); fenced != 0 {
		t.Fatalf("fenced = %d; want 0 for the turn's own input operation", fenced)
	}
	close(executor.release)
	h.waitTerminal(t, turn.RunID)
}
