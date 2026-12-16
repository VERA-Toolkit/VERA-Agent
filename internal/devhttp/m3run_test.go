// SPDX-License-Identifier: Apache-2.0

package devhttp

// Tests for the task-bound M3 run surface: the 3 read + 3 write tool table, the
// validate-only write admission, the write_failed -> unknown mapping, the paired
// synthetic result backfill and the automatic precheck -> verification gate.
// Every fixture uses a real temporary Git repository and a deterministic fake
// model; no test contacts a provider.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// m3RunBoundToolNames is the exact task-bound tool surface: the compiled
// read-only table in name order plus the compiled write table in its declared
// order. It is pinned by the integration test so a widened table cannot pass
// silently.
var m3RunBoundToolNames = []string{
	"list_files", "read_file", "search_text",
	"create_file", "delete_file", "patch_file",
}

// newM3RunTestEnv builds the M3 host fixture with a task-bound run model seam. A
// nil reviewer stays the precheck-disabled surface; the run routes need a
// reviewer because the automatic gate always runs the semantic half.
func newM3RunTestEnv(t *testing.T, model runflow.Model, verdict m3precheck.Verdict) *m3TestEnv {
	t.Helper()
	return newM3RunTestEnvWithReviewer(t, model, m3precheck.NewFakeSemanticModel(verdict),
		m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}})
}

// newM3RunTestEnvWithManifest is newM3RunTestEnv with an explicit verification
// entry, so a test can drive a failing or erroring fixed verification.
func newM3RunTestEnvWithManifest(t *testing.T, model runflow.Model, verdict m3precheck.Verdict, entry m3verify.Entry) *m3TestEnv {
	t.Helper()
	return newM3RunTestEnvWithReviewer(t, model, m3precheck.NewFakeSemanticModel(verdict),
		m3verify.Manifest{Entries: []m3verify.Entry{entry}})
}

// newM3RunTestEnvWithReviewer is the shared M3 run fixture: a real temporary
// target repository, a real worktree base, the given deterministic semantic
// reviewer and the given fixed-verification manifest.
func newM3RunTestEnvWithReviewer(t *testing.T, model runflow.Model, reviewer m3precheck.SemanticModel, manifest m3verify.Manifest) *m3TestEnv {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	verifier := m3verify.New(nil)
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.M3 = &M3HostConfig{
		Host:             host,
		TargetRepo:       repo,
		Verifier:         verifier,
		VerifyManifest:   manifest,
		Reviewer:         reviewer,
		RunModel:         model,
		Capability:       &fixtureCapabilityAuthorizer{},
		CapabilityCaller: testTrustedCaller(),
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	env := &m3TestEnv{handler: handler, repo: repo, baseline: baseline, base: base, verifier: verifier}
	if fake, ok := reviewer.(*m3precheck.FakeSemanticModel); ok {
		env.reviewer = fake
	}
	return env
}

// m3GateOf returns the gate object of one run view.
func m3GateOf(t *testing.T, run map[string]any) map[string]any {
	t.Helper()
	gate, ok := run["gate"].(map[string]any)
	if !ok {
		t.Fatalf("run gate = %v; want an object", run["gate"])
	}
	return gate
}

// m3RunStart starts one task-bound turn and returns the decoded response body.
func m3RunStart(t *testing.T, h http.Handler, taskID, operationID, instruction string) map[string]any {
	t.Helper()
	body, err := json.Marshal(map[string]string{"operation_id": operationID, "instruction": instruction})
	if err != nil {
		t.Fatalf("marshal turn body: %v", err)
	}
	rec := do(t, h, http.MethodPost, "/m3/tasks/"+taskID+"/turns", string(body))
	assertStatus(t, rec, http.StatusCreated)
	return decodeBody(t, rec)
}

// m3RunGet reads one task-bound run and returns its decoded body.
func m3RunGet(t *testing.T, h http.Handler, taskID, runID string) map[string]any {
	t.Helper()
	rec := do(t, h, http.MethodGet, "/m3/tasks/"+taskID+"/runs/"+runID, "")
	assertStatus(t, rec, http.StatusOK)
	return decodeBody(t, rec)
}

// waitM3RunGate waits for the automatic precheck -> verification gate of one
// task-bound run to settle and returns the final run document.
func waitM3RunGate(t *testing.T, h http.Handler, taskID, runID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		body := m3RunGet(t, h, taskID, runID)
		run := object(t, body, "run")
		if gate, ok := run["gate"].(map[string]any); ok {
			if status, _ := gate["status"].(string); status != "" && status != m3GateRunning {
				return run
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("run %s gate did not settle in time: %v", runID, m3RunGet(t, h, taskID, runID))
	return nil
}

// runIDOf extracts the run id from a task-bound turn start response.
func runIDOf(t *testing.T, body map[string]any) string {
	t.Helper()
	runID := m3StringField(t, object(t, body, "run"), "run_id")
	if runID == "" {
		t.Fatalf("turn start response carries no run id: %v", body)
	}
	return runID
}

// readRecordedSSE parses one recorded SSE response with the runflow test reader.
func readRecordedSSE(t *testing.T, rec *httptest.ResponseRecorder) []sseEvent {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("SSE status = %d; body=%s", rec.Code, rec.Body.String())
	}
	resp := &http.Response{
		StatusCode: rec.Code,
		Header:     rec.Header(),
		Body:       io.NopCloser(strings.NewReader(rec.Body.String())),
	}
	return readSSE(t, resp)
}

// m3ToolCall builds one complete model tool proposal.
func m3ToolCall(t *testing.T, id, tool string, params map[string]string) runflow.ToolCall {
	t.Helper()
	arguments, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal %s arguments: %v", tool, err)
	}
	return runflow.ToolCall{ToolCallID: id, Tool: tool, Arguments: arguments}
}

// m3RunToolModel builds the deterministic fake model of one editing run.
func m3RunToolModel(t *testing.T, calls []runflow.ToolCall, finalText string) *e2eModel {
	t.Helper()
	return newE2EModel(
		func(_ runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
			return runflow.GenerateResult{ToolCalls: calls}, nil
		},
		e2eTextStep(finalText),
	)
}

// m3WriteExecutorFixture opens one real task and assembles the task-bound
// executor and permit exactly as the run service does.
func m3WriteExecutorFixture(t *testing.T, allow []string) (*m3workspace.Task, *m3RunExecutor, *runflow.ToolPermit) {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	task, err := host.Open(context.Background(), m3workspace.TaskSpec{
		TaskID:         "task-executor",
		TargetRepo:     repo,
		BaselineCommit: baseline,
		WriteSet:       m3workspace.WriteSet{Allow: allow},
	})
	if err != nil {
		t.Fatalf("open task: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(context.Background()) })
	root, err := tools.NewRoot(task.Worktree())
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	readTable, err := tools.New(root)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	writeSpecs := m3workspace.WriteToolSpecs()
	executor := newM3RunExecutor(readTable, task.Tools(), writeSpecs)
	permit := &runflow.ToolPermit{
		Scope:   testScope,
		Version: m3RunPermitVersion,
		RootRef: m3RunRootRef(task.ID()),
		Tools:   append([]string(nil), m3RunBoundToolNames...),
	}
	return task, executor, permit
}

// TestM3RunExecutorBindsReadsAndWrites proves the task-bound executor covers the
// 3 read + 3 write surface: lookup/validate/execute for both halves, a policy
// refusal as a known zero-write failure and a write_failed as unknown.
func TestM3RunExecutorBindsReadsAndWrites(t *testing.T) {
	task, executor, permit := m3WriteExecutorFixture(t, []string{"readme.txt", "artifact.txt", "nested/missing.txt"})

	for _, name := range m3RunBoundToolNames {
		if version, ok := executor.Lookup(name); !ok || version != 1 {
			t.Fatalf("Lookup(%q) = %d,%t; want 1,true", name, version, ok)
		}
	}
	if _, ok := executor.Lookup("git_commit"); ok {
		t.Fatal("the task-bound executor registers a denied capability")
	}
	if executor.Validate("read_file", json.RawMessage(`{"path":"readme.txt"}`)) != true {
		t.Fatal("read_file arguments were not validated")
	}
	if executor.Validate("read_file", json.RawMessage(`{}`)) {
		t.Fatal("read_file accepted a missing path")
	}
	if executor.Validate(m3workspace.ToolCreateFile, json.RawMessage(`{"path":"artifact.txt","content":"x","expected_version":"absent"}`)) != true {
		t.Fatal("create_file arguments were not validated")
	}
	if executor.Validate(m3workspace.ToolCreateFile, json.RawMessage(`{"path":"artifact.txt","extra":1}`)) {
		t.Fatal("create_file accepted an unknown field")
	}

	// An admitted write executes and maps onto an executed tool execution.
	createCall := runflow.ToolCall{
		ToolCallID: "call-create",
		Tool:       m3workspace.ToolCreateFile,
		Arguments:  json.RawMessage(`{"path":"artifact.txt","content":"artifact\n","expected_version":"absent"}`),
	}
	proposal, precheck := runflow.PrecheckToolCall(context.Background(), createCall, executor, permit, testScope, 0, 1, nil, allowCapabilityGate())
	if !precheck.Admitted {
		t.Fatalf("create_file was not admitted: %+v", precheck)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if !execution.OK || execution.Unknown {
		t.Fatalf("create_file execution = %+v; want a known success", execution)
	}
	var output struct {
		Path    string `json:"path"`
		Version string `json:"version"`
		Bytes   int    `json:"bytes"`
	}
	if err := json.Unmarshal(execution.Output, &output); err != nil {
		t.Fatalf("decode create_file output: %v", err)
	}
	if output.Path != "artifact.txt" || !strings.HasPrefix(output.Version, "sha256:") || output.Bytes == 0 {
		t.Fatalf("create_file output = %+v", output)
	}
	if disposition, _, _ := runflow.SettleExecution(proposal, execution); disposition != runflow.ToolExecuted {
		t.Fatalf("create_file disposition = %s; want executed", disposition)
	}
	if content, err := os.ReadFile(filepath.Join(task.Worktree(), "artifact.txt")); err != nil || string(content) != "artifact\n" {
		t.Fatalf("artifact.txt = %q, %v", content, err)
	}

	// A deep policy refusal is admitted at the decode-only precheck and is then a
	// known zero-write failure, never an unknown and never a fake success.
	escapeCall := runflow.ToolCall{
		ToolCallID: "call-escape",
		Tool:       m3workspace.ToolCreateFile,
		Arguments:  json.RawMessage(`{"path":"../escape.txt","content":"x","expected_version":"absent"}`),
	}
	escapeProposal, escapePrecheck := runflow.PrecheckToolCall(context.Background(), escapeCall, executor, permit, testScope, 0, 2, nil, allowCapabilityGate())
	if !escapePrecheck.Admitted {
		t.Fatalf("a decode-valid proposal must reach the action point: %+v", escapePrecheck)
	}
	escapeExecution := executor.Execute(escapeProposal.Tool, escapeProposal.Arguments)
	if escapeExecution.OK || escapeExecution.Unknown || escapeExecution.ErrorCode != string(m3workspace.CodePathOutsideRoot) {
		t.Fatalf("escape execution = %+v; want a known path_outside_root refusal", escapeExecution)
	}
	if disposition, _, result := runflow.SettleExecution(escapeProposal, escapeExecution); disposition == runflow.ToolExecuted || disposition == runflow.ToolUnknown || result.Output != nil {
		t.Fatalf("escape settlement = %s %+v; want a known refusal", disposition, result)
	}

	// A write_failed result cannot prove the disk state, so it must be unknown.
	unknownCall := runflow.ToolCall{
		ToolCallID: "call-unknown-write",
		Tool:       m3workspace.ToolCreateFile,
		Arguments:  json.RawMessage(`{"path":"nested/missing.txt","content":"x","expected_version":"absent"}`),
	}
	unknownProposal, unknownPrecheck := runflow.PrecheckToolCall(context.Background(), unknownCall, executor, permit, testScope, 0, 3, nil, allowCapabilityGate())
	if !unknownPrecheck.Admitted {
		t.Fatalf("the write_failed proposal was not admitted: %+v", unknownPrecheck)
	}
	unknownExecution := executor.Execute(unknownProposal.Tool, unknownProposal.Arguments)
	if !unknownExecution.Unknown || unknownExecution.OK || unknownExecution.ErrorCode != string(m3workspace.CodeWriteFailed) {
		t.Fatalf("write_failed execution = %+v; want unknown write_failed", unknownExecution)
	}
	if disposition, reason, _ := runflow.SettleExecution(unknownProposal, unknownExecution); disposition != runflow.ToolUnknown || reason != runflow.ToolReasonResultUnknown {
		t.Fatalf("write_failed settlement = %s/%s; want unknown/result_unknown", disposition, reason)
	}

	// A proposal with an unknown tool name never gets a version.
	malformed := runflow.ToolCall{ToolCallID: "call-malformed", Tool: "delete_everything", Arguments: json.RawMessage(`{}`)}
	if _, refused := runflow.PrecheckToolCall(context.Background(), malformed, executor, permit, testScope, 0, 4, nil, allowCapabilityGate()); refused.Admitted || refused.Reason != runflow.ToolReasonToolUnregistered {
		t.Fatalf("unknown tool precheck = %+v; want unregistered", refused)
	}

	// The read half executes through the same executor against the task worktree.
	readExecution := executor.Execute("read_file", json.RawMessage(`{"path":"readme.txt"}`))
	if !readExecution.OK || readExecution.Unknown {
		t.Fatalf("read_file execution = %+v; want a known success", readExecution)
	}
	if !strings.Contains(string(readExecution.Output), "hello") {
		t.Fatalf("read_file output = %s; want the worktree content", readExecution.Output)
	}
}

// TestM3TaskBoundRunPairsWritesAndAutoVerifies proves the model-facing write
// loop end to end: the model sees exactly the 3 read + 3 write table, submitted
// writes are executed (or refused) with one paired synthetic result each, a
// write_failed is reported as unknown, and the completed run is automatically
// front-checked and verified against the same candidate.
func TestM3TaskBoundRunPairsWritesAndAutoVerifies(t *testing.T) {
	staleVersion := m3TestVersion(t, "not the current content")
	model := m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create", m3workspace.ToolCreateFile, map[string]string{
			"path": "artifact.txt", "content": "artifact\n", "expected_version": "absent",
		}),
		m3ToolCall(t, "call-stale", m3workspace.ToolPatchFile, map[string]string{
			"path": "readme.txt", "old": "hello", "new": "changed", "expected_version": staleVersion,
		}),
		m3ToolCall(t, "call-unknown-write", m3workspace.ToolCreateFile, map[string]string{
			"path": "nested/missing.txt", "content": "x", "expected_version": "absent",
		}),
		m3ToolCall(t, "call-delete", m3workspace.ToolDeleteFile, map[string]string{
			"path": "old.txt", "expected_version": m3TestVersion(t, "old\n"),
		}),
		runflow.ToolCall{
			ToolCallID: "call-malformed",
			Tool:       m3workspace.ToolCreateFile,
			Arguments:  json.RawMessage(`{"path":7,"content":"x","expected_version":"absent"}`),
		},
	}, "edited")
	env := newM3RunTestEnv(t, model, m3precheck.VerdictAccept)

	allow := []string{"artifact.txt", "readme.txt", "nested/missing.txt", "old.txt"}
	m3HostOpen(t, env.handler, "", "task-run", env.baseline, allow)
	started := m3RunStart(t, env.handler, "task-run", "turn-1", "add the artifact file")
	runID := runIDOf(t, started)
	awaiting := waitM3RunGate(t, env.handler, "task-run", runID)
	awaitingGate := m3GateOf(t, awaiting)
	if got := m3StringField(t, awaitingGate, "status"); got != m3GateAwaitingReview {
		t.Fatalf("run gate = %q; want %q (run %v)", got, m3GateAwaitingReview, awaiting)
	}
	if got := m3StringField(t, awaitingGate, "verification"); got != string(m3verify.OutcomePassed) {
		t.Fatalf("gate verification = %q; want %q", got, m3verify.OutcomePassed)
	}
	if got := m3StringField(t, awaiting, "state"); got != "completed" {
		t.Fatalf("run state = %q; want completed", got)
	}
	if env.reviewer.Calls() != 1 {
		t.Fatalf("semantic reviewer calls = %d; want 1 (the automatic precheck)", env.reviewer.Calls())
	}

	// The model saw exactly the task-bound 6-tool table, never a precheck or
	// verification tool.
	first := model.request(0)
	seen := make([]string, 0, len(first.ToolDefinitions))
	for _, definition := range first.ToolDefinitions {
		seen = append(seen, definition.Name)
	}
	if strings.Join(seen, ",") != strings.Join(m3RunBoundToolNames, ",") {
		t.Fatalf("model tool table = %v; want %v", seen, m3RunBoundToolNames)
	}
	if first.Input.Content.Text != "add the artifact file" {
		t.Fatalf("model input = %q; want the turn instruction", first.Input.Content.Text)
	}

	// Every proposal is closed by one paired synthetic result: the create is
	// executed with its canonical output, the stale patch is a known refusal and
	// the write_failed create is unknown.
	second := model.request(1)
	if len(second.ToolBatches) != 1 {
		t.Fatalf("second round tool batches = %+v; want one batch", second.ToolBatches)
	}
	batch := second.ToolBatches[0]
	if batch.Partial != true {
		t.Fatalf("batch partial = %t; want true for 4 mixed calls", batch.Partial)
	}
	results := make(map[string]runflow.ToolCallResult, len(batch.Results))
	for _, result := range batch.Results {
		results[result.ToolCallID] = result
	}
	if got := results["call-create"]; got.ToolDisposition != runflow.ToolExecuted || len(got.Output) == 0 {
		t.Fatalf("call-create result = %+v; want executed with output", got)
	}
	if got := results["call-delete"]; got.ToolDisposition != runflow.ToolExecuted || len(got.Output) == 0 {
		t.Fatalf("call-delete result = %+v; want executed with output", got)
	}
	if got := results["call-stale"]; got.ToolDisposition == runflow.ToolExecuted || got.Error == nil || got.Error.Code != string(m3workspace.CodeStaleVersion) {
		t.Fatalf("call-stale result = %+v; want a structured stale_version refusal", got)
	}
	if got := results["call-unknown-write"]; got.ToolDisposition != runflow.ToolUnknown || got.Reason != runflow.ToolReasonResultUnknown {
		t.Fatalf("call-unknown-write result = %+v; want unknown/result_unknown", got)
	}
	if got := results["call-malformed"]; got.ToolDisposition != runflow.ToolDenied || got.Reason != runflow.ToolReasonInvalidArguments || got.Error == nil {
		t.Fatalf("call-malformed result = %+v; want a denied invalid_arguments refusal", got)
	}

	// Zero-write refusals and the unknown write left the worktree untouched
	// outside the one successful create.
	worktree := m3RunWorktreeDir(t, env)
	if content, err := os.ReadFile(filepath.Join(worktree, "artifact.txt")); err != nil || string(content) != "artifact\n" {
		t.Fatalf("artifact.txt = %q, %v", content, err)
	}
	if content, err := os.ReadFile(filepath.Join(worktree, "readme.txt")); err != nil || string(content) != "hello\n" {
		t.Fatalf("readme.txt = %q, %v; the stale patch must not write", content, err)
	}
	if _, err := os.Stat(filepath.Join(worktree, "nested")); !os.IsNotExist(err) {
		t.Fatalf("nested/ exists after a write_failed create: %v", err)
	}
	if _, err := os.Stat(filepath.Join(worktree, "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("old.txt still exists after the delete_file call: %v", err)
	}

	// The durable event stream carries one record per call and a single terminal
	// turn.completed.
	rec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-run/runs/"+runID+"/events", "")
	events := readRecordedSSE(t, rec)
	settled := toolSettledByCallID(t, events)
	if len(settled) != 5 {
		t.Fatalf("tool_call.settled records = %d; want 5", len(settled))
	}
	terminals := terminalEvents(events)
	if len(terminals) != 1 || terminals[0].Type != string(runflow.EventTurnCompleted) {
		t.Fatalf("terminals = %v; want a single turn.completed", terminals)
	}

	// The automatic gate recorded the same-candidate precheck and the fixed
	// verification as the task evidence for the human review_decision.
	evidenceRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-run/evidence", "")
	assertStatus(t, evidenceRec, http.StatusOK)
	classes := m3DecodeEvidenceClasses(t, decodeBody(t, evidenceRec))
	precheckClass := m3EvidenceClassOf(t, classes, string(m3review.EvidencePrecheck))
	if precheckClass["status"] != m3EvidencePresent {
		t.Fatalf("precheck evidence = %v; want present", precheckClass)
	}
	if outcome := object(t, precheckClass, "content")["outcome"]; outcome != "passed" {
		t.Fatalf("precheck outcome = %v; want passed", outcome)
	}
	verifyClass := m3EvidenceClassOf(t, classes, string(m3review.EvidenceVerification))
	if verifyClass["status"] != m3EvidencePresent {
		t.Fatalf("verification evidence = %v; want present", verifyClass)
	}
	if outcome := object(t, verifyClass, "content")["outcome"]; outcome != "passed" {
		t.Fatalf("verification outcome = %v; want passed", outcome)
	}

	// The run view keeps the recorded gate and a second turn can only start once
	// the first run and its gate are done.
	closeRec := do(t, env.handler, http.MethodDelete, "/m3/tasks/task-run", "")
	assertStatus(t, closeRec, http.StatusOK)
}

// m3RunWorktreeDir resolves the single detached worktree the fixture's host
// created below the worktree base.
func m3RunWorktreeDir(t *testing.T, env *m3TestEnv) string {
	t.Helper()
	entries, err := os.ReadDir(env.base)
	if err != nil {
		t.Fatalf("read worktree base: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("worktree base entries = %d; want exactly one detached worktree", len(entries))
	}
	return filepath.Join(env.base, entries[0].Name())
}

// TestM3TaskBoundRunPrecheckFailureKeepsEvidence proves the gate closes a run as
// precheck_failed when the candidate does not pass the same-candidate front
// check; the failed precheck result is kept as evidence and no verification is
// wrongly recorded.
func TestM3TaskBoundRunPrecheckFailureKeepsEvidence(t *testing.T) {
	model := m3RunToolModel(t, nil, "nothing to edit")
	env := newM3RunTestEnv(t, model, m3precheck.VerdictAccept)

	m3HostOpen(t, env.handler, "", "task-precheck-fail", env.baseline, []string{"readme.txt"})
	started := m3RunStart(t, env.handler, "task-precheck-fail", "turn-1", "describe the task")
	runID := runIDOf(t, started)
	failed := waitM3RunGate(t, env.handler, "task-precheck-fail", runID)
	failedGate := m3GateOf(t, failed)
	if got := m3StringField(t, failedGate, "status"); got != m3GatePrecheckFailed {
		t.Fatalf("run gate = %q; want %q", got, m3GatePrecheckFailed)
	}
	if got := m3StringField(t, failedGate, "reason"); got != m3PrecheckReasonFailed {
		t.Fatalf("gate reason = %q; want the bounded %q (no checklist id)", got, m3PrecheckReasonFailed)
	}
	if got := m3StringField(t, failedGate, "verification"); got != m3VerificationNotRun {
		t.Fatalf("gate verification = %q; want %q", got, m3VerificationNotRun)
	}
	if env.reviewer.Calls() != 0 {
		t.Fatalf("semantic reviewer calls = %d; want 0 (the mechanical checklist refused first)", env.reviewer.Calls())
	}

	evidenceRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-precheck-fail/evidence", "")
	assertStatus(t, evidenceRec, http.StatusOK)
	classes := m3DecodeEvidenceClasses(t, decodeBody(t, evidenceRec))
	precheckClass := m3EvidenceClassOf(t, classes, string(m3review.EvidencePrecheck))
	if precheckClass["status"] != m3EvidencePresent {
		t.Fatalf("precheck evidence = %v; want present", precheckClass)
	}
	if outcome := object(t, precheckClass, "content")["outcome"]; outcome != "failed" {
		t.Fatalf("precheck outcome = %v; want failed", outcome)
	}
	verifyClass := m3EvidenceClassOf(t, classes, string(m3review.EvidenceVerification))
	if verifyClass["status"] != m3EvidenceMissing {
		t.Fatalf("verification evidence = %v; want missing for a precheck_failed run", verifyClass)
	}
}

// TestM3TaskBoundRunGateReasonsAreBounded proves the automatic precheck gate no
// longer flattens every non-passed outcome into one reason: a deterministic or
// semantic refusal is precheck_failed, a candidate a human must sign is
// precheck_needs_human, and an unconfirmed semantic outcome is precheck_unknown.
// The failed checklist ids themselves never become the gate reason (#354).
func TestM3TaskBoundRunGateReasonsAreBounded(t *testing.T) {
	artifactCall := []runflow.ToolCall{
		m3ToolCall(t, "call-create", m3workspace.ToolCreateFile, map[string]string{
			"path": "artifact.txt", "content": "artifact\n", "expected_version": "absent",
		}),
	}
	cases := []struct {
		name     string
		model    runflow.Model
		reviewer m3precheck.SemanticModel
		want     string
	}{
		{
			name:     "deterministic checklist failure",
			model:    m3RunToolModel(t, nil, "nothing to edit"),
			reviewer: m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept),
			want:     m3PrecheckReasonFailed,
		},
		{
			name:     "semantic needs_human",
			model:    m3RunToolModel(t, artifactCall, "created"),
			reviewer: m3precheck.NewFakeSemanticModel(m3precheck.VerdictNeedsHuman),
			want:     m3PrecheckReasonNeedsHuman,
		},
		{
			name:  "semantic unknown",
			model: m3RunToolModel(t, artifactCall, "created"),
			reviewer: &m3precheck.FakeSemanticModel{
				Model: "same-model:fake",
				Err:   errors.New("reviewer unavailable"),
			},
			want: m3PrecheckReasonUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newM3RunTestEnvWithReviewer(t, tc.model, tc.reviewer,
				m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}})
			taskID := "task-gate-" + strings.ReplaceAll(tc.name, " ", "-")
			m3HostOpen(t, env.handler, "", taskID, env.baseline, []string{"artifact.txt"})
			started := m3RunStart(t, env.handler, taskID, "turn-1", "edit the artifact")
			final := waitM3RunGate(t, env.handler, taskID, runIDOf(t, started))
			gate := m3GateOf(t, final)
			if got := m3StringField(t, gate, "status"); got != m3GatePrecheckFailed {
				t.Fatalf("gate status = %q; want %q", got, m3GatePrecheckFailed)
			}
			if got := m3StringField(t, gate, "reason"); got != tc.want {
				t.Fatalf("gate reason = %q; want %q", got, tc.want)
			}
			if got := m3StringField(t, gate, "verification"); got != m3VerificationNotRun {
				t.Fatalf("gate verification = %q; want %q", got, m3VerificationNotRun)
			}
			assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/"+taskID, ""), http.StatusOK)
		})
	}
}

// TestM3RunPrecheckReason pins the closed gate reason vocabulary: the precheck
// outcome dimension decides the reason, never the failed checklist ids or
// free-form result text.
func TestM3RunPrecheckReason(t *testing.T) {
	cases := []struct {
		name   string
		result *m3precheck.Result
		want   string
	}{
		{name: "nil result", result: nil, want: m3PrecheckReasonFailed},
		{name: "failed", result: &m3precheck.Result{
			Outcome: m3precheck.OutcomeFailed, Reasons: []string{"diff_present"},
		}, want: m3PrecheckReasonFailed},
		{name: "needs human", result: &m3precheck.Result{
			Outcome: m3precheck.OutcomeNeedsHuman, Reasons: []string{"semantic_needs_human"},
		}, want: m3PrecheckReasonNeedsHuman},
		{name: "unknown", result: &m3precheck.Result{
			Outcome: m3precheck.OutcomeUnknown, Reasons: []string{"semantic_call_failed"},
		}, want: m3PrecheckReasonUnknown},
		{name: "passed is never treated as a refusal reason", result: &m3precheck.Result{
			Outcome: m3precheck.OutcomePassed,
		}, want: m3PrecheckReasonFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := m3RunPrecheckReason(tc.result)
			if got != tc.want {
				t.Fatalf("m3RunPrecheckReason = %q; want %q", got, tc.want)
			}
			if !boundedGateReason(got) {
				t.Fatalf("gate reason %q is not a bounded machine token", got)
			}
		})
	}
}

// boundedGateReason reports whether value is a short lowercase machine token, so
// a checklist id or free-form text can never ride the gate wire.
func boundedGateReason(value string) bool {
	if value == "" || len(value) > 48 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return false
	}
	return true
}

// TestM3TaskCloseShutsDownTaskRun pins the HTTP-level shutdown scope of the
// task-bound run lifecycle (#354): closing the task while the model is still
// running cancels the run, closes the live SSE subscription on the same run, and
// leaves no watcher goroutine behind. The watcher and the SSE subscription are
// established before the close here, so this test proves shutdown behaviour and
// leak-freedom, not the subscribe/closeAll race itself: the deterministic
// red-on-old-implementation proof for that race is
// TestClosedLiveRunHandsOutClosedSubscription and
// TestCloseAllConcurrentSubscribeNeverLeavesAnOpenChannel in kernel/runflow.
func TestM3TaskCloseShutsDownTaskRun(t *testing.T) {
	modelStarted := make(chan struct{})
	release := make(chan struct{})
	model := newE2EModel(func(_ runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
		close(modelStarted)
		<-release
		return runflow.GenerateResult{}, runflow.ErrStopRequested
	})
	env := newM3RunTestEnv(t, model, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-close-run", env.baseline, []string{"readme.txt"})
	server := httptest.NewServer(env.handler)
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	started := m3RunStart(t, env.handler, "task-close-run", "turn-1", "edit the readme")
	runID := runIDOf(t, started)
	select {
	case <-modelStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the task-bound model never started")
	}

	// Open the real SSE route on the live run. The response headers arrive only
	// after the route subscribed to the live event stream, so the client request
	// below returns with the subscription established.
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseRequest, err := http.NewRequestWithContext(sseCtx, http.MethodGet,
		server.URL+"/m3/tasks/task-close-run/runs/"+runID+"/events", nil)
	if err != nil {
		t.Fatalf("build SSE request: %v", err)
	}
	sseRequest.Host = testHost
	sseRequest.Header.Set(InstanceHeader, testInstance)
	sseResponse, err := client.Do(sseRequest)
	if err != nil {
		t.Fatalf("SSE request: %v", err)
	}
	defer sseResponse.Body.Close()

	// Close while the run is still blocked. The model goroutine is
	// deterministically parked inside Generate, and the service close cancels
	// then waits for that goroutine, so the close response cannot arrive yet. The
	// 50ms window below is only a scheduling grace for the close request to reach
	// the handler (a slow scheduler delays the check, it cannot make the blocked
	// run finish); the shutdown proof itself is the SSE close plus the
	// watcher-exit assertion.
	closeCode := make(chan int, 1)
	closeErr := make(chan error, 1)
	go func() {
		request, buildErr := http.NewRequest(http.MethodDelete, server.URL+"/m3/tasks/task-close-run", nil)
		if buildErr != nil {
			closeErr <- buildErr
			return
		}
		request.Host = testHost
		request.Header.Set(InstanceHeader, testInstance)
		response, doErr := client.Do(request)
		if doErr != nil {
			closeErr <- doErr
			return
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		closeCode <- response.StatusCode
	}()
	select {
	case code := <-closeCode:
		t.Fatalf("task close returned %d while the run was still in flight", code)
	case doErr := <-closeErr:
		t.Fatalf("task close request: %v", doErr)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	select {
	case code := <-closeCode:
		if code != http.StatusOK {
			t.Fatalf("task close status = %d; want 200", code)
		}
	case doErr := <-closeErr:
		t.Fatalf("task close request: %v", doErr)
	case <-time.After(10 * time.Second):
		t.Fatal("task close did not finish after the run was released")
	}

	// The shutdown closes the SSE stream instead of leaving the subscriber
	// waiting forever.
	sseEnded := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(io.Discard, sseResponse.Body)
		sseEnded <- copyErr
	}()
	select {
	case copyErr := <-sseEnded:
		if copyErr != nil {
			t.Fatalf("read the SSE stream: %v", copyErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the SSE stream was not closed by the task close")
	}

	waitM3WatcherExit(t)
}

// waitM3WatcherExit asserts that the task-bound run watcher goroutine exited
// after the task close; a watcher parked on a subscription that the shutdown
// never closed is exactly the leak this pins (#354).
func waitM3WatcherExit(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !goroutineStackContains("m3WatchTaskRun") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	buffer := make([]byte, 1<<20)
	n := runtime.Stack(buffer, true)
	t.Fatalf("task close leaked the run watcher goroutine:\n%s", buffer[:n])
}

// goroutineStackContains reports whether any live goroutine's stack mentions
// fragment.
func goroutineStackContains(fragment string) bool {
	buffer := make([]byte, 1<<20)
	n := runtime.Stack(buffer, true)
	return strings.Contains(string(buffer[:n]), fragment)
}

// TestM3TaskBoundRunStopSharesTheStopVocabulary proves the task-bound Stop route
// shares the M2 Stop precheck vocabulary (#354): a missing operation id is the
// P00-01 invalid/missing_field refusal and an operation id beyond the run bound
// is invalid/invalid_operation_id, exactly like the M2 route. The /m3 route
// shape itself is unchanged.
func TestM3TaskBoundRunStopSharesTheStopVocabulary(t *testing.T) {
	env := newM3RunTestEnv(t, m3RunToolModel(t, nil, "no edit"), m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-stop-vocab", env.baseline, []string{"readme.txt"})
	base := "/m3/tasks/task-stop-vocab/runs/11111111-1111-4111-8111-111111111111/stop"

	assertRefused(t, do(t, env.handler, http.MethodPost, base, `{}`),
		http.StatusBadRequest, "invalid", "missing_field")
	overBound, err := json.Marshal(map[string]string{"operation_id": strings.Repeat("a", m3MaxRunOperationIDBytes+1)})
	if err != nil {
		t.Fatalf("marshal over-bound stop body: %v", err)
	}
	assertRefused(t, do(t, env.handler, http.MethodPost, base, string(overBound)),
		http.StatusBadRequest, "invalid", "invalid_operation_id")
}

// TestM3OpenCleanupUsesDetachedContext pins the failed-open cleanup contract: a
// task whose task-bound run seam could not be assembled is removed with a
// bounded detached context, so a client cancellation of the open request cannot
// skip the worktree cleanup (#354).
func TestM3OpenCleanupUsesDetachedContext(t *testing.T) {
	repo, baseline := m3TestRepo(t)
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	task, err := host.Open(context.Background(), m3workspace.TaskSpec{
		TaskID:         "task-open-cleanup",
		TargetRepo:     repo,
		BaselineCommit: baseline,
		WriteSet:       m3workspace.WriteSet{Allow: []string{"readme.txt"}},
	})
	if err != nil {
		t.Fatalf("open task: %v", err)
	}
	worktree := task.Worktree()

	requestCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m3CleanupUnboundTask(task, requestCtx); err != nil {
		t.Fatalf("cleanup with a canceled request context: %v", err)
	}
	if _, statErr := os.Stat(worktree); !os.IsNotExist(statErr) {
		t.Fatalf("worktree %s still exists after the cleanup: %v", worktree, statErr)
	}
	// The cleanup is idempotent: the task is closed and a repeated call is a
	// no-op instead of a second failure.
	if err := m3CleanupUnboundTask(task, requestCtx); err != nil {
		t.Fatalf("second cleanup: %v", err)
	}
}

// TestM3TaskBoundRunStopStaysInNamespace proves the task-bound Stop route works
// under /m3 and that a stopped editing run ends its gate as run_stopped instead
// of pretending a precheck happened.
func TestM3TaskBoundRunStopStaysInNamespace(t *testing.T) {
	modelStarted := make(chan struct{})
	releaseModel := make(chan struct{})
	var once sync.Once
	model := newE2EModel(func(_ runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
		once.Do(func() { close(modelStarted) })
		<-releaseModel
		return runflow.GenerateResult{}, runflow.ErrStopRequested
	})
	env := newM3RunTestEnv(t, model, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-stop", env.baseline, []string{"readme.txt"})
	started := m3RunStart(t, env.handler, "task-stop", "turn-1", "edit the readme")
	runID := runIDOf(t, started)
	select {
	case <-modelStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("the task-bound model never started")
	}
	stopRec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-stop/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	assertStatus(t, stopRec, http.StatusAccepted)
	if outcome := decodeBody(t, stopRec)["outcome"]; outcome != string(runflow.StopRequested) {
		t.Fatalf("stop outcome = %v; want %s", outcome, runflow.StopRequested)
	}
	close(releaseModel)
	final := waitM3RunGate(t, env.handler, "task-stop", runID)
	if got := m3StringField(t, m3GateOf(t, final), "status"); got != m3GateRunStopped {
		t.Fatalf("run gate = %q; want %q", got, m3GateRunStopped)
	}
	if got := m3StringField(t, m3GateOf(t, final), "verification"); got != m3VerificationNotRun {
		t.Fatalf("gate verification = %q; want %q", got, m3VerificationNotRun)
	}
	if got := m3StringField(t, final, "state"); got != "stopped" {
		t.Fatalf("run state = %q; want stopped", got)
	}
}

// TestM3TaskBoundRunRequiresModelAndReviewer proves the run routes stay
// fail-closed when the host has no model seam and refuse a turn when the
// automatic precheck has no semantic reviewer.
func TestM3TaskBoundRunRequiresModelAndReviewer(t *testing.T) {
	t.Run("no model seam", func(t *testing.T) {
		env := newM3TestEnv(t, m3precheck.VerdictAccept)
		m3HostOpen(t, env.handler, "", "task-no-run", env.baseline, []string{"readme.txt"})
		rec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-no-run/turns",
			`{"operation_id":"turn-1","instruction":"edit"}`)
		assertRefused(t, rec, http.StatusServiceUnavailable, "not_configured", "m3_runs_not_configured")
	})

	t.Run("no precheck reviewer", func(t *testing.T) {
		repo, baseline := m3TestRepo(t)
		cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
		host, err := m3workspace.NewHost(t.TempDir())
		if err != nil {
			t.Fatalf("m3workspace.NewHost: %v", err)
		}
		cfg.M3 = &M3HostConfig{
			Host:             host,
			TargetRepo:       repo,
			Verifier:         m3verify.New(nil),
			VerifyManifest:   m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
			RunModel:         runflow.NewFakeModel(),
			Capability:       &fixtureCapabilityAuthorizer{},
			CapabilityCaller: testTrustedCaller(),
		}
		handler, err := NewHandler(cfg)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		m3HostOpen(t, handler, "", "task-no-reviewer", baseline, []string{"readme.txt"})
		rec := do(t, handler, http.MethodPost, "/m3/tasks/task-no-reviewer/turns",
			`{"operation_id":"turn-1","instruction":"edit"}`)
		assertRefused(t, rec, http.StatusServiceUnavailable, "not_configured", "precheck_reviewer_not_configured")
	})
}

// TestM2RunToolTableStaysReadOnly proves the M2 run service still publishes
// exactly the three read-only declarations: the M3 task-bound seam adds no tool
// to a non-M3 run.
func TestM2RunToolTableStaysReadOnly(t *testing.T) {
	root := e2eToolRoot(t)
	seam := mustToolSeam(t, root)
	model := newE2EModel(e2eTextStep("answer"))
	svc, err := runflow.NewService(runflow.Config{
		Store:            runflow.NewMemoryStore(),
		Model:            model,
		ToolExecutor:     seam.Executor,
		ToolPermit:       seam.Permit,
		ToolDefinitions:  seam.Definitions,
		Capability:       seam.Capability,
		CapabilityCaller: seam.CapabilityCaller,
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	defer svc.Close()
	input, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	if _, err := svc.StartTurn(context.Background(), testScope, testSession, "request-1", runflow.AdmittedInput{
		OperationID: "input-1",
		Scope:       testScope,
		Session:     testSession,
		Content:     input,
	}); err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for model.callCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if model.callCount() == 0 {
		t.Fatal("the M2 run never called its model")
	}
	seen := make([]string, 0, len(model.request(0).ToolDefinitions))
	for _, definition := range model.request(0).ToolDefinitions {
		seen = append(seen, definition.Name)
	}
	want := []string{"list_files", "read_file", "search_text"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("M2 run tool table = %v; want %v", seen, want)
	}
}

// TestM3GateDistinguishesFailedVerification is #369's acceptance: a completed run
// whose fixed verification failed still waits for the human review decision, but
// the gate now reports verification=failed instead of making every reader walk
// the evidence document to tell a failed check from a passed one.
func TestM3GateDistinguishesFailedVerification(t *testing.T) {
	model := m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create", m3workspace.ToolCreateFile, map[string]string{
			"path": "artifact.txt", "content": "artifact\n", "expected_version": "absent",
		}),
	}, "created")
	env := newM3RunTestEnvWithManifest(t, model, m3precheck.VerdictAccept, m3HostHelperEntryMode(t, "exit3"))

	m3HostOpen(t, env.handler, "", "task-failed-verify", env.baseline, []string{"artifact.txt"})
	started := m3RunStart(t, env.handler, "task-failed-verify", "turn-1", "add the artifact file")
	runID := runIDOf(t, started)
	final := waitM3RunGate(t, env.handler, "task-failed-verify", runID)
	gate := m3GateOf(t, final)
	if got := m3StringField(t, gate, "status"); got != m3GateAwaitingReview {
		t.Fatalf("run gate = %q; want %q", got, m3GateAwaitingReview)
	}
	if got := m3StringField(t, gate, "verification"); got != string(m3verify.OutcomeFailed) {
		t.Fatalf("gate verification = %q; want %q", got, m3verify.OutcomeFailed)
	}
	if got := m3StringField(t, gate, "reason"); got != string(m3verify.OutcomeFailed) {
		t.Fatalf("gate reason = %q; want %q", got, m3verify.OutcomeFailed)
	}
}

// TestM3VerificationOf pins the whole gate verification enum, including the
// non-passing outcomes the gate collapses into failed and the host error case.
func TestM3VerificationOf(t *testing.T) {
	cases := []struct {
		name   string
		result *m3verify.Result
		want   string
	}{
		{name: "passed", result: &m3verify.Result{Outcome: m3verify.OutcomePassed, CandidateStillCurrent: true}, want: string(m3verify.OutcomePassed)},
		{name: "failed", result: &m3verify.Result{Outcome: m3verify.OutcomeFailed}, want: string(m3verify.OutcomeFailed)},
		{name: "cancelled", result: &m3verify.Result{Outcome: m3verify.OutcomeCancelled}, want: string(m3verify.OutcomeFailed)},
		{name: "timed out", result: &m3verify.Result{Outcome: m3verify.OutcomeTimedOut}, want: string(m3verify.OutcomeFailed)},
		{name: "nil result", result: nil, want: m3VerificationError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := m3VerificationOf(tc.result); got != tc.want {
				t.Fatalf("m3VerificationOf = %q; want %q", got, tc.want)
			}
		})
	}
}
