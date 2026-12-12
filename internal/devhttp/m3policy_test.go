// SPDX-License-Identifier: Apache-2.0

package devhttp

// S4 host-level tests (#468): the single execution-policy decision face of the
// task-bound run, its closed refusal set through the real host wiring, the
// shell-write-domain intersection with the task WriteSet, the tier declaration,
// the policy audit events and the ask-for-approval fail-closed path.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// recordingPolicyAudit records the policy decisions of one test host.
type recordingPolicyAudit struct {
	mu     sync.Mutex
	events []execpolicy.AuditEvent
}

func (a *recordingPolicyAudit) Record(_ context.Context, event execpolicy.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)
	return nil
}

func (a *recordingPolicyAudit) snapshot() []execpolicy.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]execpolicy.AuditEvent(nil), a.events...)
}

// newM3PolicyRunTestEnv builds the M3 run fixture with an explicit tier
// declaration and policy audit sink, so the real buildM3RunHost path decides.
func newM3PolicyRunTestEnv(t *testing.T, model runflow.Model, shell *shelltool.Grant, tiers *execpolicy.Tiers, audit execpolicy.AuditSink) *m3TestEnv {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	verifier := m3verify.New(nil)
	reviewer := m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept)
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.M3 = &M3HostConfig{
		Host:           host,
		TargetRepo:     repo,
		Verifier:       verifier,
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:       reviewer,
		RunModel:       model,
		Shell:          shell,
		Tiers:          tiers,
		Audit:          audit,
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return &m3TestEnv{handler: handler, repo: repo, baseline: baseline, base: base, verifier: verifier, reviewer: reviewer}
}

// runPolicyCallsWithRun opens one task, starts one turn with the given proposals
// and returns the synthetic tool results the model received and the run id (so a
// test can read the same facts back from the run's recorded event stream).
func runPolicyCallsWithRun(t *testing.T, env *m3TestEnv, model *e2eModel, taskID string, writeSet []string) ([]runflow.ToolCallResult, string) {
	t.Helper()
	m3HostOpen(t, env.handler, "", taskID, env.baseline, writeSet)
	started := m3RunStart(t, env.handler, taskID, "turn-1", "run the one proposed call")
	runID := runIDOf(t, started)
	waitM3RunGate(t, env.handler, taskID, runID)
	batch := model.request(1).ToolBatches[0]
	if len(batch.Results) == 0 {
		t.Fatal("the model received no synthetic tool result")
	}
	return batch.Results, runID
}

// runPolicyCalls is runPolicyCallsWithRun without the run id.
func runPolicyCalls(t *testing.T, env *m3TestEnv, model *e2eModel, taskID string, writeSet []string) []runflow.ToolCallResult {
	t.Helper()
	results, _ := runPolicyCallsWithRun(t, env, model, taskID, writeSet)
	return results
}

// recordedPolicyErrors reads the task-bound run's recorded tool_call.settled
// events and returns callID -> synthetic error object. These are the records the
// model's
// batch results were projected from. For a task-bound M3 run they are
// process-local (the run store is in memory and a restart loses them); the
// durable audit fact is the PostgreSQL signal_log row. The assertion here proves
// the refusal fields reach the recorded call record, not only the audit event.
func recordedPolicyErrors(t *testing.T, env *m3TestEnv, taskID, runID string) map[string]map[string]any {
	t.Helper()
	rec := do(t, env.handler, http.MethodGet, "/m3/tasks/"+taskID+"/runs/"+runID+"/events", "")
	events := readRecordedSSE(t, rec)
	records := toolSettledByCallID(t, events)
	errors := make(map[string]map[string]any, len(records))
	for callID, payload := range records {
		result, ok := payload["result"].(map[string]any)
		if !ok {
			continue
		}
		if errorObject, ok := result["error"].(map[string]any); ok {
			errors[callID] = errorObject
		}
	}
	return errors
}

// runOnePolicyCall is runPolicyCalls for a single proposal.
func runOnePolicyCall(t *testing.T, env *m3TestEnv, model *e2eModel, taskID string, writeSet []string) runflow.ToolCallResult {
	t.Helper()
	results := runPolicyCalls(t, env, model, taskID, writeSet)
	if len(results) != 1 {
		t.Fatalf("results = %d; want one", len(results))
	}
	return results[0]
}

// requirePolicyRefusal asserts one synthetic result is the expected closed
// policy denial and that it is audited. The enforcement statement is part of the
// model-visible refusal (design §5): a partial promise must travel with the
// denial, not only with an executed output.
func requirePolicyRefusal(t *testing.T, result runflow.ToolCallResult, code string, disposition runflow.ToolDisposition, audit *recordingPolicyAudit) {
	t.Helper()
	if result.ToolDisposition != disposition || result.Reason != code {
		t.Fatalf("result = %+v; want %s/%s", result, disposition, code)
	}
	if result.Error == nil || result.Error.Code != code || result.Error.Axis == "" ||
		result.Error.Scope == "" || result.Error.Hint == "" || result.Error.AuditEventID == "" {
		t.Fatalf("synthetic error = %+v; want every closed refusal field", result.Error)
	}
	if !strings.Contains(result.Error.Enforcement, "process=partial") {
		t.Fatalf("synthetic error enforcement = %q; want the per-axis statement (partial must stay visible)", result.Error.Enforcement)
	}
	events := audit.snapshot()
	if len(events) == 0 {
		t.Fatal("the policy denial was not audited")
	}
	event := events[len(events)-1]
	if string(event.Code) != code || event.EventID != result.Error.AuditEventID {
		t.Fatalf("audit event = %+v; want code %s and the result event id", event, code)
	}
	if event.Enforcement != result.Error.Enforcement {
		t.Fatalf("audit enforcement = %q; synthetic result enforcement = %q; want the same fact", event.Enforcement, result.Error.Enforcement)
	}
}

// TestM3PolicyShellWriteDomainIntersectsTheWriteSet proves the S3 residual is
// closed: the shell grant write domain must be covered by the task WriteSet.
func TestM3PolicyShellWriteDomainIntersectsTheWriteSet(t *testing.T) {
	backend := &devhttpShellBackend{}
	model := m3RunToolModel(t, []runflow.ToolCall{m3ShellCall(t, []string{"ls"})}, "done")
	audit := &recordingPolicyAudit{}
	env := newM3PolicyRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend},
		nil, audit)
	result := runOnePolicyCall(t, env, model, "task-domain-broad", []string{"src/"})
	requirePolicyRefusal(t, result, string(execpolicy.CodeForbiddenWriteDomain), runflow.ToolDenied, audit)
	if _, _, runs := backend.counts(); runs != 0 {
		t.Fatalf("a shell command outside the write contract reached the sandbox: %d runs", runs)
	}
	if result.Error.Target != "." {
		t.Fatalf("refusal target = %q; want the refused write domain", result.Error.Target)
	}
	if !strings.Contains(result.Error.Enforcement, "file=partial") {
		t.Fatalf("refusal enforcement = %q; want file=partial with a live shell mount", result.Error.Enforcement)
	}
}

// TestM3PolicyShellWriteDomainCoveredRuns proves a whole-tree write contract
// covers the grant domain and the shell call executes.
func TestM3PolicyShellWriteDomainCoveredRuns(t *testing.T) {
	backend := &devhttpShellBackend{}
	model := m3RunToolModel(t, []runflow.ToolCall{m3ShellCall(t, []string{"ls"})}, "done")
	audit := &recordingPolicyAudit{}
	env := newM3PolicyRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend}, nil, audit)
	result := runOnePolicyCall(t, env, model, "task-domain-covered", []string{"**"})
	if result.ToolDisposition != runflow.ToolExecuted {
		t.Fatalf("result = %+v; want executed", result)
	}
	if _, _, runs := backend.counts(); runs != 1 {
		t.Fatalf("sandbox runs = %d; want 1", runs)
	}
	events := audit.snapshot()
	if len(events) != 1 || events[0].Decision != execpolicy.DecisionAllow || events[0].Action != shelltool.ToolName {
		t.Fatalf("allow audit = %+v", events)
	}
}

// TestM3PolicyRefusalCodesThroughTheHost walks the closed refusal set through the
// real host wiring: every denial is a structured tool result with the full
// refusal fields and one audit event, and nothing reached the sandbox.
func TestM3PolicyRefusalCodesThroughTheHost(t *testing.T) {
	cases := []struct {
		name     string
		call     func(t *testing.T) runflow.ToolCall
		backend  *devhttpShellBackend
		writeSet []string
		code     string
		wantRuns int
	}{
		{
			name:     "invalid request",
			call:     func(t *testing.T) runflow.ToolCall { return m3ShellCall(t, []string{"echo", "a|b"}) },
			backend:  &devhttpShellBackend{},
			writeSet: []string{"**"},
			code:     string(execpolicy.CodeInvalidRequest),
		},
		{
			name:     "forbidden tool",
			call:     func(t *testing.T) runflow.ToolCall { return m3ShellCall(t, []string{"sh", "-c", "true"}) },
			backend:  &devhttpShellBackend{},
			writeSet: []string{"**"},
			code:     string(execpolicy.CodeForbiddenTool),
		},
		{
			name:     "sandbox unavailable",
			call:     func(t *testing.T) runflow.ToolCall { return m3ShellCall(t, []string{"ls"}) },
			backend:  &devhttpShellBackend{probeErr: errProbeDown},
			writeSet: []string{"**"},
			code:     string(execpolicy.CodeSandboxUnavailable),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			model := m3RunToolModel(t, []runflow.ToolCall{tc.call(t)}, "done")
			audit := &recordingPolicyAudit{}
			env := newM3PolicyRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: tc.backend}, nil, audit)
			result := runOnePolicyCall(t, env, model, "task-"+strings.ReplaceAll(tc.name, " ", "-"), tc.writeSet)
			disposition := runflow.ToolDenied
			if tc.code == string(execpolicy.CodeSandboxUnavailable) {
				disposition = runflow.ToolUnavailable
			}
			requirePolicyRefusal(t, result, tc.code, disposition, audit)
			if _, _, runs := tc.backend.counts(); runs != tc.wantRuns {
				t.Fatalf("sandbox runs = %d; want %d", runs, tc.wantRuns)
			}
		})
	}
}

// TestM3PolicyNetworkTierDeniesExecution proves a declared allowlist network
// tier is fail-closed at decision time (no egress enforcement exists) rather
// than running with a silently weaker tier.
func TestM3PolicyNetworkTierDeniesExecution(t *testing.T) {
	backend := &devhttpShellBackend{}
	model := m3RunToolModel(t, []runflow.ToolCall{m3ShellCall(t, []string{"ls"})}, "done")
	audit := &recordingPolicyAudit{}
	tiers := execpolicy.Tiers{File: execpolicy.FileWorkspaceWrite, Network: execpolicy.NetworkAllowlist, Process: execpolicy.ProcessSharedHost}
	env := newM3PolicyRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend}, &tiers, audit)
	result := runOnePolicyCall(t, env, model, "task-network", []string{"**"})
	requirePolicyRefusal(t, result, string(execpolicy.CodeNetworkDenied), runflow.ToolDenied, audit)
	if _, _, runs := backend.counts(); runs != 0 {
		t.Fatalf("a net-denied shell call reached the sandbox: %d runs", runs)
	}
}

// TestM3PolicyWriteOutsideWriteSetIsDenied proves a compiled write tool is
// decided by the same face: a path outside the task WriteSet is
// FORBIDDEN_WRITE_DOMAIN and nothing is written. Without a shell mount the file
// enforcement axis is full, so the model-visible refusal must say so.
func TestM3PolicyWriteOutsideWriteSetIsDenied(t *testing.T) {
	call := m3ToolCall(t, "call-write", m3workspace.ToolCreateFile, map[string]string{
		"path": "docs/new.txt", "content": "hello", "expected_version": "absent",
	})
	model := m3RunToolModel(t, []runflow.ToolCall{call}, "done")
	audit := &recordingPolicyAudit{}
	env := newM3PolicyRunTestEnv(t, model, nil, nil, audit)
	result := runOnePolicyCall(t, env, model, "task-write-domain", []string{"src/"})
	requirePolicyRefusal(t, result, string(execpolicy.CodeForbiddenWriteDomain), runflow.ToolDenied, audit)
	if result.Error.Target != "docs/new.txt" {
		t.Fatalf("refusal target = %q; want the refused path", result.Error.Target)
	}
	if !strings.Contains(result.Error.Enforcement, "file=full") {
		t.Fatalf("refusal enforcement = %q; want file=full without a shell mount", result.Error.Enforcement)
	}
}

// TestPolicyRefusalEnforcementReachesTheRecordedToolCall proves the enforcement
// statement travels end to end: the model-visible synthetic error of a denial
// carries the file=partial/process=partial facts when a shell mount is live, and
// the recorded tool_call.settled event (read back from the run's event stream;
// process-local for a task-bound run, not a durable fact) carries the same
// object, not an empty omitempty field.
func TestPolicyRefusalEnforcementReachesTheRecordedToolCall(t *testing.T) {
	backend := &devhttpShellBackend{}
	call := m3ToolCall(t, "call-write", m3workspace.ToolCreateFile, map[string]string{
		"path": "docs/new.txt", "content": "hello", "expected_version": "absent",
	})
	model := m3RunToolModel(t, []runflow.ToolCall{call}, "done")
	audit := &recordingPolicyAudit{}
	env := newM3PolicyRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend}, nil, audit)
	results, runID := runPolicyCallsWithRun(t, env, model, "task-enforcement-recorded", []string{"src/"})
	if len(results) != 1 {
		t.Fatalf("results = %d; want one", len(results))
	}
	result := results[0]
	requirePolicyRefusal(t, result, string(execpolicy.CodeForbiddenWriteDomain), runflow.ToolDenied, audit)
	for _, part := range []string{"file=partial", "process=partial"} {
		if !strings.Contains(result.Error.Enforcement, part) {
			t.Fatalf("model-visible enforcement = %q; want %s with a live shell mount", result.Error.Enforcement, part)
		}
	}
	recorded := recordedPolicyErrors(t, env, "task-enforcement-recorded", runID)
	errorObject, ok := recorded["call-write"]
	if !ok {
		t.Fatalf("recorded tool_call.settled has no error for call-write: %v", recorded)
	}
	if enforcement, _ := errorObject["enforcement"].(string); enforcement != result.Error.Enforcement {
		t.Fatalf("recorded enforcement = %q; model-visible = %q; want the same end-to-end fact", enforcement, result.Error.Enforcement)
	}
	if code, _ := errorObject["code"].(string); code != string(execpolicy.CodeForbiddenWriteDomain) {
		t.Fatalf("recorded error code = %q; want the closed refusal code", code)
	}
}

// TestM3PolicyReadOnlyTierRoutesRefusalsThroughPolicy proves a declared
// read-only tier keeps the closed refusal set: a write crossing the tier is
// APPROVAL_REQUIRED (suspend, policy axis, escalation) and a shell call is
// FORBIDDEN_TOOL, both decided at the policy face (never a generic permit /
// unregistered denial) and both audited. The task contract's tool face stays
// visible so the model receives the machine refusal instead of a missing tool.
func TestM3PolicyReadOnlyTierRoutesRefusalsThroughPolicy(t *testing.T) {
	backend := &devhttpShellBackend{}
	writeCall := m3ToolCall(t, "call-write", m3workspace.ToolCreateFile, map[string]string{
		"path": "new.txt", "content": "hello", "expected_version": "absent",
	})
	shellCall := m3ShellCall(t, []string{"ls"})
	model := m3RunToolModel(t, []runflow.ToolCall{writeCall, shellCall}, "read only")
	audit := &recordingPolicyAudit{}
	readOnly := execpolicy.DefaultTiers()
	env := newM3PolicyRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend}, &readOnly, audit)
	results := runPolicyCalls(t, env, model, "task-read-only", []string{"**"})

	// The declared read-only tier is an upper bound decided at the policy face,
	// not an exposure filter: the task contract tool face is visible.
	seen := modelToolNames(model.request(0).ToolDefinitions)
	for _, visible := range []string{m3workspace.ToolCreateFile, m3workspace.ToolPatchFile, m3workspace.ToolDeleteFile, shelltool.ToolName} {
		if !strings.Contains(seen, visible) {
			t.Fatalf("read-only tier hid %q; a tier crossing must reach the policy face: %s", visible, seen)
		}
	}
	if len(results) != 2 {
		t.Fatalf("results = %d; want the write and shell refusals", len(results))
	}
	writeResult := results[0]
	if writeResult.Reason != string(execpolicy.CodeApprovalRequired) || writeResult.Error == nil ||
		!writeResult.Error.Escalation || writeResult.Error.Axis != string(execpolicy.AxisPolicy) {
		t.Fatalf("write crossing result = %+v; want the escalating APPROVAL_REQUIRED on the policy axis", writeResult)
	}
	shellResult := results[1]
	if shellResult.Reason != string(execpolicy.CodeForbiddenTool) {
		t.Fatalf("shell at read-only result = %+v; want FORBIDDEN_TOOL", shellResult)
	}
	if _, _, runs := backend.counts(); runs != 0 {
		t.Fatalf("read-only tier executed a shell command: %d runs", runs)
	}
	events := audit.snapshot()
	if len(events) != 2 {
		t.Fatalf("audit events = %d; want the write suspend and the shell deny", len(events))
	}
	if events[0].Decision != execpolicy.DecisionSuspend || string(events[0].Code) != string(execpolicy.CodeApprovalRequired) {
		t.Fatalf("write audit = %+v; want the suspend decision", events[0])
	}
	if !strings.Contains(events[0].Enforcement, "process=partial") {
		t.Fatalf("audit enforcement = %q; want the partial process fact", events[0].Enforcement)
	}
}

// TestM3PolicyWriteAtReadOnlyTierNeedsApproval proves the tier-elevation refusal
// is the closed APPROVAL_REQUIRED suspend decision on the policy axis; this
// development host has no approval channel, so the call is closed fail-closed
// with escalation.
func TestM3PolicyWriteAtReadOnlyTierNeedsApproval(t *testing.T) {
	audit := &recordingPolicyAudit{}
	policy := newM3ToolPolicy(execpolicy.DefaultTiers(), m3WriteContract{set: m3workspace.WriteSet{Allow: []string{"**"}}},
		"m3-task/t1", audit, nil, []string{"list_files"}, []string{m3workspace.ToolCreateFile})
	arguments, err := json.Marshal(map[string]string{"path": "readme.txt", "content": "x", "expected_version": "absent"})
	if err != nil {
		t.Fatalf("marshal arguments: %v", err)
	}
	refusal := policy.Decide(context.Background(), runflow.ToolProposal{Tool: m3workspace.ToolCreateFile, Arguments: arguments})
	if refusal == nil || refusal.Code != string(execpolicy.CodeApprovalRequired) || !refusal.Escalation {
		t.Fatalf("refusal = %+v; want an escalating APPROVAL_REQUIRED", refusal)
	}
	if refusal.Axis != string(execpolicy.AxisPolicy) {
		t.Fatalf("tier-crossing axis = %q; want policy (design §4)", refusal.Axis)
	}
	events := audit.snapshot()
	if len(events) != 1 || events[0].Decision != execpolicy.DecisionSuspend {
		t.Fatalf("audit = %+v; want one suspend event", events)
	}
}

// TestM3PolicyClassifiesEveryTool proves an unclassified tool name is refused
// fail-closed rather than silently allowed.
func TestM3PolicyClassifiesEveryTool(t *testing.T) {
	audit := &recordingPolicyAudit{}
	policy := newM3ToolPolicy(execpolicy.TaskContractTiers(), m3WriteContract{set: m3workspace.WriteSet{Allow: []string{"**"}}},
		"m3-task/t1", audit, nil, []string{"read_file"}, nil)
	refusal := policy.Decide(context.Background(), runflow.ToolProposal{Tool: "unknown_tool", Arguments: json.RawMessage(`{}`)})
	if refusal == nil || refusal.Code != string(execpolicy.CodeRefusedUnknown) {
		t.Fatalf("refusal = %+v; want REFUSED_UNKNOWN", refusal)
	}
}

// TestM3PolicyTierDeclaration proves the startup declaration: the default is the
// task-contract grant, an explicit declaration wins, and an unenforceable one
// fails handler construction.
func TestM3PolicyTierDeclaration(t *testing.T) {
	defaultHandler := &handler{cfg: Config{M3: &M3HostConfig{}}}
	if got := defaultHandler.m3Tiers(); got != execpolicy.TaskContractTiers() {
		t.Fatalf("default M3 tiers = %+v; want the task-contract grant", got)
	}
	if audit := m3PolicyAuditOrFallback(nil); audit == nil {
		t.Fatal("the default policy audit is nil; want the bounded in-memory fallback")
	} else if _, ok := audit.(*execpolicy.MemoryAudit); !ok {
		t.Fatalf("default policy audit = %T; want the bounded in-memory fallback", audit)
	}
	declared := execpolicy.Tiers{File: execpolicy.FileReadOnly, Network: execpolicy.NetworkNone, Process: execpolicy.ProcessSharedHost}
	declaredHandler := &handler{cfg: Config{M3: &M3HostConfig{Tiers: &declared}}}
	if got := declaredHandler.m3Tiers(); got != declared {
		t.Fatalf("declared M3 tiers = %+v; want the declared read-only grant", got)
	}
	valid := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	repo, _ := m3TestRepo(t)
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	valid.M3 = &M3HostConfig{
		Host: host, TargetRepo: repo, Verifier: m3verify.New(nil),
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
	}
	if _, err := NewHandler(valid); err != nil {
		t.Fatalf("NewHandler(valid M3): %v", err)
	}
	bad := execpolicy.Tiers{File: execpolicy.FileDangerFullAccess, Network: execpolicy.NetworkNone, Process: execpolicy.ProcessSharedHost}
	valid.M3.Tiers = &bad
	if _, err := NewHandler(valid); err == nil {
		t.Fatal("NewHandler accepted danger-full-access")
	}
	isolated := execpolicy.Tiers{File: execpolicy.FileWorkspaceWrite, Network: execpolicy.NetworkNone, Process: execpolicy.ProcessIsolated}
	valid.M3.Tiers = &isolated
	if _, err := NewHandler(valid); err == nil {
		t.Fatal("NewHandler accepted the unsupported isolated process tier")
	}
}

// TestPolicyAuditPayloadPassesTheSignalLogGuard proves the policy audit row is
// flat audit metadata the signal_log payload guard accepts, and that it carries
// the shared #93/#94 fields and the partial enforcement fact.
func TestPolicyAuditPayloadPassesTheSignalLogGuard(t *testing.T) {
	event := execpolicy.AuditEvent{
		EventID:     "0f5f0a6e-1111-4222-8333-444455556666",
		Code:        execpolicy.CodeForbiddenWriteDomain,
		Axis:        execpolicy.AxisFile,
		Action:      "create_file",
		Target:      "docs/new.txt",
		Scope:       "m3-task/t1",
		Decision:    execpolicy.DecisionDeny,
		Escalation:  false,
		Tiers:       execpolicy.TaskContractTiers(),
		Enforcement: execpolicy.EnforcementStatement(execpolicy.TaskContractTiers(), false),
		At:          time.Now(),
	}
	payload, err := json.Marshal(policyAuditPayload(event))
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if err := signallog.CheckPayload(payload); err != nil {
		t.Fatalf("the policy audit payload is not accepted by the signal_log guard: %v\n%s", err, payload)
	}
	for _, key := range []string{`"code":"FORBIDDEN_WRITE_DOMAIN"`, `"axis":"file"`, `"target":"docs/new.txt"`,
		`"scope":"m3-task/t1"`, `"decision":"deny"`, `"audit_event_id":"0f5f0a6e-1111-4222-8333-444455556666"`,
		`"escalation":false`, `"enforcement":"file=full network=full process=partial cleanup=partial"`} {
		if !strings.Contains(string(payload), key) {
			t.Fatalf("policy audit payload = %s; missing %s", payload, key)
		}
	}
	if NewSignalPolicyAudit(nil) != nil {
		t.Fatal("NewSignalPolicyAudit(nil) is configured; a nil database must disable the durable sink")
	}
	if line := PolicyAuditLine(nil); !strings.Contains(line, "in-memory") {
		t.Fatalf("PolicyAuditLine(nil) = %q; want the explicit non-durable declaration", line)
	}
	if line := PolicyAuditLine(newRecordingPolicyAudit()); !strings.Contains(line, "durable") {
		t.Fatalf("PolicyAuditLine(sink) = %q; want the durable declaration", line)
	}
}

// newRecordingPolicyAudit returns one recording sink for the declaration test.
func newRecordingPolicyAudit() *recordingPolicyAudit { return &recordingPolicyAudit{} }

// TestM3PolicySymlinkEscapeIsDeniedAtTheExecutionBoundary pins the layering of
// the AC "Windows path semantics: .. / absolute / junction/symlink escape": the
// lexical policy face admits a path that is lexically inside the write contract,
// and the execution boundary (m3workspace real-path check) refuses the resolved
// escape with CodeSymlinkEscape, so nothing is written outside the worktree.
// Junction is covered on Windows through the same filepath.EvalSymlinks
// resolution (mklink /J fallback when a plain symlink needs privilege); the
// host skips explicitly when it can create neither.
func TestM3PolicySymlinkEscapeIsDeniedAtTheExecutionBoundary(t *testing.T) {
	task, executor, _ := m3WriteExecutorFixture(t, []string{"**"})
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside stays\n"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	linkDirOrSkip(t, outside, filepath.Join(task.Worktree(), "link-out"))

	audit := &recordingPolicyAudit{}
	policy := newM3ToolPolicy(execpolicy.TaskContractTiers(), m3WriteContract{set: task.WriteSet()},
		m3RunRootRef(task.ID()), audit, nil,
		[]string{"list_files", "read_file", "search_text"},
		[]string{m3workspace.ToolCreateFile, m3workspace.ToolPatchFile, m3workspace.ToolDeleteFile})
	call := m3ToolCall(t, "call-symlink", m3workspace.ToolCreateFile, map[string]string{
		"path": "link-out/new.txt", "content": "escape", "expected_version": "absent",
	})
	proposal, precheck := runflow.PrecheckToolCall(context.Background(), call, executor, writePermitFor(task), testScope, 0, 1, policy)
	if !precheck.Admitted {
		t.Fatalf("precheck = %+v; the lexical policy path should be admitted (the real-path boundary decides)", precheck)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if execution.OK || execution.ErrorCode != "symlink_escape" {
		t.Fatalf("execution = %+v; want the execution-layer symlink_escape refusal", execution)
	}
	disposition, reason, _ := runflow.SettleExecution(proposal, execution)
	if disposition != runflow.ToolUnavailable || reason != runflow.ToolReasonRootOutside {
		t.Fatalf("settled = %s/%s; want unavailable/%s", disposition, reason, runflow.ToolReasonRootOutside)
	}
	if _, err := os.Stat(filepath.Join(outside, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("a file escaped the worktree through the link: %v", err)
	}
}

// linkDirOrSkip creates one directory link target -> link. A plain symlink is
// tried first; on Windows a junction (mklink /J) is the unprivileged fallback.
// When neither works the test skips explicitly instead of silently counting the
// escape branch as covered.
func linkDirOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return
	}
	if runtime.GOOS == "windows" {
		if output, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err == nil {
			return
		} else {
			t.Skipf("host cannot create a symlink or junction (%v; %s); escape coverage needs link support", err, strings.TrimSpace(string(output)))
		}
	}
	t.Skip("host cannot create a symlink; symlink escape coverage needs symlink support")
}

// writePermitFor builds the task-bound write permit used by the execution-layer
// escape test.
func writePermitFor(task *m3workspace.Task) *runflow.ToolPermit {
	return &runflow.ToolPermit{
		Scope:   testScope,
		Version: m3RunPermitVersion,
		RootRef: m3RunRootRef(task.ID()),
		Tools:   append([]string(nil), m3RunBoundToolNames...),
	}
}

// errProbeDown is the scripted sandbox probe failure.
var errProbeDown = errors.New("the sandbox backend probe failed")
