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

// runOnePolicyCall opens one task, starts one turn with the given proposal and
// returns the synthetic tool result the model received.
func runOnePolicyCall(t *testing.T, env *m3TestEnv, model *e2eModel, taskID string, writeSet []string) runflow.ToolCallResult {
	t.Helper()
	m3HostOpen(t, env.handler, "", taskID, env.baseline, writeSet)
	started := m3RunStart(t, env.handler, taskID, "turn-1", "run the one proposed call")
	waitM3RunGate(t, env.handler, taskID, runIDOf(t, started))
	batch := model.request(1).ToolBatches[0]
	if len(batch.Results) != 1 {
		t.Fatalf("results = %d; want one", len(batch.Results))
	}
	return batch.Results[0]
}

// requirePolicyRefusal asserts one synthetic result is the expected closed
// policy denial and that it is audited.
func requirePolicyRefusal(t *testing.T, result runflow.ToolCallResult, code string, disposition runflow.ToolDisposition, audit *recordingPolicyAudit) {
	t.Helper()
	if result.ToolDisposition != disposition || result.Reason != code {
		t.Fatalf("result = %+v; want %s/%s", result, disposition, code)
	}
	if result.Error == nil || result.Error.Code != code || result.Error.Axis == "" ||
		result.Error.Scope == "" || result.Error.Hint == "" || result.Error.AuditEventID == "" {
		t.Fatalf("synthetic error = %+v; want every closed refusal field", result.Error)
	}
	events := audit.snapshot()
	if len(events) == 0 {
		t.Fatal("the policy denial was not audited")
	}
	event := events[len(events)-1]
	if string(event.Code) != code || event.EventID != result.Error.AuditEventID {
		t.Fatalf("audit event = %+v; want code %s and the result event id", event, code)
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
// FORBIDDEN_WRITE_DOMAIN and nothing is written.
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
}

// TestM3PolicyReadOnlyTierHidesWriteAndShellTools proves a declared read-only
// tier does not advertise a tool the grant cannot use.
func TestM3PolicyReadOnlyTierHidesWriteAndShellTools(t *testing.T) {
	backend := &devhttpShellBackend{}
	model := m3RunToolModel(t, nil, "read only")
	readOnly := execpolicy.DefaultTiers()
	env := newM3PolicyRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend}, &readOnly, nil)
	m3HostOpen(t, env.handler, "", "task-read-only", env.baseline, []string{"**"})
	started := m3RunStart(t, env.handler, "task-read-only", "turn-1", "inspect")
	waitM3RunGate(t, env.handler, "task-read-only", runIDOf(t, started))
	// The fake model's first request carries the provider tool declarations.
	seen := modelToolNames(model.request(0).ToolDefinitions)
	for _, hidden := range []string{m3workspace.ToolCreateFile, m3workspace.ToolPatchFile, m3workspace.ToolDeleteFile, shelltool.ToolName} {
		if strings.Contains(seen, hidden) {
			t.Fatalf("read-only tier advertised %q: %s", hidden, seen)
		}
	}
	if _, _, runs := backend.counts(); runs != 0 {
		t.Fatalf("read-only tier built and ran a shell tool: %d runs", runs)
	}
}

// TestM3PolicyWriteAtReadOnlyTierNeedsApproval proves the tier-elevation refusal
// is the closed APPROVAL_REQUIRED suspend decision; this development host has no
// approval channel, so the call is closed fail-closed with escalation.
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
		Enforcement: execpolicy.EnforcementStatement(execpolicy.TaskContractTiers()),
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

// errProbeDown is the scripted sandbox probe failure.
var errProbeDown = errors.New("the sandbox backend probe failed")
