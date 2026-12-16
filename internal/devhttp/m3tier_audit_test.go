// SPDX-License-Identifier: Apache-2.0

package devhttp

// Execution-policy tier declarations and task snapshots: the host
// startup declaration, the task-bound declaration written before the first
// decision, the read-only task view snapshot, and the fail-closed / bounded
// non-durable negative paths. The real PostgreSQL read-back lives in
// m3tier_pg_test.go.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// scriptedPolicyAudit records every audit event it accepts and can fail
// selected events, so the startup and task-open declaration failure arms are
// exercised through the same AuditSink seam the durable sink implements.
type scriptedPolicyAudit struct {
	mu     sync.Mutex
	events []execpolicy.AuditEvent
	fail   func(event execpolicy.AuditEvent) error
}

func (a *scriptedPolicyAudit) Record(_ context.Context, event execpolicy.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		if err := a.fail(event); err != nil {
			return err
		}
	}
	a.events = append(a.events, event)
	return nil
}

func (a *scriptedPolicyAudit) snapshot() []execpolicy.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]execpolicy.AuditEvent(nil), a.events...)
}

func (a *scriptedPolicyAudit) setFail(fail func(event execpolicy.AuditEvent) error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fail = fail
}

// tierDeclarations returns only the declaration events of a recorded slice.
func tierDeclarations(events []execpolicy.AuditEvent) []execpolicy.AuditEvent {
	out := make([]execpolicy.AuditEvent, 0, len(events))
	for _, event := range events {
		if isPolicyTierDeclaration(event) {
			out = append(out, event)
		}
	}
	return out
}

// tierDecisions returns only the policy decision events of a recorded slice.
func tierDecisions(events []execpolicy.AuditEvent) []execpolicy.AuditEvent {
	out := make([]execpolicy.AuditEvent, 0, len(events))
	for _, event := range events {
		if !isPolicyTierDeclaration(event) {
			out = append(out, event)
		}
	}
	return out
}

// newM3TierTestConfig builds one valid enabled M3 host configuration over a
// real temporary repository and worktree base.
func newM3TierTestConfig(t *testing.T, tiers *execpolicy.Tiers, audit execpolicy.AuditSink) Config {
	t.Helper()
	cfg, _ := newM3TierTestConfigWithBase(t, tiers, audit)
	return cfg
}

// newM3TierTestConfigWithBase is newM3TierTestConfig that also returns the
// worktree base directory so a test can inspect residue after a failed open.
func newM3TierTestConfigWithBase(t *testing.T, tiers *execpolicy.Tiers, audit execpolicy.AuditSink) (Config, string) {
	t.Helper()
	repo, _ := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.M3 = &M3HostConfig{
		Host:             host,
		TargetRepo:       repo,
		Verifier:         m3verify.New(nil),
		VerifyManifest:   m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Tiers:            tiers,
		Audit:            audit,
		Capability:       &fixtureCapabilityAuthorizer{},
		CapabilityCaller: testTrustedCaller(),
	}
	return cfg, base
}

// TestM3TierDeclarationsAndSnapshotThroughTheHost proves the three-party
// consistency on the host path: the host startup declaration carries the
// startup grant, opening a task freezes that grant into the task view and
// writes the task-bound declaration under m3-task/<id> before any decision, and
// every policy decision of the task carries the same token.
func TestM3TierDeclarationsAndSnapshotThroughTheHost(t *testing.T) {
	readOnly := execpolicy.DefaultTiers()
	call := m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"})
	model := m3RunToolModel(t, []runflow.ToolCall{call}, "done")
	audit := &scriptedPolicyAudit{}
	env := newM3PolicyRunTestEnv(t, model, nil, &readOnly, audit)
	wantToken := readOnly.String()
	if wantToken != "file=read-only network=none process=shared-host" {
		t.Fatalf("TaskContract/Default tiers token = %q; want the canonical literal", wantToken)
	}

	opened := m3HostOpen(t, env.handler, "", "task-tier-snapshot", env.baseline, []string{"readme.txt"})
	task, ok := opened["task"].(map[string]any)
	if !ok {
		t.Fatalf("open task view = %v; want object", opened["task"])
	}
	if got := m3StringField(t, task, "tiers"); got != wantToken {
		t.Fatalf("open task view tiers = %q; want %q", got, wantToken)
	}
	found := decodeBody(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-tier-snapshot", ""))
	view, ok := found["task"].(map[string]any)
	if !ok {
		t.Fatalf("GET task view = %v; want object", found["task"])
	}
	if got := m3StringField(t, view, "tiers"); got != wantToken {
		t.Fatalf("GET task view tiers = %q; want %q", got, wantToken)
	}

	started := m3RunStart(t, env.handler, "task-tier-snapshot", "turn-1", "read the file")
	waitM3RunGate(t, env.handler, "task-tier-snapshot", runIDOf(t, started))

	events := audit.snapshot()
	declarations := tierDeclarations(events)
	if len(declarations) != 2 {
		t.Fatalf("tier declarations = %d; want the host startup and the task-bound declaration", len(declarations))
	}
	hostDeclaration := declarations[0]
	if hostDeclaration.Scope != policyHostScope {
		t.Fatalf("host declaration scope = %q; want the bounded host scope %q", hostDeclaration.Scope, policyHostScope)
	}
	if hostDeclaration.Tiers != readOnly || hostDeclaration.Tiers.String() != wantToken {
		t.Fatalf("host declaration tiers = %q; want %q", hostDeclaration.Tiers.String(), wantToken)
	}
	taskDeclaration := declarations[1]
	if taskDeclaration.Scope != "m3-task/task-tier-snapshot" {
		t.Fatalf("task declaration scope = %q; want m3-task/task-tier-snapshot", taskDeclaration.Scope)
	}
	if taskDeclaration.Tiers != readOnly {
		t.Fatalf("task declaration tiers = %q; want %q", taskDeclaration.Tiers.String(), wantToken)
	}

	// The task declaration must precede the first policy decision of the task.
	firstTaskDeclaration := -1
	firstDecision := -1
	for index, event := range events {
		if event.Scope != "m3-task/task-tier-snapshot" {
			continue
		}
		if isPolicyTierDeclaration(event) && firstTaskDeclaration < 0 {
			firstTaskDeclaration = index
		}
		if !isPolicyTierDeclaration(event) && firstDecision < 0 {
			firstDecision = index
		}
	}
	if firstTaskDeclaration < 0 || firstDecision < 0 || firstTaskDeclaration >= firstDecision {
		t.Fatalf("task declaration index = %d, first decision index = %d; want the declaration first", firstTaskDeclaration, firstDecision)
	}

	decisions := tierDecisions(events)
	if len(decisions) == 0 {
		t.Fatal("no policy decision was audited")
	}
	for _, decision := range decisions {
		if decision.Tiers != readOnly || decision.Tiers.String() != wantToken {
			t.Fatalf("decision tiers = %q; want the same token %q", decision.Tiers.String(), wantToken)
		}
	}
}

// TestM3TierDeclarationPayloadsPassTheSignalLogGuard proves both flat payload
// shapes the durable sink writes are accepted by signallog.CheckPayload and
// carry the canonical tiers token: the decision payload (existing keys
// preserved) and the declaration payload. It also proves a non-canonical tiers
// mutation is refused by the same guard.
func TestM3TierDeclarationPayloadsPassTheSignalLogGuard(t *testing.T) {
	tiers := execpolicy.TaskContractTiers()
	declaration := execpolicy.AuditEvent{
		EventID:  "0f5f0a6e-2222-4222-8333-444455556666",
		Action:   policyTierDeclaredAction,
		Scope:    "m3-task/t-decl",
		Decision: execpolicy.DecisionAllow,
		Tiers:    tiers,
		At:       time.Now().UTC(),
	}
	if !isPolicyTierDeclaration(declaration) {
		t.Fatal("the declaration carrier is not recognized as a tier declaration")
	}
	declarationPayload, err := json.Marshal(policyTierDeclarationPayload(declaration))
	if err != nil {
		t.Fatalf("marshal declaration payload: %v", err)
	}
	if strings.Contains(string(declarationPayload), `"decision"`) {
		t.Fatal("declaration payload is not a policy decision and must not carry a decision field")
	}
	for _, want := range []string{
		`"event":"execution_policy_tier_declared"`,
		`"status":"declared"`,
		`"scope":"m3-task/t-decl"`,
		`"audit_event_id":"0f5f0a6e-2222-4222-8333-444455556666"`,
		`"tiers":"file=workspace-write network=none process=shared-host"`,
	} {
		if !strings.Contains(string(declarationPayload), want) {
			t.Fatalf("declaration payload is missing the bounded field %s", want)
		}
	}
	if err := signallog.CheckPayload(declarationPayload); err != nil {
		t.Fatalf("declaration payload was rejected by signallog.CheckPayload: %v", err)
	}

	decision := execpolicy.AuditEvent{
		EventID:     "0f5f0a6e-3333-4222-8333-444455556666",
		Code:        execpolicy.CodeForbiddenWriteDomain,
		Axis:        execpolicy.AxisFile,
		Action:      "create_file",
		Target:      "docs/new.txt",
		Scope:       "m3-task/t-decl",
		Decision:    execpolicy.DecisionDeny,
		Tiers:       tiers,
		Enforcement: execpolicy.EnforcementStatement(tiers, false),
		At:          time.Now().UTC(),
	}
	if isPolicyTierDeclaration(decision) {
		t.Fatal("a policy decision is misclassified as a tier declaration")
	}
	decisionPayload, err := json.Marshal(policyAuditPayload(decision))
	if err != nil {
		t.Fatalf("marshal decision payload: %v", err)
	}
	if err := signallog.CheckPayload(decisionPayload); err != nil {
		t.Fatalf("decision payload was rejected by signallog.CheckPayload: %v", err)
	}
	var keys map[string]any
	if err := json.Unmarshal(decisionPayload, &keys); err != nil {
		t.Fatalf("decode decision payload: %v", err)
	}
	wantKeys := []string{"event", "status", "decision", "code", "axis", "tool", "target", "scope",
		"audit_event_id", "escalation", "enforcement", "tiers"}
	if len(keys) != len(wantKeys) {
		t.Fatalf("decision payload keys = %d; want exactly %d", len(keys), len(wantKeys))
	}
	for _, key := range wantKeys {
		if _, ok := keys[key]; !ok {
			t.Fatalf("decision payload is missing key %q", key)
		}
	}
	if keys["tiers"] != tiers.String() {
		t.Fatalf("decision payload tiers = %v; want %q", keys["tiers"], tiers.String())
	}
	mutated := strings.Replace(string(decisionPayload), tiers.String(), "file=root network=none process=shared-host", 1)
	if err := signallog.CheckPayload([]byte(mutated)); err == nil || !errors.Is(err, signallog.ErrPayloadRejected) {
		t.Fatalf("non-canonical tiers mutation was not rejected by signallog.CheckPayload: %v", err)
	}
}

// TestM3TierDeclarationClosedSetIsCheckedBeforeWrite proves the developer-facing
// declaration helper refuses a non-closed-set grant before any sink sees it,
// including the bounded in-memory sink.
func TestM3TierDeclarationClosedSetIsCheckedBeforeWrite(t *testing.T) {
	memory := execpolicy.NewMemoryAudit(8)
	invalid := execpolicy.Tiers{File: "root", Network: execpolicy.NetworkNone, Process: execpolicy.ProcessSharedHost}
	err := recordPolicyTierDeclaration(context.Background(), memory, policyHostScope, invalid, time.Now().UTC())
	if !errors.Is(err, execpolicy.ErrTierInvalid) {
		t.Fatalf("recordPolicyTierDeclaration(invalid) = %v; want ErrTierInvalid", err)
	}
	if retained, dropped := memory.Stats(); retained != 0 || dropped != 0 {
		t.Fatalf("memory audit retained/dropped = %d/%d; want 0/0 (invalid token must not be recorded)", retained, dropped)
	}
	if err := recordPolicyTierDeclaration(context.Background(), nil, policyHostScope, execpolicy.TaskContractTiers(), time.Now().UTC()); err == nil {
		t.Fatal("recordPolicyTierDeclaration(nil sink) = nil; want an explicit error")
	}
}

// TestM3TierDeclarationStartupFailClosed proves a configured sink that refuses
// the host declaration fails NewHandler instead of starting without a durable
// declaration row.
func TestM3TierDeclarationStartupFailClosed(t *testing.T) {
	audit := &scriptedPolicyAudit{}
	audit.setFail(func(execpolicy.AuditEvent) error { return errors.New("audit store unavailable") })
	cfg := newM3TierTestConfig(t, nil, audit)
	if _, err := NewHandler(cfg); err == nil {
		t.Fatal("NewHandler succeeded although the durable tier declaration write failed; want startup fail-closed")
	} else if !strings.Contains(err.Error(), "tier declaration") {
		t.Fatalf("NewHandler error = %v; want it to name the tier declaration failure", err)
	}
	if len(audit.snapshot()) != 0 {
		t.Fatalf("failed declaration was recorded: recorded events = %d; want 0", len(audit.snapshot()))
	}

	audit.setFail(nil)
	if _, err := NewHandler(cfg); err != nil {
		t.Fatalf("NewHandler after the sink recovered = %v; want nil", err)
	}
	events := audit.snapshot()
	if len(events) != 1 || !isPolicyTierDeclaration(events[0]) || events[0].Tiers != execpolicy.TaskContractTiers() {
		t.Fatalf("startup audit events = %d; want the one host tier declaration", len(events))
	}
}

// TestM3TierDeclarationTaskOpenFailClosed proves a configured sink that accepts
// the host declaration but refuses the task-bound declaration makes the task
// open fail closed: no task is published, the worktree is cleaned up, and the
// reservation is released so a later open of the same id succeeds.
func TestM3TierDeclarationTaskOpenFailClosed(t *testing.T) {
	audit := &scriptedPolicyAudit{}
	cfg, base := newM3TierTestConfigWithBase(t, nil, audit)
	// A run model is injected so the open assembles the task-bound run service
	// before writing the declaration; a refused declaration must close that
	// service, clean the worktree and publish no task.
	cfg.M3.RunModel = m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"}),
	}, "done")
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	baseline := m3Git(t, cfg.M3.TargetRepo, "rev-parse", "HEAD")
	audit.setFail(func(event execpolicy.AuditEvent) error {
		if isPolicyTierDeclaration(event) && event.Scope == "m3-task/task-open-fail" {
			return errors.New("audit store unavailable")
		}
		return nil
	})
	rec := do(t, handler, http.MethodPost, "/m3/tasks", m3HostOpenBody(t, "task-open-fail", baseline, []string{"readme.txt"}))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("open with failing task declaration = %d; want 503 unknown/storage", rec.Code)
	}
	body := decodeBody(t, rec)
	if body["outcome"] != "unknown" || m3StringField(t, body, "kind") != "m3-task" || m3StringField(t, body, "stage") != "storage" {
		t.Fatal("open failure body does not match unknown/m3-task/storage")
	}
	rec = do(t, handler, http.MethodGet, "/m3/tasks/task-open-fail", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET failed-open task = %d; want 404 unknown_task (no task published)", rec.Code)
	}
	// No failed-open declaration event was recorded, and the worktree base is clean.
	for _, event := range audit.snapshot() {
		if event.Scope == "m3-task/task-open-fail" {
			t.Fatal("a failed task declaration was recorded for a task that was never opened")
		}
	}
	if entries, err := os.ReadDir(base); err != nil {
		t.Fatalf("read worktree base: %v", err)
	} else if len(entries) != 0 {
		t.Fatalf("worktrees left after the failed open = %d; want 0 (cleaned up)", len(entries))
	}

	audit.setFail(nil)
	opened := m3HostOpen(t, handler, "", "task-open-fail", baseline, []string{"readme.txt"})
	task := opened["task"].(map[string]any)
	if got := m3StringField(t, task, "tiers"); got != execpolicy.TaskContractTiers().String() {
		t.Fatalf("retried open task tiers = %q; want %q", got, execpolicy.TaskContractTiers().String())
	}
	count := 0
	for _, event := range audit.snapshot() {
		if isPolicyTierDeclaration(event) && event.Scope == "m3-task/task-open-fail" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("task declarations after retry = %d; want 1", count)
	}
}

// TestM3TierDeclarationWithoutPostgresIsBoundedNonDurable proves the no-PG path:
// the startup line explicitly says NOT durable (including tier declarations),
// NewHandler still starts with the bounded in-memory sink, task open and view
// work, and the ring drops oldest events once its bound is exceeded.
func TestM3TierDeclarationWithoutPostgresIsBoundedNonDurable(t *testing.T) {
	for name, line := range map[string]string{
		"nil sink":        PolicyAuditLine(nil),
		"memory fallback": PolicyAuditLine(execpolicy.NewMemoryAudit(1)),
	} {
		if !strings.Contains(line, "in-memory") || !strings.Contains(line, "NOT durable") {
			t.Fatalf("%s: PolicyAuditLine = %q; want the explicit non-durable in-memory declaration", name, line)
		}
		if !strings.Contains(line, "tier declaration") {
			t.Fatalf("%s: PolicyAuditLine = %q; want the declaration rows named as non-durable too", name, line)
		}
	}
	if line := PolicyAuditLine(&scriptedPolicyAudit{}); !strings.Contains(line, "durable") || strings.Contains(line, "NOT durable") {
		t.Fatalf("PolicyAuditLine(configured sink) = %q; want the durable declaration", line)
	}

	// Default no-PG path: nil Audit, bounded in-memory fallback inside the host.
	cfg := newM3TierTestConfig(t, nil, nil)
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler(no PG): %v", err)
	}
	baseline := m3Git(t, cfg.M3.TargetRepo, "rev-parse", "HEAD")
	opened := m3HostOpen(t, handler, "", "task-memory", baseline, []string{"readme.txt"})
	task := opened["task"].(map[string]any)
	if got := m3StringField(t, task, "tiers"); got != execpolicy.TaskContractTiers().String() {
		t.Fatalf("no-PG task tiers = %q; want %q", got, execpolicy.TaskContractTiers().String())
	}

	// Bounded ring: the host declaration and task declarations share the sink's
	// bound; exceeding it drops the oldest event instead of growing without bound.
	memory := execpolicy.NewMemoryAudit(2)
	cfg = newM3TierTestConfig(t, nil, memory)
	handler, err = NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler(explicit bounded memory): %v", err)
	}
	if retained, dropped := memory.Stats(); retained != 1 || dropped != 0 {
		t.Fatalf("after startup retained/dropped = %d/%d; want 1/0", retained, dropped)
	}
	baseline = m3Git(t, cfg.M3.TargetRepo, "rev-parse", "HEAD")
	m3HostOpen(t, handler, "", "task-ring-1", baseline, []string{"readme.txt"})
	if retained, dropped := memory.Stats(); retained != 2 || dropped != 0 {
		t.Fatalf("after task 1 retained/dropped = %d/%d; want 2/0", retained, dropped)
	}
	m3HostOpen(t, handler, "", "task-ring-2", baseline, []string{"readme.txt"})
	if retained, dropped := memory.Stats(); retained != 2 || dropped != 1 {
		t.Fatalf("after task 2 retained/dropped = %d/%d; want 2/1 (bounded ring drops the oldest)", retained, dropped)
	}
}

// TestM3TaskSnapshotIsReadOnlyAndProcessLocal proves the snapshot is captured at
// open and not re-read: a later host-config change does not move the open
// task's view or its decisions, the task state is not persisted across handlers,
// and the request body cannot supply tiers.
func TestM3TaskSnapshotIsReadOnlyAndProcessLocal(t *testing.T) {
	readOnly := execpolicy.DefaultTiers()
	audit := &scriptedPolicyAudit{}
	cfg := newM3TierTestConfig(t, &readOnly, audit)
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	baseline := m3Git(t, cfg.M3.TargetRepo, "rev-parse", "HEAD")

	// A request body cannot select or widen tiers: tiers is not part of the open
	// request shape and is refused as an unknown field.
	rec := do(t, handler, http.MethodPost, "/m3/tasks",
		`{"task_id":"task-request-tiers","baseline_commit":"`+baseline+`","write_set":{"allow":["readme.txt"]},"tiers":"file=workspace-write network=none process=shared-host"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("open with request-supplied tiers = %d; want 400 invalid/unknown_field", rec.Code)
	}

	opened := m3HostOpen(t, handler, "", "task-snapshot-frozen", baseline, []string{"readme.txt"})
	if got := m3StringField(t, opened["task"].(map[string]any), "tiers"); got != readOnly.String() {
		t.Fatalf("open view tiers = %q; want %q", got, readOnly.String())
	}
	wantSnapshot := readOnly.String()
	// Mutating the host configuration after open must not move the frozen view.
	*cfg.M3.Tiers = execpolicy.TaskContractTiers()
	found := decodeBody(t, do(t, handler, http.MethodGet, "/m3/tasks/task-snapshot-frozen", ""))
	if got := m3StringField(t, found["task"].(map[string]any), "tiers"); got != wantSnapshot {
		t.Fatalf("GET view tiers after host config mutation = %q; want the open-time snapshot %q", got, wantSnapshot)
	}

	// A fresh handler models a process restart: no task survives, because the
	// task table remains process-local and nothing about it is persisted.
	restarted, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler(restarted): %v", err)
	}
	rec = do(t, restarted, http.MethodGet, "/m3/tasks/task-snapshot-frozen", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET task after restart = %d; want 404 unknown_task (process-local task table only)", rec.Code)
	}
}
