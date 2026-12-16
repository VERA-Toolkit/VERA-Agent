// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// devhttpShellBackend is the injected podman seam of the dev host wiring tests.
// It counts probes/sweeps so the host-startup-only sweep contract and the
// no-sweep-on-task-open contract are both mechanically assertable.
type devhttpShellBackend struct {
	mu         sync.Mutex
	probeErr   error
	probeCalls int
	sweepCalls int
	runs       int
	specs      []sandbox.RunSpec
	runFn      func(ctx context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error)
}

func (b *devhttpShellBackend) Probe(context.Context) (sandbox.BackendInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probeCalls++
	if b.probeErr != nil {
		return sandbox.BackendInfo{}, b.probeErr
	}
	return sandbox.BackendInfo{Version: "fake"}, nil
}

func (b *devhttpShellBackend) Run(ctx context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error) {
	b.mu.Lock()
	b.runs++
	b.specs = append(b.specs, spec)
	runFn := b.runFn
	b.mu.Unlock()
	if runFn != nil {
		return runFn(ctx, spec)
	}
	return shellSandboxOutcome(), nil
}

func (b *devhttpShellBackend) Sweep(context.Context) (sandbox.SweepReport, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepCalls++
	return sandbox.SweepReport{}, nil
}

func (b *devhttpShellBackend) counts() (probes, sweeps, runs int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.probeCalls, b.sweepCalls, b.runs
}

func (b *devhttpShellBackend) setProbeErr(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probeErr = err
}

func (b *devhttpShellBackend) setRunFn(fn func(ctx context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.runFn = fn
}

// shellSandboxOutcome is one successful fake container execution.
func shellSandboxOutcome() sandbox.RunResult {
	return sandbox.RunResult{
		ExitCode:       0,
		KillReason:     sandbox.KillNormal,
		Classification: sandbox.CodeOK,
		Enforcement: sandbox.EnforcementFacts{
			File: sandbox.LevelFull, Network: sandbox.LevelFull,
			Process: sandbox.LevelPartial, Cleanup: sandbox.LevelFull,
		},
		Cleanup: sandbox.CleanupReport{ContainerRemoved: true},
	}
}

// m3ShellFixture opens one real task and assembles the task-bound executor with
// the granted shell tool behind it, exactly as the run host does.
func m3ShellFixture(t *testing.T, backend *devhttpShellBackend) (*m3workspace.Task, *m3RunExecutor, *runflow.ToolPermit) {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	task, err := host.Open(context.Background(), m3workspace.TaskSpec{
		TaskID:         "task-shell",
		TargetRepo:     repo,
		BaselineCommit: baseline,
		WriteSet:       m3workspace.WriteSet{Allow: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("open task: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(context.Background()) })
	readTable, shell := m3ShellToolFixture(t, task, backend)
	executor := newM3RunExecutorWithShell(readTable, task.Tools(), m3workspace.WriteToolSpecs(), shell, context.Background())
	permit := &runflow.ToolPermit{
		Scope:   testScope,
		Version: m3RunPermitVersion,
		RootRef: m3RunRootRef(task.ID()),
		Tools:   append(append([]string(nil), m3RunBoundToolNames...), shell.Name()),
	}
	return task, executor, permit
}

// m3ShellToolFixture binds the compiled read table and the granted shell tool of
// one task.
func m3ShellToolFixture(t *testing.T, task *m3workspace.Task, backend *devhttpShellBackend) (*tools.Table, *shelltool.Tool) {
	t.Helper()
	root, err := tools.NewRoot(task.Worktree())
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	readTable, err := tools.New(root)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	shell, err := shelltool.NewTool(context.Background(), task.Worktree(), shelltool.Grant{
		WriteDomain: ".",
		Backend:     backend,
	})
	if err != nil {
		t.Fatalf("shelltool.NewTool: %v", err)
	}
	return readTable, shell
}

func m3ShellCall(t *testing.T, argv []string) runflow.ToolCall {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"argv": argv})
	if err != nil {
		t.Fatalf("marshal shell call: %v", err)
	}
	return runflow.ToolCall{ToolCallID: "call-shell", Tool: shelltool.ToolName, Arguments: raw}
}

// TestM3ShellDefaultDisabled proves the shell tool is not reachable when the
// host did not grant it: it is not registered, not permitted and never executed.
func TestM3ShellDefaultDisabled(t *testing.T) {
	_, executor, permit := m3WriteExecutorFixture(t, []string{"**"})
	if _, found := executor.Lookup(shelltool.ToolName); found {
		t.Fatal("the default task-bound executor registered the shell tool")
	}
	_, precheck := runflow.PrecheckToolCall(context.Background(), m3ShellCall(t, []string{"ls"}), executor, permit, testScope, 0, 1, nil, allowCapabilityGate())
	if precheck.Admitted {
		t.Fatal("the default task-bound permit admitted a shell call")
	}
	if precheck.Disposition != runflow.ToolUnavailable || precheck.Reason != runflow.ToolReasonToolUnregistered {
		t.Fatalf("precheck = %+v; want unavailable/tool_unregistered", precheck)
	}
}

// TestM3ShellRunsOnlyThroughTheDecisionSurface proves the granted shell tool is
// reached only through the runflow precheck + executor path, and that a permit
// without the shell name still refuses it.
func TestM3ShellRunsOnlyThroughTheDecisionSurface(t *testing.T) {
	backend := &devhttpShellBackend{}
	_, executor, permit := m3ShellFixture(t, backend)

	// Not permitted: the tool is registered but the permit does not cover it.
	withoutShell := &runflow.ToolPermit{
		Scope: testScope, Version: m3RunPermitVersion,
		RootRef: permit.RootRef, Tools: append([]string(nil), m3RunBoundToolNames...),
	}
	_, deniedPrecheck := runflow.PrecheckToolCall(context.Background(), m3ShellCall(t, []string{"ls"}), executor, withoutShell, testScope, 0, 1, nil, allowCapabilityGate())
	if deniedPrecheck.Admitted || deniedPrecheck.Reason != runflow.ToolReasonToolNotPermitted {
		t.Fatalf("precheck = %+v; want denied/tool_not_permitted", deniedPrecheck)
	}
	if _, _, runs := backend.counts(); runs != 0 {
		t.Fatalf("a permit-refused shell call reached the sandbox: %d runs", runs)
	}

	// Permitted: admitted, executed once, closed as executed.
	proposal, precheck := runflow.PrecheckToolCall(context.Background(), m3ShellCall(t, []string{"ls", "-la"}), executor, permit, testScope, 0, 1, nil, allowCapabilityGate())
	if !precheck.Admitted {
		t.Fatalf("shell precheck = %+v; want admitted", precheck)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if !execution.OK || execution.Unknown {
		t.Fatalf("shell execution = %+v; want a known success", execution)
	}
	if _, _, runs := backend.counts(); runs != 1 {
		t.Fatalf("backend runs = %d; want 1", runs)
	}
	disposition, _, result := runflow.SettleExecution(proposal, execution)
	if disposition != runflow.ToolExecuted || result.Output == nil {
		t.Fatalf("settled = %s %+v; want executed with output", disposition, result)
	}
	var output struct {
		Code       string `json:"code"`
		KillReason string `json:"kill_reason"`
	}
	if err := json.Unmarshal(result.Output, &output); err != nil {
		t.Fatalf("decode shell output: %v", err)
	}
	if output.Code != sandbox.CodeOK || output.KillReason != string(sandbox.KillNormal) {
		t.Fatalf("shell output = %+v; want ok/normal", output)
	}
}

// TestM3ShellStructuralRefusalKeepsCode proves a structurally refused shell
// command never reaches the sandbox and keeps its machine-readable code through
// the lifecycle settlement.
func TestM3ShellStructuralRefusalKeepsCode(t *testing.T) {
	backend := &devhttpShellBackend{}
	_, executor, permit := m3ShellFixture(t, backend)
	proposal, precheck := runflow.PrecheckToolCall(context.Background(), m3ShellCall(t, []string{"echo", "a|b"}), executor, permit, testScope, 0, 1, nil, allowCapabilityGate())
	if !precheck.Admitted {
		t.Fatalf("shape-valid shell call precheck = %+v; want admitted", precheck)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if execution.OK || execution.ErrorCode != shelltool.CodeInvalidCommand {
		t.Fatalf("execution = %+v; want invalid_command", execution)
	}
	if !strings.Contains(execution.ErrorMessage, "(hint: "+shelltool.HintShellSyntax+")") {
		t.Fatalf("error message %q does not carry the machine hint", execution.ErrorMessage)
	}
	if _, _, runs := backend.counts(); runs != 0 {
		t.Fatalf("a structurally refused command reached the sandbox: %d runs", runs)
	}
	disposition, reason, _ := runflow.SettleExecution(proposal, execution)
	if disposition != runflow.ToolDenied || reason != shelltool.CodeInvalidCommand {
		t.Fatalf("settled = %s/%s; want denied/invalid_command", disposition, reason)
	}
}

// TestM3ShellSandboxUnavailableFailsClosed proves an unavailable sandbox is a
// structured refusal through the lifecycle, never a bare-host execution.
func TestM3ShellSandboxUnavailableFailsClosed(t *testing.T) {
	backend := &devhttpShellBackend{probeErr: errors.New("podman is not running")}
	_, executor, permit := m3ShellFixture(t, backend)
	proposal, precheck := runflow.PrecheckToolCall(context.Background(), m3ShellCall(t, []string{"ls"}), executor, permit, testScope, 0, 1, nil, allowCapabilityGate())
	if !precheck.Admitted {
		t.Fatalf("precheck = %+v; want admitted (the refusal is at the execution boundary)", precheck)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if execution.OK || execution.ErrorCode != sandbox.CodeSandboxUnavailable {
		t.Fatalf("execution = %+v; want sandbox_unavailable", execution)
	}
	if _, _, runs := backend.counts(); runs != 0 {
		t.Fatalf("an unavailable sandbox executed the command: %d runs", runs)
	}
	disposition, reason, _ := runflow.SettleExecution(proposal, execution)
	if disposition != runflow.ToolUnavailable || reason != sandbox.CodeSandboxUnavailable {
		t.Fatalf("settled = %s/%s; want unavailable/sandbox_unavailable", disposition, reason)
	}
}

// TestM3ShellGrantValidation proves an unsafe host grant fails startup instead of
// half-enabling the tool.
func TestM3ShellGrantValidation(t *testing.T) {
	accessPath := writeAccessFile(t, testScope, time.Now().Add(time.Hour))
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	base := &M3HostConfig{
		Host:       host,
		TargetRepo: t.TempDir(),
		Verifier:   m3verify.New(nil),
		Shell:      &shelltool.Grant{WriteDomain: ".", Backend: &devhttpShellBackend{}},
	}
	valid := validConfig(t, &fakeGate{}, accessPath)
	valid.M3 = base
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid shell grant = %v; want nil", err)
	}

	for _, testCase := range []struct {
		name  string
		grant *shelltool.Grant
	}{
		{name: "no backend", grant: &shelltool.Grant{WriteDomain: "."}},
		{name: "no domain", grant: &shelltool.Grant{Backend: &devhttpShellBackend{}}},
		{name: "absolute domain", grant: &shelltool.Grant{WriteDomain: t.TempDir(), Backend: &devhttpShellBackend{}}},
		{name: "credential env", grant: &shelltool.Grant{WriteDomain: ".", Backend: &devhttpShellBackend{}, EnvDeclared: []string{"GITHUB_TOKEN"}}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			cfg := validConfig(t, &fakeGate{}, accessPath)
			m3 := *base
			m3.Shell = testCase.grant
			cfg.M3 = &m3
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate = nil; want the shell-grant refusal")
			}
		})
	}
}

// TestM3ShellStartupSweepOnlyNotTaskOpen proves the review must-fix at the host
// level: the residue sweep happens once in NewHandler (host startup) and never
// again when a task opens / its shell tool is assembled.
func TestM3ShellStartupSweepOnlyNotTaskOpen(t *testing.T) {
	backend := &devhttpShellBackend{}
	repo, baseline := m3TestRepo(t)
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.M3 = &M3HostConfig{
		Host:       host,
		TargetRepo: repo,
		Verifier:   m3verify.New(nil),
		Shell:      &shelltool.Grant{WriteDomain: ".", Backend: backend},
	}
	if _, err := NewHandler(cfg); err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if _, sweeps, _ := backend.counts(); sweeps != 1 {
		t.Fatalf("startup sweeps = %d; want exactly one at host startup", sweeps)
	}
	task, err := host.Open(context.Background(), m3workspace.TaskSpec{
		TaskID:         "task-sweep",
		TargetRepo:     repo,
		BaselineCommit: baseline,
		WriteSet:       m3workspace.WriteSet{Allow: []string{"**"}},
	})
	if err != nil {
		t.Fatalf("open task: %v", err)
	}
	t.Cleanup(func() { _ = task.Close(context.Background()) })
	for index := 0; index < 2; index++ {
		if _, _, _, _, err := buildM3ShellTool(task, cfg.M3.Shell); err != nil {
			t.Fatalf("buildM3ShellTool %d: %v", index, err)
		}
	}
	if _, sweeps, _ := backend.counts(); sweeps != 1 {
		t.Fatalf("task shell assembly swept %d time(s); a per-task sweep can kill another task's run", sweeps-1)
	}
}

// TestM3ShellToolAssemblyAndClose proves the helper wiring: nil grant is fully
// off, a grant produces the declaration, task labels are merged without mutating
// the grant, and closing the run host cancels an in-flight shell command.
func TestM3ShellToolAssemblyAndClose(t *testing.T) {
	backend := &devhttpShellBackend{}
	task, _, _ := m3WriteExecutorFixture(t, []string{"**"})
	if tool, ctx, cancel, def, err := buildM3ShellTool(task, nil); err != nil || tool != nil || ctx != nil || cancel != nil || def != nil {
		t.Fatalf("nil grant assembly = %v/%v/%v/%v/%v; want fully off", tool, ctx, cancel, def, err)
	}

	started := make(chan struct{})
	backend.setRunFn(func(ctx context.Context, _ sandbox.RunSpec) (sandbox.RunResult, error) {
		close(started)
		<-ctx.Done()
		return sandbox.RunResult{KillReason: sandbox.KillCancelled, Classification: sandbox.CodeCancelled}, nil
	})
	grant := &shelltool.Grant{WriteDomain: ".", Backend: backend, Labels: map[string]string{"vera.batch": "sl1b"}}
	tool, ctx, cancel, def, err := buildM3ShellTool(task, grant)
	if err != nil || tool == nil || ctx == nil || cancel == nil || def == nil || def.Name != shelltool.ToolName {
		t.Fatalf("grant assembly = %v/%v/%v/%v/%v; want an exposed tool", tool, ctx, cancel, def, err)
	}
	if grant.Labels["vera.task_id"] != "" || len(grant.Labels) != 1 {
		t.Fatalf("the host grant was mutated: %+v", grant.Labels)
	}
	resultCh := make(chan shelltool.Result, 1)
	go func() {
		resultCh <- tool.Run(ctx, json.RawMessage(`{"argv":["ls"]}`))
	}()
	<-started
	cancel()
	result := <-resultCh
	var output struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(result.Output, &output); err != nil || output.Code != sandbox.CodeCancelled {
		t.Fatalf("cancelled run output = %s, %v; want cancelled", result.Output, err)
	}
}

// TestM3RunHostCloseCancelsShell proves closing a task-bound run host cancels the
// shell context before the service is released.
func TestM3RunHostCloseCancelsShell(t *testing.T) {
	svc, err := runflow.NewService(runflow.Config{
		Store: runflow.NewMemoryStore(),
		Model: m3RunToolModel(t, nil, "done"),
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	cancelled := false
	host := &m3RunHost{svc: svc, shellCancel: func() { cancelled = true }}
	host.close()
	if !cancelled {
		t.Fatal("run host close did not cancel the shell context")
	}
}

// TestM3ShellStartupSweepFailureDoesNotBlockStartup proves a failed startup
// sweep is best-effort and never blocks the host from starting.
func TestM3ShellStartupSweepFailureDoesNotBlockStartup(t *testing.T) {
	cfg := &M3HostConfig{Shell: &shelltool.Grant{WriteDomain: ".", Backend: &sweepFailingBackend{}}}
	sweepShellResidue(cfg)
}

// sweepFailingBackend fails every sweep call.
type sweepFailingBackend struct{ devhttpShellBackend }

func (b *sweepFailingBackend) Sweep(context.Context) (sandbox.SweepReport, error) {
	return sandbox.SweepReport{}, sandbox.ErrSandboxUnavailable
}

// newM3ShellRunTestEnv builds the M3 run fixture with an optional shell grant, so
// the real buildM3RunHost path (not a hand-assembled executor) is exercised.
func newM3ShellRunTestEnv(t *testing.T, model runflow.Model, shell *shelltool.Grant) *m3TestEnv {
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
		Host:             host,
		TargetRepo:       repo,
		Verifier:         verifier,
		VerifyManifest:   m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:         reviewer,
		RunModel:         model,
		Capability:       &fixtureCapabilityAuthorizer{},
		CapabilityCaller: testTrustedCaller(),
		Shell:            shell,
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	env := &m3TestEnv{handler: handler, repo: repo, baseline: baseline, base: base, verifier: verifier, reviewer: reviewer}
	return env
}

// TestM3ShellWiringDefaultOffThroughIssue proves the real host assembly exposes
// no shell tool by default and refuses a shell proposal as unregistered.
func TestM3ShellWiringDefaultOffThroughIssue(t *testing.T) {
	model := m3RunToolModel(t, []runflow.ToolCall{m3ShellCall(t, []string{"ls"})}, "done")
	env := newM3ShellRunTestEnv(t, model, nil)
	m3HostOpen(t, env.handler, "", "task-wire-off", env.baseline, []string{"**"})
	started := m3RunStart(t, env.handler, "task-wire-off", "turn-1", "list files")
	runID := runIDOf(t, started)
	waitM3RunGate(t, env.handler, "task-wire-off", runID)

	seen := modelToolNames(model.request(0).ToolDefinitions)
	if strings.Contains(seen, shelltool.ToolName) {
		t.Fatalf("model tool table = %s; the default host exposed the shell tool", seen)
	}
	batch := model.request(1).ToolBatches[0]
	if got := batch.Results[0].ToolDisposition; got != runflow.ToolUnavailable {
		t.Fatalf("default-off shell result = %+v; want unavailable", batch.Results[0])
	}
}

// TestM3ShellWiringGrantOnThroughIssue proves the real host assembly exposes the
// granted shell tool, admits and executes it, and reports its canonical output.
func TestM3ShellWiringGrantOnThroughIssue(t *testing.T) {
	backend := &devhttpShellBackend{}
	model := m3RunToolModel(t, []runflow.ToolCall{m3ShellCall(t, []string{"ls", "-la"})}, "done")
	env := newM3ShellRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend})
	m3HostOpen(t, env.handler, "", "task-wire-on", env.baseline, []string{"**"})
	started := m3RunStart(t, env.handler, "task-wire-on", "turn-1", "list files")
	runID := runIDOf(t, started)
	waitM3RunGate(t, env.handler, "task-wire-on", runID)

	seen := modelToolNames(model.request(0).ToolDefinitions)
	want := strings.Join(append(append([]string(nil), m3RunBoundToolNames...), shelltool.ToolName), ",")
	if seen != want {
		t.Fatalf("model tool table = %s; want %s", seen, want)
	}
	batch := model.request(1).ToolBatches[0]
	result := batch.Results[0]
	if result.ToolDisposition != runflow.ToolExecuted || len(result.Output) == 0 {
		t.Fatalf("granted shell result = %+v; want executed with output", result)
	}
	var output struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(result.Output, &output); err != nil || output.Code != sandbox.CodeOK {
		t.Fatalf("shell output = %s, %v; want code ok", result.Output, err)
	}
	if _, _, runs := backend.counts(); runs != 1 {
		t.Fatalf("backend runs = %d; want exactly one shell execution", runs)
	}
}

// TestM3ShellTurnStopCancelsInFlightShell proves a task-bound turn Stop reaches
// an in-flight shell command (#477) over the real task-bound routes: the fake
// sandbox sees its run context cancelled, the command is recorded as executed
// with the closed cancelled output (`kill_reason=cancelled`, cleanup confirmed),
// the run ends stopped and the model is not called again. This is the fake
// counterpart of the opt-in real-podman Stop leg in cmd/vera-agent-dev.
func TestM3ShellTurnStopCancelsInFlightShell(t *testing.T) {
	backend := &devhttpShellBackend{}
	started := make(chan struct{})
	cancelled := make(chan struct{})
	backend.setRunFn(func(ctx context.Context, _ sandbox.RunSpec) (sandbox.RunResult, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return sandbox.RunResult{
			KillReason:     sandbox.KillCancelled,
			Classification: sandbox.CodeCancelled,
			Cleanup:        sandbox.CleanupReport{ContainerRemoved: true},
			Enforcement: sandbox.EnforcementFacts{
				File: sandbox.LevelPartial, Network: sandbox.LevelFull,
				Process: sandbox.LevelPartial, Cleanup: sandbox.LevelFull,
			},
		}, nil
	})
	model := newE2EModel(e2eToolStep(m3ShellCall(t, []string{"sleep", "60"})), e2eTextStep("done"))
	env := newM3ShellRunTestEnv(t, model, &shelltool.Grant{WriteDomain: ".", Backend: backend})
	m3HostOpen(t, env.handler, "", "task-stop-shell", env.baseline, []string{"**"})
	runID := runIDOf(t, m3RunStart(t, env.handler, "task-stop-shell", "turn-1", "run a long command"))
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the shell execution did not reach the sandbox backend")
	}

	stopAt := time.Now()
	stopRec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-stop-shell/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	assertStatus(t, stopRec, http.StatusAccepted)
	if outcome := m3StringField(t, decodeBody(t, stopRec), "outcome"); outcome != string(runflow.StopRequested) {
		t.Fatalf("stop outcome = %q; want %q", outcome, runflow.StopRequested)
	}

	final := waitM3RunGate(t, env.handler, "task-stop-shell", runID)
	if state := m3StringField(t, final, "state"); state != "stopped" {
		t.Fatalf("run state = %q; want stopped", state)
	}
	if status := m3StringField(t, m3GateOf(t, final), "status"); status != m3GateRunStopped {
		t.Fatalf("run gate = %q; want %q", status, m3GateRunStopped)
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the shell command context was not cancelled by the turn Stop")
	}
	t.Logf("Stop -> terminal run: %v", time.Since(stopAt))
	if elapsed := time.Since(stopAt); elapsed > 5*time.Second {
		t.Fatalf("Stop -> terminal run = %v; want the in-flight shell aborted within 5s", elapsed)
	}
	if _, _, runs := backend.counts(); runs != 1 {
		t.Fatalf("backend runs = %d; want exactly the one in-flight execution", runs)
	}
	if calls := model.callCount(); calls != 1 {
		t.Fatalf("model calls = %d; want 1 (the cancelled shell is not re-run and no new round starts)", calls)
	}

	events := readRecordedSSE(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-stop-shell/runs/"+runID+"/events", ""))
	record := toolSettledByCallID(t, events)["call-shell"]
	if record == nil {
		t.Fatal("the cancelled shell call left no recorded tool_call.settled record")
	}
	if disposition := m3StringField(t, record, "tool_disposition"); disposition != string(runflow.ToolExecuted) {
		t.Fatalf("shell disposition = %q; want executed (the call crossed the execution boundary)", disposition)
	}
	result := object(t, record, "result")
	output := object(t, result, "output")
	if code := m3StringField(t, output, "code"); code != sandbox.CodeCancelled {
		t.Fatalf("shell output code = %q; want %q", code, sandbox.CodeCancelled)
	}
	if reason := m3StringField(t, output, "kill_reason"); reason != string(sandbox.KillCancelled) {
		t.Fatalf("shell kill_reason = %q; want %q", reason, sandbox.KillCancelled)
	}
	if cleanup := object(t, output, "cleanup"); cleanup["container_removed"] != true {
		t.Fatalf("shell cleanup = %v; want a confirmed container removal", cleanup)
	}
}

// m3ShellWiringNameList flattens provider tool definitions into a name list.
func modelToolNames(definitions []runflow.ToolDefinition) string {
	names := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		names = append(names, definition.Name)
	}
	return strings.Join(names, ",")
}

// TestM3ShellConcurrentTaskOpenDoesNotSweep proves opening a second task while a
// first task-bound shell run is live never triggers the residue sweep.
func TestM3ShellConcurrentTaskOpenDoesNotSweep(t *testing.T) {
	backend := &devhttpShellBackend{}
	started := make(chan struct{})
	release := make(chan struct{})
	backend.setRunFn(func(_ context.Context, _ sandbox.RunSpec) (sandbox.RunResult, error) {
		close(started)
		<-release
		return shellSandboxOutcome(), nil
	})
	taskA, _, _ := m3WriteExecutorFixture(t, []string{"**"})
	toolA, ctxA, cancelA, _, err := buildM3ShellTool(taskA, &shelltool.Grant{WriteDomain: ".", Backend: backend})
	if err != nil {
		t.Fatalf("buildM3ShellTool A: %v", err)
	}
	defer cancelA()
	resultCh := make(chan shelltool.Result, 1)
	go func() {
		resultCh <- toolA.Run(ctxA, json.RawMessage(`{"argv":["ls"]}`))
	}()
	<-started
	// Task B opens (and assembles its own shell tool) while task A's command is
	// still in flight.
	taskB, _, _ := m3WriteExecutorFixture(t, []string{"**"})
	if _, _, _, _, err := buildM3ShellTool(taskB, &shelltool.Grant{WriteDomain: ".", Backend: backend}); err != nil {
		t.Fatalf("buildM3ShellTool B: %v", err)
	}
	if _, sweeps, _ := backend.counts(); sweeps != 0 {
		t.Fatalf("task-open swept %d time(s); it must only run at host startup", sweeps)
	}
	close(release)
	if result := <-resultCh; !result.OK {
		t.Fatalf("task A run = %+v; opening task B disturbed it", result)
	}
}
