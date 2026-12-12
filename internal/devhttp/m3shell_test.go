// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// devhttpShellBackend is the injected podman seam of the dev host wiring tests.
type devhttpShellBackend struct {
	probeErr error

	mu    sync.Mutex
	specs []sandbox.RunSpec
}

func (b *devhttpShellBackend) Probe(context.Context) (sandbox.BackendInfo, error) {
	if b.probeErr != nil {
		return sandbox.BackendInfo{}, b.probeErr
	}
	return sandbox.BackendInfo{Version: "fake"}, nil
}

func (b *devhttpShellBackend) Run(_ context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error) {
	b.mu.Lock()
	b.specs = append(b.specs, spec)
	b.mu.Unlock()
	return sandbox.RunResult{
		ExitCode:       0,
		KillReason:     sandbox.KillNormal,
		Classification: sandbox.CodeOK,
		Enforcement: sandbox.EnforcementFacts{
			File: sandbox.LevelFull, Network: sandbox.LevelFull,
			Process: sandbox.LevelPartial, Cleanup: sandbox.LevelFull,
		},
		Cleanup: sandbox.CleanupReport{ContainerRemoved: true},
	}, nil
}

func (b *devhttpShellBackend) Sweep(context.Context) (sandbox.SweepReport, error) {
	return sandbox.SweepReport{}, nil
}

func (b *devhttpShellBackend) runs() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.specs)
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
	executor := newM3RunExecutorWithShell(readTable, task.Tools(), m3workspace.WriteToolSpecs(), shell, context.Background())
	permit := &runflow.ToolPermit{
		Scope:   testScope,
		Version: m3RunPermitVersion,
		RootRef: m3RunRootRef(task.ID()),
		Tools:   append(append([]string(nil), m3RunBoundToolNames...), shell.Name()),
	}
	return task, executor, permit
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
	_, precheck := runflow.PrecheckToolCall(m3ShellCall(t, []string{"ls"}), executor, permit, testScope, 0, 1)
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
	_, deniedPrecheck := runflow.PrecheckToolCall(m3ShellCall(t, []string{"ls"}), executor, withoutShell, testScope, 0, 1)
	if deniedPrecheck.Admitted || deniedPrecheck.Reason != runflow.ToolReasonToolNotPermitted {
		t.Fatalf("precheck = %+v; want denied/tool_not_permitted", deniedPrecheck)
	}
	if backend.runs() != 0 {
		t.Fatalf("a permit-refused shell call reached the sandbox: %d runs", backend.runs())
	}

	// Permitted: admitted, executed once, closed as executed.
	proposal, precheck := runflow.PrecheckToolCall(m3ShellCall(t, []string{"ls", "-la"}), executor, permit, testScope, 0, 1)
	if !precheck.Admitted {
		t.Fatalf("shell precheck = %+v; want admitted", precheck)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if !execution.OK || execution.Unknown {
		t.Fatalf("shell execution = %+v; want a known success", execution)
	}
	if backend.runs() != 1 {
		t.Fatalf("backend runs = %d; want 1", backend.runs())
	}
	disposition, _, result := runflow.SettleExecution(proposal, execution)
	if disposition != runflow.ToolExecuted || result.Output == nil {
		t.Fatalf("settled = %s %+v; want executed with output", disposition, result)
	}
	var output struct {
		Code   string `json:"code"`
		Stdout string `json:"stdout"`
	}
	if err := json.Unmarshal(result.Output, &output); err != nil {
		t.Fatalf("decode shell output: %v", err)
	}
	if output.Code != sandbox.CodeOK {
		t.Fatalf("shell output code = %q; want ok", output.Code)
	}
}

// TestM3ShellStructuralRefusalKeepsCode proves a structurally refused shell
// command never reaches the sandbox and keeps its machine-readable code through
// the lifecycle settlement.
func TestM3ShellStructuralRefusalKeepsCode(t *testing.T) {
	backend := &devhttpShellBackend{}
	_, executor, permit := m3ShellFixture(t, backend)
	proposal, precheck := runflow.PrecheckToolCall(m3ShellCall(t, []string{"echo", "a|b"}), executor, permit, testScope, 0, 1)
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
	if backend.runs() != 0 {
		t.Fatalf("a structurally refused command reached the sandbox: %d runs", backend.runs())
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
	proposal, precheck := runflow.PrecheckToolCall(m3ShellCall(t, []string{"ls"}), executor, permit, testScope, 0, 1)
	if !precheck.Admitted {
		t.Fatalf("precheck = %+v; want admitted (the refusal is at the execution boundary)", precheck)
	}
	execution := executor.Execute(proposal.Tool, proposal.Arguments)
	if execution.OK || execution.ErrorCode != sandbox.CodeSandboxUnavailable {
		t.Fatalf("execution = %+v; want sandbox_unavailable", execution)
	}
	if backend.runs() != 0 {
		t.Fatalf("an unavailable sandbox executed the command: %d runs", backend.runs())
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
