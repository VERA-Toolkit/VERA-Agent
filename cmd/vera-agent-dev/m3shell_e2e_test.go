// SPDX-License-Identifier: Apache-2.0

package main

// End-to-end proof of the dev-host shell wiring (#473): the flags are assembled
// by the real selectM3Surface path, the handler is the real development host, and
// the task-bound run is driven over its real HTTP routes by a deterministic fake
// model. The default-off case proves the model tool table carries no shell and a
// shell proposal stays unregistered; the granted case proves the tool table and
// the permit carry it and that exactly one shell execution reaches the injected
// backend. No podman and no provider are involved.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const (
	m3ShellE2EInstance = "m3-shell-e2e"
	m3ShellE2EHost     = "127.0.0.1:7777"
	m3ShellE2ETaskID   = "task-shell-e2e"
)

// m3ShellE2EModel is the deterministic fake model of one editing turn: the first
// round proposes one shell call, every later round completes with text. It
// records every Generate request so the test can read the provider-ready tool
// table and the settled tool results. calls overrides the default `ls /work`
// proposal (the real-podman Stop leg proposes a long-running command).
type m3ShellE2EModel struct {
	mu       sync.Mutex
	calls    []runflow.ToolCall
	requests []runflow.GenerateRequest
}

// Generate returns the scripted round result and records the request.
func (m *m3ShellE2EModel) Generate(_ context.Context, req runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
	m.mu.Lock()
	m.requests = append(m.requests, req)
	m.mu.Unlock()
	if req.Round == 0 {
		if len(m.calls) > 0 {
			return runflow.GenerateResult{ToolCalls: m.calls}, nil
		}
		arguments, err := json.Marshal(map[string]any{"argv": []string{"ls", "/work"}})
		if err != nil {
			return runflow.GenerateResult{}, err
		}
		return runflow.GenerateResult{ToolCalls: []runflow.ToolCall{{
			ToolCallID: "call-shell-1",
			Tool:       shelltool.ToolName,
			Arguments:  arguments,
		}}}, nil
	}
	return runflow.GenerateResult{Text: "done"}, nil
}

// request returns the recorded request of one round.
func (m *m3ShellE2EModel) request(index int) runflow.GenerateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests[index]
}

// callCount returns the number of recorded model rounds.
func (m *m3ShellE2EModel) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

// toolNames flattens the provider-ready tool declarations of one round.
func m3ShellE2EToolNames(t *testing.T, request runflow.GenerateRequest) []string {
	t.Helper()
	names := make([]string, 0, len(request.ToolDefinitions))
	for _, definition := range request.ToolDefinitions {
		names = append(names, definition.Name)
	}
	return names
}

// m3ShellE2ERepo creates one real temporary target repository whose baseline
// commit contains the "workspace" write domain, and returns the repository root
// and the baseline commit.
func m3ShellE2ERepo(t *testing.T) (repo, baseline string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("the M3 shell e2e tests require a real git executable on PATH: %v", err)
	}
	repo = t.TempDir()
	m3TestGit(t, repo, "init", "-q", "-b", "main")
	workspace := filepath.Join(repo, "workspace")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatalf("create workspace dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "keep.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatalf("write workspace fixture: %v", err)
	}
	m3TestGit(t, repo, "add", "-A")
	m3TestGit(t, repo, "commit", "-q", "-m", "base")
	command := exec.Command("git", "-C", repo, "rev-parse", "HEAD")
	command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "PAGER=cat")
	out, err := command.Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD: %v", err)
	}
	return repo, strings.TrimSpace(string(out))
}

// m3ShellE2EManifest writes a verification manifest whose check program is the
// real git executable running `git --version`. The entry is safe to execute and
// never runs this test binary again; it only exists so the auto-verification leg
// has a host-configured check.
func m3ShellE2EManifest(t *testing.T) string {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("resolve git executable: %v", err)
	}
	absolute, err := filepath.Abs(gitPath)
	if err != nil {
		t.Fatalf("resolve absolute git path: %v", err)
	}
	return writeM3ManifestEntries(t, []m3verify.Entry{{
		Name:    "check",
		Kind:    m3verify.EntryKindCheckScript,
		Program: absolute,
		Args:    []string{"--version"},
		Cwd:     ".",
		Timeout: 30 * time.Second,
	}})
}

// m3ShellE2EAccessFile writes one valid owner-injected access file.
func m3ShellE2EAccessFile(t *testing.T) string {
	t.Helper()
	body := `{"subject":"dev:local","scope":"dev:local","expires_at":"2099-01-01T00:00:00Z"}`
	path := filepath.Join(t.TempDir(), "access.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}
	return path
}

// m3ShellE2EEnv is one assembled development host over the real M3 run surface.
type m3ShellE2EEnv struct {
	handler  http.Handler
	repo     string
	baseline string
	config   *devhttp.M3HostConfig
	line     string
}

// newM3ShellE2EEnv assembles the development host through the real
// selectM3Surface path and the real devhttp.NewHandler. The shell flags are the
// variables: both empty is the default-off host, the valid combination wires the
// injected fake backend. fileTier/networkTier select the declared execution tier
// so the read-only refusal leg can be driven end to end.
func newM3ShellE2EEnv(t *testing.T, writeDomain, backend, fileTier, networkTier string,
	factory m3ShellBackendFactory, model runflow.Model) *m3ShellE2EEnv {
	t.Helper()
	repo, baseline := m3ShellE2ERepo(t)
	config, line, err := selectM3Surface(m3SurfaceOptions{
		ctx:              context.Background(),
		worktreeBase:     t.TempDir(),
		targetRepo:       repo,
		manifestPath:     m3ShellE2EManifest(t),
		reviewerVerdict:  "accept",
		fileTier:         fileTier,
		networkTier:      networkTier,
		shellWriteDomain: writeDomain,
		shellBackend:     backend,
		model:            model,
		newShellBackend:  factory,
	})
	if err != nil {
		t.Fatalf("selectM3Surface(write domain %q, backend %q, file tier %q, network tier %q) = %v",
			writeDomain, backend, fileTier, networkTier, err)
	}
	config.Capability = cmdFixtureAuthorizerInstance
	config.CapabilityCaller = cmdFixtureCaller
	cfg := devhttp.Config{
		Enabled:       true,
		Gate:          sessioninput.NewGate(nil, nil, devhttp.AccessBasisVerifier),
		M3:            config,
		InstanceID:    m3ShellE2EInstance,
		HostAllowlist: []string{m3ShellE2EHost},
		Access:        devhttp.NewAccessFile(m3ShellE2EAccessFile(t)),
		SchemaVersion: 1,
		Source:        sqlitestore.SourceLabel,
	}
	handler, err := devhttp.NewHandler(cfg)
	if err != nil {
		t.Fatalf("devhttp.NewHandler: %v", err)
	}
	return &m3ShellE2EEnv{handler: handler, repo: repo, baseline: baseline, config: config, line: line}
}

// do sends one request to the assembled development host.
func (e *m3ShellE2EEnv) do(t *testing.T, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = m3ShellE2EHost
	req.Header.Set(devhttp.InstanceHeader, m3ShellE2EInstance)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

// decode decodes one response body.
func (e *m3ShellE2EEnv) decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return body
}

// object returns one nested object of a decoded body.
func m3ShellE2EObject(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := parent[key].(map[string]any)
	if !ok {
		t.Fatalf("body[%q] = %v; want an object", key, parent[key])
	}
	return value
}

// open starts one task over the real route.
func (e *m3ShellE2EEnv) open(t *testing.T) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"task_id":         m3ShellE2ETaskID,
		"baseline_commit": e.baseline,
		"write_set":       map[string]any{"allow": []string{"**"}, "exclude": []string{}},
	})
	if err != nil {
		t.Fatalf("marshal open body: %v", err)
	}
	rec := e.do(t, http.MethodPost, "/m3/tasks", string(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("open task = %d; body=%s", rec.Code, rec.Body.String())
	}
}

// runTurn starts one task-bound turn and returns its run id.
func (e *m3ShellE2EEnv) runTurn(t *testing.T) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"operation_id": "turn-1", "instruction": "list the workspace"})
	if err != nil {
		t.Fatalf("marshal turn body: %v", err)
	}
	rec := e.do(t, http.MethodPost, "/m3/tasks/"+m3ShellE2ETaskID+"/turns", string(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("start turn = %d; body=%s", rec.Code, rec.Body.String())
	}
	run := m3ShellE2EObject(t, e.decode(t, rec), "run")
	runID, _ := run["run_id"].(string)
	if runID == "" {
		t.Fatalf("turn response carries no run id: %v", run)
	}
	return runID
}

// waitGate waits for the automatic precheck -> verification gate to settle.
func (e *m3ShellE2EEnv) waitGate(t *testing.T, runID string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		rec := e.do(t, http.MethodGet, "/m3/tasks/"+m3ShellE2ETaskID+"/runs/"+runID, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("read run = %d; body=%s", rec.Code, rec.Body.String())
		}
		run := m3ShellE2EObject(t, e.decode(t, rec), "run")
		if gate, ok := run["gate"].(map[string]any); ok {
			if status, _ := gate["status"].(string); status != "" && status != "running" {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the task-bound run gate did not settle in time")
}

// close removes the task and its worktree.
func (e *m3ShellE2EEnv) close(t *testing.T) {
	t.Helper()
	if rec := e.do(t, http.MethodDelete, "/m3/tasks/"+m3ShellE2ETaskID, ""); rec.Code != http.StatusOK {
		t.Fatalf("close task = %d; body=%s", rec.Code, rec.Body.String())
	}
}

// runDoc reads one task-bound run document.
func (e *m3ShellE2EEnv) runDoc(t *testing.T, runID string) map[string]any {
	t.Helper()
	rec := e.do(t, http.MethodGet, "/m3/tasks/"+m3ShellE2ETaskID+"/runs/"+runID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("read run = %d; body=%s", rec.Code, rec.Body.String())
	}
	return m3ShellE2EObject(t, e.decode(t, rec), "run")
}

// shellFirstBatchResult returns the settled result of the first shell proposal.
func m3ShellE2EFirstResult(t *testing.T, request runflow.GenerateRequest) runflow.ToolCallResult {
	t.Helper()
	if len(request.ToolBatches) == 0 || len(request.ToolBatches[0].Results) == 0 {
		t.Fatalf("model request carries no settled tool result: %+v", request.ToolBatches)
	}
	return request.ToolBatches[0].Results[0]
}

// TestM3ShellDefaultOffDoesNotRegisterE2E proves over the real host assembly that
// the empty shell flags leave the shell tool out of the model tool table and the
// permit: a shell proposal is closed as an unregistered/unavailable tool and never
// reaches a sandbox backend.
func TestM3ShellDefaultOffDoesNotRegisterE2E(t *testing.T) {
	model := &m3ShellE2EModel{}
	fake := &fakeM3ShellBackend{}
	env := newM3ShellE2EEnv(t, "", "", "", "", fake.factory, model)
	if env.config.Shell != nil {
		t.Fatalf("default host M3 shell grant = %+v; want nil", env.config.Shell)
	}
	if !strings.Contains(env.line, "M3 shell tool: disabled") {
		t.Fatalf("startup line = %q; want the explicit default-off shell declaration", env.line)
	}
	if probes, _, runs := fake.counts(); probes != 0 || runs != 0 {
		t.Fatalf("default host backend probes/runs = %d/%d; want none", probes, runs)
	}
	if calls := fake.factoryCalls(); calls != 0 {
		t.Fatalf("default host backend factory calls = %d; want none", calls)
	}
	env.open(t)
	defer env.close(t)
	runID := env.runTurn(t)
	env.waitGate(t, runID)

	if model.callCount() < 2 {
		t.Fatalf("model rounds = %d; want the refused tool round followed by a completion", model.callCount())
	}
	for _, name := range m3ShellE2EToolNames(t, model.request(0)) {
		if name == shelltool.ToolName {
			t.Fatalf("model tool table = %v; the default host exposed the shell tool", m3ShellE2EToolNames(t, model.request(0)))
		}
	}
	if disposition := m3ShellE2EFirstResult(t, model.request(1)).ToolDisposition; disposition != runflow.ToolUnavailable {
		t.Fatalf("default-off shell disposition = %q; want unavailable", disposition)
	}
	if _, _, runs := fake.counts(); runs != 0 {
		t.Fatalf("default host executed %d shell run(s); want none", runs)
	}
}

// TestM3ShellGrantOnRegistersAndExecutesE2E proves the valid combination over the
// real host assembly: the startup line declares the enabled shell with backend,
// write domain and partial file enforcement, the model tool table carries the
// shell tool, its permit admits exactly one call, and that call reaches the
// injected sandbox backend.
func TestM3ShellGrantOnRegistersAndExecutesE2E(t *testing.T) {
	model := &m3ShellE2EModel{}
	fake := &fakeM3ShellBackend{}
	env := newM3ShellE2EEnv(t, "workspace", "podman", "", "", fake.factory, model)
	if env.config.Shell == nil || env.config.Shell.WriteDomain != "workspace" {
		t.Fatalf("M3 shell grant = %+v; want write domain workspace", env.config.Shell)
	}
	for _, want := range []string{"M3 shell tool: enabled", "backend=podman", "write_domain=workspace", "file=partial"} {
		if !strings.Contains(env.line, want) {
			t.Fatalf("startup line = %q; want it to contain %q", env.line, want)
		}
	}
	env.open(t)
	defer env.close(t)
	runID := env.runTurn(t)
	env.waitGate(t, runID)

	if model.callCount() < 2 {
		t.Fatalf("model rounds = %d; want the shell tool round followed by a completion", model.callCount())
	}
	found := false
	for _, name := range m3ShellE2EToolNames(t, model.request(0)) {
		if name == shelltool.ToolName {
			found = true
		}
	}
	if !found {
		t.Fatalf("model tool table = %v; the granted host did not expose the shell tool", m3ShellE2EToolNames(t, model.request(0)))
	}
	result := m3ShellE2EFirstResult(t, model.request(1))
	if result.ToolDisposition != runflow.ToolExecuted || len(result.Output) == 0 {
		t.Fatalf("granted shell result = %+v; want one executed call with output", result)
	}
	var output struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(result.Output, &output); err != nil || output.Code != sandbox.CodeOK {
		t.Fatalf("shell output = %s, %v; want code ok", result.Output, err)
	}
	if _, _, runs := fake.counts(); runs != 1 {
		t.Fatalf("backend runs = %d; want exactly one shell execution through the permit", runs)
	}
}

// TestM3ShellReadOnlyTierRefusesCallE2E pins the actual semantics of a valid
// declarative tier above the shell: a read-only file tier with the shell flags
// starts the host (the shell tool stays visible and the startup line reports
// file=full because the mount can never execute), and every shell call is refused
// at the policy face as FORBIDDEN_TOOL with the file enforcement fact, reaching no
// sandbox run (#55 review std-2/spec-2).
func TestM3ShellReadOnlyTierRefusesCallE2E(t *testing.T) {
	model := &m3ShellE2EModel{}
	fake := &fakeM3ShellBackend{}
	env := newM3ShellE2EEnv(t, "workspace", "podman", "read-only", "", fake.factory, model)
	if env.config.Shell == nil {
		t.Fatal("the read-only tier must keep the shell grant exposed (the refusal is decided at the policy face)")
	}
	if !strings.Contains(env.line, "M3 shell tool: enabled (backend=podman; write_domain=workspace; file=full") {
		t.Fatalf("startup line = %q; want the enabled shell with file=full", env.line)
	}
	env.open(t)
	defer env.close(t)
	runID := env.runTurn(t)
	env.waitGate(t, runID)

	if model.callCount() < 2 {
		t.Fatalf("model rounds = %d; want the refused tool round followed by a completion", model.callCount())
	}
	result := m3ShellE2EFirstResult(t, model.request(1))
	if result.ToolDisposition != runflow.ToolDenied {
		t.Fatalf("read-only shell disposition = %q; want denied", result.ToolDisposition)
	}
	if result.Error == nil || result.Error.Code != "FORBIDDEN_TOOL" {
		t.Fatalf("read-only shell error = %+v; want the FORBIDDEN_TOOL policy refusal", result.Error)
	}
	if !strings.Contains(result.Error.Enforcement, "file=full") {
		t.Fatalf("read-only refusal enforcement = %q; want the honest file=full fact", result.Error.Enforcement)
	}
	if _, _, runs := fake.counts(); runs != 0 {
		t.Fatalf("read-only tier executed %d shell run(s); want none", runs)
	}
}

// TestM3ShellStopKillsContainerPodmanIntegration is the real-container leg of
// #477: the real dev host, real podman backend and a real long-running container,
// stopped through the real task-bound Stop route. It proves the in-flight
// command is killed and removed within a bound, the managed-label sweep finds no
// residue, and (on Windows) no podman client for that container survives. The
// leg is opt-in: without VERA_TEST_PODMAN=1 it is an explicit SKIP, never a fake
// PASS.
func TestM3ShellStopKillsContainerPodmanIntegration(t *testing.T) {
	if os.Getenv("VERA_TEST_PODMAN") != "1" {
		t.Skip("SKIP (podman integration): VERA_TEST_PODMAN is not set; set it to 1 with a running podman to run the real stop leg")
	}
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skipf("SKIP (podman integration): podman executable not found: %v", err)
	}
	model := &m3ShellE2EModel{calls: []runflow.ToolCall{m3ShellE2ELongCall(t)}}
	factory := func() (sandbox.Backend, error) {
		return sandbox.NewPodmanBackend(sandbox.PodmanConfig{})
	}
	env := newM3ShellE2EEnv(t, "workspace", "podman", "", "", factory, model)
	env.open(t)
	defer env.close(t)
	runID := env.runTurn(t)

	container := waitM3ShellContainer(t, m3ShellE2ETaskID, 60*time.Second)
	t.Logf("in-flight container: %s", container)
	defer func() {
		// Safety net: a failed leg must not leave a managed container behind.
		_ = exec.Command("podman", "rm", "-f", container).Run()
	}()

	stopAt := time.Now()
	stopRec := env.do(t, http.MethodPost, "/m3/tasks/"+m3ShellE2ETaskID+"/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	if stopRec.Code != http.StatusAccepted {
		t.Fatalf("stop = %d; body=%s; want 202 accepted", stopRec.Code, stopRec.Body.String())
	}
	env.waitGate(t, runID)
	elapsed := time.Since(stopAt)
	t.Logf("Stop -> terminal run: %v", elapsed)

	final := env.runDoc(t, runID)
	if state, _ := final["state"].(string); state != "stopped" {
		t.Fatalf("run state = %q; want stopped", state)
	}
	gate, _ := final["gate"].(map[string]any)
	if status, _ := gate["status"].(string); status != "run_stopped" {
		t.Fatalf("run gate = %q; want run_stopped", status)
	}
	waitM3ShellContainerGone(t, container, 15*time.Second)
	if leftover := m3ShellLabeledContainers(t, "label=vera.sl1b.managed=true"); leftover != "" {
		t.Fatalf("managed label sweep residue = %q; want none", leftover)
	}
	waitNoM3ShellClientProcess(t, container, 10*time.Second)
	// The kill/remove path is bounded by the backend's podman operation timeout
	// (10s by default) for the kill/client drain and once more for `rm -f`; this
	// leg requires the whole Stop -> terminal sequence to stay well inside that.
	if elapsed > 20*time.Second {
		t.Fatalf("Stop -> terminal run = %v; want the in-flight shell killed and removed within the bound", elapsed)
	}
}

// m3ShellE2ELongCall is the model proposal of the real-podman Stop leg: one
// argv-level command that would outlive the test without cancellation.
func m3ShellE2ELongCall(t *testing.T) runflow.ToolCall {
	t.Helper()
	arguments, err := json.Marshal(map[string]any{"argv": []string{"sleep", "60"}})
	if err != nil {
		t.Fatalf("marshal long shell call: %v", err)
	}
	return runflow.ToolCall{ToolCallID: "call-shell-long", Tool: shelltool.ToolName, Arguments: arguments}
}

// waitM3ShellContainer waits until a managed container of the task is running
// and returns its name.
func waitM3ShellContainer(t *testing.T, taskID string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		names := m3ShellLabeledContainers(t, "label=vera.task_id="+taskID)
		if names != "" {
			return strings.Fields(names)[0]
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no managed container of task %s became running within %v", taskID, timeout)
	return ""
}

// waitM3ShellContainerGone waits until the named container disappears.
func waitM3ShellContainerGone(t *testing.T, name string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if m3ShellLabeledContainers(t, "name="+name) == "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("container %s still exists after %v", name, timeout)
}

// m3ShellLabeledContainers lists containers matching one podman filter (one
// name per line, empty when none).
func m3ShellLabeledContainers(t *testing.T, filter string) string {
	t.Helper()
	out, err := exec.Command("podman", "ps", "-a", "--filter", filter, "--format", "{{.Names}}").Output()
	if err != nil {
		t.Fatalf("podman ps -a --filter %s: %v", filter, err)
	}
	return strings.TrimSpace(string(out))
}

// waitNoM3ShellClientProcess proves the host holds no podman client process for
// the stopped container. It is Windows-specific (the process command line is
// inspected through CIM); other hosts rely on the container-absent fact.
func waitNoM3ShellClientProcess(t *testing.T, containerName string, timeout time.Duration) {
	t.Helper()
	if runtime.GOOS != "windows" {
		return
	}
	query := "@(Get-CimInstance Win32_Process -Filter \"Name='podman.exe'\" | " +
		"Where-Object { $_.CommandLine -like '*" + containerName + "*' }).Count"
	deadline := time.Now().Add(timeout)
	for {
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", query).Output()
		if err == nil && strings.TrimSpace(string(out)) == "0" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("podman client process for container %s survived Stop (query err=%v, output=%q)", containerName, err, out)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
