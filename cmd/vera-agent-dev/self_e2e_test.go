// SPDX-License-Identifier: Apache-2.0

package main

// Single-turn self-source M3 end-to-end acceptance driven by a local scripted
// model. The product M3 HTTP entry, runflow tool loop, write tools, bounded
// shell tool, precheck and fixed verification gate are all real. Only the model
// is scripted and the shell backend is a test-only fixed local Go test runner
// (podman is not used). The scripted model waits for the real failing go test
// diagnostic before it proposes the product-source fix; when that diagnostic is
// missing it aborts without writing anything.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const (
	selfE2ETaskID        = "self-source-e2e"
	selfE2EOperationID   = "self-source-one-turn"
	selfE2EGoTestPattern = "^TestVersionFlag"
	selfE2EMainPath      = "cmd/vera-agent-dev/main.go"
	selfE2EVersionPath   = "cmd/vera-agent-dev/version.go"
	selfE2EVersionTest   = "cmd/vera-agent-dev/version_test.go"
)

// selfE2EGoTestArgsOriginal is the one argv sent by the scripted model and reused
// verbatim by the host fixed verification entry. There is no equivalent variant.
var selfE2EGoTestArgsOriginal = []string{"go", "test", "-count=1", "-v", "-run", selfE2EGoTestPattern, "./cmd/vera-agent-dev"}

// selfE2ETargetPassMarkers are host-pinned literal verbose-output markers for
// the three target tests. The gate mechanism is generic output matching; the
// markers are specific to this task's fixed verification manifest.
var selfE2ETargetPassMarkers = []string{
	"--- PASS: TestVersionFlagExitsZeroWithIdentityOnly (",
	"--- PASS: TestVersionFlagStopsOnMalformedArguments (",
	"--- PASS: TestVersionFlagPreservesExistingNoServicePaths (",
}

var selfE2ETargetTestNames = []string{
	"TestVersionFlagExitsZeroWithIdentityOnly",
	"TestVersionFlagStopsOnMalformedArguments",
	"TestVersionFlagPreservesExistingNoServicePaths",
}

type selfE2EModelMode string

const (
	selfE2EModeProductFix       selfE2EModelMode = "product-fix"
	selfE2EModeWrongBehavior    selfE2EModelMode = "wrong-version-behavior"
	selfE2EModeZeroMatchedTests selfE2EModelMode = "zero-matched-tests"
)

func selfE2ELines(lines ...string) string {
	return strings.Join(lines, "\n") + "\n"
}

var (
	selfE2EFieldOld = selfE2ELines("\tcompactionThreshold *int64", "}")
	selfE2EFieldNew = selfE2ELines("\tcompactionThreshold *int64", "\tversion             *bool", "}")
	selfE2EFlagOld  = selfE2ELines(
		"\tf.compactionThreshold = fs.Int64(\"compaction-threshold-bytes\", 0,",
		"\t\t\"model-visible snapshot size in bytes above which automatic compaction triggers once per session; required when --compaction is not off\")",
		"\treturn f",
	)
	selfE2EFlagNew = selfE2ELines(
		"\tf.compactionThreshold = fs.Int64(\"compaction-threshold-bytes\", 0,",
		"\t\t\"model-visible snapshot size in bytes above which automatic compaction triggers once per session; required when --compaction is not off\")",
		"\tf.version = fs.Bool(\"version\", false,",
		"\t\t\"print build identity and exit without starting the host\")",
		"\treturn f",
	)
	selfE2ERunOld = selfE2ELines(
		"\topts, code := parseDevFlags(args)",
		"\tif code != 0 {",
		"\t\treturn code",
		"\t}",
		"\taccessFile, code := validateDevFlags(opts)",
	)
	selfE2ERunNew = selfE2ELines(
		"\topts, code := parseDevFlags(args)",
		"\tif code != 0 {",
		"\t\treturn code",
		"\t}",
		"\tif *opts.version {",
		"\t\tif err := writeVersion(os.Stdout); err != nil {",
		"\t\t\tfmt.Fprintf(os.Stderr, \"version: %v\\n\", err)",
		"\t\t\treturn 1",
		"\t\t}",
		"\t\treturn 0",
		"\t}",
		"\taccessFile, code := validateDevFlags(opts)",
	)
)

type selfE2EReadOutput struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}

type selfE2EFileOutput struct {
	Path            string `json:"path"`
	Version         string `json:"version"`
	PreviousVersion string `json:"previous_version"`
	Bytes           int    `json:"bytes"`
}

type selfE2EShellOutput struct {
	Code            string `json:"code"`
	ExitCode        *int   `json:"exit_code"`
	Killed          bool   `json:"killed"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	OutputTruncated bool   `json:"output_truncated"`
	Cleanup         struct {
		ContainerRemoved bool `json:"container_removed"`
	} `json:"cleanup"`
}

func selfE2EVersion(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func selfE2EArgs(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal scripted tool arguments: %v", err)
	}
	return raw
}

func selfE2EReadOracle(t *testing.T) (string, string, string) {
	t.Helper()
	version, err := os.ReadFile("version.go")
	if err != nil {
		t.Fatalf("read local oracle version.go: %v", err)
	}
	mainSource, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read local oracle main.go: %v", err)
	}
	versionTests, err := os.ReadFile("version_test.go")
	if err != nil {
		t.Fatalf("read local oracle version_test.go: %v", err)
	}
	return string(version), string(mainSource), string(versionTests)
}

func selfE2EReadResult(req runflow.GenerateRequest, batchIndex int, callID string) (selfE2EReadOutput, error) {
	result, err := selfE2ESingleResult(req, batchIndex, callID, "read_file")
	if err != nil {
		return selfE2EReadOutput{}, err
	}
	var output selfE2EReadOutput
	if err := json.Unmarshal(result.Output, &output); err != nil {
		return selfE2EReadOutput{}, fmt.Errorf("round %d: decode read_file output: %w", req.Round, err)
	}
	return output, nil
}

func selfE2EFileResult(req runflow.GenerateRequest, batchIndex int, callID, tool string) (selfE2EFileOutput, error) {
	result, err := selfE2ESingleResult(req, batchIndex, callID, tool)
	if err != nil {
		return selfE2EFileOutput{}, err
	}
	var output selfE2EFileOutput
	if err := json.Unmarshal(result.Output, &output); err != nil {
		return selfE2EFileOutput{}, fmt.Errorf("round %d: decode %s output: %w", req.Round, tool, err)
	}
	return output, nil
}

func selfE2EShellResult(req runflow.GenerateRequest, batchIndex int, callID string) (selfE2EShellOutput, error) {
	result, err := selfE2ESingleResult(req, batchIndex, callID, shelltool.ToolName)
	if err != nil {
		return selfE2EShellOutput{}, err
	}
	var output selfE2EShellOutput
	if err := json.Unmarshal(result.Output, &output); err != nil {
		return selfE2EShellOutput{}, fmt.Errorf("round %d: decode shell output: %w", req.Round, err)
	}
	if output.ExitCode == nil {
		return selfE2EShellOutput{}, fmt.Errorf("round %d: shell output has no exit_code: %s", req.Round, result.Output)
	}
	return output, nil
}

func selfE2ESingleResult(req runflow.GenerateRequest, batchIndex int, callID, tool string) (runflow.ToolCallResult, error) {
	if batchIndex >= len(req.ToolBatches) {
		return runflow.ToolCallResult{}, fmt.Errorf("round %d: missing tool batch %d (have %d)", req.Round, batchIndex, len(req.ToolBatches))
	}
	batch := req.ToolBatches[batchIndex]
	for index, call := range batch.Calls {
		if call.ToolCallID != callID {
			continue
		}
		if call.Tool != tool || index >= len(batch.Results) {
			return runflow.ToolCallResult{}, fmt.Errorf("round %d batch %d: call %s is tool %q or has no paired result; want %s", req.Round, batchIndex, callID, call.Tool, tool)
		}
		result := batch.Results[index]
		if result.ToolCallID != callID || result.Tool != tool || result.ToolDisposition != runflow.ToolExecuted || len(result.Output) == 0 || result.Error != nil {
			return runflow.ToolCallResult{}, fmt.Errorf("round %d batch %d call %s: result = %+v error=%+v; want executed %s with output and no error", req.Round, batchIndex, callID, result, result.Error, tool)
		}
		return result, nil
	}
	return runflow.ToolCallResult{}, fmt.Errorf("round %d batch %d: call %s/%s not found", req.Round, batchIndex, callID, tool)
}

// selfE2EModel is a deterministic local scripted model. It validates every real
// paired tool result before proposing the next step and aborts when the real
// failure diagnostic is missing.
type selfE2EModel struct {
	t             *testing.T
	mu            sync.Mutex
	requests      []runflow.GenerateRequest
	runOrder      []runflow.RunID
	roleByRun     map[runflow.RunID]string
	abortErr      error
	oracleVersion string
	oracleMain    string
	versionTests  string
	mode          selfE2EModelMode
	versionSource string
}

func newSelfE2EModel(t *testing.T, mode selfE2EModelMode, oracleVersion, oracleMain, versionTests string) *selfE2EModel {
	t.Helper()
	versionSource := oracleVersion
	if mode == selfE2EModeWrongBehavior {
		const want = "program=vera-agent-dev\\ngo=%s\\nsource_revision=%s\\nsource_tree_sha256=%s\\n"
		const wrong = "program=vera-agent-dev-wrong\\ngo=%s\\nsource_revision=%s\\nsource_tree_sha256=%s\\n"
		if strings.Count(oracleVersion, want) != 1 {
			t.Fatalf("oracle version.go format literal is not uniquely present; cannot build wrong-behavior control")
		}
		versionSource = strings.Replace(oracleVersion, want, wrong, 1)
		if versionSource == oracleVersion {
			t.Fatal("wrong-behavior control did not change the version source")
		}
	}
	return &selfE2EModel{
		t: t, roleByRun: make(map[runflow.RunID]string), oracleVersion: oracleVersion,
		oracleMain: oracleMain, versionTests: versionTests, mode: mode, versionSource: versionSource,
	}
}

func (m *selfE2EModel) fail(format string, args ...any) (runflow.GenerateResult, error) {
	err := fmt.Errorf(format, args...)
	m.mu.Lock()
	m.abortErr = err
	m.mu.Unlock()
	return runflow.GenerateResult{}, err
}

func (m *selfE2EModel) abortError() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.abortErr
}

func (m *selfE2EModel) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

func (m *selfE2EModel) requestsCopy() []runflow.GenerateRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]runflow.GenerateRequest(nil), m.requests...)
}

func (m *selfE2EModel) Generate(_ context.Context, req runflow.GenerateRequest, _ func(string) error) (runflow.GenerateResult, error) {
	m.mu.Lock()
	role, known := m.roleByRun[req.RunID]
	if !known {
		if len(m.runOrder) > 0 {
			m.mu.Unlock()
			return m.fail("unexpected second run %s in a single-turn scripted E2E", req.RunID)
		}
		role = "single-turn"
		m.roleByRun[req.RunID] = role
		m.runOrder = append(m.runOrder, req.RunID)
	}
	_ = role
	m.requests = append(m.requests, req)
	m.mu.Unlock()
	if req.Round != len(req.ToolBatches) {
		return m.fail("round %d carries %d tool batches; want one per earlier round", req.Round, len(req.ToolBatches))
	}
	return m.generate(req)
}

func (m *selfE2EModel) generate(req runflow.GenerateRequest) (runflow.GenerateResult, error) {
	switch req.Round {
	case 0:
		return runflow.GenerateResult{ToolCalls: []runflow.ToolCall{
			{ToolCallID: "self-read-main", Tool: "read_file", Arguments: selfE2EArgs(m.t, map[string]any{"path": selfE2EMainPath, "max_bytes": 64 << 10})},
			{ToolCallID: "self-shell-fail", Tool: shelltool.ToolName, Arguments: selfE2EArgs(m.t, map[string]any{"argv": selfE2EGoTestArgsOriginal, "cwd": "."})},
		}}, nil
	case 1:
		read, err := selfE2EReadResult(req, 0, "self-read-main")
		if err != nil {
			return m.fail("round 1: %v", err)
		}
		if read.Path != selfE2EMainPath || read.Truncated || !strings.Contains(read.Content, "func registerDevFlags") || strings.Contains(read.Content, "*opts.version") {
			return m.fail("round 1: real read_file of the target main.go is not the expected red baseline: path=%q truncated=%t", read.Path, read.Truncated)
		}
		failed, err := selfE2EShellResult(req, 0, "self-shell-fail")
		if err != nil {
			return m.fail("round 1: %v", err)
		}
		if failed.Code != sandbox.CodeNonzeroExit || failed.ExitCode == nil || *failed.ExitCode == 0 || failed.Killed || failed.OutputTruncated {
			return m.fail("round 1: real go test result = code=%q exit=%v killed=%t truncated=%t; want a real nonzero failure", failed.Code, failed.ExitCode, failed.Killed, failed.OutputTruncated)
		}
		diag := failed.Stdout + failed.Stderr
		for _, wanted := range []string{"undefined: writeVersion", "undefined: sourceRevision", "undefined: sourceTreeSHA256"} {
			if !strings.Contains(diag, wanted) {
				return m.fail("round 1: real go test failure lacks required diagnostic %q; refusing to patch product source", wanted)
			}
		}
		for _, old := range []string{selfE2EFieldOld, selfE2EFlagOld, selfE2ERunOld} {
			if strings.Count(read.Content, old) != 1 {
				return m.fail("round 1: product-source anchor is not uniquely present in the real read content")
			}
		}
		after1 := strings.Replace(read.Content, selfE2EFieldOld, selfE2EFieldNew, 1)
		after2 := strings.Replace(after1, selfE2EFlagOld, selfE2EFlagNew, 1)
		after3 := strings.Replace(after2, selfE2ERunOld, selfE2ERunNew, 1)
		if after3 != m.oracleMain {
			return m.fail("round 1: patched main.go does not match the expected fixed product source")
		}
		calls := []runflow.ToolCall{
			{ToolCallID: "self-patch-field", Tool: m3workspace.ToolPatchFile, Arguments: selfE2EArgs(m.t, map[string]string{
				"path": selfE2EMainPath, "old": selfE2EFieldOld, "new": selfE2EFieldNew, "expected_version": selfE2EVersion(read.Content),
			})},
			{ToolCallID: "self-patch-flag", Tool: m3workspace.ToolPatchFile, Arguments: selfE2EArgs(m.t, map[string]string{
				"path": selfE2EMainPath, "old": selfE2EFlagOld, "new": selfE2EFlagNew, "expected_version": selfE2EVersion(after1),
			})},
			{ToolCallID: "self-patch-run", Tool: m3workspace.ToolPatchFile, Arguments: selfE2EArgs(m.t, map[string]string{
				"path": selfE2EMainPath, "old": selfE2ERunOld, "new": selfE2ERunNew, "expected_version": selfE2EVersion(after2),
			})},
			{ToolCallID: "self-create-version", Tool: m3workspace.ToolCreateFile, Arguments: selfE2EArgs(m.t, map[string]string{
				"path": selfE2EVersionPath, "content": m.versionSource, "expected_version": "absent",
			})},
		}
		if m.mode == selfE2EModeZeroMatchedTests {
			calls = append(calls, runflow.ToolCall{
				ToolCallID: "self-delete-version-tests", Tool: m3workspace.ToolDeleteFile,
				Arguments: selfE2EArgs(m.t, map[string]string{
					"path": selfE2EVersionTest, "expected_version": selfE2EVersion(m.versionTests),
				}),
			})
		}
		return runflow.GenerateResult{ToolCalls: calls}, nil
	case 2:
		read, err := selfE2EReadResult(req, 0, "self-read-main")
		if err != nil {
			return m.fail("round 2: %v", err)
		}
		after1 := strings.Replace(read.Content, selfE2EFieldOld, selfE2EFieldNew, 1)
		after2 := strings.Replace(after1, selfE2EFlagOld, selfE2EFlagNew, 1)
		after3 := strings.Replace(after2, selfE2ERunOld, selfE2ERunNew, 1)
		checks := []struct {
			callID, prev, next string
		}{
			{"self-patch-field", read.Content, after1},
			{"self-patch-flag", after1, after2},
			{"self-patch-run", after2, after3},
		}
		for _, check := range checks {
			patched, err := selfE2EFileResult(req, 1, check.callID, m3workspace.ToolPatchFile)
			if err != nil {
				return m.fail("round 2: %v", err)
			}
			if patched.Path != selfE2EMainPath || patched.PreviousVersion != selfE2EVersion(check.prev) || patched.Version != selfE2EVersion(check.next) || patched.Bytes != len(check.next) {
				return m.fail("round 2: real patch_file result for %s = %+v; want the expected main.go edit", check.callID, patched)
			}
		}
		created, err := selfE2EFileResult(req, 1, "self-create-version", m3workspace.ToolCreateFile)
		if err != nil {
			return m.fail("round 2: %v", err)
		}
		if created.Path != selfE2EVersionPath || (created.PreviousVersion != "" && created.PreviousVersion != "absent") || created.Version != selfE2EVersion(m.versionSource) || created.Bytes != len(m.versionSource) {
			return m.fail("round 2: real create_file result = %+v; want the version implementation source", created)
		}
		if m.mode == selfE2EModeZeroMatchedTests {
			deleted, err := selfE2EFileResult(req, 1, "self-delete-version-tests", m3workspace.ToolDeleteFile)
			if err != nil {
				return m.fail("round 2: %v", err)
			}
			if deleted.Path != selfE2EVersionTest || deleted.Version != "absent" || deleted.PreviousVersion != "" || deleted.Bytes != 0 {
				return m.fail("round 2: real delete_file result for the zero-match control = %+v", deleted)
			}
		}
		switch m.mode {
		case selfE2EModeProductFix:
			return runflow.GenerateResult{Text: "local scripted model: real failure observed, product source fixed by the write tools; stopped for host fixed verification with the original argv and human review"}, nil
		case selfE2EModeWrongBehavior:
			return runflow.GenerateResult{Text: "scripted wrong-version-behavior control: a compiling but behaviorally wrong version implementation was written; stopped for host fixed verification"}, nil
		case selfE2EModeZeroMatchedTests:
			return runflow.GenerateResult{Text: "scripted zero-match control: the product fix was written and the targeted test file was deleted; stopped for host fixed verification"}, nil
		default:
			return m.fail("unknown scripted model mode %q", m.mode)
		}
	default:
		return m.fail("unexpected scripted round %d", req.Round)
	}
}

// selfE2ELocalBackend is a test-only sandbox.Backend that can execute only the
// one fixed original targeted go test argv at the real task worktree root. It
// never forwards model-supplied argv to the host and never starts anything for
// any other argv/cwd. The host fixed verification runs the same original argv
// independently through m3verify, not through this backend.
type selfE2ELocalBackend struct {
	mu                         sync.Mutex
	goExe                      string
	records                    []selfE2EExecRecord
	suppressFailureDiagnostics bool
}

type selfE2EExecRecord struct {
	SpecArgv   []string `json:"spec_argv"`
	SpecCwd    string   `json:"spec_cwd"`
	Args       []string `json:"args"`
	Dir        string   `json:"dir"`
	ExitCode   int      `json:"exit_code"`
	Stdout     string   `json:"stdout"`
	Stderr     string   `json:"stderr"`
	DurationMs int64    `json:"duration_ms"`
}

func selfE2EResolveGoExe(t *testing.T) string {
	t.Helper()
	var candidates []string
	if goroot := os.Getenv("GOROOT"); goroot != "" {
		candidates = append(candidates, filepath.Join(goroot, "bin", "go.exe"), filepath.Join(goroot, "bin", "go"))
	}
	if goroot := runtime.GOROOT(); goroot != "" {
		candidates = append(candidates, filepath.Join(goroot, "bin", "go.exe"), filepath.Join(goroot, "bin", "go"))
	}
	if found, err := exec.LookPath("go"); err == nil {
		candidates = append(candidates, found)
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		absolute, err := filepath.Abs(candidate)
		if err != nil {
			continue
		}
		if info, err := os.Stat(absolute); err == nil && !info.IsDir() {
			return absolute
		}
	}
	t.Fatalf("a local Go executable is required; candidates=%v", candidates)
	return ""
}

func newSelfE2ELocalBackend(t *testing.T, suppressDiagnostics bool) *selfE2ELocalBackend {
	t.Helper()
	return &selfE2ELocalBackend{goExe: selfE2EResolveGoExe(t), suppressFailureDiagnostics: suppressDiagnostics}
}

func (b *selfE2ELocalBackend) Probe(context.Context) (sandbox.BackendInfo, error) {
	return sandbox.BackendInfo{Version: "local-fixed-go-test"}, nil
}

func (b *selfE2ELocalBackend) Sweep(context.Context) (sandbox.SweepReport, error) {
	return sandbox.SweepReport{}, nil
}

func selfE2EStream(text string) sandbox.Stream {
	return sandbox.Stream{Text: []byte(text), Bytes: int64(len(text)), BytesSeen: int64(len(text))}
}

func selfE2EOfflineEnv() []string {
	blocked := map[string]bool{
		"GOPROXY": true, "GOSUMDB": true, "GOTOOLCHAIN": true, "GOWORK": true,
		"GO111MODULE": true, "GOENV": true, "GOTELEMETRY": true, "CGO_ENABLED": true,
		"GOFLAGS": true,
	}
	out := make([]string, 0, len(os.Environ())+9)
	for _, entry := range os.Environ() {
		name := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			name = entry[:i]
		}
		if blocked[strings.ToUpper(name)] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out,
		"GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOWORK=off",
		"GO111MODULE=on", "GOENV=off", "GOTELEMETRY=off", "CGO_ENABLED=0",
		"GOFLAGS=-buildvcs=false -mod=readonly",
	)
	return out
}

func (b *selfE2ELocalBackend) Run(ctx context.Context, spec sandbox.RunSpec) (sandbox.RunResult, error) {
	if !slices.Equal(spec.Argv, selfE2EGoTestArgsOriginal) {
		return sandbox.RunResult{}, fmt.Errorf("local fixed backend refused argv %q; only the one fixed original targeted go test argv is allowed", spec.Argv)
	}
	if spec.Cwd != "/work" {
		return sandbox.RunResult{}, fmt.Errorf("local fixed backend refused cwd %q; only the whole-root write domain /work is allowed", spec.Cwd)
	}
	var hostRoot string
	for _, mount := range spec.Mounts {
		if !mount.ReadOnly && mount.ContainerPath == "/work" {
			hostRoot = mount.HostPath
		}
	}
	if hostRoot == "" {
		return sandbox.RunResult{}, errors.New("local fixed backend: no read-write /work mount")
	}
	realRoot, err := filepath.EvalSymlinks(hostRoot)
	if err != nil {
		return sandbox.RunResult{}, fmt.Errorf("local fixed backend: resolve worktree mount: %w", err)
	}
	modulo, err := os.ReadFile(filepath.Join(realRoot, "go.mod"))
	if err != nil || !strings.Contains(string(modulo), "module github.com/VERA-Toolkit/VERA-Agent") {
		return sandbox.RunResult{}, errors.New("local fixed backend: target is not the VERA-Agent module worktree")
	}
	for _, required := range []string{"cmd/vera-agent-dev/main.go", "cmd/vera-agent-dev/version_test.go", "cmd/vera-agent-dev/flags_test.go"} {
		if _, err := os.Stat(filepath.Join(realRoot, filepath.FromSlash(required))); err != nil {
			return sandbox.RunResult{}, fmt.Errorf("local fixed backend: required real source file %s is missing", required)
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, b.goExe, spec.Argv[1:]...)
	cmd.Dir = realRoot
	cmd.Env = selfE2EOfflineEnv()
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	started := time.Now()
	runErr := cmd.Run()
	duration := time.Since(started)
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return sandbox.RunResult{}, fmt.Errorf("local fixed backend: go test could not be run: %w", runErr)
		}
	}
	if exitCode != 0 && b.suppressFailureDiagnostics {
		stdoutBuf.Reset()
		stderrBuf.Reset()
		stderrBuf.WriteString("FAIL\tgithub.com/VERA-Toolkit/VERA-Agent/cmd/vera-agent-dev [build failed]\n")
	}
	record := selfE2EExecRecord{
		SpecArgv: append([]string(nil), spec.Argv...), SpecCwd: spec.Cwd, Args: append([]string(nil), spec.Argv[1:]...),
		Dir: realRoot, ExitCode: exitCode, Stdout: stdoutBuf.String(), Stderr: stderrBuf.String(), DurationMs: duration.Milliseconds(),
	}
	b.mu.Lock()
	b.records = append(b.records, record)
	b.mu.Unlock()
	classification := sandbox.CodeOK
	if exitCode != 0 {
		classification = sandbox.CodeNonzeroExit
	}
	return sandbox.RunResult{
		ExitCode:       exitCode,
		Classification: classification,
		Stdout:         selfE2EStream(record.Stdout),
		Stderr:         selfE2EStream(record.Stderr),
		KillReason:     sandbox.KillNormal,
		Duration:       duration,
		Enforcement:    sandbox.EnforcementFacts{File: sandbox.LevelPartial, Network: sandbox.LevelFull, Process: sandbox.LevelPartial, Cleanup: sandbox.LevelPartial},
		Cleanup:        sandbox.CleanupReport{ContainerRemoved: true},
	}, nil
}

func (b *selfE2ELocalBackend) snapshot() []selfE2EExecRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]selfE2EExecRecord(nil), b.records...)
}

func selfE2EGoTestEntry(t *testing.T) m3verify.Entry {
	t.Helper()
	goExe := selfE2EResolveGoExe(t)
	goroot := os.Getenv("GOROOT")
	if goroot == "" {
		goroot = runtime.GOROOT()
	}
	if goroot == "" {
		goroot = filepath.Dir(filepath.Dir(goExe))
	}
	base := t.TempDir()
	gocache := os.Getenv("GOCACHE")
	if gocache == "" {
		gocache = filepath.Join(base, "gocache")
	}
	gopath := os.Getenv("GOPATH")
	if gopath == "" {
		gopath = filepath.Join(base, "gopath")
	}
	gomodcache := os.Getenv("GOMODCACHE")
	if gomodcache == "" {
		gomodcache = selfE2EDefaultGoEnv(t, goExe, "GOMODCACHE")
	}
	gotmp := os.Getenv("GOTMPDIR")
	if gotmp == "" {
		gotmp = filepath.Join(base, "gotmp")
	}
	for _, dir := range []string{gocache, gopath, gomodcache, gotmp} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("create fixed verification env dir %s: %v", dir, err)
		}
	}
	env := []string{
		"GOROOT=" + goroot,
		"GOCACHE=" + gocache,
		"GOPATH=" + gopath,
		"GOMODCACHE=" + gomodcache,
		"GOTMPDIR=" + gotmp,
		"TMP=" + gotmp,
		"TEMP=" + gotmp,
		"GOENV=off",
		"GOWORK=off",
		"GO111MODULE=on",
		"GOTELEMETRY=off",
		"CGO_ENABLED=0",
		"GOFLAGS=-buildvcs=false -mod=readonly",
	}
	return m3verify.Entry{
		Name:          "check",
		Kind:          m3verify.EntryKindCheckScript,
		Program:       goExe,
		Args:          append([]string(nil), selfE2EGoTestArgsOriginal[1:]...),
		RequireStdout: append([]string(nil), selfE2ETargetPassMarkers...),
		Cwd:           ".",
		Env:           env,
		Timeout:       240 * time.Second,
		RequireFile:   "go.mod",
	}
}

// selfE2EGoEnvWhitelistNames are the only outer environment variables passed to
// `go env` when resolving a default cache path. Everything else (session
// tokens, router settings, VERA_* and arbitrary host variables) is dropped.
var selfE2EGoEnvWhitelistNames = []string{
	"GOROOT", "GOPATH", "GOENV", "GOWORK", "GOTOOLCHAIN", "GOFLAGS", "GO111MODULE",
	"GOPROXY", "GOSUMDB", "GOTELEMETRY", "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC",
	"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "TEMP", "TMP", "TMPDIR",
}

// selfE2EGoEnvWhitelist returns only the listed variables that are set in the
// outer process. GOMODCACHE is deliberately absent: this resolver exists only
// for the branch where the outer value is unset.
func selfE2EGoEnvWhitelist() []string {
	env := make([]string, 0, len(selfE2EGoEnvWhitelistNames))
	for _, key := range selfE2EGoEnvWhitelistNames {
		if value, ok := os.LookupEnv(key); ok && value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// selfE2EGoEnvEvidence is the raw argv/whitelisted-env/exit record of one
// default-resolution invocation.
type selfE2EGoEnvEvidence struct {
	Name         string   `json:"name"`
	Argv         []string `json:"argv"`
	EnvWhitelist []string `json:"env_whitelist"`
	ExitCode     int      `json:"exit_code"`
	Stdout       string   `json:"stdout"`
	Stderr       string   `json:"stderr,omitempty"`
	Resolved     string   `json:"resolved,omitempty"`
	Error        string   `json:"error,omitempty"`
}

type selfE2EGoEnvRun func(goExe, name string) ([]byte, selfE2EGoEnvEvidence, error)

// selfE2ERunGoEnv executes `go env <name>` with the whitelisted environment and
// returns stdout plus the full invocation record.
func selfE2ERunGoEnv(goExe, name string) ([]byte, selfE2EGoEnvEvidence, error) {
	env := selfE2EGoEnvWhitelist()
	evidence := selfE2EGoEnvEvidence{Name: name, Argv: []string{goExe, "env", name}, EnvWhitelist: env, ExitCode: -1}
	cmd := exec.Command(goExe, "env", name)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	evidence.Stdout = stdout.String()
	evidence.Stderr = stderr.String()
	if err == nil {
		evidence.ExitCode = 0
	} else {
		evidence.Error = err.Error()
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			evidence.ExitCode = exitErr.ExitCode()
		}
	}
	return stdout.Bytes(), evidence, err
}

// selfE2EGoEnvRunner is replaceable in tests to exercise the failure and empty
// output branches without a broken Go toolchain.
var selfE2EGoEnvRunner selfE2EGoEnvRun = selfE2ERunGoEnv

// resolveSelfE2EDefaultGoEnv resolves a Go environment default (e.g.
// GOMODCACHE) from the local toolchain instead of pointing the pinned offline
// verification at an empty fresh directory. An unresolvable command or empty
// output is a hard error with the invocation evidence attached; the caller must
// export the variable explicitly rather than get a late offline module-cache
// build failure inside the host-pinned verification.
func resolveSelfE2EDefaultGoEnv(goExe, name string) (string, selfE2EGoEnvEvidence, error) {
	out, evidence, err := selfE2EGoEnvRunner(goExe, name)
	if err != nil {
		if evidence.Error == "" {
			evidence.Error = err.Error()
		}
		return "", evidence, fmt.Errorf("resolve %s from %s env: %w", name, goExe, err)
	}
	value := strings.TrimSpace(string(out))
	if value == "" {
		err = fmt.Errorf("%s is unset and `go env %s` returned empty; export %s explicitly", name, name, name)
		evidence.Error = err.Error()
		return "", evidence, err
	}
	evidence.Resolved = value
	return value, evidence, nil
}

// selfE2EDefaultGoEnv is the test-facing wrapper: it persists the invocation
// record beside the E2E artifacts, logs the resolved value, and fails the test
// on an unresolved or empty default.
func selfE2EDefaultGoEnv(t *testing.T, goExe, name string) string {
	t.Helper()
	value, evidence, err := resolveSelfE2EDefaultGoEnv(goExe, name)
	if outDir := os.Getenv("SELFE2E_OUT"); outDir != "" {
		selfE2EWriteJSON(t, filepath.Join(outDir, "gomodcache-default-resolution.json"), evidence)
	}
	t.Logf("self-e2e env default %s: outer value unset; argv=%q env_whitelist=%q exit=%d resolved=%q", name, evidence.Argv, evidence.EnvWhitelist, evidence.ExitCode, value)
	if err != nil {
		t.Fatalf("%v", err)
	}
	return value
}

type selfE2EEnv struct {
	handler  http.Handler
	repo     string
	baseline string
	config   *devhttp.M3HostConfig
	backend  *selfE2ELocalBackend
	model    *selfE2EModel
}

func selfE2ENewEnv(t *testing.T, model *selfE2EModel, backend *selfE2ELocalBackend) *selfE2EEnv {
	t.Helper()
	targetRepo := os.Getenv("SELFE2E_TARGET_REPO")
	baseline := os.Getenv("SELFE2E_BASELINE")
	if targetRepo == "" || baseline == "" {
		t.Fatal("SELFE2E_TARGET_REPO and SELFE2E_BASELINE are required")
	}
	manifestPath := writeM3ManifestEntries(t, []m3verify.Entry{selfE2EGoTestEntry(t)})
	config, _, err := selectM3Surface(m3SurfaceOptions{
		ctx:              context.Background(),
		worktreeBase:     t.TempDir(),
		targetRepo:       targetRepo,
		manifestPath:     manifestPath,
		reviewerVerdict:  "accept",
		shellWriteDomain: ".",
		shellBackend:     m3ShellBackendPodman,
		model:            model,
		newShellBackend:  func() (sandbox.Backend, error) { return backend, nil },
	})
	if err != nil {
		t.Fatalf("selectM3Surface(self-source E2E) = %v", err)
	}
	config.Capability = cmdFixtureAuthorizerInstance
	config.CapabilityCaller = cmdFixtureCaller
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          sessioninput.NewGate(nil, nil, devhttp.AccessBasisVerifier),
		M3:            config,
		InstanceID:    m3ShellE2EInstance,
		HostAllowlist: []string{m3ShellE2EHost},
		Access:        devhttp.NewAccessFile(m3ShellE2EAccessFile(t)),
		SchemaVersion: 1,
		Source:        sqlitestore.SourceLabel,
	})
	if err != nil {
		t.Fatalf("devhttp.NewHandler(self-source E2E): %v", err)
	}
	return &selfE2EEnv{handler: handler, repo: targetRepo, baseline: baseline, config: config, backend: backend, model: model}
}

func (e *selfE2EEnv) do(t *testing.T, method, target, body string) *httptest.ResponseRecorder {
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

func (e *selfE2EEnv) openTask(t *testing.T) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"task_id": selfE2ETaskID, "baseline_commit": e.baseline,
		"write_set": map[string]any{"allow": []string{"**"}, "exclude": []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, http.MethodPost, "/m3/tasks", string(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("open task = %d; body=%s", rec.Code, rec.Body.String())
	}
}

func (e *selfE2EEnv) closeTask(t *testing.T) {
	t.Helper()
	rec := e.do(t, http.MethodDelete, "/m3/tasks/"+selfE2ETaskID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("close task = %d; body=%s", rec.Code, rec.Body.String())
	}
}

func (e *selfE2EEnv) turn(t *testing.T, instruction string) (string, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"operation_id": selfE2EOperationID, "instruction": instruction})
	if err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, http.MethodPost, "/m3/tasks/"+selfE2ETaskID+"/turns", string(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("start turn = %d; body=%s", rec.Code, rec.Body.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode turn response: %v", err)
	}
	run := m3ShellE2EObject(t, decoded, "run")
	runID, _ := run["run_id"].(string)
	outcome, _ := decoded["outcome"].(string)
	if runID == "" || outcome != "started" {
		t.Fatalf("turn response = %s; want started with run_id", rec.Body.String())
	}
	return runID, outcome
}

func (e *selfE2EEnv) runDocRaw(t *testing.T, runID string) (string, map[string]any) {
	t.Helper()
	rec := e.do(t, http.MethodGet, "/m3/tasks/"+selfE2ETaskID+"/runs/"+runID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("read run = %d; body=%s", rec.Code, rec.Body.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode run: %v", err)
	}
	return rec.Body.String(), m3ShellE2EObject(t, decoded, "run")
}

func (e *selfE2EEnv) waitRun(t *testing.T, runID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(300 * time.Second)
	for time.Now().Before(deadline) {
		_, run := e.runDocRaw(t, runID)
		state, _ := run["state"].(string)
		if state == "completed" || state == "failed" || state == "cancelled" {
			return run
		}
		if gate, ok := run["gate"].(map[string]any); ok {
			if status, _ := gate["status"].(string); status != "" && status != "running" {
				return run
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("self-source E2E run did not settle in time")
	return nil
}

func (e *selfE2EEnv) waitGateDone(t *testing.T, runID string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(300 * time.Second)
	for time.Now().Before(deadline) {
		_, run := e.runDocRaw(t, runID)
		if gate, ok := run["gate"].(map[string]any); ok {
			if status, _ := gate["status"].(string); status != "" && status != "running" {
				return run
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("self-source E2E gate did not settle in time")
	return nil
}

type selfE2ECandidateDoc struct {
	Outcome   string `json:"outcome"`
	Candidate struct {
		Key        m3workspace.CandidateKey      `json:"key"`
		Manifest   m3workspace.CandidateManifest `json:"manifest"`
		Diff       string                        `json:"diff"`
		DiffSHA256 string                        `json:"diff_sha256"`
		Files      []m3workspace.CandidateFile   `json:"files"`
	} `json:"candidate"`
}

type selfE2EEvidenceDoc struct {
	Outcome   string                   `json:"outcome"`
	TaskID    string                   `json:"task_id"`
	Candidate m3workspace.CandidateKey `json:"candidate"`
	Classes   map[string]struct {
		Status  string          `json:"status"`
		Digest  string          `json:"digest,omitempty"`
		Content json.RawMessage `json:"content,omitempty"`
	} `json:"classes"`
}

func selfE2EWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write evidence %s: %v", path, err)
	}
}

func selfE2EWriteJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	selfE2EWriteFile(t, path, string(append(raw, '\n')))
}
