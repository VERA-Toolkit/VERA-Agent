// SPDX-License-Identifier: Apache-2.0

package devhttp

// HTTP-level tests for the M3 host surface. Every fixture uses a real
// temporary Git repository, a real detached worktree and a real verification
// child process (this test binary in helper mode, see m3host_helper_test.go).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// m3TestEnv is one HTTP-level M3 host fixture: a real target Git repository, a
// real worktree base and the development handler built over them.
type m3TestEnv struct {
	handler  http.Handler
	repo     string
	baseline string
	base     string
	verifier *m3verify.Verifier
	reviewer *m3precheck.FakeSemanticModel
}

// newM3TestEnv builds a fixture with the given deterministic reviewer verdict.
func newM3TestEnv(t *testing.T, verdict m3precheck.Verdict) *m3TestEnv {
	t.Helper()
	return newM3TestEnvWithReviewer(t, m3precheck.NewFakeSemanticModel(verdict))
}

// newM3TestEnvWithReviewer builds a fixture with an explicit semantic seam. A
// nil reviewer is the precheck-disabled (reviewer=none) configuration.
func newM3TestEnvWithReviewer(t *testing.T, reviewer m3precheck.SemanticModel) *m3TestEnv {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	return newM3TestEnvForRepo(t, repo, baseline, reviewer)
}

// newM3TestEnvForRepo builds a fixture over an explicit target repository, which
// lets a test wire a host-configuration target that m3workspace refuses.
func newM3TestEnvForRepo(t *testing.T, repo, baseline string, reviewer m3precheck.SemanticModel) *m3TestEnv {
	t.Helper()
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	verifier := m3verify.New(nil)
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.M3 = &M3HostConfig{
		Host:           host,
		TargetRepo:     repo,
		Verifier:       verifier,
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:       reviewer,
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

// m3TestRepo creates one temporary real Git repository with two tracked files and
// returns the repository root and its baseline commit.
func m3TestRepo(t *testing.T) (string, string) {
	t.Helper()
	m3RequireGit(t)
	repo := t.TempDir()
	m3Git(t, repo, "init", "-q", "-b", "main")
	m3WriteTestFile(t, filepath.Join(repo, "readme.txt"), "hello\n")
	m3WriteTestFile(t, filepath.Join(repo, "old.txt"), "old\n")
	m3Git(t, repo, "add", "-A")
	m3Git(t, repo, "commit", "-q", "-m", "base")
	return repo, m3Git(t, repo, "rev-parse", "HEAD")
}

// m3RequireGit fails the test when no real git executable is available and pins
// an isolated Git configuration so a host-level core.autocrlf or line-ending
// policy cannot change fixture bytes.
func m3RequireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("M3 host-wire tests require a real git executable on PATH: %v", err)
	}
	if os.Getenv("GIT_CONFIG_NOSYSTEM") == "" {
		global := filepath.Join(t.TempDir(), "gitconfig")
		if err := os.WriteFile(global, nil, 0o644); err != nil {
			t.Fatalf("create isolated git config: %v", err)
		}
		t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
		t.Setenv("GIT_CONFIG_GLOBAL", global)
		t.Setenv("GIT_CONFIG_SYSTEM", global)
	}
}

// m3Git runs one real Git command with a deterministic identity.
func m3Git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	commandArgs := append([]string{
		"-c", "user.name=M3 Host Wire Test",
		"-c", "user.email=m3-host-wire@example.com",
		"-c", "protocol.file.allow=always",
	}, args...)
	command := exec.Command("git", commandArgs...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "PAGER=cat")
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

// m3WriteTestFile writes one fixture file, creating its parent directories.
func m3WriteTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent of %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// m3HostHelperEntry builds the fixed-verification entry that runs this test
// binary in helper mode. Program is absolute and the environment is explicit,
// exactly like a host-configured check entry.
func m3HostHelperEntry(t *testing.T) m3verify.Entry {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	return m3verify.Entry{
		Name:    "check",
		Kind:    m3verify.EntryKindCheckScript,
		Program: executable,
		Cwd:     ".",
		Env:     []string{"M3HOST_HELPER=1", "M3HOST_MODE=exit0"},
		Timeout: 30 * time.Second,
	}
}

// m3HostHelperEntryMode is m3HostHelperEntry with an explicit helper mode, so a
// test can drive a failing fixed verification (exit3) through the real runner.
func m3HostHelperEntryMode(t *testing.T, mode string) m3verify.Entry {
	t.Helper()
	entry := m3HostHelperEntry(t)
	entry.Env = []string{"M3HOST_HELPER=1", "M3HOST_MODE=" + mode}
	return entry
}

// m3TestVersion is the canonical content version token of one fixture body.
func m3TestVersion(t *testing.T, content string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// m3TestSHA256 is the lowercase hex SHA-256 of one text value.
func m3TestSHA256(t *testing.T, content string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// m3HostOpenBody builds one open-task request body.
func m3HostOpenBody(t *testing.T, taskID, baseline string, allow []string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"task_id":         taskID,
		"baseline_commit": baseline,
		"write_set":       map[string]any{"allow": allow, "exclude": []string{}},
	})
	if err != nil {
		t.Fatalf("marshal open body: %v", err)
	}
	return string(body)
}

// m3HostOpen opens one task and returns the decoded 201 response body.
func m3HostOpen(t *testing.T, h http.Handler, prefix, taskID, baseline string, allow []string) map[string]any {
	t.Helper()
	rec := do(t, h, http.MethodPost, prefix+"/m3/tasks", m3HostOpenBody(t, taskID, baseline, allow))
	assertStatus(t, rec, http.StatusCreated)
	body := decodeBody(t, rec)
	if body["outcome"] != "opened" {
		t.Fatalf("open outcome = %v; want opened; body=%s", body["outcome"], rec.Body.String())
	}
	return body
}

// m3HostToolCall sends one write-tool call and returns the decoded result.
func m3HostToolCall(t *testing.T, h http.Handler, prefix, taskID, tool string, params any) map[string]any {
	t.Helper()
	body, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("marshal %s params: %v", tool, err)
	}
	rec := do(t, h, http.MethodPost, prefix+"/m3/tasks/"+taskID+"/tools/"+tool, string(body))
	assertStatus(t, rec, http.StatusOK)
	return decodeBody(t, rec)
}

// m3HostVerifyBody builds one verification request body.
func m3HostVerifyBody(t *testing.T, attemptID, owner string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"attempt_id": attemptID, "owner": owner})
	if err != nil {
		t.Fatalf("marshal verify body: %v", err)
	}
	return string(body)
}

// m3EvidenceClasses decodes the five evidence classes.
func m3DecodeEvidenceClasses(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	classes, ok := body["classes"].(map[string]any)
	if !ok {
		t.Fatalf("evidence classes = %v; want object", body["classes"])
	}
	if len(classes) != len(m3EvidenceClasses) {
		t.Fatalf("evidence classes = %d; want %d", len(classes), len(m3EvidenceClasses))
	}
	return classes
}

// m3EvidenceClass returns one decoded evidence class object.
func m3EvidenceClassOf(t *testing.T, classes map[string]any, name string) map[string]any {
	t.Helper()
	class, ok := classes[name].(map[string]any)
	if !ok {
		t.Fatalf("evidence class %q = %v; want object", name, classes[name])
	}
	return class
}

// m3StringField reads one required string field.
func m3StringField(t *testing.T, parent map[string]any, key string) string {
	t.Helper()
	value, ok := parent[key].(string)
	if !ok {
		t.Fatalf("field %q = %v; want string", key, parent[key])
	}
	return value
}

// m3NumberField reads one required numeric field.
func m3NumberField(t *testing.T, parent map[string]any, key string) float64 {
	t.Helper()
	value, ok := parent[key].(float64)
	if !ok {
		t.Fatalf("field %q = %v; want number", key, parent[key])
	}
	return value
}

// m3SliceField reads one required array field.
func m3SliceField(t *testing.T, parent map[string]any, key string) []any {
	t.Helper()
	value, ok := parent[key].([]any)
	if !ok {
		t.Fatalf("field %q = %v; want array", key, parent[key])
	}
	return value
}

// m3AssertUnknownTask asserts the closed 404 gap/unknown_task branch.
func m3AssertUnknownTask(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assertStatus(t, rec, http.StatusNotFound)
	body := decodeBody(t, rec)
	if body["outcome"] != "gap" {
		t.Fatalf("outcome = %v; want gap; body=%s", body["outcome"], rec.Body.String())
	}
	gap := object(t, body, "gap")
	if gap["reason"] != "unknown_task" {
		t.Fatalf("gap.reason = %v; want unknown_task; body=%s", gap["reason"], rec.Body.String())
	}
}

// TestM3HostLifecycle drives the full host wire end to end:
// open → three write tools → candidate → precheck → verify → evidence → close.
func TestM3HostLifecycle(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	allow := []string{"readme.txt", "old.txt", "artifact.txt"}

	opened := m3HostOpen(t, env.handler, "", "task-1", env.baseline, allow)
	task := object(t, opened, "task")
	if m3StringField(t, task, "task_id") != "task-1" {
		t.Fatalf("task_id = %v", task["task_id"])
	}
	if m3StringField(t, task, "baseline_commit") != env.baseline {
		t.Fatalf("baseline_commit = %v; want %s", task["baseline_commit"], env.baseline)
	}
	if m3StringField(t, task, "repo_ref") != filepath.Base(env.repo) {
		t.Fatalf("repo_ref = %v; want %s", task["repo_ref"], filepath.Base(env.repo))
	}
	if m3StringField(t, task, "write_set_digest") == "" {
		t.Fatal("write_set_digest is empty")
	}
	if m3StringField(t, task, "worktree_head") != env.baseline {
		t.Fatalf("worktree_head = %v; want the baseline %s", task["worktree_head"], env.baseline)
	}
	if entries, err := os.ReadDir(env.base); err != nil || len(entries) != 1 {
		t.Fatalf("worktree base entries = %v, err = %v; want exactly one created worktree", entries, err)
	}

	// GET reads the same task view without touching the worktree.
	getRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-1", "")
	assertStatus(t, getRec, http.StatusOK)
	if got := m3StringField(t, object(t, decodeBody(t, getRec), "task"), "task_id"); got != "task-1" {
		t.Fatalf("GET task_id = %q", got)
	}

	// The compiled write table: create, patch, delete.
	created := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolCreateFile, map[string]string{
		"path": "artifact.txt", "content": "artifact\n", "expected_version": "absent",
	})
	if created["ok"] != true {
		t.Fatalf("create_file result = %v", created)
	}
	if got := m3StringField(t, object(t, created, "output"), "path"); got != "artifact.txt" {
		t.Fatalf("create_file output.path = %q", got)
	}
	patched := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolPatchFile, map[string]string{
		"path": "readme.txt", "old": "hello", "new": "goodbye",
		"expected_version": m3TestVersion(t, "hello\n"),
	})
	if patched["ok"] != true {
		t.Fatalf("patch_file result = %v", patched)
	}
	deleted := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolDeleteFile, map[string]string{
		"path": "old.txt", "expected_version": m3TestVersion(t, "old\n"),
	})
	if deleted["ok"] != true {
		t.Fatalf("delete_file result = %v", deleted)
	}
	// A denied product capability is a structured result error, still HTTP 200.
	denied := m3HostToolCall(t, env.handler, "", "task-1", "git_commit", map[string]string{})
	if denied["ok"] != false || m3StringField(t, object(t, denied, "error"), "code") != string(m3workspace.CodeDeniedTool) {
		t.Fatalf("denied tool result = %v", denied)
	}

	// Candidate: a real single-repository diff bound to the manifest.
	candidateRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/candidate", "")
	assertStatus(t, candidateRec, http.StatusOK)
	candidateBody := decodeBody(t, candidateRec)
	if candidateBody["outcome"] != "found" {
		t.Fatalf("candidate outcome = %v", candidateBody["outcome"])
	}
	candidate := object(t, candidateBody, "candidate")
	candidateKey := object(t, candidate, "key")
	diff := m3StringField(t, candidate, "diff")
	diffSHA := m3StringField(t, candidate, "diff_sha256")
	if diffSHA != m3TestSHA256(t, diff) {
		t.Fatalf("diff_sha256 = %s; want the SHA-256 of the returned diff", diffSHA)
	}
	if diffBytes := m3NumberField(t, candidate, "diff_bytes"); int(diffBytes) != len(diff) {
		t.Fatalf("diff_bytes = %v; want %d", diffBytes, len(diff))
	}
	if files := m3SliceField(t, candidate, "files"); len(files) != 3 {
		t.Fatalf("candidate files = %d; want 3", len(files))
	}
	for _, fragment := range []string{"artifact.txt", "readme.txt", "old.txt"} {
		if !strings.Contains(diff, fragment) {
			t.Fatalf("candidate diff does not mention %s", fragment)
		}
	}
	manifest := object(t, candidate, "manifest")
	if m3StringField(t, manifest, "task_id") != "task-1" || manifest["single_repo"] != true {
		t.Fatalf("candidate manifest = %v", manifest)
	}

	// Precheck: deterministic checklist + the deterministic semantic seam.
	precheckRec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/precheck", "{}")
	assertStatus(t, precheckRec, http.StatusOK)
	precheckBody := decodeBody(t, precheckRec)
	if precheckBody["outcome"] != "checked" {
		t.Fatalf("precheck outcome = %v", precheckBody["outcome"])
	}
	precheckResult := object(t, precheckBody, "result")
	if precheckResult["outcome"] != "passed" {
		t.Fatalf("precheck result outcome = %v; reasons = %v", precheckResult["outcome"], precheckResult["reasons"])
	}
	if len(m3SliceField(t, precheckResult, "checklist")) != 10 {
		t.Fatalf("precheck checklist = %d items; want 10", len(m3SliceField(t, precheckResult, "checklist")))
	}
	precheckSHA := m3StringField(t, precheckResult, "result_sha256")
	if !strings.HasPrefix(precheckSHA, "sha256:") {
		t.Fatalf("precheck result_sha256 = %q", precheckSHA)
	}
	if env.reviewer.Calls() != 1 {
		t.Fatalf("semantic reviewer calls = %d; want 1", env.reviewer.Calls())
	}

	// Verify: a real owned child process (this test binary in helper mode).
	verifyRec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/verify", m3HostVerifyBody(t, "attempt-1", "agent-host"))
	assertStatus(t, verifyRec, http.StatusOK)
	verifyBody := decodeBody(t, verifyRec)
	if verifyBody["outcome"] != "verified" {
		t.Fatalf("verify outcome = %v", verifyBody["outcome"])
	}
	verifyResult := object(t, verifyBody, "result")
	if verifyResult["outcome"] != "passed" || verifyResult["candidate_still_current"] != true {
		t.Fatalf("verify result = %v", verifyResult)
	}
	verifySHA := m3StringField(t, verifyResult, "result_sha256")
	entries := m3SliceField(t, verifyResult, "entries")
	if len(entries) != 1 {
		t.Fatalf("verify entries = %d; want 1", len(entries))
	}
	entry := entries[0].(map[string]any)
	if entry["status"] != "passed" {
		t.Fatalf("verify entry status = %v", entry["status"])
	}

	// Evidence: five classes, all present, with the document digests.
	evidenceRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/evidence", "")
	assertStatus(t, evidenceRec, http.StatusOK)
	evidenceBody := decodeBody(t, evidenceRec)
	if evidenceBody["outcome"] != "evidence" || evidenceBody["task_id"] != "task-1" {
		t.Fatalf("evidence body = %s", evidenceRec.Body.String())
	}
	evidenceKey := object(t, evidenceBody, "candidate")
	if m3StringField(t, evidenceKey, "manifest_sha256") != m3StringField(t, candidateKey, "manifest_sha256") {
		t.Fatalf("evidence candidate key = %v; want %v", evidenceKey, candidateKey)
	}
	classes := m3DecodeEvidenceClasses(t, evidenceBody)
	for _, name := range m3EvidenceClasses {
		class := m3EvidenceClassOf(t, classes, name)
		if class["status"] != m3EvidencePresent {
			t.Fatalf("evidence class %q status = %v; want present; class=%v", name, class["status"], class)
		}
	}
	candidateClass := m3EvidenceClassOf(t, classes, string(m3reviewKindCandidate))
	if m3StringField(t, candidateClass, "digest") != "sha256:"+m3StringField(t, candidateKey, "manifest_sha256") {
		t.Fatalf("candidate evidence digest = %v", candidateClass["digest"])
	}
	candidateContent := object(t, candidateClass, "content")
	if m3StringField(t, candidateContent, "diff_sha256") != diffSHA {
		t.Fatalf("candidate evidence diff_sha256 = %v; want %s", candidateContent["diff_sha256"], diffSHA)
	}
	precheckClass := m3EvidenceClassOf(t, classes, string(m3reviewKindPrecheck))
	if m3StringField(t, precheckClass, "digest") != precheckSHA {
		t.Fatalf("precheck evidence digest = %v; want %s", precheckClass["digest"], precheckSHA)
	}
	if m3StringField(t, object(t, precheckClass, "content"), "result_sha256") != precheckSHA {
		t.Fatal("precheck evidence content does not carry its result digest")
	}
	verificationClass := m3EvidenceClassOf(t, classes, string(m3reviewKindVerification))
	if m3StringField(t, verificationClass, "digest") != verifySHA {
		t.Fatalf("verification evidence digest = %v; want %s", verificationClass["digest"], verifySHA)
	}
	unknownClass := m3EvidenceClassOf(t, classes, string(m3reviewKindUnknownCleanup))
	terminations := m3SliceField(t, object(t, unknownClass, "content"), "termination")
	if len(terminations) != 1 {
		t.Fatalf("unknown_cleanup_cost terminations = %d; want 1", len(terminations))
	}
	if m3SliceField(t, object(t, unknownClass, "content"), "unresolved") == nil {
		t.Fatal("unknown_cleanup_cost must carry an (empty) unresolved list")
	}
	limitsClass := m3EvidenceClassOf(t, classes, string(m3reviewKindLimits))
	limitsContent := object(t, limitsClass, "content")
	limits := object(t, limitsContent, "limits")
	// Literal values pin the reported mirror against the compiled m3 package
	// bounds (m3workspace.maxCandidateDiffBytes 4 MiB, maxWriteBytes 1 MiB,
	// m3verify.maxEntries 2). Asserting the devhttp mirror constant here would be
	// self-referential and would not catch a bound drift.
	if got := m3NumberField(t, limits, "candidate_diff_bytes_max"); got != 4194304 {
		t.Fatalf("candidate_diff_bytes_max = %v; want 4194304", got)
	}
	if got := m3NumberField(t, limits, "write_content_bytes_max"); got != 1048576 {
		t.Fatalf("write_content_bytes_max = %v; want 1048576", got)
	}
	if got := m3NumberField(t, limits, "verify_entries_max"); got != 2 {
		t.Fatalf("verify_entries_max = %v; want 2", got)
	}
	if uncovered := m3SliceField(t, limitsContent, "uncovered"); len(uncovered) != 0 {
		t.Fatalf("limits_uncovered uncovered = %v; want none", uncovered)
	}
	// Evidence is a read face: no second precheck/model/verification run.
	if env.reviewer.Calls() != 1 {
		t.Fatalf("semantic reviewer calls after evidence = %d; want 1 (evidence must not re-run the precheck)", env.reviewer.Calls())
	}

	// Close removes the worktree and the task.
	closeRec := do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", "")
	assertStatus(t, closeRec, http.StatusOK)
	if decodeBody(t, closeRec)["outcome"] != "closed" {
		t.Fatalf("close body = %s", closeRec.Body.String())
	}
	if entries, err := os.ReadDir(env.base); err != nil || len(entries) != 0 {
		t.Fatalf("worktree base entries after close = %v, err = %v; want empty", entries, err)
	}
	m3AssertUnknownTask(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1", ""))
	m3AssertUnknownTask(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/candidate", ""))
}

// Evidence class name constants local to the assertions; they are the same
// strings as the m3review evidence vocabulary.
const (
	m3reviewKindCandidate      = "candidate_baseline_diff"
	m3reviewKindPrecheck       = "precheck"
	m3reviewKindVerification   = "verification"
	m3reviewKindUnknownCleanup = "unknown_cleanup_cost"
	m3reviewKindLimits         = "limits_uncovered"
)

// TestM3HostAPIMirror proves the canonical and /api-prefixed namespaces serve the
// same surface.
func TestM3HostAPIMirror(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "/api", "task-api", env.baseline, []string{"readme.txt"})

	assertStatus(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-api", ""), http.StatusOK)
	assertStatus(t, do(t, env.handler, http.MethodGet, "/api/m3/tasks/task-api", ""), http.StatusOK)
	assertStatus(t, do(t, env.handler, http.MethodGet, "/api/m3/tasks/task-api/candidate", ""), http.StatusOK)
	assertStatus(t, do(t, env.handler, http.MethodGet, "/api/m3/tasks/task-api/evidence", ""), http.StatusOK)

	closeRec := do(t, env.handler, http.MethodDelete, "/api/m3/tasks/task-api", "")
	assertStatus(t, closeRec, http.StatusOK)
	m3AssertUnknownTask(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-api", ""))
}

// TestM3HostDisabledSurface pins the not_configured branch: without a host
// config every /m3 route is 503 refused/not_configured and never a 404.
func TestM3HostDisabledSurface(t *testing.T) {
	h := newTestHandler(t, &fakeGate{})
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/m3/tasks", `{"task_id":"t","baseline_commit":"abc","write_set":{"allow":["a"]}}`},
		{http.MethodGet, "/m3/tasks/t", ""},
		{http.MethodDelete, "/m3/tasks/t", ""},
		{http.MethodPost, "/m3/tasks/t/tools/create_file", `{"path":"a","content":"x","expected_version":"absent"}`},
		{http.MethodGet, "/m3/tasks/t/candidate", ""},
		{http.MethodPost, "/m3/tasks/t/precheck", "{}"},
		{http.MethodPost, "/m3/tasks/t/verify", `{"attempt_id":"a","owner":"o"}`},
		{http.MethodGet, "/m3/tasks/t/evidence", ""},
		{http.MethodPost, "/api/m3/tasks", `{"task_id":"t","baseline_commit":"abc","write_set":{"allow":["a"]}}`},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := do(t, h, tc.method, tc.path, tc.body)
			assertRefused(t, rec, http.StatusServiceUnavailable, "not_configured", "m3_not_configured")
		})
	}
}

// TestM3HostUnknownTask pins the 404 gap branch for every task-scoped route.
func TestM3HostUnknownTask(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/m3/tasks/missing", ""},
		{http.MethodDelete, "/m3/tasks/missing", ""},
		{http.MethodGet, "/m3/tasks/missing/candidate", ""},
		{http.MethodGet, "/m3/tasks/missing/evidence", ""},
		{http.MethodPost, "/m3/tasks/missing/tools/create_file", `{"path":"a.txt","content":"x","expected_version":"absent"}`},
		{http.MethodPost, "/m3/tasks/missing/precheck", "{}"},
		{http.MethodPost, "/m3/tasks/missing/verify", m3HostVerifyBody(t, "attempt-1", "agent-host")},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			m3AssertUnknownTask(t, do(t, env.handler, tc.method, tc.path, tc.body))
		})
	}
}

// TestM3HostInvalidRequests pins the 400 invalid branch.
func TestM3HostInvalidRequests(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	openVia := func() {
		m3HostOpen(t, env.handler, "", "task-invalid", env.baseline, []string{"readme.txt"})
	}
	openVia()

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		reason string
	}{
		{
			name: "open unknown field", method: http.MethodPost, path: "/m3/tasks",
			body:   `{"task_id":"t2","baseline_commit":"` + env.baseline + `","write_set":{"allow":["readme.txt"]},"target_repo":"/tmp"}`,
			reason: "unknown_field",
		},
		{
			name: "open malformed json", method: http.MethodPost, path: "/m3/tasks",
			body:   `{`,
			reason: "invalid_json",
		},
		{
			name: "open invalid task id", method: http.MethodPost, path: "/m3/tasks",
			body:   `{"task_id":"bad/id","baseline_commit":"` + env.baseline + `","write_set":{"allow":["readme.txt"]}}`,
			reason: "invalid_task_id",
		},
		{
			name: "open empty write set", method: http.MethodPost, path: "/m3/tasks",
			body:   `{"task_id":"t3","baseline_commit":"` + env.baseline + `","write_set":{"allow":[]}}`,
			reason: "invalid_write_set",
		},
		{
			name: "open unresolvable baseline", method: http.MethodPost, path: "/m3/tasks",
			body:   `{"task_id":"t4","baseline_commit":"no-such-commit","write_set":{"allow":["readme.txt"]}}`,
			reason: "invalid_baseline",
		},
		{
			name: "precheck unknown field", method: http.MethodPost, path: "/m3/tasks/task-invalid/precheck",
			body:   `{"candidate":"x"}`,
			reason: "unknown_field",
		},
		{
			name: "verify unknown field", method: http.MethodPost, path: "/m3/tasks/task-invalid/verify",
			body:   `{"attempt_id":"attempt-1","owner":"agent-host","program":"/bin/sh"}`,
			reason: "unknown_field",
		},
		{
			name: "verify invalid attempt id", method: http.MethodPost, path: "/m3/tasks/task-invalid/verify",
			body:   m3HostVerifyBody(t, "Attempt/1", "agent-host"),
			reason: "invalid_attempt_id",
		},
		{
			name: "verify missing owner", method: http.MethodPost, path: "/m3/tasks/task-invalid/verify",
			body:   m3HostVerifyBody(t, "attempt-1", ""),
			reason: "invalid_owner",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertRefused(t, do(t, env.handler, tc.method, tc.path, tc.body), http.StatusBadRequest, "invalid", tc.reason)
		})
	}
}

// TestM3HostConflictAndReopen pins the 409 conflict branch and that a closed task
// id can be opened again (the registry entry is gone).
func TestM3HostConflictAndReopen(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})

	rec := do(t, env.handler, http.MethodPost, "/m3/tasks", m3HostOpenBody(t, "task-1", env.baseline, []string{"readme.txt"}))
	assertRefused(t, rec, http.StatusConflict, "conflict", "task_id_exists")

	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusOK)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})
	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusOK)
}

// TestM3HostWriteViolationPerformsZeroWrites pins that a write-set refusal is a
// structured tool result (HTTP 200) and leaves the candidate empty.
func TestM3HostWriteViolationPerformsZeroWrites(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})

	outside := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolCreateFile, map[string]string{
		"path": "outside.txt", "content": "must not be written\n", "expected_version": "absent",
	})
	if outside["ok"] != false || m3StringField(t, object(t, outside, "error"), "code") != string(m3workspace.CodeWriteSetViolation) {
		t.Fatalf("out-of-set write result = %v", outside)
	}
	escape := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolCreateFile, map[string]string{
		"path": "../escape.txt", "content": "must not be written\n", "expected_version": "absent",
	})
	if escape["ok"] != false || m3StringField(t, object(t, escape, "error"), "code") != string(m3workspace.CodePathOutsideRoot) {
		t.Fatalf("escaping write result = %v", escape)
	}

	candidateRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/candidate", "")
	assertStatus(t, candidateRec, http.StatusOK)
	candidate := object(t, decodeBody(t, candidateRec), "candidate")
	if files := m3SliceField(t, candidate, "files"); len(files) != 0 {
		t.Fatalf("candidate files after refused writes = %v; want none", files)
	}
	if diff := m3StringField(t, candidate, "diff"); diff != "" {
		t.Fatalf("candidate diff after refused writes = %q; want empty", diff)
	}
}

// TestM3HostEvidenceMarksStaleResults pins staleness: a recorded precheck and
// verification no longer bind once the candidate changes; the evidence read
// reports stale (keeping the old document digest) instead of pretending they
// still apply.
func TestM3HostEvidenceMarksStaleResults(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})

	if ok := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolPatchFile, map[string]string{
		"path": "readme.txt", "old": "hello", "new": "goodbye",
		"expected_version": m3TestVersion(t, "hello\n"),
	})["ok"]; ok != true {
		t.Fatal("first patch failed")
	}
	precheckBody := decodeBody(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/precheck", "{}"))
	precheckSHA := m3StringField(t, object(t, precheckBody, "result"), "result_sha256")
	verifyBody := decodeBody(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/verify", m3HostVerifyBody(t, "attempt-1", "agent-host")))
	verifySHA := m3StringField(t, object(t, verifyBody, "result"), "result_sha256")

	// A second write changes the candidate key.
	if ok := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolPatchFile, map[string]string{
		"path": "readme.txt", "old": "goodbye", "new": "farewell",
		"expected_version": m3TestVersion(t, "goodbye\n"),
	})["ok"]; ok != true {
		t.Fatal("second patch failed")
	}

	evidenceBody := decodeBody(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/evidence", ""))
	classes := m3DecodeEvidenceClasses(t, evidenceBody)
	if m3EvidenceClassOf(t, classes, string(m3reviewKindCandidate))["status"] != m3EvidencePresent {
		t.Fatal("candidate class must stay present after a new write")
	}
	precheckClass := m3EvidenceClassOf(t, classes, string(m3reviewKindPrecheck))
	if precheckClass["status"] != m3EvidenceStale {
		t.Fatalf("precheck evidence status = %v; want stale", precheckClass["status"])
	}
	if m3StringField(t, precheckClass, "digest") != precheckSHA {
		t.Fatalf("stale precheck digest = %v; want the recorded %s", precheckClass["digest"], precheckSHA)
	}
	verificationClass := m3EvidenceClassOf(t, classes, string(m3reviewKindVerification))
	if verificationClass["status"] != m3EvidenceStale {
		t.Fatalf("verification evidence status = %v; want stale", verificationClass["status"])
	}
	if m3StringField(t, verificationClass, "digest") != verifySHA {
		t.Fatalf("stale verification digest = %v; want the recorded %s", verificationClass["digest"], verifySHA)
	}
	if status := m3EvidenceClassOf(t, classes, string(m3reviewKindLimits))["status"]; status != m3EvidenceStale {
		t.Fatalf("limits_uncovered status = %v; want stale", status)
	}
	// The evidence read does not re-run the precheck.
	if env.reviewer.Calls() != 1 {
		t.Fatalf("semantic reviewer calls = %d; want 1", env.reviewer.Calls())
	}
	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusOK)
}

// TestM3HostPrecheckRequiresReviewer pins reviewer=none: only the precheck route
// is not configured, the rest of the M3 surface stays enabled.
func TestM3HostPrecheckRequiresReviewer(t *testing.T) {
	env := newM3TestEnvWithReviewer(t, nil)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})
	assertStatus(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1", ""), http.StatusOK)
	assertRefused(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/precheck", "{}"),
		http.StatusServiceUnavailable, "not_configured", "precheck_reviewer_not_configured")
	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusOK)
}

// TestM3HostCloseFailureKeepsTaskRetryable pins that a failed cleanup is a 503
// unknown/storage, keeps the task registered, and a retry closes it.
func TestM3HostCloseFailureKeepsTaskRetryable(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})

	entries, err := os.ReadDir(env.base)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("worktree base entries = %v, err = %v; want one worktree directory", entries, err)
	}
	worktree := filepath.Join(env.base, entries[0].Name())
	// Move the worktree HEAD away from the baseline. M3 never commits; this is a
	// deliberate host-detected violation that makes Close refuse to report a
	// clean close.
	m3Git(t, worktree, "commit", "--allow-empty", "-q", "-m", "tamper")

	assertUnknown(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusServiceUnavailable, "storage")
	// The task is still registered and readable after the failed close.
	assertStatus(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1", ""), http.StatusOK)
	// Close is retryable: the worktree cleanup itself already succeeded, so the
	// retry observes a clean state and closes the task.
	closeRec := do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", "")
	assertStatus(t, closeRec, http.StatusOK)
	m3AssertUnknownTask(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1", ""))
}

// TestM3ConfigValidation pins the Config.Validate contract for the M3 block.
func TestM3ConfigValidation(t *testing.T) {
	accessPath := writeAccessFile(t, testScope, time.Now().Add(time.Hour))
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	valid := validConfig(t, &fakeGate{}, accessPath)
	valid.M3 = &M3HostConfig{
		Host:       host,
		TargetRepo: t.TempDir(),
		Verifier:   m3verify.New(nil),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid M3 config = %v; want nil", err)
	}
	// A nil reviewer is the documented reviewer=none configuration.
	if valid.M3.Reviewer != nil {
		t.Fatal("fixture must leave the reviewer nil")
	}

	invalidManifest := m3verify.Manifest{Entries: []m3verify.Entry{{
		Name: "BAD NAME", Kind: m3verify.EntryKindCheckScript, Program: "/bin/true", Cwd: ".", Timeout: time.Second,
	}}}
	for _, tc := range []struct {
		name   string
		mutate func(*M3HostConfig)
	}{
		{name: "no host", mutate: func(c *M3HostConfig) { c.Host = nil }},
		{name: "no target repo", mutate: func(c *M3HostConfig) { c.TargetRepo = "" }},
		{name: "relative target repo", mutate: func(c *M3HostConfig) { c.TargetRepo = filepath.Join("relative", "repo") }},
		{name: "no verifier", mutate: func(c *M3HostConfig) { c.Verifier = nil }},
		{name: "invalid verify manifest", mutate: func(c *M3HostConfig) { c.VerifyManifest = invalidManifest }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig(t, &fakeGate{}, accessPath)
			m3 := *valid.M3
			tc.mutate(&m3)
			cfg.M3 = &m3
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate = nil; want error")
			}
		})
	}
}

// TestM3FixedReviewer pins the development-only deterministic reviewer seam.
func TestM3FixedReviewer(t *testing.T) {
	for _, tc := range []struct {
		verdict string
		model   string
		want    m3precheck.Verdict
	}{
		{verdict: "accept", model: "dev-fixed-accept", want: m3precheck.VerdictAccept},
		{verdict: "reject", model: "dev-fixed-reject", want: m3precheck.VerdictReject},
		{verdict: "needs-human", model: "dev-fixed-needs-human", want: m3precheck.VerdictNeedsHuman},
	} {
		t.Run(tc.verdict, func(t *testing.T) {
			reviewer, err := NewFixedReviewer(tc.verdict)
			if err != nil {
				t.Fatalf("NewFixedReviewer: %v", err)
			}
			response, err := reviewer.Review(t.Context(), m3precheck.ReviewRequest{})
			if err != nil {
				t.Fatalf("Review: %v", err)
			}
			if response.Model != tc.model || response.Verdict != tc.want {
				t.Fatalf("response = %+v; want model %s verdict %s", response, tc.model, tc.want)
			}
		})
	}

	t.Run("unavailable", func(t *testing.T) {
		reviewer, err := NewFixedReviewer("unavailable")
		if err != nil {
			t.Fatalf("NewFixedReviewer: %v", err)
		}
		if _, err := reviewer.Review(t.Context(), m3precheck.ReviewRequest{}); err == nil {
			t.Fatal("Review = nil error; want the unavailable verdict to fail the semantic call")
		}
	})

	t.Run("unknown verdict", func(t *testing.T) {
		if _, err := NewFixedReviewer("bogus"); err == nil {
			t.Fatal("NewFixedReviewer(bogus) = nil; want error")
		}
	})
}

// TestM3HostUnusableHostConfigIsStorageUnknown pins that a target repository that
// only becomes unusable after startup (host configuration, not a request field)
// is a 503 unknown/storage, never a 400 request error. The caller-supplied
// baseline is irrelevant: the host refuses the unusable target first.
func TestM3HostUnusableHostConfigIsStorageUnknown(t *testing.T) {
	plainRepo := t.TempDir() // a real directory, but not a Git work tree root
	env := newM3TestEnvForRepo(t, plainRepo, "deadbeef", m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept))
	rec := do(t, env.handler, http.MethodPost, "/m3/tasks", m3HostOpenBody(t, "task-1", "deadbeef", []string{"readme.txt"}))
	assertUnknown(t, rec, http.StatusServiceUnavailable, "storage")
	// The failed open released its reserved task id instead of leaving a ghost.
	m3AssertUnknownTask(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1", ""))
}

// TestM3HostConcurrentOpenConflict races two opens of the same task id: exactly
// one creates the task and one detached worktree, the other is a 409 conflict.
// Run with -race to cover the task-registry reservation branch.
func TestM3HostConcurrentOpenConflict(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	body := m3HostOpenBody(t, "task-concurrent", env.baseline, []string{"readme.txt"})

	type outcome struct {
		status  int
		body    string
		warning string
	}
	results := make(chan outcome, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			req := httptest.NewRequest(http.MethodPost, "/m3/tasks", strings.NewReader(body))
			req.Host = testHost
			req.Header.Set(InstanceHeader, testInstance)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			env.handler.ServeHTTP(rec, req)
			results <- outcome{status: rec.Code, body: rec.Body.String(), warning: rec.Header().Get("X-VERA-Warning")}
		}()
	}
	close(start)
	first, second := <-results, <-results

	created, conflicted := 0, 0
	for _, result := range []outcome{first, second} {
		if result.warning != warningHeaderValue {
			t.Fatalf("concurrent response warning = %q; want %q", result.warning, warningHeaderValue)
		}
		switch result.status {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicted++
		default:
			t.Fatalf("concurrent open status = %d; body=%s", result.status, result.body)
		}
	}
	if created != 1 || conflicted != 1 {
		t.Fatalf("concurrent opens: created=%d conflicted=%d; want exactly 1/1", created, conflicted)
	}
	// Exactly one detached worktree exists for the single created task.
	entries, err := os.ReadDir(env.base)
	if err != nil || len(entries) != 1 {
		t.Fatalf("worktree base entries = %v, err = %v; want exactly one worktree", entries, err)
	}
	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-concurrent", ""), http.StatusOK)
}

// TestM3HostToolParameterRefusals pins the HTTP-level parameter/stale-token
// refusals: a within-bound but invalid call is still HTTP 200 with the compiled
// table's structured error, and no refusal writes anything.
func TestM3HostToolParameterRefusals(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})

	refusals := []struct {
		name string
		tool string
		body map[string]any
		code string
	}{
		{
			name: "stale expected version",
			tool: m3workspace.ToolPatchFile,
			body: map[string]any{
				"path": "readme.txt", "old": "hello", "new": "goodbye",
				"expected_version": m3TestVersion(t, "not the current content\n"),
			},
			code: string(m3workspace.CodeStaleVersion),
		},
		{
			name: "missing patch anchor",
			tool: m3workspace.ToolPatchFile,
			body: map[string]any{
				"path": "readme.txt", "new": "goodbye",
				"expected_version": m3TestVersion(t, "hello\n"),
			},
			code: string(m3workspace.CodeInvalidArguments),
		},
		{
			name: "unknown parameter field",
			tool: m3workspace.ToolCreateFile,
			body: map[string]any{
				"path": "readme.txt", "content": "x", "expected_version": "absent", "extra": 1,
			},
			code: string(m3workspace.CodeInvalidArguments),
		},
		{
			name: "missing version token",
			tool: m3workspace.ToolDeleteFile,
			body: map[string]any{"path": "readme.txt"},
			code: string(m3workspace.CodeInvalidArguments),
		},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			result := m3HostToolCall(t, env.handler, "", "task-1", tc.tool, tc.body)
			if result["ok"] != false {
				t.Fatalf("result = %v; want a structured refusal", result)
			}
			if code := m3StringField(t, object(t, result, "error"), "code"); code != tc.code {
				t.Fatalf("error.code = %q; want %q", code, tc.code)
			}
		})
	}

	candidateRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/candidate", "")
	assertStatus(t, candidateRec, http.StatusOK)
	if files := m3SliceField(t, object(t, decodeBody(t, candidateRec), "candidate"), "files"); len(files) != 0 {
		t.Fatalf("candidate files after every refused tool call = %v; want none", files)
	}
}

// TestM3HostToolBodyTooLarge pins the transport bound as a distinct 400 refusal:
// an over-bound tool body never reaches the write table and performs no write,
// while a within-bound invalid body stays a 200 domain result.
func TestM3HostToolBodyTooLarge(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"artifact.txt"})

	oversized := `{"path":"artifact.txt","content":"` + strings.Repeat("a", m3MaxToolBodyBytes) + `","expected_version":"absent"}`
	rec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/tools/"+m3workspace.ToolCreateFile, oversized)
	assertRefused(t, rec, http.StatusBadRequest, "invalid", "body_too_large")

	candidateRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/candidate", "")
	assertStatus(t, candidateRec, http.StatusOK)
	candidate := object(t, decodeBody(t, candidateRec), "candidate")
	if files := m3SliceField(t, candidate, "files"); len(files) != 0 {
		t.Fatalf("candidate files after an over-bound tool body = %v; want none", files)
	}
}

// TestM3HostEvidenceMissingClassesBeforeChecks pins the normal missing arms of
// the evidence read: before any precheck or verification, only the live
// candidate class is present; the other four are missing, not fabricated or
// stale.
func TestM3HostEvidenceMissingClassesBeforeChecks(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})

	body := decodeBody(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/evidence", ""))
	classes := m3DecodeEvidenceClasses(t, body)

	candidateClass := m3EvidenceClassOf(t, classes, string(m3reviewKindCandidate))
	if candidateClass["status"] != m3EvidencePresent {
		t.Fatalf("candidate class status = %v; want present (the live candidate exists even before any write)", candidateClass["status"])
	}
	candidateContent := object(t, candidateClass, "content")
	if diffBytes := m3NumberField(t, candidateContent, "diff_bytes"); diffBytes != 0 {
		t.Fatalf("empty candidate diff_bytes = %v; want 0", diffBytes)
	}
	for _, name := range []string{
		string(m3reviewKindPrecheck),
		string(m3reviewKindVerification),
		string(m3reviewKindUnknownCleanup),
		string(m3reviewKindLimits),
	} {
		class := m3EvidenceClassOf(t, classes, name)
		if class["status"] != m3EvidenceMissing {
			t.Fatalf("evidence class %q status = %v; want missing before precheck/verify", name, class["status"])
		}
	}
	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusOK)
}

// TestM3HostEvidenceUnknownWhenLiveCandidateUnavailable pins the unknown arms: a
// precheck/verify pair was recorded, but the live candidate can no longer be
// recomputed (the worktree directory is gone), so the candidate-bound classes
// degrade to unknown instead of presenting the old documents as current.
func TestM3HostEvidenceUnknownWhenLiveCandidateUnavailable(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})
	if ok := m3HostToolCall(t, env.handler, "", "task-1", m3workspace.ToolPatchFile, map[string]string{
		"path": "readme.txt", "old": "hello", "new": "goodbye",
		"expected_version": m3TestVersion(t, "hello\n"),
	})["ok"]; ok != true {
		t.Fatal("patch failed")
	}
	precheckBody := decodeBody(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/precheck", "{}"))
	precheckSHA := m3StringField(t, object(t, precheckBody, "result"), "result_sha256")
	verifyBody := decodeBody(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-1/verify", m3HostVerifyBody(t, "attempt-1", "agent-host")))
	verifySHA := m3StringField(t, object(t, verifyBody, "result"), "result_sha256")

	// Break the live candidate: delete the detached worktree directory. The
	// recorded documents stay in memory; only the live recompute fails.
	entries, err := os.ReadDir(env.base)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("worktree base entries = %v, err = %v; want one worktree directory", entries, err)
	}
	if err := os.RemoveAll(filepath.Join(env.base, entries[0].Name())); err != nil {
		t.Fatalf("remove worktree directory: %v", err)
	}

	body := decodeBody(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/evidence", ""))
	if key := object(t, body, "candidate"); m3StringField(t, key, "manifest_sha256") != "" {
		t.Fatalf("evidence candidate key = %v; want the zero key when the live candidate is unavailable", key)
	}
	classes := m3DecodeEvidenceClasses(t, body)

	candidateClass := m3EvidenceClassOf(t, classes, string(m3reviewKindCandidate))
	if candidateClass["status"] != m3EvidenceUnknown {
		t.Fatalf("candidate class status = %v; want unknown", candidateClass["status"])
	}
	if _, ok := candidateClass["content"]; ok {
		t.Fatal("candidate class must not carry content when the live candidate is unavailable")
	}
	precheckClass := m3EvidenceClassOf(t, classes, string(m3reviewKindPrecheck))
	if precheckClass["status"] != m3EvidenceUnknown {
		t.Fatalf("precheck class status = %v; want unknown", precheckClass["status"])
	}
	if m3StringField(t, precheckClass, "digest") != precheckSHA {
		t.Fatalf("unknown precheck digest = %v; want the recorded %s", precheckClass["digest"], precheckSHA)
	}
	verificationClass := m3EvidenceClassOf(t, classes, string(m3reviewKindVerification))
	if verificationClass["status"] != m3EvidenceUnknown {
		t.Fatalf("verification class status = %v; want unknown", verificationClass["status"])
	}
	if m3StringField(t, verificationClass, "digest") != verifySHA {
		t.Fatalf("unknown verification digest = %v; want the recorded %s", verificationClass["digest"], verifySHA)
	}
	// The recorded verification still carries its termination evidence, so the
	// unknown/cleanup fact remains present even though the candidate is unknown.
	if status := m3EvidenceClassOf(t, classes, string(m3reviewKindUnknownCleanup))["status"]; status != m3EvidencePresent {
		t.Fatalf("unknown_cleanup_cost status = %v; want present from the recorded termination evidence", status)
	}
	if status := m3EvidenceClassOf(t, classes, string(m3reviewKindLimits))["status"]; status != m3EvidenceUnknown {
		t.Fatalf("limits_uncovered status = %v; want unknown when the live candidate is unavailable", status)
	}

	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusOK)
}

// TestM3HostEvidenceMissingPrecedenceWhenLiveCandidateUnavailable pins the
// missing-before-unknown precedence for the evidence read: a class with no
// recorded evidence is missing even when the live candidate can no longer be
// recomputed (the worktree directory is gone). Only the candidate class itself
// can be unknown about the live fact; the four not-yet-produced classes must
// not be promoted to unknown by the failed recompute.
func TestM3HostEvidenceMissingPrecedenceWhenLiveCandidateUnavailable(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-1", env.baseline, []string{"readme.txt"})

	// No precheck and no verification were recorded; break the live candidate
	// by deleting the detached worktree directory.
	entries, err := os.ReadDir(env.base)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("worktree base entries = %v, err = %v; want one worktree directory", entries, err)
	}
	if err := os.RemoveAll(filepath.Join(env.base, entries[0].Name())); err != nil {
		t.Fatalf("remove worktree directory: %v", err)
	}

	body := decodeBody(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-1/evidence", ""))
	classes := m3DecodeEvidenceClasses(t, body)
	if status := m3EvidenceClassOf(t, classes, string(m3reviewKindCandidate))["status"]; status != m3EvidenceUnknown {
		t.Fatalf("candidate class status = %v; want unknown when the live candidate cannot be recomputed", status)
	}
	for _, name := range []string{
		string(m3reviewKindPrecheck),
		string(m3reviewKindVerification),
		string(m3reviewKindUnknownCleanup),
		string(m3reviewKindLimits),
	} {
		if status := m3EvidenceClassOf(t, classes, name)["status"]; status != m3EvidenceMissing {
			t.Fatalf("evidence class %q status = %v; want missing (no recorded result wins over the live recompute failure)", name, status)
		}
	}
	assertStatus(t, do(t, env.handler, http.MethodDelete, "/m3/tasks/task-1", ""), http.StatusOK)
}
