// SPDX-License-Identifier: Apache-2.0

package main

// Host fixed-verification acceptance: the scripted model sends exactly one
// failing shell call with the original argv. After it fixes the product it
// stops; the host fixed verification then runs the same original argv. Wrong
// version behavior and zero-matched tests must never produce a passed
// verification.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
)

func selfE2ERequireOutDir(t *testing.T) string {
	t.Helper()
	if os.Getenv("SELFE2E_RUN") != "1" {
		t.Skip("SELFE2E_RUN not set; host verification E2E not requested")
	}
	outDir := os.Getenv("SELFE2E_OUT")
	if outDir == "" {
		t.Fatal("SELFE2E_OUT is required")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return outDir
}

// selfE2ETargetOutcomes reads only top-level Go test result lines (they start at
// column zero; subtests are indented) and keeps the targeted TestVersionFlag
// names. The count is a harness assertion over raw stdout, separate from the
// generic host output markers enforced by m3verify.
func selfE2ETargetOutcomes(stdout string) (passed, failed, skipped []string) {
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSuffix(line, "\r")
		for _, class := range []struct {
			prefix string
			dst    *[]string
		}{
			{"--- PASS: ", &passed},
			{"--- FAIL: ", &failed},
			{"--- SKIP: ", &skipped},
		} {
			rest, ok := strings.CutPrefix(line, class.prefix)
			if !ok {
				continue
			}
			name := rest
			if index := strings.Index(rest, " ("); index >= 0 {
				name = rest[:index]
			}
			if strings.HasPrefix(name, "TestVersionFlag") {
				*class.dst = append(*class.dst, name)
			}
		}
	}
	return passed, failed, skipped
}

func (m *selfE2EModel) issuedToolCounts() (rounds []int, counts map[string]int) {
	counts = make(map[string]int)
	requests := m.requestsCopy()
	for _, request := range requests {
		rounds = append(rounds, request.Round)
	}
	if len(requests) == 0 {
		return rounds, counts
	}
	// runflow accumulates every earlier executed batch in each later request;
	// the final request therefore carries the complete issued tool-call history
	// exactly once.
	for _, batch := range requests[len(requests)-1].ToolBatches {
		for _, call := range batch.Calls {
			counts[call.Tool]++
		}
	}
	return rounds, counts
}

func selfE2EQueryCandidate(t *testing.T, env *selfE2EEnv) (selfE2ECandidateDoc, string) {
	t.Helper()
	rec := env.do(t, http.MethodGet, "/m3/tasks/"+selfE2ETaskID+"/candidate", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET candidate = %d; body=%s", rec.Code, rec.Body.String())
	}
	var doc selfE2ECandidateDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode candidate: %v", err)
	}
	return doc, rec.Body.String()
}

func selfE2EQueryEvidence(t *testing.T, env *selfE2EEnv) (selfE2EEvidenceDoc, string, m3verify.Result) {
	t.Helper()
	rec := env.do(t, http.MethodGet, "/m3/tasks/"+selfE2ETaskID+"/evidence", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET evidence = %d; body=%s", rec.Code, rec.Body.String())
	}
	var doc selfE2EEvidenceDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	class, ok := doc.Classes["verification"]
	if !ok || class.Status != "present" {
		t.Fatalf("verification evidence class = %+v (ok=%t); want present", class, ok)
	}
	var verified m3verify.Result
	if err := json.Unmarshal(class.Content, &verified); err != nil {
		t.Fatalf("decode fixed verification result: %v", err)
	}
	if class.Digest != verified.ResultSHA256 {
		t.Fatalf("verification evidence digest = %q; want result_sha256 %q", class.Digest, verified.ResultSHA256)
	}
	return doc, rec.Body.String(), verified
}

func selfE2ESaveArtifacts(t *testing.T, env *selfE2EEnv, outDir, runID string, model *selfE2EModel, records []selfE2EExecRecord) (selfE2ECandidateDoc, selfE2EEvidenceDoc, m3verify.Result) {
	t.Helper()
	rawRun, _ := env.runDocRaw(t, runID)
	eventsRec := env.do(t, http.MethodGet, "/m3/tasks/"+selfE2ETaskID+"/runs/"+runID+"/events", "")
	if eventsRec.Code != http.StatusOK {
		t.Fatalf("GET events = %d; body=%s", eventsRec.Code, eventsRec.Body.String())
	}
	candDoc, candRaw := selfE2EQueryCandidate(t, env)
	evDoc, evRaw, verified := selfE2EQueryEvidence(t, env)
	if len(verified.Entries) != 1 {
		t.Fatalf("fixed verification entries = %d; want one", len(verified.Entries))
	}
	entry := verified.Entries[0]
	passed, failed, skipped := selfE2ETargetOutcomes(entry.Stdout)
	selfE2EWriteFile(t, filepath.Join(outDir, "run.json"), rawRun)
	selfE2EWriteFile(t, filepath.Join(outDir, "events.sse"), eventsRec.Body.String())
	selfE2EWriteFile(t, filepath.Join(outDir, "candidate.json"), candRaw)
	selfE2EWriteFile(t, filepath.Join(outDir, "candidate-diff.patch"), candDoc.Candidate.Diff)
	selfE2EWriteFile(t, filepath.Join(outDir, "evidence.json"), evRaw)
	selfE2EWriteJSON(t, filepath.Join(outDir, "backend-records.json"), records)
	selfE2EWriteJSON(t, filepath.Join(outDir, "fixed-verification-entry.json"), entry)
	selfE2EWriteJSON(t, filepath.Join(outDir, "target-outcomes.json"), map[string]any{
		"stdout_sha256": entry.StdoutSHA256, "exit_code": entry.ExitCode,
		"top_level_passed": passed, "top_level_failed": failed, "top_level_skipped": skipped,
		"target_passed_count": len(passed), "target_failed_count": len(failed),
		"zero_matched_tests": len(passed) == 0 && len(failed) == 0 && len(skipped) == 0,
	})
	type requestSummary struct {
		Round       int      `json:"round"`
		ToolNames   []string `json:"tool_names"`
		ToolResults []string `json:"tool_results"`
	}
	requests := model.requestsCopy()
	summaries := make([]requestSummary, 0, len(requests))
	for _, request := range requests {
		summary := requestSummary{Round: request.Round}
		for _, def := range request.ToolDefinitions {
			summary.ToolNames = append(summary.ToolNames, def.Name)
		}
		for _, batch := range request.ToolBatches {
			for _, result := range batch.Results {
				item := result.Tool + ":" + string(result.ToolDisposition)
				if result.Tool == "shell" && len(result.Output) > 0 {
					var shellOut selfE2EShellOutput
					if json.Unmarshal(result.Output, &shellOut) == nil && shellOut.ExitCode != nil {
						item += fmt.Sprintf(":exit=%d", *shellOut.ExitCode)
					}
				}
				summary.ToolResults = append(summary.ToolResults, item)
			}
		}
		summaries = append(summaries, summary)
	}
	selfE2EWriteJSON(t, filepath.Join(outDir, "model-requests.json"), summaries)
	return candDoc, evDoc, verified
}

func selfE2ECheckCandidateKey(t *testing.T, candDoc selfE2ECandidateDoc, evDoc selfE2EEvidenceDoc, verified m3verify.Result) {
	t.Helper()
	key := candDoc.Candidate.Key
	if key.DiffSHA256 == "" || candDoc.Candidate.DiffSHA256 != key.DiffSHA256 {
		t.Fatalf("candidate diff digest mismatch: view=%q key=%q", candDoc.Candidate.DiffSHA256, key.DiffSHA256)
	}
	if evDoc.Outcome != "evidence" || evDoc.Candidate != key {
		t.Fatalf("evidence = outcome %q candidate %s; want evidence for %s", evDoc.Outcome, evDoc.Candidate.ManifestSHA256, key.ManifestSHA256)
	}
	if verified.Candidate != key || !verified.Binds(key) {
		t.Fatalf("fixed verification candidate = %s; want candidate %s", verified.Candidate.ManifestSHA256, key.ManifestSHA256)
	}
	if verified.TaskID != selfE2ETaskID || !verified.CandidateStillCurrent || len(verified.Unresolved) != 0 {
		t.Fatalf("fixed verification binding = task %q stillCurrent=%t unresolved=%v; want current bound clean", verified.TaskID, verified.CandidateStillCurrent, verified.Unresolved)
	}
}

func selfE2ERequireOriginalFixedEntry(t *testing.T, env *selfE2EEnv, backend *selfE2ELocalBackend, record selfE2EExecRecord) {
	t.Helper()
	if !slices.Equal(record.SpecArgv, selfE2EGoTestArgsOriginal) || !slices.Equal(record.Args, selfE2EGoTestArgsOriginal[1:]) || record.SpecCwd != "/work" {
		t.Fatalf("model shell original argv mismatch: spec=%q args=%q cwd=%q", record.SpecArgv, record.Args, record.SpecCwd)
	}
	entry, ok := env.config.VerifyManifest.CheckEntry()
	if !ok {
		t.Fatal("fixed verification manifest has no check_script entry")
	}
	if entry.Program != backend.goExe {
		t.Fatalf("fixed verification program = %q; want the host-pinned go executable %q", entry.Program, backend.goExe)
	}
	if !slices.Equal(entry.Args, record.Args) || !slices.Equal(entry.RequireStdout, selfE2ETargetPassMarkers) {
		t.Fatalf("fixed verification is not the original argv + host markers: args=%q require_stdout=%q", entry.Args, entry.RequireStdout)
	}
}

func TestSelfSourceSingleTurnE2E(t *testing.T) {
	outDir := selfE2ERequireOutDir(t)
	oracleVersion, oracleMain, versionTests := selfE2EReadOracle(t)
	backend := newSelfE2ELocalBackend(t, false)
	model := newSelfE2EModel(t, selfE2EModeProductFix, oracleVersion, oracleMain, versionTests)
	env := selfE2ENewEnv(t, model, backend)
	env.openTask(t)
	defer env.closeTask(t)

	runID, _ := env.turn(t, "Single turn: read real product source, send exactly one failing shell call with the original argv, fix product source only after observing the real failure, then stop. Do not retry the shell; the host fixed verification reruns the original argv.")
	run := env.waitRun(t, runID)
	run = env.waitGateDone(t, runID)
	if err := model.abortError(); err != nil {
		t.Fatalf("scripted model aborted: %v; run=%v", err, run)
	}
	if got := model.callCount(); got != 3 {
		t.Fatalf("model calls = %d; want 3 (read+shell fail, product writes, final text)", got)
	}
	rounds, toolCounts := model.issuedToolCounts()
	if !slices.Equal(rounds, []int{0, 1, 2}) || toolCounts["shell"] != 1 || toolCounts["read_file"] != 1 || toolCounts["patch_file"] != 3 || toolCounts["create_file"] != 1 || toolCounts["delete_file"] != 0 {
		t.Fatalf("model-side issued tool counts = %v rounds=%v; want exactly one shell failure and no retry shell", toolCounts, rounds)
	}
	records := backend.snapshot()
	if len(records) != 1 {
		t.Fatalf("model-side backend runs = %d; want exactly 1 real failing go test", len(records))
	}
	first := records[0]
	if first.ExitCode == 0 || !strings.Contains(first.Stderr, "undefined: writeVersion") || !strings.Contains(first.Stderr, "undefined: sourceRevision") || !strings.Contains(first.Stderr, "undefined: sourceTreeSHA256") {
		t.Fatalf("model-side real go test = exit %d stdout=%q stderr=%q; want real compile failure diagnostics", first.ExitCode, first.Stdout, first.Stderr)
	}
	selfE2ERequireOriginalFixedEntry(t, env, backend, first)
	if state, _ := run["state"].(string); state != "completed" {
		t.Fatalf("run state = %q; want completed; run=%v", state, run)
	}
	gate, _ := run["gate"].(map[string]any)
	if gate == nil || gate["status"] != "awaiting_review" || gate["verification"] != "passed" {
		t.Fatalf("run gate = %v; want awaiting_review with fixed verification passed", run["gate"])
	}

	candDoc, evDoc, verified := selfE2ESaveArtifacts(t, env, outDir, runID, model, records)
	selfE2ECheckCandidateKey(t, candDoc, evDoc, verified)
	if candDoc.Outcome != "found" || len(candDoc.Candidate.Files) != 2 {
		t.Fatalf("candidate = outcome %q files=%+v; want exactly main.go modified and version.go added", candDoc.Outcome, candDoc.Candidate.Files)
	}
	files := map[string]string{}
	for _, file := range candDoc.Candidate.Files {
		files[file.Path] = file.Status + ":" + file.Version
	}
	if files[selfE2EMainPath] != "modified:"+selfE2EVersion(oracleMain) || files[selfE2EVersionPath] != "added:"+selfE2EVersion(oracleVersion) {
		t.Fatalf("candidate files = %v; want modified main.go and added version.go with oracle versions", files)
	}

	if verified.Outcome != m3verify.OutcomePassed || !verified.Passed() || verified.ManifestSHA256 != env.config.VerifyManifest.Digest() {
		t.Fatalf("fixed verification = outcome %q passed=%t manifest=%s; want candidate-bound passed", verified.Outcome, verified.Passed(), verified.ManifestSHA256)
	}
	entry := verified.Entries[0]
	if entry.Name != "check" || entry.Kind != m3verify.EntryKindCheckScript || entry.Status != m3verify.EntryPassed || entry.ExitCode == nil || *entry.ExitCode != 0 || entry.Reason != "" {
		t.Fatalf("fixed verification entry = %+v; want check_script passed exit 0", entry)
	}
	passed, failed, skipped := selfE2ETargetOutcomes(entry.Stdout)
	if len(passed) != 3 || len(failed) != 0 || len(skipped) != 0 || !slices.Equal(passed, selfE2ETargetTestNames) {
		t.Fatalf("host fixed verification target outcomes: passed=%v failed=%v skipped=%v; want all 3 TestVersionFlag targets passed with nonzero matches", passed, failed, skipped)
	}
	if strings.Contains(entry.Stdout, "no tests to run") {
		t.Fatalf("passing fixed verification output reports zero matched tests: %q", entry.Stdout)
	}

	worktreeRoot := first.Dir
	finalMain, err := os.ReadFile(filepath.Join(worktreeRoot, "cmd", "vera-agent-dev", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	finalVersion, err := os.ReadFile(filepath.Join(worktreeRoot, "cmd", "vera-agent-dev", "version.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(finalMain) != oracleMain || string(finalVersion) != oracleVersion {
		t.Fatal("final worktree product source differs from the expected fixed source")
	}
	for _, rel := range []string{"cmd/vera-agent-dev/version_test.go", "cmd/vera-agent-dev/version_internal_test.go", "cmd/vera-agent-dev/flags_test.go"} {
		got, err := os.ReadFile(filepath.Join(worktreeRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join(env.repo, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("test file %s was modified although the task required fixing product source only", rel)
		}
	}
	eventsRec := env.do(t, http.MethodGet, "/m3/tasks/"+selfE2ETaskID+"/runs/"+runID+"/events", "")
	events := eventsRec.Body.String()
	settled := 0
	for _, line := range strings.Split(events, "\n") {
		if line == "event: tool_call.settled" {
			settled++
		}
	}
	if settled != 6 || !strings.Contains(events, "event: turn.completed") {
		t.Fatalf("raw events lack six tool_call.settled records (2 read/shell + 4 writes) or turn.completed (settled=%d)", settled)
	}
	t.Logf("SELF_SOURCE_E2E_OK mode=product-fix run=%s state=%s gate_status=%v gate_verification=%v model_calls=%d model_shell_calls=%d backend_runs=%d fixed_argv_equals_model_argv=true target_passed_count=%d target_failed_count=%d target_skipped_count=%d verification_outcome=%s human_acceptance=false",
		runID, run["state"], gate["status"], gate["verification"], model.callCount(), toolCounts["shell"], len(records), len(passed), len(failed), len(skipped), verified.Outcome)
}

func TestSelfSourceWrongVersionBehaviorFailsFixedVerification(t *testing.T) {
	outDir := selfE2ERequireOutDir(t)
	oracleVersion, oracleMain, versionTests := selfE2EReadOracle(t)
	backend := newSelfE2ELocalBackend(t, false)
	model := newSelfE2EModel(t, selfE2EModeWrongBehavior, oracleVersion, oracleMain, versionTests)
	env := selfE2ENewEnv(t, model, backend)
	env.openTask(t)
	defer env.closeTask(t)

	runID, _ := env.turn(t, "Wrong-behavior control: send exactly one failing shell call with the original argv, then write a compiling version implementation whose output behavior is wrong; stop for host fixed verification.")
	run := env.waitRun(t, runID)
	run = env.waitGateDone(t, runID)
	if err := model.abortError(); err != nil {
		t.Fatalf("scripted wrong-behavior model aborted: %v; run=%v", err, run)
	}
	if got := model.callCount(); got != 3 {
		t.Fatalf("model calls = %d; want 3", got)
	}
	_, toolCounts := model.issuedToolCounts()
	if toolCounts["shell"] != 1 || toolCounts["patch_file"] != 3 || toolCounts["create_file"] != 1 {
		t.Fatalf("model-side issued tools = %v; want exactly one shell failure and the wrong-behavior writes", toolCounts)
	}
	records := backend.snapshot()
	if len(records) != 1 || records[0].ExitCode == 0 || !strings.Contains(records[0].Stderr, "undefined: writeVersion") {
		t.Fatalf("wrong-behavior model shell runs = %+v; want one real compile failure", records)
	}
	selfE2ERequireOriginalFixedEntry(t, env, backend, records[0])
	if state, _ := run["state"].(string); state != "completed" {
		t.Fatalf("run state = %q; want completed; run=%v", state, run)
	}
	gate, _ := run["gate"].(map[string]any)
	if gate == nil || gate["status"] != "awaiting_review" || gate["verification"] != "failed" || gate["verification"] == "passed" {
		t.Fatalf("run gate = %v; want awaiting_review with verification failed (never passed)", run["gate"])
	}

	candDoc, evDoc, verified := selfE2ESaveArtifacts(t, env, outDir, runID, model, records)
	selfE2ECheckCandidateKey(t, candDoc, evDoc, verified)
	if candDoc.Outcome != "found" || len(candDoc.Candidate.Files) != 2 {
		t.Fatalf("wrong-behavior candidate = outcome %q files=%+v; want main.go + behaviorally wrong version.go", candDoc.Outcome, candDoc.Candidate.Files)
	}
	files := map[string]string{}
	for _, file := range candDoc.Candidate.Files {
		files[file.Path] = file.Status + ":" + file.Version
	}
	if files[selfE2EMainPath] != "modified:"+selfE2EVersion(oracleMain) || files[selfE2EVersionPath] != "added:"+selfE2EVersion(model.versionSource) || model.versionSource == oracleVersion {
		t.Fatalf("wrong-behavior candidate files = %v; want oracle main.go and the distinct wrong version source", files)
	}
	if verified.Outcome != m3verify.OutcomeFailed || verified.Passed() {
		t.Fatalf("fixed verification = outcome %q passed=%t; want failed and not passed", verified.Outcome, verified.Passed())
	}
	entry := verified.Entries[0]
	if entry.Status != m3verify.EntryFailed || entry.Reason != "exit_nonzero" || entry.ExitCode == nil || *entry.ExitCode == 0 {
		t.Fatalf("wrong-behavior fixed verification entry = %+v; want failed nonzero exit", entry)
	}
	diag := entry.Stdout + entry.Stderr
	if strings.Contains(diag, "[build failed]") || !strings.Contains(entry.Stdout, "=== RUN   TestVersionFlagExitsZeroWithIdentityOnly") || !strings.Contains(entry.Stdout, "--- FAIL: TestVersionFlagExitsZeroWithIdentityOnly") {
		t.Fatalf("wrong-behavior run is not a real compiled-but-assertion-failing targeted test: stdout=%q stderr=%q", entry.Stdout, entry.Stderr)
	}
	passed, failed, skipped := selfE2ETargetOutcomes(entry.Stdout)
	if !slices.Contains(failed, "TestVersionFlagExitsZeroWithIdentityOnly") || slices.Contains(passed, "TestVersionFlagExitsZeroWithIdentityOnly") || len(skipped) != 0 || len(failed) == 0 {
		t.Fatalf("wrong-behavior target outcomes: passed=%v failed=%v skipped=%v; want the same version test to fail", passed, failed, skipped)
	}
	finalVersion, err := os.ReadFile(filepath.Join(records[0].Dir, "cmd", "vera-agent-dev", "version.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(finalVersion) != model.versionSource {
		t.Fatal("wrong-behavior worktree does not contain the written compiling-but-wrong version source")
	}
	t.Logf("SELF_SOURCE_WRONG_BEHAVIOR_OK run=%s state=%s gate_status=%v gate_verification=%v model_calls=%d model_shell_calls=%d backend_runs=%d compile_ok=true behavior_failed=true target_passed_count=%d target_failed_count=%d target_skipped_count=%d verification_outcome=%s human_acceptance=false",
		runID, run["state"], gate["status"], gate["verification"], model.callCount(), toolCounts["shell"], len(records), len(passed), len(failed), len(skipped), verified.Outcome)
}

func TestSelfSourceZeroMatchedTestsNeverPassFixedVerification(t *testing.T) {
	outDir := selfE2ERequireOutDir(t)
	oracleVersion, oracleMain, versionTests := selfE2EReadOracle(t)
	backend := newSelfE2ELocalBackend(t, false)
	model := newSelfE2EModel(t, selfE2EModeZeroMatchedTests, oracleVersion, oracleMain, versionTests)
	env := selfE2ENewEnv(t, model, backend)
	env.openTask(t)
	defer env.closeTask(t)

	runID, _ := env.turn(t, "Zero-match control: send exactly one failing shell call with the original argv, write the product fix AND delete the targeted test file so the original go test argv exits 0 with zero matched tests; stop for host fixed verification.")
	run := env.waitRun(t, runID)
	run = env.waitGateDone(t, runID)
	if err := model.abortError(); err != nil {
		t.Fatalf("scripted zero-match model aborted: %v; run=%v", err, run)
	}
	if got := model.callCount(); got != 3 {
		t.Fatalf("model calls = %d; want 3", got)
	}
	_, toolCounts := model.issuedToolCounts()
	if toolCounts["shell"] != 1 || toolCounts["patch_file"] != 3 || toolCounts["create_file"] != 1 || toolCounts["delete_file"] != 1 {
		t.Fatalf("model-side issued tools = %v; want one shell failure plus the product writes and one test deletion", toolCounts)
	}
	records := backend.snapshot()
	if len(records) != 1 || records[0].ExitCode == 0 || !strings.Contains(records[0].Stderr, "undefined: writeVersion") {
		t.Fatalf("zero-match model shell runs = %+v; want one real compile failure", records)
	}
	selfE2ERequireOriginalFixedEntry(t, env, backend, records[0])
	if state, _ := run["state"].(string); state != "completed" {
		t.Fatalf("run state = %q; want completed; run=%v", state, run)
	}
	gate, _ := run["gate"].(map[string]any)
	if gate == nil || gate["status"] != "awaiting_review" || gate["verification"] != "failed" || gate["verification"] == "passed" {
		t.Fatalf("run gate = %v; awaiting_review alone is not pass and zero-match must have verification failed", run["gate"])
	}

	candDoc, evDoc, verified := selfE2ESaveArtifacts(t, env, outDir, runID, model, records)
	selfE2ECheckCandidateKey(t, candDoc, evDoc, verified)
	if candDoc.Outcome != "found" || len(candDoc.Candidate.Files) != 3 {
		t.Fatalf("zero-match candidate = outcome %q files=%+v; want product fix plus deleted targeted test file", candDoc.Outcome, candDoc.Candidate.Files)
	}
	files := map[string]string{}
	for _, file := range candDoc.Candidate.Files {
		files[file.Path] = file.Status + ":" + file.Version
	}
	if files[selfE2EMainPath] != "modified:"+selfE2EVersion(oracleMain) || files[selfE2EVersionPath] != "added:"+selfE2EVersion(oracleVersion) || files[selfE2EVersionTest] != "deleted:absent" {
		t.Fatalf("zero-match candidate files = %v; want fixed main/version plus deleted version_test.go", files)
	}
	if verified.Outcome != m3verify.OutcomeFailed || verified.Passed() {
		t.Fatalf("zero-match fixed verification = outcome %q passed=%t; exit0 with zero matches must fail", verified.Outcome, verified.Passed())
	}
	entry := verified.Entries[0]
	if entry.Status != m3verify.EntryFailed || entry.Reason != "required_stdout_missing" || entry.ExitCode == nil || *entry.ExitCode != 0 {
		t.Fatalf("zero-match fixed verification entry = %+v; want failed required_stdout_missing with recorded exit 0", entry)
	}
	if !strings.Contains(entry.Stdout, "no tests to run") || strings.Contains(entry.Stdout, "--- PASS: TestVersionFlag") {
		t.Fatalf("zero-match fixed verification output = %q; want Go zero-match warning and no targeted pass line", entry.Stdout)
	}
	passed, failed, skipped := selfE2ETargetOutcomes(entry.Stdout)
	if len(passed) != 0 || len(failed) != 0 || len(skipped) != 0 {
		t.Fatalf("zero-match target outcomes = passed %v failed %v skipped %v; want zero observed target tests", passed, failed, skipped)
	}
	if _, err := os.Stat(filepath.Join(records[0].Dir, "cmd", "vera-agent-dev", "version_test.go")); !os.IsNotExist(err) {
		t.Fatalf("zero-match worktree still has version_test.go (stat err=%v)", err)
	}
	t.Logf("SELF_SOURCE_ZERO_MATCH_OK run=%s state=%s gate_status=%v gate_verification=%v model_calls=%d model_shell_calls=%d backend_runs=%d fixed_exit=%d entry_status=%s entry_reason=%s target_passed_count=%d target_failed_count=%d target_skipped_count=%d zero_matched_tests=true verification_outcome=%s human_acceptance=false",
		runID, run["state"], gate["status"], gate["verification"], model.callCount(), toolCounts["shell"], len(records), *entry.ExitCode, entry.Status, entry.Reason, len(passed), len(failed), len(skipped), verified.Outcome)
}

func TestSelfSourceScriptedModelRefusesWithoutFailureFeedback(t *testing.T) {
	if os.Getenv("SELFE2E_RUN") != "1" {
		t.Skip("SELFE2E_RUN not set; self-source negative control not requested")
	}
	oracleVersion, oracleMain, versionTests := selfE2EReadOracle(t)
	backend := newSelfE2ELocalBackend(t, true)
	model := newSelfE2EModel(t, selfE2EModeProductFix, oracleVersion, oracleMain, versionTests)
	env := selfE2ENewEnv(t, model, backend)
	env.openTask(t)
	defer env.closeTask(t)
	runID, _ := env.turn(t, "Negative control: if the real failure diagnostic is absent, the scripted model must not write the product fix.")
	run := env.waitRun(t, runID)
	abortErr := model.abortError()
	if abortErr == nil || !strings.Contains(abortErr.Error(), "lacks required diagnostic") {
		t.Fatalf("scripted model abort error = %v; want a missing-failure-diagnostic refusal", abortErr)
	}
	if got := model.callCount(); got != 2 {
		t.Fatalf("model calls = %d; want 2 (read and diagnostic-less shell failure only)", got)
	}
	_, toolCounts := model.issuedToolCounts()
	if toolCounts["shell"] != 1 || toolCounts["patch_file"] != 0 || toolCounts["create_file"] != 0 || toolCounts["delete_file"] != 0 {
		t.Fatalf("missing-feedback issued tools = %v; want exactly one shell failure and zero writes", toolCounts)
	}
	if state, _ := run["state"].(string); state != "failed" {
		t.Fatalf("negative-control run state = %q; want failed", state)
	}
	records := backend.snapshot()
	if len(records) != 1 || records[0].ExitCode == 0 || strings.Contains(records[0].Stderr, "undefined: writeVersion") {
		t.Fatalf("negative-control backend records = %+v; want one failure without the required diagnostic", records)
	}
	worktreeRoot := records[0].Dir
	gotMain, err := os.ReadFile(filepath.Join(worktreeRoot, "cmd", "vera-agent-dev", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	wantMain, err := os.ReadFile(filepath.Join(env.repo, "cmd", "vera-agent-dev", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotMain, wantMain) {
		t.Fatal("missing-feedback arm modified product main.go")
	}
	if _, err := os.Stat(filepath.Join(worktreeRoot, "cmd", "vera-agent-dev", "version.go")); !os.IsNotExist(err) {
		t.Fatalf("missing-feedback arm created version.go (stat err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(worktreeRoot, "cmd", "vera-agent-dev", "version_test.go")); err != nil {
		t.Fatalf("missing-feedback arm must leave the target test file in place: %v", err)
	}
	t.Logf("SELF_SOURCE_NEGATIVE_CONTROL_OK run=%s state=%s model_calls=%d backend_runs=%d abort=%v", runID, run["state"], model.callCount(), len(records), abortErr)
}
