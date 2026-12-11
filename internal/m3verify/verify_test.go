// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// runVerification runs Verify and fails the test on a host error.
func runVerification(t *testing.T, verifier *Verifier, req Request) *Result {
	t.Helper()
	result, err := verifier.Verify(context.Background(), req)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if result.SchemaVersion != schemaVersion {
		t.Fatalf("schema version = %d", result.SchemaVersion)
	}
	if result.ResultSHA256 == "" {
		t.Fatal("result has no digest")
	}
	return result
}

func TestVerifyPassesAndRecordsRealOutput(t *testing.T) {
	task, candidate := candidateFixture(t)
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second)}}
	if err := manifest.Validate(); err != nil {
		t.Fatalf("manifest.Validate: %v", err)
	}
	verifier := New(nil)
	result := runVerification(t, verifier, Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomePassed || !result.Passed() {
		t.Fatalf("outcome = %s, reasons = %v", result.Outcome, result.Reasons)
	}
	if !result.BindsCandidate(candidate) {
		t.Fatal("result does not bind its candidate")
	}
	if !result.CandidateStillCurrent {
		t.Fatal("candidate was reported as changed")
	}
	if len(result.Unresolved) != 0 {
		t.Fatalf("unresolved = %v", result.Unresolved)
	}
	if len(result.Entries) != 1 {
		t.Fatalf("entries = %d", len(result.Entries))
	}
	entry := result.Entries[0]
	if entry.Status != EntryPassed || entry.ExitCode == nil || *entry.ExitCode != 0 {
		t.Fatalf("entry = %+v", entry)
	}
	if !strings.Contains(entry.Stdout, "helper stdout ok") {
		t.Fatalf("stdout = %q", entry.Stdout)
	}
	if entry.StdoutSHA256 == "" || entry.StderrSHA256 == "" {
		t.Fatal("output digests are missing")
	}
	if entry.EnvDigest == "" || len(entry.EnvKeys) == 0 {
		t.Fatalf("env fact is missing: %+v", entry)
	}
	if entry.Termination == nil || !entry.Termination.JobCreated || !entry.Termination.Released || !entry.Termination.ZeroObserved {
		t.Fatalf("termination evidence: %+v", entry.Termination)
	}
	if runtime.GOOS == "windows" && !entry.Termination.KillOnClose {
		t.Fatalf("windows job object must be kill-on-close: %+v", entry.Termination)
	}
	document, err := result.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var decoded Result
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if decoded.ResultSHA256 != result.ResultSHA256 || decoded.Outcome != result.Outcome {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
}

func TestVerifyPinsEnvironmentAndDoesNotInheritAgentSecrets(t *testing.T) {
	task, candidate := candidateFixture(t)
	t.Setenv("M3VERIFY_PARENT_SECRET", "must-not-reach-child")
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "env", 30*time.Second)}}
	verifier := New(nil)
	result := runVerification(t, verifier, Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomePassed {
		t.Fatalf("outcome = %s (%s)", result.Outcome, result.Entries[0].Reason)
	}
	stdout := result.Entries[0].Stdout
	if !strings.Contains(stdout, "GOPROXY=off") {
		t.Fatalf("compiled offline environment missing from child: %q", stdout)
	}
	if strings.Contains(stdout, "M3VERIFY_PARENT_SECRET") {
		t.Fatal("child inherited an Agent environment secret")
	}
}

func TestVerifyRecordsNonZeroExit(t *testing.T) {
	task, candidate := candidateFixture(t)
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit3", 30*time.Second)}}
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeFailed || result.Passed() {
		t.Fatalf("outcome = %s", result.Outcome)
	}
	entry := result.Entries[0]
	if entry.Status != EntryFailed || entry.Reason != "exit_nonzero" {
		t.Fatalf("entry = %+v", entry)
	}
	if entry.ExitCode == nil || *entry.ExitCode != 3 {
		t.Fatalf("exit code = %v", entry.ExitCode)
	}
	if !strings.Contains(entry.Stderr, "helper stderr failure") {
		t.Fatalf("stderr = %q", entry.Stderr)
	}
	if len(result.Unresolved) != 0 {
		t.Fatalf("a plain non-zero exit must not be unresolved: %v", result.Unresolved)
	}
}

func TestVerifyCancelTerminatesOwnedTree(t *testing.T) {
	task, candidate := candidateFixture(t)
	pidDir := t.TempDir()
	rootPIDFile := filepath.Join(pidDir, "root.pid")
	childPIDFile := filepath.Join(pidDir, "child.pid")
	entry := helperEntry(t, "check", EntryKindCheckScript, "spawn", 30*time.Second,
		"M3VERIFY_ROOT_PID_FILE="+rootPIDFile,
		"M3VERIFY_CHILD_PID_FILE="+childPIDFile,
	)
	manifest := Manifest{Entries: []Entry{entry}}
	// Cancel only after the owned tree is really running. A wall-clock timeout can
	// fire during the candidate pre-check on a loaded machine and turn this into a
	// not_run result instead of the cancel path under test.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	go func() {
		defer close(started)
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if _, rootErr := os.Stat(rootPIDFile); rootErr == nil {
				if _, childErr := os.Stat(childPIDFile); childErr == nil {
					cancel()
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	result, err := New(nil).Verify(ctx, Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	<-started
	if result.Outcome != OutcomeCancelled {
		t.Fatalf("outcome = %s, reasons = %v", result.Outcome, result.Reasons)
	}
	entryResult := result.Entries[0]
	if entryResult.Status != EntryCancelled || entryResult.Reason != "host_cancelled" {
		t.Fatalf("entry = %+v", entryResult)
	}
	if entryResult.Termination == nil || !entryResult.Termination.Terminated || !entryResult.Termination.ZeroObserved {
		t.Fatalf("termination evidence = %+v", entryResult.Termination)
	}
}

func TestVerifyNotRunWhenEntryMissing(t *testing.T) {
	task, candidate := candidateFixture(t)
	pidFile := filepath.Join(t.TempDir(), "started.pid")
	entry := helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second,
		"M3VERIFY_ROOT_PID_FILE="+pidFile)
	entry.RequireFile = "scripts/missing.sh"
	manifest := Manifest{Entries: []Entry{entry}}
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeNotRun {
		t.Fatalf("outcome = %s", result.Outcome)
	}
	entryResult := result.Entries[0]
	if entryResult.Status != EntryNotRun || entryResult.Reason != "entry_missing" {
		t.Fatalf("entry = %+v", entryResult)
	}
	if entryResult.Termination != nil {
		t.Fatal("a not-run entry must not claim process ownership")
	}
	if _, err := os.Stat(pidFile); err == nil {
		t.Fatal("a missing entry still started a process")
	}
}

func TestVerifyNotRunWhenCandidateChanged(t *testing.T) {
	task, candidate := candidateFixture(t)
	// Change the live worktree after the candidate was published.
	writeTestFile(t, filepath.Join(task.Worktree(), "artifact.txt"), "new artifact\n")
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second)}}
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeNotRun {
		t.Fatalf("outcome = %s", result.Outcome)
	}
	if result.CandidateStillCurrent {
		t.Fatal("stale candidate reported as current")
	}
	if len(result.Entries) != 0 {
		t.Fatal("verification started an entry for a stale candidate")
	}
	if len(result.Reasons) != 1 || result.Reasons[0] != "candidate_changed" {
		t.Fatalf("reasons = %v", result.Reasons)
	}
}

func TestVerifyRecordsMissingCheckEntry(t *testing.T) {
	task, candidate := candidateFixture(t)
	manifest := Manifest{Entries: []Entry{helperEntry(t, "target", EntryKindTargetTest, "exit0", 30*time.Second)}}
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeNotRun {
		t.Fatalf("outcome = %s", result.Outcome)
	}
	if len(result.Reasons) != 1 || result.Reasons[0] != "check_entry_missing" {
		t.Fatalf("reasons = %v", result.Reasons)
	}
}

func TestNewNotRunResultIsAnUnboundAttemptRecord(t *testing.T) {
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	result := NewNotRunResult("task-1", "attempt-cancel", "cancelled_before_candidate", at)
	if result.SchemaVersion != schemaVersion || result.TaskID != "task-1" || result.AttemptID != "attempt-cancel" {
		t.Fatalf("document header = %+v", result)
	}
	if result.Outcome != OutcomeNotRun {
		t.Fatalf("outcome = %s; want %s", result.Outcome, OutcomeNotRun)
	}
	if len(result.Reasons) != 1 || result.Reasons[0] != "cancelled_before_candidate" {
		t.Fatalf("reasons = %v", result.Reasons)
	}
	if len(result.Entries) != 0 {
		t.Fatalf("entries = %v; want none (no entry ran)", result.Entries)
	}
	if !result.Candidate.Zero() {
		t.Fatalf("candidate = %+v; a cancelled read must not fabricate a binding", result.Candidate)
	}
	if result.CandidateStillCurrent {
		t.Fatal("an attempt that never read a candidate claimed the candidate is still current")
	}
	want := at.Format(time.RFC3339Nano)
	if result.StartedAt != want || result.FinishedAt != want {
		t.Fatalf("timestamps = %s/%s; want the observation time %s", result.StartedAt, result.FinishedAt, want)
	}
	if result.ResultSHA256 == "" || result.ResultSHA256 != result.digest() {
		t.Fatalf("result digest = %q; want its own canonical digest", result.ResultSHA256)
	}
}

func TestVerifyReleaseFailureIsUnknownAndUnresolved(t *testing.T) {
	task, candidate := candidateFixture(t)
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second)}}
	verifier := New(nil)
	verifier.releaseProcess = func(process ownedProcess) error {
		_ = process.release()
		return errors.New("forced release failure")
	}
	result := runVerification(t, verifier, Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeUnknown || result.Passed() {
		t.Fatalf("outcome = %s", result.Outcome)
	}
	entryResult := result.Entries[0]
	if entryResult.Status != EntryUnknown || entryResult.Reason != "job_release_failed" {
		t.Fatalf("entry = %+v", entryResult)
	}
	if entryResult.Termination == nil || entryResult.Termination.Released {
		t.Fatalf("termination evidence claims a release: %+v", entryResult.Termination)
	}
	if len(result.Unresolved) != 1 {
		t.Fatalf("unresolved = %v", result.Unresolved)
	}
	object, ok := verifier.Registry().Get(result.Unresolved[0])
	if !ok {
		t.Fatalf("unresolved object %q not found", result.Unresolved[0])
	}
	if object.Status != UnresolvedOpen || object.Cleanup != CleanupPending {
		t.Fatalf("unresolved object = %+v", object)
	}
	if object.Owner != "agent-host" || object.Deadline == "" || object.AttemptID != "attempt-1" {
		t.Fatalf("unresolved binding = %+v", object)
	}
	if object.Candidate != candidate.Key() {
		t.Fatal("unresolved object is not bound to the candidate")
	}
	// The unknown object must carry the complete termination evidence: the release
	// was attempted, the entry was not released, and the observation facts are kept.
	joined := strings.Join(object.Evidence, " ")
	for _, want := range []string{"release_attempted=true", "released=false", "zero_observed=", "terminated="} {
		if !strings.Contains(joined, want) {
			t.Fatalf("unresolved evidence %q is missing %q", joined, want)
		}
	}
}

func TestVerifyDetectsCandidateChangedByVerification(t *testing.T) {
	task, candidate := candidateFixture(t)
	artifact := filepath.Join(task.Worktree(), "artifact.txt")
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "writefile", 30*time.Second,
		"M3VERIFY_WRITE_FILE="+artifact)}}
	verifier := New(nil)
	result := runVerification(t, verifier, Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.CandidateStillCurrent {
		t.Fatal("verification artifact did not change the candidate")
	}
	if result.Outcome != OutcomeUnknown {
		t.Fatalf("outcome = %s", result.Outcome)
	}
	if result.Entries[0].Status != EntryPassed {
		t.Fatalf("entry = %+v", result.Entries[0])
	}
	if len(result.Unresolved) != 1 {
		t.Fatalf("unresolved = %v", result.Unresolved)
	}
	object, ok := verifier.Registry().Get(result.Unresolved[0])
	if !ok || object.Reason != "candidate_changed_after_verification" {
		t.Fatalf("unresolved object = %+v", object)
	}
	if object.Candidate != candidate.Key() || object.AttemptID != "attempt-1" {
		t.Fatalf("unresolved binding = %+v", object)
	}
}

func TestVerifyResultStalesWithNewCandidate(t *testing.T) {
	task, candidate := candidateFixture(t)
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second)}}
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	writeTestFile(t, filepath.Join(task.Worktree(), "artifact.txt"), "next candidate\n")
	next, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate (next): %v", err)
	}
	if result.BindsCandidate(next) || !result.Stale(next) {
		t.Fatal("old verification result still binds the new candidate")
	}
	if result.Binds(m3workspace.CandidateKey{}) {
		t.Fatal("result binds a zero key")
	}
}

func TestVerifyRefusesInvalidRequest(t *testing.T) {
	if _, err := New(nil).Verify(context.Background(), Request{}); !errors.Is(err, ErrRequestInvalid) {
		t.Fatalf("empty request error = %v", err)
	}
	task, candidate := candidateFixture(t)
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second)}}
	if _, err := New(nil).Verify(context.Background(), Request{Task: task, Candidate: candidate, Manifest: manifest, AttemptID: "attempt-1"}); !errors.Is(err, ErrRequestInvalid) {
		t.Fatalf("missing owner error = %v", err)
	}
	bad := Manifest{Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: "relative", Cwd: ".", Timeout: 30 * time.Second}}}
	if _, err := New(nil).Verify(context.Background(), Request{Task: task, Candidate: candidate, Manifest: bad, AttemptID: "attempt-1", Owner: "agent-host"}); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("bad manifest error = %v", err)
	}
}

func TestVerifyRunsRealTargetCheckScript(t *testing.T) {
	bash := bashPath(t)
	repo := initTestRepo(t)
	// m3workspace create_file never materializes a new directory, so the scripts
	// directory is part of the baseline commit.
	writeTestFile(t, filepath.Join(repo, "scripts", ".keep"), "")
	gitFixture(t, repo, "add", "-A")
	gitFixture(t, repo, "commit", "-q", "-m", "add scripts directory")
	task := openTestTask(t, repo, m3workspace.WriteSet{Allow: []string{"readme.txt", "scripts/check.sh"}})
	script := "#!/usr/bin/env bash\nset -euo pipefail\necho CHECK_SH_OK\n"
	created := task.Tools().Execute(m3workspace.ToolCreateFile, []byte(`{"path":"scripts/check.sh","content":"`+escapeJSON(script)+`","expected_version":"absent"}`))
	if !created.OK {
		t.Fatalf("create check.sh: %+v", created.Error)
	}
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	manifest := Manifest{Entries: []Entry{{
		Name:        "check",
		Kind:        EntryKindCheckScript,
		Program:     bash,
		Args:        []string{"scripts/check.sh"},
		Cwd:         ".",
		Timeout:     30 * time.Second,
		RequireFile: "scripts/check.sh",
	}}}
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomePassed {
		t.Fatalf("outcome = %s, entry = %+v", result.Outcome, result.Entries[0])
	}
	if !strings.Contains(result.Entries[0].Stdout, "CHECK_SH_OK") {
		t.Fatalf("real check.sh output = %q", result.Entries[0].Stdout)
	}
}

// escapeJSON renders a string as a JSON string literal without the surrounding
// document, using the standard library encoder.
func escapeJSON(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(string(encoded), `"`), `"`)
}

// TestVerifyMixedCaseTaskIDRegistersUnknown proves AC #294 end to end: a task
// opened with a mixed-case TaskID can register its unknown responsibility object,
// and the object resolves and late-matches normally.
func TestVerifyMixedCaseTaskIDRegistersUnknown(t *testing.T) {
	task, candidate := candidateFixtureNamed(t, "Task-Mixed_1.2")
	manifest := Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second)}}
	verifier := New(nil)
	verifier.releaseProcess = func(process ownedProcess) error {
		_ = process.release()
		return errors.New("forced release failure")
	}
	result := runVerification(t, verifier, Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  manifest,
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeUnknown || len(result.Unresolved) != 1 {
		t.Fatalf("outcome = %s, unresolved = %v", result.Outcome, result.Unresolved)
	}
	object, ok := verifier.Registry().Get(result.Unresolved[0])
	if !ok {
		t.Fatalf("unresolved object %q not found", result.Unresolved[0])
	}
	if object.TaskID != "Task-Mixed_1.2" || object.Candidate != candidate.Key() || object.AttemptID != "attempt-1" {
		t.Fatalf("unresolved binding = %+v", object)
	}
	if _, err := verifier.Registry().AttachLateResult(object.ID, LateResult{
		Candidate: candidate.Key(),
		AttemptID: "attempt-1",
		Status:    "passed",
	}); err != nil {
		t.Fatalf("AttachLateResult for a mixed-case task id: %v", err)
	}
	resolved, err := verifier.Registry().Resolve(object.ID, CleanupEvidence{
		TerminationRecorded: true,
		NoLiveProcesses:     true,
		ReleaseConfirmed:    true,
		Note:                "late cleanup confirmed",
	})
	if err != nil || resolved.Status != UnresolvedResolved {
		t.Fatalf("Resolve = %+v, %v", resolved, err)
	}
}

// TestVerifyRefusesSymlinkCwdEscape proves the verification entry resolver applies
// the same real-path boundary as the write side: a worktree-relative cwd that is a
// tracked symlink out of the worktree is refused as cwd_invalid and starts no
// process. The symlink is part of the baseline commit, so the candidate stays
// reproducible and the entry resolver is the only thing that can refuse it.
func TestVerifyRefusesSymlinkCwdEscape(t *testing.T) {
	outside := t.TempDir()
	repo := initTestRepo(t)
	if err := os.Symlink(outside, filepath.Join(repo, "escape-cwd")); err != nil {
		t.Skipf("host cannot create a symlink (%v); symlink cwd escape coverage needs symlink support", err)
	}
	gitFixture(t, repo, "add", "-A")
	gitFixture(t, repo, "commit", "-q", "-m", "add escaping symlink")
	task := openTestTask(t, repo, m3workspace.WriteSet{Allow: []string{"readme.txt"}})
	info, err := os.Lstat(filepath.Join(task.Worktree(), "escape-cwd"))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Skipf("git checkout materialized the tracked symlink as a regular file (core.symlinks=false); err=%v", err)
	}
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	pidFile := filepath.Join(t.TempDir(), "started.pid")
	entry := helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second,
		"M3VERIFY_ROOT_PID_FILE="+pidFile)
	entry.Cwd = "escape-cwd"
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  Manifest{Entries: []Entry{entry}},
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomeNotRun || len(result.Entries) != 1 {
		t.Fatalf("outcome = %s, entries = %d", result.Outcome, len(result.Entries))
	}
	entryResult := result.Entries[0]
	if entryResult.Status != EntryNotRun || entryResult.Reason != "cwd_invalid" {
		t.Fatalf("entry = %+v", entryResult)
	}
	if entryResult.Termination != nil {
		t.Fatal("a refused cwd must not claim process ownership")
	}
	if _, err := os.Stat(pidFile); err == nil {
		t.Fatal("a symlink-escaping cwd still started the program")
	}
}

// TestVerifyOrphanedChildAfterNaturalRootExit proves the D6 orphan branch with real
// processes: the root exits naturally while its child keeps running, the host must
// not trust the root exit alone, it terminates and observes the owned tree, and the
// result records terminated/orphaned_children/zero_observed instead of claiming an
// unproven cleanup.
func TestVerifyOrphanedChildAfterNaturalRootExit(t *testing.T) {
	task, candidate := candidateFixture(t)
	pidDir := t.TempDir()
	rootPIDFile := filepath.Join(pidDir, "root.pid")
	childPIDFile := filepath.Join(pidDir, "child.pid")
	entry := helperEntry(t, "check", EntryKindCheckScript, "orphan", 30*time.Second,
		"M3VERIFY_ROOT_PID_FILE="+rootPIDFile,
		"M3VERIFY_CHILD_PID_FILE="+childPIDFile,
	)
	result := runVerification(t, New(nil), Request{
		Task:      task,
		Candidate: candidate,
		Manifest:  Manifest{Entries: []Entry{entry}},
		AttemptID: "attempt-1",
		Owner:     "agent-host",
	})
	if result.Outcome != OutcomePassed || len(result.Unresolved) != 0 {
		t.Fatalf("outcome = %s, unresolved = %v, entry = %+v", result.Outcome, result.Unresolved, result.Entries[0])
	}
	entryResult := result.Entries[0]
	if entryResult.Status != EntryPassed {
		t.Fatalf("entry = %+v", entryResult)
	}
	evidence := entryResult.Termination
	if evidence == nil {
		t.Fatal("orphan cleanup has no termination evidence")
	}
	if !evidence.Terminated || !evidence.OrphanedChildren || !evidence.ZeroObserved || !evidence.Released {
		t.Fatalf("orphan termination evidence = %+v", evidence)
	}
	if evidence.ActiveBefore < 1 || evidence.ActiveAfter != 0 {
		t.Fatalf("orphan process counts = %+v", evidence)
	}
	if _, err := os.Stat(childPIDFile); err != nil {
		t.Fatalf("the orphan child never recorded its pid: %v", err)
	}
}
