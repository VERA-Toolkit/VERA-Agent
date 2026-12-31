// SPDX-License-Identifier: Apache-2.0

package main

// Real product-entry observation for the release/verification seam.
//
// The test drives the production build-side producer and the production
// vera-release command dispatch (`run(..., authority, scope)`) with an
// explicitly non-human, test-only authority. It does not add a production
// authority, a new CLI entry, a release predicate change or a real sign-off.
// The zero-match scripted candidate passed the build/version identity probe
// but failed host fixed verification; observing whether the existing release
// predicate accepts or refuses it is the purpose of this fixture.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseconsume"
)

type releaseEnforceStep struct {
	Name     string `json:"name"`
	ExitCode int    `json:"exit_code"`
	OK       bool   `json:"ok"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

type releaseEnforceCandidateReport struct {
	TaskID                 string                   `json:"task_id"`
	CandidateKey           m3workspace.CandidateKey `json:"candidate_key"`
	VerificationOutcome    m3verify.Outcome         `json:"verification_outcome"`
	VerificationPassed     bool                     `json:"verification_passed"`
	EntryStatus            m3verify.EntryStatus     `json:"entry_status"`
	EntryReason            string                   `json:"entry_reason,omitempty"`
	EntryExitCode          *int                     `json:"entry_exit_code,omitempty"`
	TargetOutcomes         releaseChainOutcomesFile `json:"target_outcomes"`
	ArtifactSHA256         string                   `json:"artifact_sha256"`
	ArtifactBytes          int64                    `json:"artifact_bytes"`
	SourceTreeSHA256       string                   `json:"source_tree_sha256"`
	ManifestSHA256         string                   `json:"manifest_sha256"`
	VersionOutput          string                   `json:"version_output"`
	SelfSourceVerifiedPass bool                     `json:"self_source_verified_pass"`
}

type releaseEnforceObservation struct {
	StageExit                int    `json:"stage_exit"`
	StageStdout              string `json:"stage_stdout"`
	StageStderr              string `json:"stage_stderr"`
	RefusedStage             bool   `json:"refused_stage"`
	AcceptedIntoSlot         bool   `json:"accepted_into_slot"`
	SlotEntries              int    `json:"slot_entries"`
	ActivePointerExists      bool   `json:"active_pointer_exists"`
	RefusalMentionsNotPassed bool   `json:"refusal_mentions_not_passed"`
}

type releaseEnforceResidue struct {
	ProduceError            string `json:"produce_error"`
	ErrorsIsArtifactInvalid bool   `json:"errors_is_artifact_invalid"`
	RecordFiles             int    `json:"record_files"`
	WorkArtifactPath        string `json:"work_artifact_path"`
	WorkArtifactExists      bool   `json:"work_artifact_exists"`
	WorkArtifactBytes       int64  `json:"work_artifact_bytes,omitempty"`
	WorkArtifactSHA256      string `json:"work_artifact_sha256,omitempty"`
	ResidueDetected         bool   `json:"residue_detected"`
}

type releaseEnforceReport struct {
	SchemaVersion        int                                      `json:"schema_version"`
	Kind                 string                                   `json:"kind"`
	Baseline             string                                   `json:"baseline"`
	ContractBasis        []string                                 `json:"contract_basis"`
	Candidates           map[string]releaseEnforceCandidateReport `json:"candidates"`
	NormalChain          []releaseEnforceStep                     `json:"normal_chain"`
	ZeroMatchObservation releaseEnforceObservation                `json:"zero_match_observation"`
	Refusals             []releaseEnforceStep                     `json:"refusals"`
	ErrArtifactInvalid   releaseEnforceResidue                    `json:"err_artifact_invalid_residue"`
	FinalActive          *releaseartifact.SlotRef                 `json:"final_active,omitempty"`
	FinalPrevious        *releaseartifact.SlotRef                 `json:"final_previous,omitempty"`
	Notes                []string                                 `json:"notes"`
}

func releaseEnforceOutDir(t *testing.T) string {
	t.Helper()
	if os.Getenv("RELEASE_ENFORCE_E2E") != "1" {
		t.Skip("RELEASE_ENFORCE_E2E not set; product release/verification observation not requested")
	}
	out := strings.TrimSpace(os.Getenv("RELEASE_ENFORCE_OUT"))
	if out == "" || !filepath.IsAbs(out) {
		t.Fatal("RELEASE_ENFORCE_OUT must be an absolute fresh output directory")
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatalf("create enforcement output dir: %v", err)
	}
	return filepath.Clean(out)
}

func releaseEnforceCandidate(bundle releaseChainBundle, prod releaseChainProduced, verified bool) releaseEnforceCandidateReport {
	entry := bundle.verified.Entries[0]
	return releaseEnforceCandidateReport{
		TaskID: bundle.doc.Candidate.Manifest.TaskID, CandidateKey: bundle.doc.Candidate.Key,
		VerificationOutcome: bundle.verified.Outcome, VerificationPassed: bundle.verified.Passed(),
		EntryStatus: entry.Status, EntryReason: entry.Reason, EntryExitCode: entry.ExitCode,
		TargetOutcomes: bundle.outcomes, ArtifactSHA256: prod.result.Record.BinarySHA256,
		ArtifactBytes: prod.result.Record.BinaryBytes, SourceTreeSHA256: prod.result.Record.SourceTreeSHA256,
		ManifestSHA256: prod.result.Record.CandidateManifestSHA256, VersionOutput: prod.versionOut,
		SelfSourceVerifiedPass: verified,
	}
}

func releaseEnforceOfflineCandidate(taskID string, prod releaseChainProduced, verification m3verify.Result) releaseEnforceCandidateReport {
	record := prod.result.Record
	return releaseEnforceCandidateReport{
		TaskID: taskID, ArtifactSHA256: record.BinarySHA256, ArtifactBytes: record.BinaryBytes,
		SourceTreeSHA256: record.SourceTreeSHA256, ManifestSHA256: record.CandidateManifestSHA256,
		VerificationOutcome: verification.Outcome, VerificationPassed: verification.Passed(),
		EntryReason:   "synthetic non-human test fixture (offline B candidate)",
		VersionOutput: prod.versionOut, SelfSourceVerifiedPass: false,
	}
}

func releaseEnforceRequireZeroMatchFailed(t *testing.T, bundle releaseChainBundle) {
	t.Helper()
	if bundle.verified.Outcome != m3verify.OutcomeFailed || bundle.verified.Passed() {
		t.Fatalf("zero-match verification = outcome %q passed=%t; want failed", bundle.verified.Outcome, bundle.verified.Passed())
	}
	if len(bundle.verified.Entries) != 1 {
		t.Fatalf("zero-match verification entries = %d; want 1", len(bundle.verified.Entries))
	}
	entry := bundle.verified.Entries[0]
	if entry.Status != m3verify.EntryFailed || entry.Reason != "required_stdout_missing" || entry.ExitCode == nil || *entry.ExitCode != 0 {
		t.Fatalf("zero-match verification entry = %+v; want failed required_stdout_missing with exit 0", entry)
	}
	if !bundle.outcomes.ZeroMatchedTests || bundle.outcomes.TargetPassedCount != 0 || bundle.outcomes.TargetFailedCount != 0 {
		t.Fatalf("zero-match target outcomes = %+v; want zero matched tests", bundle.outcomes)
	}
}

func releaseEnforceIdentityMatches(identity releaseartifact.Identity, record releaseartifact.BuildRecord) bool {
	return identity.SlotID == releaseartifact.SlotIDFor(record.BinarySHA256) &&
		identity.BinarySHA256 == record.BinarySHA256 &&
		identity.BinaryBytes == record.BinaryBytes &&
		identity.CandidateManifestSHA256 == record.CandidateManifestSHA256 &&
		identity.SourceRevision == record.SourceRevision &&
		identity.SourceTreeSHA256 == record.SourceTreeSHA256 &&
		identity.GoVersion == record.GoVersion
}

func releaseEnforceMakeNoIdentityCandidate(t *testing.T, targetRepo, baseline string, base m3workspace.CandidateManifest) ([]byte, []byte) {
	t.Helper()
	builder := filepath.Join(t.TempDir(), "vera-agent")
	clone := exec.Command("git", "clone", "--quiet", "--no-hardlinks", targetRepo, builder)
	clone.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := clone.CombinedOutput(); err != nil {
		t.Fatalf("clone no-identity fixture baseline: %v\n%s", err, out)
	}
	releaseChainGit(t, builder, "checkout", "--quiet", "--detach", baseline)
	const mainRel = "cmd/vera-agent-dev/main.go"
	const oldText = "this host is development-only, loopback-only and access-file-scoped"
	const newText = oldText + " (release-enforcement no-identity fixture)"
	mainPath := filepath.Join(builder, filepath.FromSlash(mainRel))
	content := releaseChainMustRead(t, mainPath)
	if bytes.Count(content, []byte(oldText)) != 1 {
		t.Fatalf("no-identity anchor occurs %d times; want 1", bytes.Count(content, []byte(oldText)))
	}
	updated := bytes.Replace(content, []byte(oldText), []byte(newText), 1)
	releaseChainWriteFile(t, mainPath, updated)
	releaseChainGit(t, builder, "add", "-A")
	diff := []byte(releaseChainGit(t, builder, "diff", "--cached", "--no-color", "--no-ext-diff", "--binary"))
	if len(diff) == 0 {
		t.Fatal("no-identity fixture diff is empty")
	}
	manifest := m3workspace.CandidateManifest{
		SchemaVersion: 1, TaskID: "release-enforcement-no-identity-fixture", RepoRef: base.RepoRef,
		BaselineCommit: baseline, SingleRepo: true, GitlinkBumpIncluded: false,
		WriteSetDigest: base.WriteSetDigest, WriteSetAllow: append([]string(nil), base.WriteSetAllow...),
		WriteSetExclude: append([]string(nil), base.WriteSetExclude...),
		DefaultExcluded: append([]string(nil), base.DefaultExcluded...),
		Files:           []m3workspace.CandidateFile{{Path: mainRel, Status: "modified", Version: "sha256:" + releaseChainSHA256(updated)}},
		DiffSHA256:      releaseChainSHA256(diff), DiffBytes: len(diff),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("canonicalise no-identity manifest: %v", err)
	}
	return raw, diff
}

func releaseEnforceProduceInvalidResidue(t *testing.T, out, targetRepo string, manifestRaw, diffRaw []byte) releaseEnforceResidue {
	t.Helper()
	candDir := filepath.Join(out, "build-R-residue")
	if _, err := os.Stat(candDir); !os.IsNotExist(err) {
		t.Fatalf("residue build dir must be fresh: %v", err)
	}
	manifestPath := filepath.Join(candDir, "manifest.json")
	diffPath := filepath.Join(candDir, "candidate.diff")
	releaseChainWriteFile(t, manifestPath, manifestRaw)
	releaseChainWriteFile(t, diffPath, diffRaw)
	workRoot := filepath.Join(candDir, "work")
	recordDir := filepath.Join(candDir, "records")
	for _, dir := range []string{workRoot, recordDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	gopath := os.Getenv("GOPATH")
	gomodcache := os.Getenv("GOMODCACHE")
	if gomodcache == "" && gopath != "" {
		gomodcache = filepath.Join(gopath, "pkg", "mod")
	}
	cfg := buildartifact.Config{
		BaselineRepo: targetRepo, WorkRoot: workRoot, RecordDir: recordDir,
		ManifestPath: manifestPath, DiffPath: diffPath, GoBinary: releaseChainGoBinary(t),
		GOROOT: runtime.GOROOT(), GOCACHE: os.Getenv("GOCACHE"), GOPATH: gopath, GOMODCACHE: gomodcache,
	}
	_, err := buildartifact.Produce(context.Background(), cfg)
	if err == nil {
		t.Fatal("Produce unexpectedly accepted a candidate without build identity")
	}
	recordEntries, readErr := os.ReadDir(recordDir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(recordEntries) != 0 {
		t.Fatalf("ErrArtifactInvalid path wrote %d record files; want 0", len(recordEntries))
	}
	artifactPath := filepath.Join(workRoot, "artifact", "vera-agent-dev.exe")
	data, statErr := os.ReadFile(artifactPath)
	residue := releaseEnforceResidue{
		ProduceError: err.Error(), ErrorsIsArtifactInvalid: errors.Is(err, buildartifact.ErrArtifactInvalid),
		RecordFiles: len(recordEntries), WorkArtifactPath: artifactPath,
		WorkArtifactExists: statErr == nil,
	}
	if statErr == nil {
		residue.WorkArtifactBytes = int64(len(data))
		residue.WorkArtifactSHA256 = releaseChainSHA256(data)
		residue.ResidueDetected = true
	}
	return residue
}

func releaseEnforceNormalChain(t *testing.T, out, specPath string, auth *releaseChainAuthority, prodA, prodB releaseChainProduced, manifestAPath, manifestBPath string, keyB m3workspace.CandidateKey, taskB string, evidence map[string]releaseconsume.Evidence) (string, []releaseEnforceStep, releaseartifact.State) {
	t.Helper()
	root := filepath.Join(out, "release-normal-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("normal release root must be fresh: %v", err)
	}
	steps := []releaseEnforceStep{}
	code, stdout, stderr := runCLI(t, []string{"verify", "-root", root, "-manifest", manifestAPath, "-artifact", prodA.result.ArtifactPath}, auth)
	if code != 0 || stderr != "" {
		t.Fatalf("CLI verify A = (%d, %q, %q)", code, stdout, stderr)
	}
	var verified releaseartifact.VerifyResult
	if err := json.Unmarshal([]byte(stdout), &verified); err != nil || verified.Identity.BinarySHA256 != prodA.result.Record.BinarySHA256 ||
		verified.Identity.SourceTreeSHA256 != prodA.result.Record.SourceTreeSHA256 || verified.Identity.CandidateManifestSHA256 != prodA.result.Record.CandidateManifestSHA256 {
		t.Fatalf("CLI verify A output mismatch: %v %+v", err, verified)
	}
	steps = append(steps, releaseEnforceStep{Name: "cli_verify_A", ExitCode: code, OK: true, Stdout: stdout})

	code, stdout, stderr = runCLI(t, []string{"stage", "-root", root, "-manifest", manifestAPath, "-artifact", prodA.result.ArtifactPath}, auth)
	if code != 0 || stderr != "" {
		t.Fatalf("CLI stage A = (%d, %q, %q)", code, stdout, stderr)
	}
	var stagedA releaseartifact.StageResult
	if err := json.Unmarshal([]byte(stdout), &stagedA); err != nil || !stagedA.Created || !releaseEnforceIdentityMatches(stagedA.Identity, prodA.result.Record) {
		t.Fatalf("CLI stage A result = %v %+v", err, stagedA)
	}
	if data := releaseChainMustRead(t, releaseartifact.SlotArtifactPath(root, stagedA.Identity.SlotID)); releaseChainSHA256(data) != prodA.result.Record.BinarySHA256 {
		t.Fatal("staged slot A bytes differ from produced A record")
	}
	steps = append(steps, releaseEnforceStep{Name: "cli_stage_A", ExitCode: code, OK: true, Stdout: stdout, Detail: stagedA.Identity.SlotID})

	code, stdout, stderr = runCLI(t, []string{"activate", "-root", root, "-manifest", manifestAPath}, auth)
	if code != 0 || stderr != "" || !releaseEnforceActivateResult(t, stdout, prodA, nil) {
		t.Fatalf("CLI activate A = (%d, %q, %q)", code, stdout, stderr)
	}
	steps = append(steps, releaseEnforceStep{Name: "cli_activate_A", ExitCode: code, OK: true, Stdout: stdout})
	releaseChainReadback(t, root, specPath, prodA, evidence, "normal_readback_A")

	code, stdout, stderr = runCLI(t, []string{"stage", "-root", root, "-manifest", manifestBPath, "-artifact", prodB.result.ArtifactPath}, auth)
	if code != 0 || stderr != "" {
		t.Fatalf("CLI stage B = (%d, %q, %q)", code, stdout, stderr)
	}
	var stagedB releaseartifact.StageResult
	if err := json.Unmarshal([]byte(stdout), &stagedB); err != nil || !stagedB.Created || !releaseEnforceIdentityMatches(stagedB.Identity, prodB.result.Record) {
		t.Fatalf("CLI stage B result = %v %+v", err, stagedB)
	}
	if data := releaseChainMustRead(t, releaseartifact.SlotArtifactPath(root, stagedB.Identity.SlotID)); releaseChainSHA256(data) != prodB.result.Record.BinarySHA256 {
		t.Fatal("staged slot B bytes differ from produced B record")
	}
	steps = append(steps, releaseEnforceStep{Name: "cli_stage_B", ExitCode: code, OK: true, Stdout: stdout, Detail: stagedB.Identity.SlotID})

	// Evidence changes after B was staged: activation must re-query the
	// trusted source and refuse without changing any slot or pointer.
	auth.verifications[keyB.ManifestSHA256] = releaseChainOutcomeResult(keyB, taskB, m3verify.OutcomeFailed, true)
	activeBefore := releaseChainMustRead(t, filepath.Join(root, "active.json"))
	snapBefore := releaseChainSnapshot(t, root)
	code, stdout, stderr = runCLI(t, []string{"activate", "-root", root, "-manifest", manifestBPath}, auth)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "trusted fixed verification has not passed") {
		t.Fatalf("CLI activate B after evidence change = (%d, %q, %q); want verification refusal", code, stdout, stderr)
	}
	if after := releaseChainMustRead(t, filepath.Join(root, "active.json")); !bytes.Equal(activeBefore, after) {
		t.Fatal("activation refusal after evidence change changed active.json")
	}
	releaseChainAssertSnapshotEqual(t, "refused activation after evidence change", snapBefore, releaseChainSnapshot(t, root))
	steps = append(steps, releaseEnforceStep{Name: "cli_activate_B_refused_after_evidence_change", ExitCode: code, OK: true, Stderr: stderr})

	// Restore the trusted pass and activate B normally.
	auth.verifications[keyB.ManifestSHA256] = releaseChainPassedResult(keyB, taskB)
	code, stdout, stderr = runCLI(t, []string{"activate", "-root", root, "-manifest", manifestBPath}, auth)
	if code != 0 || stderr != "" || !releaseEnforceActivateResult(t, stdout, prodB, &prodA) {
		t.Fatalf("CLI activate B after restoring evidence = (%d, %q, %q)", code, stdout, stderr)
	}
	steps = append(steps, releaseEnforceStep{Name: "cli_activate_B", ExitCode: code, OK: true, Stdout: stdout})
	releaseChainReadback(t, root, specPath, prodB, evidence, "normal_readback_B")

	// Known-good emergency rollback must not consult the mutable evidence of
	// the current release. B was qualified when it entered history; after its
	// current evidence changes, rollback to the previous known-good A stays
	// available.
	auth.verifications[keyB.ManifestSHA256] = releaseChainOutcomeResult(keyB, taskB, m3verify.OutcomeFailed, true)
	code, stdout, stderr = runCLI(t, []string{"rollback", "-root", root}, auth)
	if code != 0 || stderr != "" || !releaseEnforceActivateResult(t, stdout, prodA, nil) {
		t.Fatalf("CLI emergency rollback A with current B evidence failed = (%d, %q, %q)", code, stdout, stderr)
	}
	steps = append(steps, releaseEnforceStep{Name: "cli_rollback_to_A_after_current_B_evidence_failed", ExitCode: code, OK: true, Stdout: stdout})
	releaseChainReadback(t, root, specPath, prodA, evidence, "normal_readback_rollback_A")

	// Rollback cannot make the failed-evidence B active again: a new Activate
	// re-queries its trusted verification source.
	activeBefore = releaseChainMustRead(t, filepath.Join(root, "active.json"))
	snapBefore = releaseChainSnapshot(t, root)
	code, stdout, stderr = runCLI(t, []string{"activate", "-root", root, "-manifest", manifestBPath}, auth)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "trusted fixed verification has not passed") {
		t.Fatalf("CLI reactivate B with failed evidence = (%d, %q, %q); want refusal", code, stdout, stderr)
	}
	if after := releaseChainMustRead(t, filepath.Join(root, "active.json")); !bytes.Equal(activeBefore, after) {
		t.Fatal("reactivation refusal changed active.json")
	}
	releaseChainAssertSnapshotEqual(t, "reactivation refusal", snapBefore, releaseChainSnapshot(t, root))
	steps = append(steps, releaseEnforceStep{Name: "cli_reactivate_B_refused_while_current_evidence_failed", ExitCode: code, OK: true, Stderr: stderr})

	state := releaseChainState(t, root)
	if state.Active == nil || !releaseChainSlotMatches(*state.Active, prodA) || state.Previous != nil {
		t.Fatalf("normal chain final state = %+v; want active A with no previous", state)
	}
	return root, steps, state
}

func releaseEnforceActivateResult(t *testing.T, stdout string, active releaseChainProduced, previous *releaseChainProduced) bool {
	t.Helper()
	var got releaseartifact.ActivateResult
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("decode activate output: %v", err)
	}
	if !releaseChainSlotMatches(got.Active, active) {
		return false
	}
	if previous == nil {
		return got.Previous == nil
	}
	return got.Previous != nil && releaseChainSlotMatches(*got.Previous, *previous)
}

func releaseEnforceZeroMatchObservation(t *testing.T, root string, auth releaseartifact.TrustedAuthority, prod releaseChainProduced, manifestPath string) releaseEnforceObservation {
	t.Helper()
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("zero-match release root must be fresh: %v", err)
	}
	obs := releaseEnforceObservation{}
	obs.StageExit, obs.StageStdout, obs.StageStderr = runCLI(t, []string{"stage", "-root", root, "-manifest", manifestPath, "-artifact", prod.result.ArtifactPath}, auth)
	if obs.StageExit != 1 || obs.StageStdout != "" {
		t.Fatalf("CLI stage zero-match candidate = (%d, %q, %q); want exit 1 refusal with empty stdout", obs.StageExit, obs.StageStdout, obs.StageStderr)
	}
	if !strings.Contains(obs.StageStderr, "trusted fixed verification has not passed") {
		t.Fatalf("zero-match stage refusal stderr = %q; want fixed verification refusal", obs.StageStderr)
	}
	obs.RefusedStage = true
	obs.RefusalMentionsNotPassed = true
	if _, err := os.Stat(filepath.Join(root, "active.json")); !os.IsNotExist(err) {
		t.Fatalf("refused zero-match stage created active.json: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(root, releaseartifact.SlotsDirName))
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("inspect slots after zero-match refusal: %v", err)
	}
	obs.SlotEntries = len(entries)
	if obs.SlotEntries != 0 {
		t.Fatalf("refused zero-match stage created %d slot entries", obs.SlotEntries)
	}
	obs.ActivePointerExists = false
	return obs
}

func releaseEnforceRefusalMissingRecord(t *testing.T, out string, reviewZ releaseChainReview, keyZ m3workspace.CandidateKey, manifestPath string, prodZ releaseChainProduced) releaseEnforceStep {
	t.Helper()
	root := filepath.Join(out, "release-missing-record-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("missing-record root must be fresh: %v", err)
	}
	auth := &releaseChainAuthority{
		reviews: map[string]releaseChainReview{keyZ.ManifestSHA256: reviewZ},
		builds:  map[string]releaseartifact.BuildRecord{},
	}
	code, stdout, stderr := runCLI(t, []string{"stage", "-root", root, "-manifest", manifestPath, "-artifact", prodZ.result.ArtifactPath}, auth)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "trusted build record is invalid") || !strings.Contains(stderr, "no real build record for candidate") {
		t.Fatalf("missing BuildRecord stage = (%d, %q, %q); want refusal", code, stdout, stderr)
	}
	releaseEnforceAssertNoReleaseState(t, root, "missing BuildRecord")
	return releaseEnforceStep{Name: "stage_refuses_missing_build_record", ExitCode: code, OK: true, Stdout: stdout, Stderr: stderr}
}

func releaseEnforceRefusalTamperedArtifact(t *testing.T, out, specPath string, auth releaseartifact.TrustedAuthority, prodZ releaseChainProduced, manifestPath string) releaseEnforceStep {
	t.Helper()
	root := filepath.Join(out, "release-tampered-artifact-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("tampered-artifact root must be fresh: %v", err)
	}
	original := releaseChainMustRead(t, prodZ.result.ArtifactPath)
	tampered := append([]byte(nil), original...)
	tampered[len(tampered)-1] ^= 0xff
	tamperedPath := filepath.Join(out, "tampered-zero-match-artifact.exe")
	releaseChainWriteFile(t, tamperedPath, tampered)
	code, stdout, stderr := runCLI(t, []string{"stage", "-root", root, "-manifest", manifestPath, "-artifact", tamperedPath}, auth)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "artifact digest or byte length differs from trusted build record") {
		t.Fatalf("tampered artifact stage = (%d, %q, %q); want ErrArtifactHash refusal", code, stdout, stderr)
	}
	releaseEnforceAssertNoReleaseState(t, root, "tampered artifact")
	return releaseEnforceStep{Name: "stage_refuses_tampered_artifact", ExitCode: code, OK: true, Stdout: stdout, Stderr: stderr}
}

func releaseEnforceAssertNoReleaseState(t *testing.T, root, label string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, "active.json")); !os.IsNotExist(err) {
		t.Fatalf("%s: refusal created active.json: %v", label, err)
	}
	entries, err := os.ReadDir(filepath.Join(root, releaseartifact.SlotsDirName))
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("%s: read slots: %v", label, err)
	}
	if len(entries) != 0 {
		t.Fatalf("%s: refusal created %d slot entries", label, len(entries))
	}
}

func releaseEnforceRefusalMissingVerification(t *testing.T, out string, auth *releaseChainAuthority, prodA releaseChainProduced, manifestPath string) releaseEnforceStep {
	t.Helper()
	root := filepath.Join(out, "release-missing-verification-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("missing-verification root must be fresh: %v", err)
	}
	noVerification := &releaseChainAuthority{
		reviews: auth.reviews, builds: auth.builds, verifications: map[string]m3verify.Result{},
	}
	code, stdout, stderr := runCLI(t, []string{"stage", "-root", root, "-manifest", manifestPath, "-artifact", prodA.result.ArtifactPath}, noVerification)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "trusted fixed verification evidence is missing") {
		t.Fatalf("missing fixed verification stage = (%d, %q, %q); want ErrVerificationMissing refusal", code, stdout, stderr)
	}
	releaseEnforceAssertNoReleaseState(t, root, "missing fixed verification")
	return releaseEnforceStep{Name: "stage_refuses_missing_fixed_verification", ExitCode: code, OK: true, Stdout: stdout, Stderr: stderr}
}

func TestReleaseProductEntryEnforcementObservation(t *testing.T) {
	out := releaseEnforceOutDir(t)
	targetRepo := strings.TrimSpace(os.Getenv("RELEASE_ENFORCE_TARGET_REPO"))
	baseline := strings.TrimSpace(os.Getenv("RELEASE_ENFORCE_BASELINE"))
	if targetRepo == "" || baseline == "" {
		t.Fatal("RELEASE_ENFORCE_TARGET_REPO and RELEASE_ENFORCE_BASELINE are required")
	}
	moduleRoot := releaseChainModuleRoot(t)
	releaseChainCheckTargetRepo(t, targetRepo, baseline)

	positiveDir := filepath.Join(out, "e2e-positive")
	releaseChainRunSelfE2E(t, moduleRoot, positiveDir, targetRepo, baseline, "TestSelfSourceSingleTurnE2E")
	bundleA := releaseChainLoadBundle(t, positiveDir)
	releaseChainRequireVerifiedPassed(t, bundleA)
	zeroDir := filepath.Join(out, "e2e-zero-match")
	releaseChainRunSelfE2E(t, moduleRoot, zeroDir, targetRepo, baseline, "TestSelfSourceZeroMatchedTestsNeverPassFixedVerification")
	bundleZ := releaseChainLoadBundle(t, zeroDir)
	releaseEnforceRequireZeroMatchFailed(t, bundleZ)
	releaseChainCheckTargetRepo(t, targetRepo, baseline)

	prodA := releaseChainProduce(t, out, "A", targetRepo, bundleA.manifestRaw, bundleA.diffRaw)
	manifestA, keyA := releaseChainManifestKey(t, bundleA.manifestRaw)
	if keyA != bundleA.doc.Candidate.Key || prodA.result.CandidateKey != keyA {
		t.Fatal("produced A key does not equal self-source verified key")
	}
	prodZ := releaseChainProduce(t, out, "Z", targetRepo, bundleZ.manifestRaw, bundleZ.diffRaw)
	manifestZ, keyZ := releaseChainManifestKey(t, bundleZ.manifestRaw)
	if keyZ != bundleZ.doc.Candidate.Key || prodZ.result.CandidateKey != keyZ {
		t.Fatal("produced Z key does not equal zero-match failed-verification key")
	}
	manifestBRaw, diffBRaw := releaseChainMakeCandidateB(t, targetRepo, baseline, manifestA, bundleA.diffRaw)
	manifestB, keyB := releaseChainManifestKey(t, manifestBRaw)
	prodB := releaseChainProduce(t, out, "B", targetRepo, manifestBRaw, diffBRaw)
	if manifestB.TaskID == manifestA.TaskID || keyB.ManifestSHA256 == keyA.ManifestSHA256 {
		t.Fatal("B must be a distinct candidate from A")
	}
	residueManifest, residueDiff := releaseEnforceMakeNoIdentityCandidate(t, targetRepo, baseline, manifestA)
	residue := releaseEnforceProduceInvalidResidue(t, out, targetRepo, residueManifest, residueDiff)
	if !residue.ErrorsIsArtifactInvalid {
		t.Fatalf("no-identity Produce error %q; want errors.Is ErrArtifactInvalid", residue.ProduceError)
	}

	reviewA := releaseChainMakeReview(t, bundleA.manifestRaw, keyA, manifestA.TaskID)
	reviewB := releaseChainMakeReview(t, releaseChainMustRead(t, prodB.manifestPath), keyB, manifestB.TaskID)
	reviewZ := releaseChainMakeReview(t, bundleZ.manifestRaw, keyZ, manifestZ.TaskID)
	auth := &releaseChainAuthority{
		reviews: map[string]releaseChainReview{keyA.ManifestSHA256: reviewA, keyB.ManifestSHA256: reviewB, keyZ.ManifestSHA256: reviewZ},
		builds:  map[string]releaseartifact.BuildRecord{keyA.ManifestSHA256: prodA.result.Record, keyB.ManifestSHA256: prodB.result.Record, keyZ.ManifestSHA256: prodZ.result.Record},
		verifications: map[string]m3verify.Result{
			keyA.ManifestSHA256: bundleA.verified,
			keyB.ManifestSHA256: releaseChainPassedResult(keyB, manifestB.TaskID),
			keyZ.ManifestSHA256: bundleZ.verified,
		},
	}
	specPath := filepath.Join(out, "consumer-spec.json")
	evidenceAB := releaseChainEvidenceMap(prodA, prodB)
	_, normalSteps, finalState := releaseEnforceNormalChain(t, out, specPath, auth, prodA, prodB, prodA.manifestPath, prodB.manifestPath, keyB, manifestB.TaskID, evidenceAB)
	zeroObs := releaseEnforceZeroMatchObservation(t, filepath.Join(out, "release-zero-match-root"), auth, prodZ, prodZ.manifestPath)
	missingStep := releaseEnforceRefusalMissingRecord(t, out, reviewZ, keyZ, prodZ.manifestPath, prodZ)
	tamperedStep := releaseEnforceRefusalTamperedArtifact(t, out, specPath, auth, prodA, prodA.manifestPath)
	missingVerificationStep := releaseEnforceRefusalMissingVerification(t, out, auth, prodA, prodA.manifestPath)

	report := releaseEnforceReport{
		SchemaVersion: 1,
		Kind:          "real production build/Stage entry observation with synthetic non-human authority, scripted model and test-only candidates; no production authority or sign-off",
		Baseline:      baseline,
		ContractBasis: []string{
			"Release gate: Stage and Activate require a fresh trusted fixed-verification pass bound to the same candidate; missing, failed, cancelled, unknown, stale, misbound and read-failure evidence is refused",
			"Source predicate and slot rules: trusted review source predicate + immutable slots + read-only consume; failed candidates remain reviewable and known-good emergency rollback is retained",
			"m3verify freshness is reused without a wall-clock age limit: Binds(candidate) and Passed() (OutcomePassed, no unresolved, CandidateStillCurrent)",
			"Rollback keeps its recorded previous-slot-only restoration and does not consult mutable verification evidence; only gated Stage/Activate can put a slot into the rollback history",
		},
		Candidates: map[string]releaseEnforceCandidateReport{
			"A": releaseEnforceCandidate(bundleA, prodA, true),
			"B": releaseEnforceOfflineCandidate(manifestB.TaskID, prodB, releaseChainPassedResult(keyB, manifestB.TaskID)),
			"Z": releaseEnforceCandidate(bundleZ, prodZ, false),
		},
		NormalChain: normalSteps, ZeroMatchObservation: zeroObs,
		Refusals:           []releaseEnforceStep{missingStep, tamperedStep, missingVerificationStep},
		ErrArtifactInvalid: residue, FinalActive: finalState.Active, FinalPrevious: finalState.Previous,
		Notes: []string{
			"Z is the scripted zero-match negative candidate: host fixed verification failed required_stdout_missing (exit 0, zero matched tests), while its artifact still carries the valid vera-agent-dev -version identity.",
			"With the verification gate, real Stage refuses Z with ErrVerificationNotPassed; no slot or active pointer is created and no artifact is executed.",
			"After B is staged with valid evidence, mutating its trusted verification to failed makes Activate B refuse and leaves active.json and every slot byte unchanged; restoring evidence lets activation succeed; after B is active, emergency Rollback to known-good A still succeeds even when B's current evidence has changed, while reactivating B refuses.",
			"All authority/review material is a test-only non-human fixture; no human sign-off, production authority, service start, install switch or network call occurred.",
			"B is an offline fixture candidate from the same baseline; its trusted verification record is a synthetic non-human passed fixture bound to keyB, used only for the normal independent readback/rollback comparison and not claimed to be self-source verified.",
		},
	}
	releaseChainWriteJSON(t, filepath.Join(out, "release-enforcement-report.json"), report)
	if zeroObs.StageExit != 1 || zeroObs.AcceptedIntoSlot || !zeroObs.RefusedStage || zeroObs.SlotEntries != 0 || zeroObs.ActivePointerExists {
		t.Fatalf("zero-match refusal observation is inconsistent: %+v", zeroObs)
	}
	t.Logf("RELEASE_GATE_OBSERVED zero_match_stage_exit=%d refused=%t accepted_into_slot=%t slot_entries=%d refusals=%d residue=%t residue_bytes=%d", zeroObs.StageExit, zeroObs.RefusedStage, zeroObs.AcceptedIntoSlot, zeroObs.SlotEntries, len(report.Refusals), residue.ResidueDetected, residue.WorkArtifactBytes)
}
