// SPDX-License-Identifier: Apache-2.0

package main

// Cross-module release-chain acceptance. It starts from a candidate produced
// by the scripted self-source M3 run whose host fixed verification passed,
// builds that exact candidate with the offline build-side producer, and drives
// the explicit release-slot state machine with real produced records plus an
// explicitly non-human test authority. Fresh helper processes perform every
// read-only resolution. This is a local, non-authoritative fixture: it grants
// no production authority, creates no real human review and switches no
// installed release.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseconsume"
)

type releaseChainCandidateDoc struct {
	Outcome   string `json:"outcome"`
	Candidate struct {
		Key        m3workspace.CandidateKey      `json:"key"`
		Manifest   m3workspace.CandidateManifest `json:"manifest"`
		Diff       string                        `json:"diff"`
		DiffSHA256 string                        `json:"diff_sha256"`
		Files      []m3workspace.CandidateFile   `json:"files"`
	} `json:"candidate"`
}

type releaseChainEvidenceDoc struct {
	Outcome   string                   `json:"outcome"`
	TaskID    string                   `json:"task_id"`
	Candidate m3workspace.CandidateKey `json:"candidate"`
	Classes   map[string]struct {
		Status  string          `json:"status"`
		Digest  string          `json:"digest,omitempty"`
		Content json.RawMessage `json:"content,omitempty"`
	} `json:"classes"`
}

type releaseChainOutcomesFile struct {
	ExitCode          int  `json:"exit_code"`
	TargetPassedCount int  `json:"target_passed_count"`
	TargetFailedCount int  `json:"target_failed_count"`
	ZeroMatchedTests  bool `json:"zero_matched_tests"`
}

type releaseChainBundle struct {
	doc         releaseChainCandidateDoc
	manifestRaw []byte
	diffRaw     []byte
	verified    m3verify.Result
	outcomes    releaseChainOutcomesFile
}

type releaseChainProduced struct {
	result       buildartifact.Result
	manifestPath string
	diffPath     string
	versionOut   string
}

type releaseChainStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type releaseChainReport struct {
	SchemaVersion int                                  `json:"schema_version"`
	Kind          string                               `json:"kind"`
	Baseline      string                               `json:"baseline"`
	SelfSource    releaseChainSelfSourceReport         `json:"self_source_verification"`
	Candidates    map[string]releaseChainCandidateInfo `json:"candidates"`
	Steps         []releaseChainStep                   `json:"steps"`
	Counts        releaseChainCounts                   `json:"counts"`
	FinalActive   *releaseartifact.SlotRef             `json:"final_active,omitempty"`
	FinalPrevious *releaseartifact.SlotRef             `json:"final_previous,omitempty"`
	Notes         []string                             `json:"notes"`
}

type releaseChainSelfSourceReport struct {
	TaskID            string                   `json:"task_id"`
	CandidateKey      m3workspace.CandidateKey `json:"candidate_key"`
	Outcome           m3verify.Outcome         `json:"outcome"`
	Passed            bool                     `json:"passed"`
	TargetPassed      int                      `json:"target_passed_count"`
	TargetFailed      int                      `json:"target_failed_count"`
	ZeroMatchedTests  bool                     `json:"zero_matched_tests"`
	VerificationEntry *int                     `json:"verification_exit_code,omitempty"`
}

type releaseChainNegativeGateReport struct {
	CandidateKey     m3workspace.CandidateKey `json:"candidate_key"`
	VerificationOut  m3verify.Outcome         `json:"verification_outcome"`
	VerificationPass bool                     `json:"verification_passed"`
	RefusedBeforeRun bool                     `json:"refused_before_build_or_release"`
	BuildDirAbsent   bool                     `json:"build_dir_absent"`
	ReleaseDirAbsent bool                     `json:"release_dir_absent"`
}

type releaseChainCandidateInfo struct {
	TaskID             string `json:"task_id"`
	ManifestSHA256     string `json:"manifest_sha256"`
	SourceRevision     string `json:"source_revision"`
	SourceTreeSHA256   string `json:"source_tree_sha256"`
	GoVersion          string `json:"go_version"`
	BinarySHA256       string `json:"binary_sha256"`
	BinaryBytes        int64  `json:"binary_bytes"`
	VersionOutputSHA   string `json:"version_output_sha256"`
	SelfSourceVerified bool   `json:"self_source_verified"`
}

type releaseChainCounts struct {
	FreshProcessReadbacks int `json:"fresh_process_readbacks"`
	VersionRuns           int `json:"version_executions"`
	Refusals              int `json:"refusals"`
}

func releaseChainGoBinary(t *testing.T) string {
	t.Helper()
	name := "go"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidate := filepath.Join(runtime.GOROOT(), "bin", name)
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}
	path, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("local Go toolchain not found: %v", err)
	}
	return path
}

func releaseChainOutDir(t *testing.T) string {
	t.Helper()
	if os.Getenv("RELEASE_CHAIN_E2E") != "1" {
		t.Skip("RELEASE_CHAIN_E2E not set; self-source release-chain acceptance not requested")
	}
	out := strings.TrimSpace(os.Getenv("RELEASE_CHAIN_E2E_OUT"))
	if out == "" || !filepath.IsAbs(out) {
		t.Fatal("RELEASE_CHAIN_E2E_OUT must be an absolute fresh output directory")
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatalf("create chain output directory: %v", err)
	}
	return filepath.Clean(out)
}

func releaseChainModuleRoot(t *testing.T) string {
	t.Helper()
	if root := strings.TrimSpace(os.Getenv("RELEASE_CHAIN_MODULE_ROOT")); root != "" {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			return root
		}
		t.Fatalf("RELEASE_CHAIN_MODULE_ROOT has no go.mod: %s", root)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(cwd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root %s is not a Go module root: %v", root, err)
	}
	return root
}

func releaseChainGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, repo, err, out)
	}
	return string(out)
}

func releaseChainCheckTargetRepo(t *testing.T, repo, baseline string) {
	t.Helper()
	if !filepath.IsAbs(repo) {
		t.Fatalf("target repo must be absolute: %q", repo)
	}
	if got := strings.TrimSpace(releaseChainGit(t, repo, "rev-parse", "HEAD")); got != baseline {
		t.Fatalf("target repo HEAD = %s; want baseline %s", got, baseline)
	}
	if status := strings.TrimSpace(releaseChainGit(t, repo, "status", "--porcelain=v1", "--untracked-files=all")); status != "" {
		t.Fatalf("target repo must be clean after fixture runs: %q", status)
	}
}

func releaseChainSelfE2EEnv(base []string, outDir, targetRepo, baseline string) []string {
	env := make([]string, 0, len(base)+4)
	for _, entry := range base {
		key := strings.ToUpper(strings.SplitN(entry, "=", 2)[0])
		if strings.HasPrefix(key, "SELFE2E_") || key == "GOMODCACHE" {
			continue
		}
		env = append(env, entry)
	}
	return append(env,
		"SELFE2E_RUN=1", "SELFE2E_OUT="+outDir,
		"SELFE2E_TARGET_REPO="+targetRepo, "SELFE2E_BASELINE="+baseline)
}

func releaseChainRunSelfE2E(t *testing.T, moduleRoot, outDir, targetRepo, baseline, testName string) {
	t.Helper()
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatalf("create self-source output %s: %v", outDir, err)
	}
	cmd := exec.Command(releaseChainGoBinary(t), "test", "-count=1", "-v", "-run", "^"+testName+"$", "./cmd/vera-agent-dev")
	cmd.Dir = moduleRoot
	cmd.Env = releaseChainSelfE2EEnv(os.Environ(), outDir, targetRepo, baseline)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	runErr := cmd.Run()
	releaseChainWriteFile(t, filepath.Join(outDir, "inner-test.log"), output.Bytes())
	if runErr != nil {
		t.Fatalf("self-source E2E %s failed: %v\n%s", testName, runErr, releaseChainTail(output.Bytes(), 8000))
	}
}

func releaseChainLoadBundle(t *testing.T, dir string) releaseChainBundle {
	t.Helper()
	var doc releaseChainCandidateDoc
	releaseChainReadJSON(t, filepath.Join(dir, "candidate.json"), &doc)
	if doc.Outcome != "found" {
		t.Fatalf("candidate outcome = %q; want found", doc.Outcome)
	}
	manifestRaw, err := json.MarshalIndent(doc.Candidate.Manifest, "", "  ")
	if err != nil {
		t.Fatalf("canonicalise candidate manifest: %v", err)
	}
	if got := releaseChainSHA256(manifestRaw); got != doc.Candidate.Key.ManifestSHA256 {
		t.Fatalf("canonical manifest digest = %s; key says %s", got, doc.Candidate.Key.ManifestSHA256)
	}
	derived := m3workspace.Candidate{
		TaskID: doc.Candidate.Manifest.TaskID, BaselineCommit: doc.Candidate.Manifest.BaselineCommit,
		RepoRef: doc.Candidate.Manifest.RepoRef, DiffSHA256: doc.Candidate.Manifest.DiffSHA256,
		ManifestJSON: manifestRaw,
	}
	if derived.Key() != doc.Candidate.Key {
		t.Fatalf("derived candidate key differs from E2E key: %+v vs %+v", derived.Key(), doc.Candidate.Key)
	}
	diffRaw := releaseChainMustRead(t, filepath.Join(dir, "candidate-diff.patch"))
	if len(diffRaw) != doc.Candidate.Manifest.DiffBytes || releaseChainSHA256(diffRaw) != doc.Candidate.Manifest.DiffSHA256 {
		t.Fatalf("saved candidate diff does not match manifest digest/length")
	}
	if string(diffRaw) != doc.Candidate.Diff || releaseChainSHA256(diffRaw) != doc.Candidate.Key.DiffSHA256 {
		t.Fatalf("saved candidate diff does not match the candidate view")
	}
	var evidence releaseChainEvidenceDoc
	releaseChainReadJSON(t, filepath.Join(dir, "evidence.json"), &evidence)
	class, ok := evidence.Classes["verification"]
	if !ok || class.Status != "present" {
		t.Fatalf("verification evidence class is missing or not present: %+v", class)
	}
	var verified m3verify.Result
	if err := json.Unmarshal(class.Content, &verified); err != nil {
		t.Fatalf("decode fixed verification result: %v", err)
	}
	if class.Digest != verified.ResultSHA256 || verified.ResultSHA256 == "" {
		t.Fatalf("verification evidence digest %q != result_sha256 %q", class.Digest, verified.ResultSHA256)
	}
	if evidence.Candidate != doc.Candidate.Key || verified.Candidate != doc.Candidate.Key || !verified.Binds(doc.Candidate.Key) {
		t.Fatalf("verification result is not bound to the E2E candidate key")
	}
	var outcomes releaseChainOutcomesFile
	releaseChainReadJSON(t, filepath.Join(dir, "target-outcomes.json"), &outcomes)
	return releaseChainBundle{doc: doc, manifestRaw: manifestRaw, diffRaw: diffRaw, verified: verified, outcomes: outcomes}
}

func releaseChainRequireVerifiedPassed(t *testing.T, bundle releaseChainBundle) {
	t.Helper()
	if bundle.verified.Outcome != m3verify.OutcomePassed || !bundle.verified.Passed() {
		t.Fatalf("positive self-source verification = outcome %q passed=%t; want candidate-bound passed", bundle.verified.Outcome, bundle.verified.Passed())
	}
	if bundle.verified.TaskID != bundle.doc.Candidate.Key.TaskID || !bundle.verified.CandidateStillCurrent || len(bundle.verified.Unresolved) != 0 {
		t.Fatalf("positive verification binding is not current/clean: task=%q stillCurrent=%t unresolved=%v", bundle.verified.TaskID, bundle.verified.CandidateStillCurrent, bundle.verified.Unresolved)
	}
	if len(bundle.verified.Entries) != 1 || bundle.verified.Entries[0].Status != m3verify.EntryPassed ||
		bundle.verified.Entries[0].ExitCode == nil || *bundle.verified.Entries[0].ExitCode != 0 {
		t.Fatalf("positive verification entries are not one passed exit-0 entry: %+v", bundle.verified.Entries)
	}
	if bundle.outcomes.TargetPassedCount != 3 || bundle.outcomes.TargetFailedCount != 0 ||
		bundle.outcomes.ZeroMatchedTests || bundle.outcomes.ExitCode != 0 {
		t.Fatalf("positive target outcomes = %+v; want 3 passed, 0 failed, non-zero matches, exit 0", bundle.outcomes)
	}
}

func releaseChainRequireVerifiedFailed(t *testing.T, bundle releaseChainBundle) {
	t.Helper()
	if bundle.verified.Outcome != m3verify.OutcomeFailed || bundle.verified.Passed() {
		t.Fatalf("negative self-source verification = outcome %q passed=%t; want failed/not passed", bundle.verified.Outcome, bundle.verified.Passed())
	}
	if len(bundle.verified.Entries) != 1 || bundle.verified.Entries[0].Status != m3verify.EntryFailed {
		t.Fatalf("negative verification entries are not one failed entry: %+v", bundle.verified.Entries)
	}
	if bundle.outcomes.TargetFailedCount == 0 {
		t.Fatalf("negative target outcomes report no failed target: %+v", bundle.outcomes)
	}
}

// releaseChainGateVerified is the local driver precondition, not a product
// release gate: a candidate whose fixed verification did not pass is never
// handed to the build or release fixture.
func releaseChainGateVerified(result m3verify.Result) error {
	if result.Outcome != m3verify.OutcomePassed || !result.Passed() {
		return fmt.Errorf("fixed verification did not pass (outcome=%s)", result.Outcome)
	}
	return nil
}

func releaseChainProduce(t *testing.T, outDir, label, targetRepo string, manifestRaw, diffRaw []byte) releaseChainProduced {
	t.Helper()
	candDir := filepath.Join(outDir, "build-"+label)
	if _, err := os.Stat(candDir); !os.IsNotExist(err) {
		t.Fatalf("candidate build dir %s must be fresh: %v", candDir, err)
	}
	manifestPath := filepath.Join(candDir, "manifest.json")
	diffPath := filepath.Join(candDir, "candidate.diff")
	releaseChainWriteFile(t, manifestPath, manifestRaw)
	releaseChainWriteFile(t, diffPath, diffRaw)
	workRoot := filepath.Join(candDir, "work")
	recordDir := filepath.Join(candDir, "records")
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(recordDir, 0o700); err != nil {
		t.Fatal(err)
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
	result, err := buildartifact.Produce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("buildartifact.Produce %s: %v", label, err)
	}
	options := buildartifact.VerifyOptions{
		RecordPath: result.RecordPath, ManifestPath: manifestPath,
		ArtifactPath: result.ArtifactPath, SourceTreeDir: result.SourceTreeDir,
	}
	verified, err := buildartifact.ReadOnlyVerify(options)
	if err != nil || verified != result.Record {
		t.Fatalf("buildartifact.ReadOnlyVerify %s = (%+v, %v); want %+v", label, verified, err, result.Record)
	}
	out, err := exec.Command(result.ArtifactPath, "-version").CombinedOutput()
	if err != nil {
		t.Fatalf("produced artifact %s -version failed: %v; output=%q", label, err, out)
	}
	want := releaseChainExpectedVersion(result.Record)
	if string(out) != want {
		t.Fatalf("produced artifact %s -version = %q; want %q", label, out, want)
	}
	if result.Record.CandidateManifestSHA256 != result.CandidateKey.ManifestSHA256 ||
		result.Record.SourceRevision != result.CandidateKey.BaselineCommit ||
		result.Record.SourceTreeSHA256 != result.SourceTreeSHA256 ||
		result.Record.GoVersion != runtime.Version() {
		t.Fatalf("produced %s build record is not bound to its candidate/tree/version: %+v", label, result.Record)
	}
	return releaseChainProduced{result: result, manifestPath: manifestPath, diffPath: diffPath, versionOut: string(out)}
}

func releaseChainMakeCandidateB(t *testing.T, targetRepo, baseline string, aManifest m3workspace.CandidateManifest, aDiffRaw []byte) ([]byte, []byte) {
	t.Helper()
	builder := filepath.Join(t.TempDir(), "vera-agent")
	clone := exec.Command("git", "clone", "--quiet", "--no-hardlinks", targetRepo, builder)
	clone.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := clone.CombinedOutput(); err != nil {
		t.Fatalf("clone offline builder baseline: %v\n%s", err, out)
	}
	releaseChainGit(t, builder, "checkout", "--quiet", "--detach", baseline)
	aDiffPath := filepath.Join(t.TempDir(), "candidate-a.diff")
	releaseChainWriteFile(t, aDiffPath, aDiffRaw)
	releaseChainGit(t, builder, "apply", "--whitespace=nowarn", aDiffPath)
	if status := strings.TrimSpace(releaseChainGit(t, builder, "status", "--porcelain=v1", "--untracked-files=all")); status != "" {
		// Candidate B is built on the self-source fix plus one offline fixture
		// edit, so its working tree is expected to differ from the baseline.
		if !strings.Contains(status, "cmd/vera-agent-dev/main.go") || !strings.Contains(status, "cmd/vera-agent-dev/version.go") {
			t.Fatalf("candidate B builder status is unexpected: %q", status)
		}
	}
	const mainRel = "cmd/vera-agent-dev/main.go"
	const versionRel = "cmd/vera-agent-dev/version.go"
	const oldText = "this host is development-only, loopback-only and access-file-scoped"
	const newText = oldText + " (release-chain offline fixture B)"
	mainPath := filepath.Join(builder, filepath.FromSlash(mainRel))
	content := releaseChainMustRead(t, mainPath)
	if bytes.Count(content, []byte(oldText)) != 1 {
		t.Fatalf("candidate B anchor occurs %d times in %s; want 1", bytes.Count(content, []byte(oldText)), mainRel)
	}
	updated := bytes.Replace(content, []byte(oldText), []byte(newText), 1)
	releaseChainWriteFile(t, mainPath, updated)
	versionContent := releaseChainMustRead(t, filepath.Join(builder, filepath.FromSlash(versionRel)))
	releaseChainGit(t, builder, "add", "-A")
	diff := releaseChainGit(t, builder, "diff", "--cached", "--no-color", "--no-ext-diff", "--binary")
	diffRaw := []byte(diff)
	if len(diffRaw) == 0 || len(diffRaw) > 1<<20 {
		t.Fatalf("candidate B diff length %d is outside (0, 1MiB]", len(diffRaw))
	}
	manifest := m3workspace.CandidateManifest{
		SchemaVersion: 1, TaskID: "release-chain-offline-fixture-b", RepoRef: aManifest.RepoRef,
		BaselineCommit: baseline, SingleRepo: true, GitlinkBumpIncluded: false,
		WriteSetDigest: aManifest.WriteSetDigest, WriteSetAllow: append([]string(nil), aManifest.WriteSetAllow...),
		WriteSetExclude: append([]string(nil), aManifest.WriteSetExclude...),
		DefaultExcluded: append([]string(nil), aManifest.DefaultExcluded...),
		Files: []m3workspace.CandidateFile{
			{Path: mainRel, Status: "modified", Version: "sha256:" + releaseChainSHA256(updated)},
			{Path: versionRel, Status: "added", Version: "sha256:" + releaseChainSHA256(versionContent)},
		},
		DiffSHA256: releaseChainSHA256(diffRaw), DiffBytes: len(diffRaw),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("canonicalise candidate B manifest: %v", err)
	}
	return raw, diffRaw
}

func releaseChainManifestKey(t *testing.T, manifestRaw []byte) (m3workspace.CandidateManifest, m3workspace.CandidateKey) {
	t.Helper()
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	candidate := m3workspace.Candidate{
		TaskID: manifest.TaskID, BaselineCommit: manifest.BaselineCommit, RepoRef: manifest.RepoRef,
		DiffSHA256: manifest.DiffSHA256, ManifestJSON: manifestRaw,
	}
	key := candidate.Key()
	if key.Zero() || key.ManifestSHA256 != releaseChainSHA256(manifestRaw) {
		t.Fatalf("manifest key is zero or not content-addressed: %+v", key)
	}
	return manifest, key
}

func releaseChainStage(t *testing.T, root string, auth releaseartifact.TrustedAuthority, manifestPath string, prod releaseChainProduced) releaseartifact.StageResult {
	t.Helper()
	store, err := releaseartifact.Open(root, auth, releaseChainScope)
	if err != nil {
		t.Fatalf("releaseartifact.Open(stage): %v", err)
	}
	staged, stageErr := store.Stage(context.Background(), manifestPath, prod.result.ArtifactPath)
	closeErr := store.Close()
	if stageErr != nil || closeErr != nil {
		t.Fatalf("Stage = (%+v, %v); close=%v", staged, stageErr, closeErr)
	}
	record := prod.result.Record
	if !staged.Created || staged.Identity.SlotID != releaseartifact.SlotIDFor(record.BinarySHA256) ||
		staged.Identity.BinarySHA256 != record.BinarySHA256 || staged.Identity.BinaryBytes != record.BinaryBytes ||
		staged.Identity.CandidateManifestSHA256 != record.CandidateManifestSHA256 ||
		staged.Identity.SourceRevision != record.SourceRevision || staged.Identity.SourceTreeSHA256 != record.SourceTreeSHA256 ||
		staged.Identity.GoVersion != record.GoVersion {
		t.Fatalf("staged identity does not bind the produced record: %+v vs %+v", staged.Identity, record)
	}
	slotBytes := releaseChainMustRead(t, releaseartifact.SlotArtifactPath(root, staged.Identity.SlotID))
	if releaseChainSHA256(slotBytes) != record.BinarySHA256 || int64(len(slotBytes)) != record.BinaryBytes {
		t.Fatalf("staged slot bytes do not match the produced record")
	}
	return staged
}

func releaseChainActivate(t *testing.T, root string, auth releaseartifact.TrustedAuthority, manifestPath string) releaseartifact.ActivateResult {
	t.Helper()
	store, err := releaseartifact.Open(root, auth, releaseChainScope)
	if err != nil {
		t.Fatalf("releaseartifact.Open(activate): %v", err)
	}
	activated, activateErr := store.Activate(context.Background(), manifestPath)
	closeErr := store.Close()
	if activateErr != nil || closeErr != nil {
		t.Fatalf("Activate = (%+v, %v); close=%v", activated, activateErr, closeErr)
	}
	if !activated.Changed {
		t.Fatalf("Activate reported no change: %+v", activated)
	}
	return activated
}

func releaseChainRollback(t *testing.T, root string, auth releaseartifact.TrustedAuthority) releaseartifact.ActivateResult {
	t.Helper()
	store, err := releaseartifact.Open(root, auth, releaseChainScope)
	if err != nil {
		t.Fatalf("releaseartifact.Open(rollback): %v", err)
	}
	rolled, rollbackErr := store.Rollback(context.Background())
	closeErr := store.Close()
	if rollbackErr != nil || closeErr != nil {
		t.Fatalf("Rollback = (%+v, %v); close=%v", rolled, rollbackErr, closeErr)
	}
	if !rolled.Changed {
		t.Fatalf("Rollback reported no change: %+v", rolled)
	}
	return rolled
}

func releaseChainState(t *testing.T, root string) releaseartifact.State {
	t.Helper()
	state, err := releaseartifact.ReadState(root)
	if err != nil {
		t.Fatalf("releaseartifact.ReadState: %v", err)
	}
	return state
}

func releaseChainSlotMatches(slot releaseartifact.SlotRef, prod releaseChainProduced) bool {
	record := prod.result.Record
	return slot.SlotID == releaseartifact.SlotIDFor(record.BinarySHA256) &&
		slot.BinarySHA256 == record.BinarySHA256 &&
		slot.CandidateManifestSHA256 == record.CandidateManifestSHA256 &&
		slot.SourceRevision == record.SourceRevision &&
		slot.SourceTreeSHA256 == record.SourceTreeSHA256 &&
		slot.GoVersion == record.GoVersion
}

func releaseChainReadback(t *testing.T, root, specPath string, prod releaseChainProduced, evidence map[string]releaseconsume.Evidence, label string) releaseconsume.Result {
	t.Helper()
	rootBefore := releaseChainSnapshot(t, root)
	activeBefore := releaseChainMustRead(t, filepath.Join(root, "active.json"))
	outcome, err := releaseChainRunConsumer(t, root, evidence, specPath)
	if err != nil || !outcome.OK || outcome.Result == nil {
		t.Fatalf("%s: fresh consumer process failed: %v; error=%s", label, err, outcome.Error)
	}
	result := *outcome.Result
	record := prod.result.Record
	if result.Record != record || !releaseChainSlotMatches(result.Active, prod) {
		t.Fatalf("%s: resolved result does not bind the produced record: %+v vs %+v", label, result, record)
	}
	wantPath := releaseartifact.SlotArtifactPath(root, result.Active.SlotID)
	if result.ArtifactPath != wantPath {
		t.Fatalf("%s: resolved artifact path = %q; want %q", label, result.ArtifactPath, wantPath)
	}
	releaseChainAssertSnapshotEqual(t, label+" read-only root", rootBefore, releaseChainSnapshot(t, root))
	if after := releaseChainMustRead(t, filepath.Join(root, "active.json")); !bytes.Equal(activeBefore, after) {
		t.Fatalf("%s: successful Resolve changed active.json", label)
	}
	out, err := exec.Command(result.ArtifactPath, "-version").CombinedOutput()
	if err != nil {
		t.Fatalf("%s: resolved artifact -version failed: %v; output=%q", label, err, out)
	}
	if string(out) != releaseChainExpectedVersion(record) {
		t.Fatalf("%s: resolved artifact -version = %q; want record-derived output", label, out)
	}
	return result
}

func releaseChainExpectRefusal(t *testing.T, root, specPath string, evidence map[string]releaseconsume.Evidence, wantClass string) {
	t.Helper()
	activeBefore := releaseChainMustRead(t, filepath.Join(root, "active.json"))
	rootBefore := releaseChainSnapshot(t, root)
	outcome, err := releaseChainRunConsumer(t, root, evidence, specPath)
	if err == nil || outcome.OK || outcome.Result != nil {
		t.Fatalf("refusal for %s unexpectedly succeeded: %+v (err=%v)", wantClass, outcome, err)
	}
	if !slices.Contains(outcome.Classes, wantClass) {
		t.Fatalf("refusal classes = %v; want %s (error=%s)", outcome.Classes, wantClass, outcome.Error)
	}
	if after := releaseChainMustRead(t, filepath.Join(root, "active.json")); !bytes.Equal(activeBefore, after) {
		t.Fatalf("refusal for %s changed active.json", wantClass)
	}
	releaseChainAssertSnapshotEqual(t, "refusal "+wantClass, rootBefore, releaseChainSnapshot(t, root))
}

func releaseChainEvidenceMap(prodA, prodB releaseChainProduced) map[string]releaseconsume.Evidence {
	return map[string]releaseconsume.Evidence{
		prodA.result.Record.CandidateManifestSHA256: {
			ManifestPath: prodA.manifestPath, RecordPath: prodA.result.RecordPath, SourceTreeDir: prodA.result.SourceTreeDir,
		},
		prodB.result.Record.CandidateManifestSHA256: {
			ManifestPath: prodB.manifestPath, RecordPath: prodB.result.RecordPath, SourceTreeDir: prodB.result.SourceTreeDir,
		},
	}
}

func releaseChainRefuseCorruptSlot(t *testing.T, root, specPath string, prodB releaseChainProduced, evidence map[string]releaseconsume.Evidence) {
	t.Helper()
	slotPath := releaseartifact.SlotArtifactPath(root, releaseartifact.SlotIDFor(prodB.result.Record.BinarySHA256))
	original := releaseChainMustRead(t, slotPath)
	corrupt := append([]byte(nil), original...)
	corrupt[len(corrupt)-1] ^= 0xff
	releaseChainWriteFile(t, slotPath, corrupt)
	releaseChainExpectRefusal(t, root, specPath, evidence, "ErrArtifactMismatch")
	releaseChainWriteFile(t, slotPath, original)
	if got := releaseChainSHA256(releaseChainMustRead(t, slotPath)); got != prodB.result.Record.BinarySHA256 {
		t.Fatalf("restored active slot digest = %s; want %s", got, prodB.result.Record.BinarySHA256)
	}
}

func releaseChainRefuseSourceTamper(t *testing.T, root, specPath string, prodB releaseChainProduced, evidence map[string]releaseconsume.Evidence) {
	t.Helper()
	mainPath := filepath.Join(prodB.result.SourceTreeDir, "cmd", "vera-agent-dev", "main.go")
	original := releaseChainMustRead(t, mainPath)
	tampered := append(append([]byte(nil), original...), []byte("\n// release-chain refusal fixture source tamper\n")...)
	releaseChainWriteFile(t, mainPath, tampered)
	releaseChainExpectRefusal(t, root, specPath, evidence, "ErrTreeMismatch")
	releaseChainWriteFile(t, mainPath, original)
	if got := releaseChainSHA256(releaseChainMustRead(t, mainPath)); got != releaseChainSHA256(original) {
		t.Fatalf("restored B source tree file digest differs")
	}
}

func releaseChainRunLifecycle(t *testing.T, root, specPath string, auth releaseartifact.TrustedAuthority, manifestAPath, manifestBPath string, prodA, prodB releaseChainProduced, evidence map[string]releaseconsume.Evidence) (releaseChainCounts, []releaseChainStep) {
	t.Helper()
	steps := []releaseChainStep{}
	stagedA := releaseChainStage(t, root, auth, manifestAPath, prodA)
	if state := releaseChainState(t, root); state.Active != nil {
		t.Fatalf("Stage A must not create an active pointer: %+v", state)
	}
	activatedA := releaseChainActivate(t, root, auth, manifestAPath)
	if !releaseChainSlotMatches(activatedA.Active, prodA) || activatedA.Previous != nil {
		t.Fatalf("Activate A result = %+v; want A active with no previous", activatedA)
	}
	releaseChainReadback(t, root, specPath, prodA, evidence, "readback_active_A")
	steps = append(steps, releaseChainStep{Name: "stage_activate_A_and_fresh_readback", OK: true, Detail: stagedA.Identity.SlotID})

	stagedB := releaseChainStage(t, root, auth, manifestBPath, prodB)
	if state := releaseChainState(t, root); state.Active == nil || !releaseChainSlotMatches(*state.Active, prodA) {
		t.Fatalf("Stage B changed active A: %+v", state)
	}
	activatedB := releaseChainActivate(t, root, auth, manifestBPath)
	if !releaseChainSlotMatches(activatedB.Active, prodB) || activatedB.Previous == nil || !releaseChainSlotMatches(*activatedB.Previous, prodA) {
		t.Fatalf("Activate B result = %+v; want B active with previous A", activatedB)
	}
	releaseChainReadback(t, root, specPath, prodB, evidence, "readback_active_B")
	steps = append(steps, releaseChainStep{Name: "stage_activate_B_and_fresh_readback", OK: true, Detail: stagedB.Identity.SlotID})

	rolled := releaseChainRollback(t, root, auth)
	if !releaseChainSlotMatches(rolled.Active, prodA) || rolled.Previous != nil {
		t.Fatalf("Rollback result = %+v; want A active with no previous", rolled)
	}
	releaseChainReadback(t, root, specPath, prodA, evidence, "readback_explicit_rollback_A")
	steps = append(steps, releaseChainStep{Name: "explicit_rollback_A_and_fresh_readback", OK: true, Detail: rolled.Active.SlotID})

	reactivated := releaseChainActivate(t, root, auth, manifestBPath)
	if !releaseChainSlotMatches(reactivated.Active, prodB) || reactivated.Previous == nil || !releaseChainSlotMatches(*reactivated.Previous, prodA) {
		t.Fatalf("re-Activate B result = %+v; want B active with previous A", reactivated)
	}
	releaseChainRefuseCorruptSlot(t, root, specPath, prodB, evidence)
	steps = append(steps, releaseChainStep{Name: "refuse_corrupt_active_slot", OK: true, Detail: "ErrArtifactMismatch; no active change; no version run"})
	releaseChainRefuseSourceTamper(t, root, specPath, prodB, evidence)
	steps = append(steps, releaseChainStep{Name: "refuse_source_tree_tamper", OK: true, Detail: "ErrTreeMismatch; no active change; no version run"})
	onlyA := map[string]releaseconsume.Evidence{prodA.result.Record.CandidateManifestSHA256: evidence[prodA.result.Record.CandidateManifestSHA256]}
	releaseChainExpectRefusal(t, root, specPath, onlyA, "ErrEvidenceMissing")
	steps = append(steps, releaseChainStep{Name: "refuse_missing_evidence", OK: true, Detail: "ErrEvidenceMissing; no active change; no version run"})
	releaseChainReadback(t, root, specPath, prodB, evidence, "readback_recovered_B_after_refusals")
	steps = append(steps, releaseChainStep{Name: "healthy_slot_resolves_again_after_restore", OK: true, Detail: "readback_recovered_B_after_refusals"})
	return releaseChainCounts{FreshProcessReadbacks: 4, VersionRuns: 4, Refusals: 3}, steps
}

func releaseChainBuildCandidateInfo(taskID string, record releaseartifact.BuildRecord, versionOut string, verified bool) releaseChainCandidateInfo {
	return releaseChainCandidateInfo{
		TaskID: taskID, ManifestSHA256: record.CandidateManifestSHA256,
		SourceRevision: record.SourceRevision, SourceTreeSHA256: record.SourceTreeSHA256,
		GoVersion: record.GoVersion, BinarySHA256: record.BinarySHA256, BinaryBytes: record.BinaryBytes,
		VersionOutputSHA: releaseChainSHA256([]byte(versionOut)), SelfSourceVerified: verified,
	}
}

func releaseChainDirAbsent(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil {
		t.Fatalf("inspect %s: %v", path, err)
	}
	return false
}

type releaseChainEvidenceSetup struct {
	bundleA    releaseChainBundle
	prodA      releaseChainProduced
	prodB      releaseChainProduced
	manifestA  m3workspace.CandidateManifest
	manifestB  m3workspace.CandidateManifest
	keyA, keyB m3workspace.CandidateKey
}

func releaseChainPrepareEvidence(t *testing.T, out, targetRepo, baseline string) *releaseChainEvidenceSetup {
	t.Helper()
	moduleRoot := releaseChainModuleRoot(t)
	releaseChainCheckTargetRepo(t, targetRepo, baseline)
	positiveDir := filepath.Join(out, "e2e-positive")
	releaseChainRunSelfE2E(t, moduleRoot, positiveDir, targetRepo, baseline, "TestSelfSourceSingleTurnE2E")
	bundleA := releaseChainLoadBundle(t, positiveDir)
	releaseChainRequireVerifiedPassed(t, bundleA)
	if bundleA.doc.Candidate.Key.TaskID != "self-source-e2e" || len(bundleA.doc.Candidate.Files) != 2 ||
		bundleA.doc.Candidate.Manifest.BaselineCommit != baseline {
		t.Fatalf("positive candidate is not the two-file self-source fix at baseline: task=%q files=%d", bundleA.doc.Candidate.Key.TaskID, len(bundleA.doc.Candidate.Files))
	}
	releaseChainCheckTargetRepo(t, targetRepo, baseline)

	prodA := releaseChainProduce(t, out, "A", targetRepo, bundleA.manifestRaw, bundleA.diffRaw)
	manifestA, keyA := releaseChainManifestKey(t, bundleA.manifestRaw)
	if keyA != bundleA.doc.Candidate.Key || prodA.result.CandidateKey != keyA {
		t.Fatal("produced A candidate key does not equal the self-source verified candidate key")
	}
	manifestBRaw, diffBRaw := releaseChainMakeCandidateB(t, targetRepo, baseline, manifestA, bundleA.diffRaw)
	manifestB, keyB := releaseChainManifestKey(t, manifestBRaw)
	if keyB == keyA || manifestB.TaskID == manifestA.TaskID {
		t.Fatal("candidate B must have a distinct manifest/key from candidate A")
	}
	prodB := releaseChainProduce(t, out, "B", targetRepo, manifestBRaw, diffBRaw)
	if prodA.result.Record.SourceTreeSHA256 == prodB.result.Record.SourceTreeSHA256 ||
		prodA.result.Record.BinarySHA256 == prodB.result.Record.BinarySHA256 ||
		prodA.result.Record.CandidateManifestSHA256 == prodB.result.Record.CandidateManifestSHA256 {
		t.Fatal("candidates A and B must have distinct source trees, binaries and manifest digests")
	}
	return &releaseChainEvidenceSetup{
		bundleA: bundleA, prodA: prodA, prodB: prodB,
		manifestA: manifestA, manifestB: manifestB, keyA: keyA, keyB: keyB,
	}
}

func releaseChainWriteReport(t *testing.T, out, baseline string, ev *releaseChainEvidenceSetup, counts releaseChainCounts, steps []releaseChainStep, finalState releaseartifact.State) {
	t.Helper()
	verificationExit := *ev.bundleA.verified.Entries[0].ExitCode
	report := releaseChainReport{
		SchemaVersion: 1,
		Kind:          "local non-authoritative cross-module acceptance; synthetic non-human review fixture; scripted model; no production authority",
		Baseline:      baseline,
		SelfSource: releaseChainSelfSourceReport{
			TaskID: ev.bundleA.doc.Candidate.Key.TaskID, CandidateKey: ev.bundleA.doc.Candidate.Key,
			Outcome: ev.bundleA.verified.Outcome, Passed: ev.bundleA.verified.Passed(),
			TargetPassed: ev.bundleA.outcomes.TargetPassedCount, TargetFailed: ev.bundleA.outcomes.TargetFailedCount,
			ZeroMatchedTests: ev.bundleA.outcomes.ZeroMatchedTests, VerificationEntry: &verificationExit,
		},
		Candidates: map[string]releaseChainCandidateInfo{
			"A": releaseChainBuildCandidateInfo(ev.manifestA.TaskID, ev.prodA.result.Record, ev.prodA.versionOut, true),
			"B": releaseChainBuildCandidateInfo(ev.manifestB.TaskID, ev.prodB.result.Record, ev.prodB.versionOut, false),
		},
		Steps: steps, Counts: counts, FinalActive: finalState.Active, FinalPrevious: finalState.Previous,
		Notes: []string{
			"A is the scripted self-source candidate whose host fixed verification passed before the build.",
			"B is an offline fixture candidate built from the same clean baseline; it is used only for A->B->rollback and is not claimed to be self-source verified.",
			"The synthetic accept record and non-human authority exist only in this test; no production authority, human sign-off, service start, install switch or live release was created.",
			"E2E worktrees are ephemeral; candidate identity is bound transitively by the candidate key, manifest file versions, ReadOnlyVerify and the produced BuildRecord.",
		},
	}
	releaseChainWriteJSON(t, filepath.Join(out, "release-chain-report.json"), report)
}

func TestReleaseChainFromSelfSourceVerifiedCandidate(t *testing.T) {
	out := releaseChainOutDir(t)
	targetRepo := strings.TrimSpace(os.Getenv("RELEASE_CHAIN_TARGET_REPO"))
	baseline := strings.TrimSpace(os.Getenv("RELEASE_CHAIN_BASELINE"))
	if targetRepo == "" || baseline == "" {
		t.Fatal("RELEASE_CHAIN_TARGET_REPO and RELEASE_CHAIN_BASELINE are required")
	}
	ev := releaseChainPrepareEvidence(t, out, targetRepo, baseline)

	root := filepath.Join(out, "release-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("release root must be fresh: %v", err)
	}
	reviewA := releaseChainMakeReview(t, ev.bundleA.manifestRaw, ev.keyA, ev.manifestA.TaskID)
	reviewB := releaseChainMakeReview(t, releaseChainMustRead(t, ev.prodB.manifestPath), ev.keyB, ev.manifestB.TaskID)
	auth := &releaseChainAuthority{
		reviews: map[string]releaseChainReview{ev.keyA.ManifestSHA256: reviewA, ev.keyB.ManifestSHA256: reviewB},
		builds:  map[string]releaseartifact.BuildRecord{ev.keyA.ManifestSHA256: ev.prodA.result.Record, ev.keyB.ManifestSHA256: ev.prodB.result.Record},
		verifications: map[string]m3verify.Result{
			ev.keyA.ManifestSHA256: ev.bundleA.verified,
			ev.keyB.ManifestSHA256: releaseChainPassedResult(ev.keyB, ev.manifestB.TaskID),
		},
	}
	evidence := releaseChainEvidenceMap(ev.prodA, ev.prodB)
	specPath := filepath.Join(out, "consumer-spec.json")
	counts, steps := releaseChainRunLifecycle(t, root, specPath, auth, ev.prodA.manifestPath, ev.prodB.manifestPath, ev.prodA, ev.prodB, evidence)
	finalState := releaseChainState(t, root)
	if finalState.Active == nil || !releaseChainSlotMatches(*finalState.Active, ev.prodB) ||
		finalState.Previous == nil || !releaseChainSlotMatches(*finalState.Previous, ev.prodA) {
		t.Fatalf("final release state is not active B / previous A: %+v", finalState)
	}
	releaseChainWriteReport(t, out, baseline, ev, counts, steps, finalState)
	if counts.FreshProcessReadbacks != 4 || counts.VersionRuns != 4 || counts.Refusals != 3 {
		t.Fatalf("unexpected execution counts: %+v", counts)
	}
	t.Logf("RELEASE_CHAIN_E2E_OK baseline=%s candidateA=%s artifactA=%s artifactB=%s freshReadbacks=%d versionRuns=%d refusals=%d",
		baseline, ev.keyA.ManifestSHA256, ev.prodA.result.Record.BinarySHA256, ev.prodB.result.Record.BinarySHA256,
		counts.FreshProcessReadbacks, counts.VersionRuns, counts.Refusals)
}
