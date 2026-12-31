// SPDX-License-Identifier: Apache-2.0

package releaseconsume_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseconsume"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	testScope = sessioninput.Scope("test-scope:non-human-fixture")
	testActor = "test-double:non-human-injected-authority"
)

const hermeticMainTemplate = `package main

import (
	"fmt"
	"os"
	"runtime"
)

var sourceRevision string
var sourceTreeSHA256 string

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-version" {
		fmt.Printf("program=vera-agent-dev\ngo=%s\nsource_revision=%s\nsource_tree_sha256=%s\n", runtime.Version(), sourceRevision, sourceTreeSHA256)
		return
	}
	fmt.Println("hermetic fixture VARIANT")
}
`

type reviewFixture struct {
	record  m3review.Record
	binding controlledchange.ReviewBinding
}

type producedCandidate struct {
	label          string
	manifestPath   string
	manifestRaw    []byte
	recordPath     string
	sourceTreeDir  string
	artifactPath   string
	record         releaseartifact.BuildRecord
	review         reviewFixture
	key            m3workspace.CandidateKey
	expectedOutput string
	artifactSHA256 string
}

func shaHexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func writeText(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func goExecutable(t *testing.T) string {
	t.Helper()
	name := "go"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(runtime.GOROOT(), "bin", name)
	if _, err := os.Stat(path); err != nil {
		t.Skipf("local Go toolchain unavailable at %s: %v", path, err)
	}
	return path
}

func newHermeticRepo(t *testing.T) (string, string) {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "vera-agent")
	if err := os.MkdirAll(filepath.Join(repo, "cmd", "vera-agent-dev"), 0o700); err != nil {
		t.Fatal(err)
	}
	git(t, repo, "init", "-q")
	git(t, repo, "config", "user.email", "fixture")
	git(t, repo, "config", "user.name", "Fixture Author")
	git(t, repo, "config", "core.autocrlf", "false")
	writeText(t, filepath.Join(repo, "go.mod"), "module github.com/VERA-Toolkit/VERA-Agent\n\ngo 1.27.4\n")
	writeText(t, filepath.Join(repo, "cmd", "vera-agent-dev", "main.go"),
		strings.Replace(hermeticMainTemplate, "VARIANT", "baseline", 1))
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "hermetic fixture baseline")
	return repo, strings.TrimSpace(git(t, repo, "rev-parse", "HEAD"))
}

func expectedVersionOutput(record releaseartifact.BuildRecord) string {
	return "program=vera-agent-dev\n" +
		"go=" + record.GoVersion + "\n" +
		"source_revision=" + record.SourceRevision + "\n" +
		"source_tree_sha256=" + record.SourceTreeSHA256 + "\n"
}

func produceHermeticCandidate(t *testing.T, repo, baseline, label string) producedCandidate {
	t.Helper()
	mainRel := "cmd/vera-agent-dev/main.go"
	variant := strings.Replace(hermeticMainTemplate, "VARIANT", label, 1)
	writeText(t, filepath.Join(repo, filepath.FromSlash(mainRel)), variant)
	diff := []byte(git(t, repo, "diff", "--no-color", "--no-ext-diff", baseline, "--"))
	if len(diff) == 0 {
		t.Fatal("hermetic fixture diff is empty")
	}
	git(t, repo, "reset", "--hard", baseline)
	git(t, repo, "clean", "-fd")
	if status := strings.TrimSpace(git(t, repo, "status", "--porcelain=v1", "--untracked-files=all")); status != "" {
		t.Fatalf("hermetic baseline repo is not clean: %q", status)
	}
	base := t.TempDir()
	diffPath := filepath.Join(base, "candidate-diff.patch")
	if err := os.WriteFile(diffPath, diff, 0o600); err != nil {
		t.Fatal(err)
	}
	taskID := "hermetic-fixture-" + label
	manifest := m3workspace.CandidateManifest{
		SchemaVersion: 1, TaskID: taskID, RepoRef: "vera-agent", BaselineCommit: baseline,
		SingleRepo: true, GitlinkBumpIncluded: false, WriteSetDigest: "sha256:" + strings.Repeat("a", 64),
		WriteSetAllow: []string{mainRel}, DefaultExcluded: []string{".git/"},
		Files:      []m3workspace.CandidateFile{{Path: mainRel, Status: "modified", Version: "sha256:" + shaHexBytes([]byte(variant))}},
		DiffSHA256: shaHexBytes(diff), DiffBytes: len(diff),
	}
	manifestRaw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(base, "candidate-manifest.json")
	if err := os.WriteFile(manifestPath, manifestRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	workRoot := filepath.Join(base, "work")
	recordDir := filepath.Join(base, "records")
	if err := os.Mkdir(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := buildartifact.Config{
		BaselineRepo: repo, WorkRoot: workRoot, RecordDir: recordDir, ManifestPath: manifestPath, DiffPath: diffPath,
		GoBinary: goExecutable(t), GOROOT: runtime.GOROOT(),
		GOCACHE: os.Getenv("GOCACHE"), GOPATH: os.Getenv("GOPATH"), GOMODCACHE: os.Getenv("GOMODCACHE"),
	}
	result, err := buildartifact.Produce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Produce hermetic %s: %v", label, err)
	}
	candidate := m3workspace.Candidate{
		TaskID: manifest.TaskID, BaselineCommit: manifest.BaselineCommit, RepoRef: manifest.RepoRef,
		DiffSHA256: manifest.DiffSHA256, ManifestJSON: manifestRaw,
	}
	key := candidate.Key()
	if key.ManifestSHA256 != result.Record.CandidateManifestSHA256 {
		t.Fatalf("candidate key does not bind the produced record: key=%+v record=%+v", key, result.Record)
	}
	return producedCandidate{
		label: label, manifestPath: manifestPath, manifestRaw: manifestRaw, recordPath: result.RecordPath,
		sourceTreeDir: result.SourceTreeDir, artifactPath: result.ArtifactPath, record: result.Record,
		review: makeReviewFixture(t, manifestRaw, key, taskID), key: key,
		expectedOutput: expectedVersionOutput(result.Record), artifactSHA256: shaHexBytes(mustRead(t, result.ArtifactPath)),
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func makeReviewFixture(t *testing.T, manifestRaw []byte, key m3workspace.CandidateKey, taskID string) reviewFixture {
	t.Helper()
	evidenceDigest := "sha256:" + shaHexBytes([]byte("non-human-evidence-view-"+taskID))
	var evidence []m3review.EvidenceRef
	var boundRefs []journal.EvidenceRef
	for _, kind := range m3review.EvidenceKinds() {
		classDigest := "sha256:" + shaHexBytes([]byte("non-human-class-"+taskID+"-"+string(kind)))
		content, err := json.Marshal(struct {
			Class          string                   `json:"class"`
			Status         string                   `json:"status"`
			Digest         string                   `json:"digest,omitempty"`
			Candidate      m3workspace.CandidateKey `json:"candidate"`
			EvidenceSHA256 string                   `json:"evidence_sha256"`
		}{string(kind), "present", classDigest, key, evidenceDigest})
		if err != nil {
			t.Fatal(err)
		}
		ref := "controlledchange/evidence/" + taskID + "/" + string(kind) + "/" + classDigest
		evidence = append(evidence, m3review.EvidenceRef{Kind: kind, Ref: ref, Content: string(content)})
		boundRefs = append(boundRefs, journal.EvidenceRef{Kind: contracts.EvidenceKind(string(kind)), Ref: ref, SHA256: shaHexBytes(content)})
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID: "op-" + taskID, CandidateManifest: manifestRaw, Evidence: evidence,
		Decision: m3review.DecisionAccept, Reason: "test-only fixture; not a human decision", Actor: testActor,
	}, time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("create non-human review fixture: %v", err)
	}
	binding := controlledchange.ReviewBinding{
		SchemaVersion: controlledchange.SchemaVersion, TaskID: taskID, Generation: 1,
		OperationID: record.OperationID, DecisionID: record.DecisionID, Candidate: record.Candidate,
		Decision: record.Decision, RecordSHA256: record.RecordSHA256,
		EvidenceSHA256: evidenceDigest, Bound: true, RecordedAt: record.DecidedAt, EvidenceRefs: boundRefs,
	}
	return reviewFixture{record: record, binding: binding}
}

func newHermeticPair(t *testing.T) (producedCandidate, producedCandidate) {
	t.Helper()
	repo, baseline := newHermeticRepo(t)
	return produceHermeticCandidate(t, repo, baseline, "A"), produceHermeticCandidate(t, repo, baseline, "B")
}

// testAuthority is the explicit non-human, non-authoritative test injection
// for the existing releaseartifact slot state machine. It only supplies the
// already-produced build record and a synthetic module-bound test review; it is
// never part of product code and grants no real approval.
type testAuthority struct {
	decisions     map[string]m3review.Record
	bindings      map[string]controlledchange.ReviewBinding
	builds        map[string]releaseartifact.BuildRecord
	verifications map[string]m3verify.Result
}

func authorityFor(cands ...producedCandidate) *testAuthority {
	a := &testAuthority{
		decisions: map[string]m3review.Record{}, bindings: map[string]controlledchange.ReviewBinding{},
		builds:        map[string]releaseartifact.BuildRecord{},
		verifications: map[string]m3verify.Result{},
	}
	for _, c := range cands {
		sha := c.record.CandidateManifestSHA256
		a.decisions[sha] = c.review.record
		a.bindings[sha] = c.review.binding
		a.builds[sha] = c.record
		a.verifications[sha] = m3verify.Result{
			SchemaVersion: 1, TaskID: c.key.TaskID, Candidate: c.key, AttemptID: "test-attempt-" + c.key.TaskID,
			Outcome: m3verify.OutcomePassed, Unresolved: []string{}, CandidateStillCurrent: true,
			ResultSHA256: "sha256:" + shaHexBytes([]byte("test-passed-"+c.key.TaskID+"-"+sha)),
		}
	}
	return a
}

func (a *testAuthority) ReviewDecision(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.ReviewSource, error) {
	record, ok := a.decisions[key.ManifestSHA256]
	if !ok {
		return releaseartifact.ReviewSource{}, errors.New("test authority: no test review decision")
	}
	return releaseartifact.ReviewSource{Scope: testScope, Record: record, Binding: a.bindings[key.ManifestSHA256]}, nil
}

func (a *testAuthority) BuildRecord(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.BuildRecord, error) {
	record, ok := a.builds[key.ManifestSHA256]
	if !ok {
		return releaseartifact.BuildRecord{}, errors.New("test authority: no test build record")
	}
	return record, nil
}

func (a *testAuthority) FixedVerification(_ context.Context, key m3workspace.CandidateKey) (m3verify.Result, error) {
	result, ok := a.verifications[key.ManifestSHA256]
	if !ok {
		return m3verify.Result{}, nil
	}
	return result, nil
}

func newIsolatedRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "isolated-release-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func openTestStore(t *testing.T, root string, auth releaseartifact.TrustedAuthority) *releaseartifact.Store {
	t.Helper()
	store, err := releaseartifact.Open(root, auth, testScope)
	if err != nil {
		t.Fatalf("releaseartifact.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func evidenceFor(c producedCandidate) releaseconsume.Evidence {
	return releaseconsume.Evidence{ManifestPath: c.manifestPath, RecordPath: c.recordPath, SourceTreeDir: c.sourceTreeDir}
}

func evidenceMap(cands ...producedCandidate) map[string]releaseconsume.Evidence {
	out := make(map[string]releaseconsume.Evidence, len(cands))
	for _, c := range cands {
		out[c.record.CandidateManifestSHA256] = evidenceFor(c)
	}
	return out
}

type helperSpec struct {
	ReleaseRoot        string                             `json:"release_root"`
	EvidenceByManifest map[string]releaseconsume.Evidence `json:"evidence_by_manifest"`
}

type helperOutcome struct {
	OK      bool                   `json:"ok"`
	Result  *releaseconsume.Result `json:"result,omitempty"`
	Error   string                 `json:"error,omitempty"`
	Classes []string               `json:"classes,omitempty"`
}

var knownErrorClasses = []struct {
	name string
	err  error
}{
	{"ErrInvalidInput", releaseconsume.ErrInvalidInput},
	{"ErrNoActiveSlot", releaseconsume.ErrNoActiveSlot},
	{"ErrEvidenceMissing", releaseconsume.ErrEvidenceMissing},
	{"ErrSlotUnavailable", releaseconsume.ErrSlotUnavailable},
	{"ErrActiveMismatch", releaseconsume.ErrActiveMismatch},
	{"ErrReleaseRootInvalid", releaseartifact.ErrReleaseRootInvalid},
	{"ErrRootNotIsolated", releaseartifact.ErrRootNotIsolated},
	{"ErrStateInvalid", releaseartifact.ErrStateInvalid},
	{"ErrRecordMissing", buildartifact.ErrRecordMissing},
	{"ErrRecordInvalid", buildartifact.ErrRecordInvalid},
	{"ErrArtifactMismatch", buildartifact.ErrArtifactMismatch},
	{"ErrTreeMismatch", buildartifact.ErrTreeMismatch},
	{"ErrManifestInvalid", buildartifact.ErrManifestInvalid},
}

// TestConsumerHelperProcess is the fresh-process entry point. It runs only
// releaseconsume.Resolve and reports one JSON outcome; it starts no service
// and executes nothing.
func TestConsumerHelperProcess(t *testing.T) {
	if os.Getenv("CONSUMER_HELPER") != "1" {
		return
	}
	raw, err := os.ReadFile(os.Getenv("CONSUMER_SPEC"))
	if err != nil {
		fmt.Fprintln(os.Stdout, `{"ok":false,"error":"helper cannot read spec"}`)
		os.Exit(3)
	}
	var spec helperSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		fmt.Fprintln(os.Stdout, `{"ok":false,"error":"helper cannot decode spec"}`)
		os.Exit(3)
	}
	evidence := make(map[string]releaseconsume.Evidence, len(spec.EvidenceByManifest))
	for key, value := range spec.EvidenceByManifest {
		evidence[key] = releaseconsume.Evidence{
			ManifestPath: value.ManifestPath, RecordPath: value.RecordPath, SourceTreeDir: value.SourceTreeDir,
		}
	}
	result, resolveErr := releaseconsume.Resolve(releaseconsume.Options{ReleaseRoot: spec.ReleaseRoot, EvidenceByManifest: evidence})
	if resolveErr != nil {
		outcome := helperOutcome{OK: false, Error: resolveErr.Error(), Classes: []string{}}
		for _, candidate := range knownErrorClasses {
			if errors.Is(resolveErr, candidate.err) {
				outcome.Classes = append(outcome.Classes, candidate.name)
			}
		}
		encoded, _ := json.Marshal(outcome)
		fmt.Fprintln(os.Stdout, string(encoded))
		os.Exit(2)
	}
	encoded, _ := json.Marshal(helperOutcome{OK: true, Result: &result})
	fmt.Fprintln(os.Stdout, string(encoded))
	os.Exit(0)
}

func runConsumerProcess(t *testing.T, root string, evidence map[string]releaseconsume.Evidence) (helperOutcome, error) {
	t.Helper()
	specRaw, err := json.Marshal(helperSpec{ReleaseRoot: root, EvidenceByManifest: evidence})
	if err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(t.TempDir(), "consumer-spec.json")
	if err := os.WriteFile(specPath, specRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestConsumerHelperProcess$", "-test.v=false")
	cmd.Env = append(os.Environ(), "CONSUMER_HELPER=1", "CONSUMER_SPEC="+specPath)
	out, runErr := cmd.Output()
	trimmed := bytes.TrimSpace(out)
	var outcome helperOutcome
	if decodeErr := json.Unmarshal(trimmed, &outcome); decodeErr != nil {
		if runErr != nil {
			return outcome, fmt.Errorf("consumer helper failed without JSON: %v; output=%q", runErr, out)
		}
		return outcome, fmt.Errorf("consumer helper output is not JSON: %q", out)
	}
	if runErr == nil && !outcome.OK {
		return outcome, errors.New("consumer helper exited 0 without ok result")
	}
	if runErr != nil && outcome.OK {
		return outcome, fmt.Errorf("consumer helper reported ok but exited: %v", runErr)
	}
	return outcome, runErr
}

func mustResolve(t *testing.T, root string, evidence map[string]releaseconsume.Evidence) releaseconsume.Result {
	t.Helper()
	outcome, err := runConsumerProcess(t, root, evidence)
	if err != nil {
		t.Fatalf("fresh consumer process refused unexpectedly: %v; error=%s", err, outcome.Error)
	}
	if !outcome.OK || outcome.Result == nil {
		t.Fatalf("consumer outcome = %+v; want ok result", outcome)
	}
	return *outcome.Result
}

func assertResolvedCandidate(t *testing.T, result releaseconsume.Result, c producedCandidate) {
	t.Helper()
	if result.Record != c.record {
		t.Fatalf("resolved record = %+v; want %+v", result.Record, c.record)
	}
	if result.Active.SlotID == "" || result.Active.BinarySHA256 != c.record.BinarySHA256 ||
		result.Active.CandidateManifestSHA256 != c.record.CandidateManifestSHA256 ||
		result.Active.SourceRevision != c.record.SourceRevision ||
		result.Active.SourceTreeSHA256 != c.record.SourceTreeSHA256 ||
		result.Active.GoVersion != c.record.GoVersion {
		t.Fatalf("resolved active = %+v; record = %+v", result.Active, c.record)
	}
	if filepath.Base(result.ArtifactPath) != "artifact.exe" || filepath.Base(filepath.Dir(result.ArtifactPath)) != result.Active.SlotID {
		t.Fatalf("resolved artifact path %q is not active slot binary", result.ArtifactPath)
	}
}

func runVersionProbe(t *testing.T, artifactPath string) string {
	t.Helper()
	cmd := exec.Command(artifactPath, "-version")
	env := make([]string, 0, 2)
	for _, key := range []string{"SYSTEMROOT", "WINDIR"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run verified artifact -version: %v; stderr=%q", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("verified artifact -version wrote stderr: %q", stderr.String())
	}
	return stdout.String()
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = shaHexBytes(mustRead(t, path))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertSnapshotEqual(t *testing.T, label string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s: file count changed before=%d after=%d", label, len(before), len(after))
	}
	for rel, digest := range before {
		if after[rel] != digest {
			t.Fatalf("%s: %s changed: before=%s after=%s", label, rel, digest, after[rel])
		}
	}
}

func TestResolveActiveSlotAcrossABAndRollbackA(t *testing.T) {
	candA, candB := newHermeticPair(t)
	if candA.record.SourceTreeSHA256 == candB.record.SourceTreeSHA256 || candA.record.BinarySHA256 == candB.record.BinarySHA256 {
		t.Fatalf("hermetic A and B must have different source trees and binaries: A=%+v B=%+v", candA.record, candB.record)
	}
	root := newIsolatedRoot(t)
	store := openTestStore(t, root, authorityFor(candA, candB))
	ctx := context.Background()
	evidence := evidenceMap(candA, candB)

	activate := func(c producedCandidate) {
		t.Helper()
		if _, err := store.Stage(ctx, c.manifestPath, c.artifactPath); err != nil {
			t.Fatalf("Stage %s: %v", c.label, err)
		}
		if _, err := store.Activate(ctx, c.manifestPath); err != nil {
			t.Fatalf("Activate %s: %v", c.label, err)
		}
	}
	activate(candA)

	rootBefore := snapshotTree(t, root)
	resolvedA := mustResolve(t, root, evidence)
	assertResolvedCandidate(t, resolvedA, candA)
	assertSnapshotEqual(t, "consumer Resolve read-only", rootBefore, snapshotTree(t, root))
	if got := runVersionProbe(t, resolvedA.ArtifactPath); got != candA.expectedOutput {
		t.Fatalf("A -version = %q; want %q", got, candA.expectedOutput)
	}

	activate(candB)
	resolvedB := mustResolve(t, root, evidence)
	assertResolvedCandidate(t, resolvedB, candB)
	if resolvedB.Active.SlotID == resolvedA.Active.SlotID || resolvedB.ArtifactPath == resolvedA.ArtifactPath {
		t.Fatal("B did not resolve to a distinct active slot")
	}
	if got := runVersionProbe(t, resolvedB.ArtifactPath); got != candB.expectedOutput || got == candA.expectedOutput {
		t.Fatalf("B -version = %q; want distinct B output %q", got, candB.expectedOutput)
	}
	stateB, err := store.State()
	if err != nil || stateB.Active == nil || stateB.Active.SlotID != resolvedB.Active.SlotID || stateB.Previous == nil || stateB.Previous.SlotID != resolvedA.Active.SlotID {
		t.Fatalf("state after activating B = %+v (err=%v)", stateB, err)
	}

	rollback, err := store.Rollback(ctx)
	if err != nil {
		t.Fatalf("explicit Rollback: %v", err)
	}
	if rollback.Active.SlotID != resolvedA.Active.SlotID || rollback.Previous != nil {
		t.Fatalf("rollback result = %+v", rollback)
	}
	resolvedA2 := mustResolve(t, root, evidence)
	assertResolvedCandidate(t, resolvedA2, candA)
	if got := runVersionProbe(t, resolvedA2.ArtifactPath); got != candA.expectedOutput {
		t.Fatalf("rolled-back A -version = %q; want %q", got, candA.expectedOutput)
	}
}

func flipHexFirst(value string) string {
	if strings.HasPrefix(value, "0") {
		return "1" + value[1:]
	}
	return "0" + value[1:]
}

func copyTreeDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestResolveRefusesCorruptionAndMismatchWithoutFallback keeps active=B with
// previous=A and checks every refusal leaves active.json untouched, never
// resolves previous A, and never runs a version probe.
func TestResolveRefusesCorruptionAndMismatchWithoutFallback(t *testing.T) {
	candA, candB := newHermeticPair(t)
	root := newIsolatedRoot(t)
	store := openTestStore(t, root, authorityFor(candA, candB))
	ctx := context.Background()
	for _, c := range []producedCandidate{candA, candB} {
		if _, err := store.Stage(ctx, c.manifestPath, c.artifactPath); err != nil {
			t.Fatalf("Stage %s: %v", c.label, err)
		}
		if _, err := store.Activate(ctx, c.manifestPath); err != nil {
			t.Fatalf("Activate %s: %v", c.label, err)
		}
	}
	activePath := filepath.Join(root, "active.json")
	activeBefore := mustRead(t, activePath)
	evidence := evidenceMap(candA, candB)
	resolvedBefore := mustResolve(t, root, evidence)
	if resolvedBefore.Active.BinarySHA256 != candB.record.BinarySHA256 {
		t.Fatalf("setup active is not B: %+v", resolvedBefore.Active)
	}

	refuse := func(label string, ev map[string]releaseconsume.Evidence, wantClass string) {
		t.Helper()
		outcome, err := runConsumerProcess(t, root, ev)
		if err == nil || outcome.OK || outcome.Result != nil {
			t.Fatalf("%s: consumer unexpectedly succeeded: %+v", label, outcome)
		}
		found := false
		for _, class := range outcome.Classes {
			if class == wantClass {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: refusal classes = %v; want %s (error=%s)", label, outcome.Classes, wantClass, outcome.Error)
		}
		if got := mustRead(t, activePath); !bytes.Equal(got, activeBefore) {
			t.Fatalf("%s: refusal changed active.json", label)
		}
		state, stateErr := store.State()
		if stateErr != nil || state.Active == nil || state.Active.BinarySHA256 != candB.record.BinarySHA256 ||
			state.Previous == nil || state.Previous.BinarySHA256 != candA.record.BinarySHA256 {
			t.Fatalf("%s: refusal changed active/previous: %+v (err=%v)", label, state, stateErr)
		}
	}

	// 1. Active slot binary corruption: refuse, never fall back to previous A.
	slotBPath := filepath.Join(root, "slots", resolvedBefore.Active.SlotID, "artifact.exe")
	slotBOriginal := mustRead(t, slotBPath)
	corrupt := append([]byte(nil), slotBOriginal...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := os.WriteFile(slotBPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	refuse("corrupt active slot binary", evidence, "ErrArtifactMismatch")
	if err := os.WriteFile(slotBPath, slotBOriginal, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := mustResolve(t, root, evidence); got.Active.BinarySHA256 != candB.record.BinarySHA256 {
		t.Fatal("restored B slot did not resolve again")
	}

	// 2. Missing active slot artifact.
	if err := os.Remove(slotBPath); err != nil {
		t.Fatal(err)
	}
	refuse("missing active slot binary", evidence, "ErrSlotUnavailable")
	if err := os.WriteFile(slotBPath, slotBOriginal, 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Active pointer field disagrees with the verified record.
	var state releaseartifact.State
	if err := json.Unmarshal(activeBefore, &state); err != nil {
		t.Fatal(err)
	}
	mutatedState := state
	activeCopy := *state.Active
	activeCopy.GoVersion = "go0.0.0"
	mutatedState.Active = &activeCopy
	mutatedRaw, err := json.MarshalIndent(mutatedState, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(activePath, mutatedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if outcome, err := runConsumerProcess(t, root, evidence); err == nil || outcome.OK || !strings.Contains(strings.Join(outcome.Classes, ","), "ErrActiveMismatch") {
		t.Fatalf("active pointer mismatch: outcome=%+v err=%v", outcome, err)
	}
	if err := os.WriteFile(activePath, activeBefore, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Corrupt active.json.
	if err := os.WriteFile(activePath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if outcome, err := runConsumerProcess(t, root, evidence); err == nil || outcome.OK || !strings.Contains(strings.Join(outcome.Classes, ","), "ErrStateInvalid") {
		t.Fatalf("corrupt active.json: outcome=%+v err=%v", outcome, err)
	}
	if err := os.WriteFile(activePath, activeBefore, 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Record mutation: binary digest, tree digest, manifest digest.
	originalRecordRaw := mustRead(t, candB.recordPath)
	for _, tc := range []struct {
		name      string
		field     string
		wantClass string
	}{
		{"record binary digest mismatch", "binary_sha256", "ErrArtifactMismatch"},
		{"record source tree digest mismatch", "source_tree_sha256", "ErrTreeMismatch"},
		{"record candidate manifest mismatch", "candidate_manifest_sha256", "ErrRecordInvalid"},
	} {
		var decoded map[string]any
		if err := json.Unmarshal(originalRecordRaw, &decoded); err != nil {
			t.Fatal(err)
		}
		decoded[tc.field] = flipHexFirst(decoded[tc.field].(string))
		mutatedRecord, err := json.MarshalIndent(decoded, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		mutatedPath := filepath.Join(t.TempDir(), "mutated-record.json")
		if err := os.WriteFile(mutatedPath, mutatedRecord, 0o600); err != nil {
			t.Fatal(err)
		}
		ev := evidenceMap(candA, candB)
		ev[candB.record.CandidateManifestSHA256] = releaseconsume.Evidence{
			ManifestPath: candB.manifestPath, RecordPath: mutatedPath, SourceTreeDir: candB.sourceTreeDir,
		}
		refuse(tc.name, ev, tc.wantClass)
	}

	// 6. Missing record and missing evidence.
	evMissingRecord := evidenceMap(candA, candB)
	evMissingRecord[candB.record.CandidateManifestSHA256] = releaseconsume.Evidence{
		ManifestPath: candB.manifestPath, RecordPath: filepath.Join(t.TempDir(), "absent-record.json"), SourceTreeDir: candB.sourceTreeDir,
	}
	refuse("missing record", evMissingRecord, "ErrRecordMissing")
	evMissing := evidenceMap(candA)
	refuse("missing evidence for active candidate", evMissing, "ErrEvidenceMissing")

	// 7. Source tree tamper.
	tamperedTree := filepath.Join(t.TempDir(), "tampered-tree")
	copyTreeDir(t, candB.sourceTreeDir, tamperedTree)
	mainPath := filepath.Join(tamperedTree, "cmd", "vera-agent-dev", "main.go")
	if err := os.WriteFile(mainPath, append(mustRead(t, mainPath), []byte("// tampered\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	evTree := evidenceMap(candA, candB)
	evTree[candB.record.CandidateManifestSHA256] = releaseconsume.Evidence{
		ManifestPath: candB.manifestPath, RecordPath: candB.recordPath, SourceTreeDir: tamperedTree,
	}
	refuse("tampered source tree", evTree, "ErrTreeMismatch")

	if got := mustResolve(t, root, evidence); got.Active.BinarySHA256 != candB.record.BinarySHA256 {
		t.Fatal("final readback did not resolve healthy B")
	}
}

func TestResolveInputAndEmptyRootRefusals(t *testing.T) {
	if _, err := releaseconsume.Resolve(releaseconsume.Options{}); !errors.Is(err, releaseconsume.ErrInvalidInput) {
		t.Fatalf("Resolve(empty options) error = %v; want ErrInvalidInput", err)
	}
	root := newIsolatedRoot(t)
	evidence := map[string]releaseconsume.Evidence{"sha": {ManifestPath: "m", RecordPath: "r", SourceTreeDir: "t"}}
	outcome, err := runConsumerProcess(t, root, evidence)
	if err == nil || outcome.OK || !strings.Contains(strings.Join(outcome.Classes, ","), "ErrNoActiveSlot") {
		t.Fatalf("empty isolated root: outcome=%+v err=%v", outcome, err)
	}
	relativeOutcome, err := runConsumerProcess(t, "relative-root", evidence)
	if err == nil || relativeOutcome.OK || !strings.Contains(strings.Join(relativeOutcome.Classes, ","), "ErrNoActiveSlot") && !strings.Contains(strings.Join(relativeOutcome.Classes, ","), "ErrInvalidInput") {
		t.Fatalf("relative root: outcome=%+v err=%v", relativeOutcome, err)
	}
}
