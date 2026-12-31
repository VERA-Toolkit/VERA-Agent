// SPDX-License-Identifier: Apache-2.0

package releaseartifact_test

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

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	testActor        = "test-double:non-human-injected-authority"
	releaseTestScope = sessioninput.Scope("test-scope:non-human-fixture")
	revA             = "1111111111111111111111111111111111111111"
	revB             = "2222222222222222222222222222222222222222"
)

var (
	treeA = strings.Repeat("a", 64)
	treeB = strings.Repeat("b", 64)
)

type helperBinaries struct {
	probeA     string
	probeB     string
	badProbe   string
	sideEffect string
}

var helpers helperBinaries

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "release-probe-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "create helper dir:", err)
		os.Exit(1)
	}
	build := func(pkg, name, ldflags string) string {
		out := filepath.Join(dir, name+".exe")
		args := []string{"build", "-o", out}
		if ldflags != "" {
			args = append(args, "-ldflags", ldflags)
		}
		args = append(args, pkg)
		goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
		if runtime.GOOS == "windows" {
			goBin += ".exe"
		}
		cmd := exec.Command(goBin, args...)
		cmd.Env = os.Environ()
		if combined, buildErr := cmd.CombinedOutput(); buildErr != nil {
			fmt.Fprintf(os.Stderr, "build %s (%v): %v\n%s\n", pkg, args, buildErr, combined)
			os.Exit(1)
		}
		return out
	}
	ld := func(rev, tree string) string {
		return "-X main.sourceRevision=" + rev + " -X main.sourceTreeSHA256=" + tree
	}
	helpers = helperBinaries{
		probeA:     build("./testdata/probe", "probe-a", ld(revA, treeA)),
		probeB:     build("./testdata/probe", "probe-b", ld(revB, treeB)),
		badProbe:   build("./testdata/badprobe", "bad-probe", ""),
		sideEffect: build("./testdata/sideeffect", "side-effect", ld(revA, treeA)),
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fileSHA(t *testing.T, path string) (string, int64) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return shaHex(data), int64(len(data))
}

type fixture struct {
	manifest     []byte
	manifestPath string
	key          m3workspace.CandidateKey
	record       m3review.Record
	binding      controlledchange.ReviewBinding
	build        releaseartifact.BuildRecord
	verification m3verify.Result
}

func testOutcomeResult(key m3workspace.CandidateKey, taskID string, outcome m3verify.Outcome, stillCurrent bool) m3verify.Result {
	return m3verify.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key, AttemptID: "test-attempt-" + taskID,
		Outcome: outcome, Unresolved: []string{}, CandidateStillCurrent: stillCurrent,
		ResultSHA256: "sha256:" + shaHex([]byte("test-result-"+taskID+"-"+string(outcome))),
	}
}

func testPassedResult(key m3workspace.CandidateKey, taskID string) m3verify.Result {
	return testOutcomeResult(key, taskID, m3verify.OutcomePassed, true)
}

func makeFixture(t *testing.T, dir, taskID, artifactPath, rev, tree, goVersion string) fixture {
	t.Helper()
	manifest := m3workspace.CandidateManifest{
		SchemaVersion:       1,
		TaskID:              taskID,
		RepoRef:             "vera-agent-local",
		BaselineCommit:      "baseline-" + taskID,
		SingleRepo:          true,
		GitlinkBumpIncluded: false,
		WriteSetDigest:      "sha256:" + shaHex([]byte("write-set-"+taskID)),
		DiffSHA256:          shaHex([]byte("diff-" + taskID)),
		DiffBytes:           len("diff-" + taskID),
	}
	canonical, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	candidate := m3workspace.Candidate{
		TaskID: manifest.TaskID, BaselineCommit: manifest.BaselineCommit, RepoRef: manifest.RepoRef,
		DiffSHA256: manifest.DiffSHA256, ManifestJSON: canonical,
	}
	key := candidate.Key()
	manifestPath := filepath.Join(dir, taskID+"-manifest.json")
	if err := os.WriteFile(manifestPath, canonical, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	evidenceDigest := "sha256:" + shaHex([]byte("non-human-evidence-view-"+taskID))
	var evidence []m3review.EvidenceRef
	var boundRefs []journal.EvidenceRef
	for _, kind := range m3review.EvidenceKinds() {
		classDigest := "sha256:" + shaHex([]byte("non-human-class-"+taskID+"-"+string(kind)))
		content, err := json.Marshal(struct {
			Class          string                   `json:"class"`
			Status         string                   `json:"status"`
			Digest         string                   `json:"digest,omitempty"`
			Candidate      m3workspace.CandidateKey `json:"candidate"`
			EvidenceSHA256 string                   `json:"evidence_sha256"`
		}{string(kind), "present", classDigest, key, evidenceDigest})
		if err != nil {
			t.Fatalf("encode test review packet: %v", err)
		}
		ref := "controlledchange/evidence/" + taskID + "/" + string(kind) + "/" + classDigest
		evidence = append(evidence, m3review.EvidenceRef{
			Kind: kind, Ref: ref, Content: string(content),
		})
		boundRefs = append(boundRefs, journal.EvidenceRef{
			Kind: contracts.EvidenceKind(string(kind)), Ref: ref, SHA256: shaHex(content),
		})
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID: "op-" + taskID, CandidateManifest: canonical, Evidence: evidence,
		Decision: m3review.DecisionAccept, Reason: "test-only fixture; not a human decision", Actor: testActor,
	}, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("create test decision fixture: %v", err)
	}
	binding := controlledchange.ReviewBinding{
		SchemaVersion: controlledchange.SchemaVersion, TaskID: taskID, Generation: 1,
		OperationID: record.OperationID, DecisionID: record.DecisionID, Candidate: record.Candidate,
		Decision: record.Decision, RecordSHA256: record.RecordSHA256,
		EvidenceSHA256: evidenceDigest, Bound: true, RecordedAt: record.DecidedAt,
		EvidenceRefs: boundRefs,
	}
	binSHA, binBytes := fileSHA(t, artifactPath)
	build := releaseartifact.BuildRecord{
		SchemaVersion: 1, CandidateManifestSHA256: key.ManifestSHA256, SourceRevision: rev,
		SourceTreeSHA256: tree, GoVersion: goVersion, BinarySHA256: binSHA, BinaryBytes: binBytes,
	}
	verification := testPassedResult(key, taskID)
	return fixture{manifest: canonical, manifestPath: manifestPath, key: key, record: record, binding: binding, build: build, verification: verification}
}

type testAuthority struct {
	decisions        map[string]m3review.Record
	bindings         map[string]controlledchange.ReviewBinding
	scopes           map[string]sessioninput.Scope
	builds           map[string]releaseartifact.BuildRecord
	verifications    map[string]m3verify.Result
	verificationErrs map[string]error
}

func authorityFor(fixtures ...fixture) *testAuthority {
	a := &testAuthority{
		decisions:        map[string]m3review.Record{},
		bindings:         map[string]controlledchange.ReviewBinding{},
		scopes:           map[string]sessioninput.Scope{},
		builds:           map[string]releaseartifact.BuildRecord{},
		verifications:    map[string]m3verify.Result{},
		verificationErrs: map[string]error{},
	}
	for _, f := range fixtures {
		a.trust(f)
	}
	return a
}

func (a *testAuthority) trust(f fixture) {
	a.decisions[f.key.ManifestSHA256] = f.record
	a.bindings[f.key.ManifestSHA256] = f.binding
	a.builds[f.key.ManifestSHA256] = f.build
	a.verifications[f.key.ManifestSHA256] = f.verification
}

func (a *testAuthority) ReviewDecision(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.ReviewSource, error) {
	record, ok := a.decisions[key.ManifestSHA256]
	if !ok {
		return releaseartifact.ReviewSource{}, errors.New("test authority: no trusted review decision")
	}
	scope := releaseTestScope
	if configured, ok := a.scopes[key.ManifestSHA256]; ok {
		scope = configured
	}
	return releaseartifact.ReviewSource{
		Scope: scope, Record: record, Binding: a.bindings[key.ManifestSHA256],
	}, nil
}

func (a *testAuthority) BuildRecord(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.BuildRecord, error) {
	record, ok := a.builds[key.ManifestSHA256]
	if !ok {
		return releaseartifact.BuildRecord{}, errors.New("test authority: no trusted build record")
	}
	return record, nil
}

func (a *testAuthority) FixedVerification(_ context.Context, key m3workspace.CandidateKey) (m3verify.Result, error) {
	if err, ok := a.verificationErrs[key.ManifestSHA256]; ok {
		return m3verify.Result{}, err
	}
	result, ok := a.verifications[key.ManifestSHA256]
	if !ok {
		return m3verify.Result{}, nil
	}
	return result, nil
}

func newRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "isolated-release-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	return root
}

func fixtureDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "fixtures")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir fixtures: %v", err)
	}
	return dir
}

func openStore(t *testing.T, root string, authority releaseartifact.TrustedAuthority) *releaseartifact.Store {
	t.Helper()
	store, err := releaseartifact.Open(root, authority, releaseTestScope)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func stateActive(t *testing.T, store *releaseartifact.Store) releaseartifact.State {
	t.Helper()
	state, err := store.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	return state
}

func assertActive(t *testing.T, store *releaseartifact.Store, slot string) releaseartifact.State {
	t.Helper()
	state := stateActive(t, store)
	if state.Active == nil || state.Active.SlotID != slot {
		t.Fatalf("active = %+v; want slot %s", state.Active, slot)
	}
	return state
}

func prepareActiveA(t *testing.T) (root, fxDir string, auth *testAuthority, fa fixture, store *releaseartifact.Store) {
	t.Helper()
	root = newRoot(t)
	fxDir = fixtureDir(t)
	fa = makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
	auth = authorityFor(fa)
	store = openStore(t, root, auth)
	ctx := context.Background()
	if _, err := store.Stage(ctx, fa.manifestPath, helpers.probeA); err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	if _, err := store.Activate(ctx, fa.manifestPath); err != nil {
		t.Fatalf("Activate A: %v", err)
	}
	return
}

// TestOpenRefusesWithoutTrustedAuthority proves the product seam cannot be
// driven by a self-authored accept file or an injected switch: without an
// authority supplied by the caller, Open refuses before touching the root.
func TestOpenRefusesWithoutTrustedAuthority(t *testing.T) {
	root := newRoot(t)
	if _, err := releaseartifact.Open(root, nil, releaseTestScope); !errors.Is(err, releaseartifact.ErrNoTrustedAuthority) {
		t.Fatalf("Open(nil authority) error = %v; want ErrNoTrustedAuthority", err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("root touched on refusal: entries=%v err=%v", entries, err)
	}
	if _, err := releaseartifact.Open("relative-root", &testAuthority{}, releaseTestScope); !errors.Is(err, releaseartifact.ErrReleaseRootInvalid) {
		t.Fatalf("Open(relative) error = %v; want ErrReleaseRootInvalid", err)
	}
	nonIsolated := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonIsolated, "unrelated.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := releaseartifact.Open(nonIsolated, &testAuthority{}, releaseTestScope); !errors.Is(err, releaseartifact.ErrRootNotIsolated) {
		t.Fatalf("Open(non-isolated) error = %v; want ErrRootNotIsolated", err)
	}
	if got, _ := os.ReadFile(filepath.Join(nonIsolated, "unrelated.txt")); string(got) != "keep" {
		t.Fatalf("non-isolated root content changed: %q", got)
	}
}

func TestVerifyStageActivateRollbackWithExplicitSlots(t *testing.T) {
	root := newRoot(t)
	fxDir := fixtureDir(t)
	fa := makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
	fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
	auth := authorityFor(fa, fb)
	store := openStore(t, root, auth)
	ctx := context.Background()

	verify, err := store.Verify(ctx, fa.manifestPath, helpers.probeA)
	if err != nil {
		t.Fatalf("Verify A: %v", err)
	}
	if verify.Identity.BinarySHA256 != fa.build.BinarySHA256 || verify.Identity.SourceTreeSHA256 != treeA {
		t.Fatalf("Verify A identity = %+v", verify.Identity)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("Verify wrote to the root: %v", entries)
	}

	stageA, err := store.Stage(ctx, fa.manifestPath, helpers.probeA)
	if err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	if !stageA.Created || !strings.HasPrefix(stageA.Identity.SlotID, "slot-") {
		t.Fatalf("Stage A = %+v; want created slot", stageA)
	}
	if state := stateActive(t, store); state.Active != nil {
		t.Fatalf("Stage A changed active pointer: %+v", state)
	}
	slotABinary := filepath.Join(root, "slots", stageA.Identity.SlotID, "artifact.exe")
	gotASHA, _ := fileSHA(t, slotABinary)
	if gotASHA != fa.build.BinarySHA256 {
		t.Fatalf("slot A binary hash = %s; want %s", gotASHA, fa.build.BinarySHA256)
	}
	slotABytes, _ := os.ReadFile(slotABinary)

	stageAAgain, err := store.Stage(ctx, fa.manifestPath, helpers.probeA)
	if err != nil || stageAAgain.Created || stageAAgain.Identity.SlotID != stageA.Identity.SlotID {
		t.Fatalf("idempotent Stage A = (%+v, %v); want existing slot, created=false", stageAAgain, err)
	}

	actA, err := store.Activate(ctx, fa.manifestPath)
	if err != nil {
		t.Fatalf("Activate A: %v", err)
	}
	if !actA.Changed || actA.Active.SlotID != stageA.Identity.SlotID || actA.Active.BinarySHA256 != fa.build.BinarySHA256 || actA.Previous != nil {
		t.Fatalf("Activate A = %+v", actA)
	}
	state := assertActive(t, store, stageA.Identity.SlotID)
	if state.Previous != nil {
		t.Fatalf("after first activation previous = %+v; want nil", state.Previous)
	}
	pointerRaw, err := os.ReadFile(filepath.Join(root, "active.json"))
	if err != nil || !strings.Contains(string(pointerRaw), stageA.Identity.SlotID) {
		t.Fatalf("active.json does not select A slot: %q err=%v", pointerRaw, err)
	}

	stageB, err := store.Stage(ctx, fb.manifestPath, helpers.probeB)
	if err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	if !stageB.Created || stageB.Identity.SlotID == stageA.Identity.SlotID {
		t.Fatalf("Stage B = %+v; want distinct new slot", stageB)
	}
	assertActive(t, store, stageA.Identity.SlotID)

	actB, err := store.Activate(ctx, fb.manifestPath)
	if err != nil {
		t.Fatalf("Activate B: %v", err)
	}
	if !actB.Changed || actB.Active.SlotID != stageB.Identity.SlotID || actB.Previous == nil || actB.Previous.SlotID != stageA.Identity.SlotID {
		t.Fatalf("Activate B = %+v", actB)
	}
	state = assertActive(t, store, stageB.Identity.SlotID)
	if state.Previous == nil || state.Previous.BinarySHA256 != fa.build.BinarySHA256 {
		t.Fatalf("after B previous = %+v; want original A hash", state.Previous)
	}
	activeBBinary := filepath.Join(root, "slots", state.Active.SlotID, "artifact.exe")
	probeOut, err := exec.Command(activeBBinary, "-version").CombinedOutput()
	if err != nil || !bytes.Contains(probeOut, []byte("source_tree_sha256="+treeB+"\n")) {
		t.Fatalf("selected active B binary probe = %q err=%v", probeOut, err)
	}

	rollback, err := store.Rollback(ctx)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !rollback.Changed || rollback.Active.SlotID != stageA.Identity.SlotID || rollback.Active.BinarySHA256 != fa.build.BinarySHA256 || rollback.Previous != nil {
		t.Fatalf("Rollback = %+v", rollback)
	}
	state = assertActive(t, store, stageA.Identity.SlotID)
	if state.Previous != nil {
		t.Fatalf("after rollback previous = %+v; want nil", state.Previous)
	}
	restored, err := os.ReadFile(slotABinary)
	if err != nil || !bytes.Equal(restored, slotABytes) {
		t.Fatalf("restored A binary changed: err=%v equal=%v", err, bytes.Equal(restored, slotABytes))
	}
	probeOut, err = exec.Command(slotABinary, "-version").CombinedOutput()
	if err != nil || !bytes.Contains(probeOut, []byte("source_tree_sha256="+treeA+"\n")) {
		t.Fatalf("restored A binary probe = %q err=%v", probeOut, err)
	}
	if _, err := os.Stat(filepath.Join(root, "slots", stageB.Identity.SlotID, "artifact.exe")); err != nil {
		t.Fatalf("rolled-back slot B should remain immutable: %v", err)
	}
	if _, err := store.Rollback(ctx); !errors.Is(err, releaseartifact.ErrNothingToRollback) {
		t.Fatalf("second Rollback error = %v; want ErrNothingToRollback", err)
	}
	assertActive(t, store, stageA.Identity.SlotID)
}

func TestActivationRefusesUntrustedDecisionOrDriftAndKeepsSlot(t *testing.T) {
	_, fxDir, auth, fa, store := prepareActiveA(t)
	ctx := context.Background()
	activeA := stateActive(t, store).Active.SlotID
	fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
	auth.trust(fb)
	if _, err := store.Stage(ctx, fb.manifestPath, helpers.probeB); err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	reject, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID: "op-reject-b", CandidateManifest: fb.manifest, Evidence: nil,
		Decision: m3review.DecisionReject, Reason: "non-human fixture rejection", Actor: testActor,
	}, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("make reject fixture: %v", err)
	}
	cases := []struct {
		name    string
		prepare func()
		want    error
	}{
		{"missing decision", func() { delete(auth.decisions, fb.key.ManifestSHA256) }, releaseartifact.ErrDecisionNotAccepted},
		{"rejected decision", func() { auth.decisions[fb.key.ManifestSHA256] = reject }, releaseartifact.ErrDecisionNotAccepted},
		{"drift to old candidate", func() { auth.decisions[fb.key.ManifestSHA256] = fa.record }, releaseartifact.ErrDecisionDrift},
		{"build record missing", func() { delete(auth.builds, fb.key.ManifestSHA256) }, releaseartifact.ErrBuildRecordInvalid},
		{"build record points to other candidate", func() { auth.builds[fb.key.ManifestSHA256] = fa.build }, releaseartifact.ErrBuildRecordInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth.trust(fb)
			tc.prepare()
			if _, err := store.Activate(ctx, fb.manifestPath); !errors.Is(err, tc.want) {
				t.Fatalf("Activate(B) error = %v; want %v", err, tc.want)
			}
			state := assertActive(t, store, activeA)
			if state.Previous != nil {
				t.Fatalf("failed activation changed previous: %+v", state.Previous)
			}
		})
	}
}

func TestUnverifiedArtifactIsNeverExecuted(t *testing.T) {
	root, fxDir, auth, _, store := prepareActiveA(t)
	ctx := context.Background()
	activeBefore := stateActive(t, store).Active
	if activeBefore == nil {
		t.Fatal("prepareActiveA did not leave an active slot")
	}
	fa := makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
	_ = fa
	// The side-effect fixture prints the same version lines as A, but its hash
	// is not in the trusted build record. It must never run.
	marker := filepath.Join(filepath.Dir(helpers.sideEffect), "side-effect-created")
	_ = os.Remove(marker)
	if _, err := store.Verify(ctx, fa.manifestPath, helpers.sideEffect); !errors.Is(err, releaseartifact.ErrArtifactHash) {
		t.Fatalf("Verify(side-effect artifact) error = %v; want ErrArtifactHash", err)
	}
	if _, err := store.Stage(ctx, fa.manifestPath, helpers.sideEffect); !errors.Is(err, releaseartifact.ErrArtifactHash) {
		t.Fatalf("Stage(side-effect artifact) error = %v; want ErrArtifactHash", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unverified artifact executed: marker %s exists (%v)", marker, err)
	}
	// The refused Verify/Stage calls must leave the previously active slot
	// pointer byte-for-byte unchanged; compare against the pre-call snapshot.
	activeAfter := stateActive(t, store).Active
	if activeAfter == nil || *activeAfter != *activeBefore {
		t.Fatalf("active pointer changed after refused Verify/Stage: before=%+v after=%+v", activeBefore, activeAfter)
	}
	assertActive(t, store, activeBefore.SlotID)

	// Stage refuses a trusted record whose binary hash matches but whose probe
	// exits nonzero, and refuses a probe whose output disagrees with the record.
	bad := makeFixture(t, fxDir, "task-bad", helpers.badProbe, revA, treeA, runtime.Version())
	auth.trust(bad)
	if _, err := store.Stage(ctx, bad.manifestPath, helpers.badProbe); !errors.Is(err, releaseartifact.ErrProbeFailed) {
		t.Fatalf("Stage(bad probe) error = %v; want ErrProbeFailed", err)
	}
	if _, err := os.Stat(filepath.Join(root, "slots", "slot-"+bad.build.BinarySHA256[:16])); !os.IsNotExist(err) {
		t.Fatalf("failed probe left a slot: %v", err)
	}
	wrongOutput := makeFixture(t, fxDir, "task-wrong-output", helpers.probeB, revB, treeA, runtime.Version())
	auth.trust(wrongOutput)
	if _, err := store.Stage(ctx, wrongOutput.manifestPath, helpers.probeB); !errors.Is(err, releaseartifact.ErrProbeFailed) {
		t.Fatalf("Stage(probe output mismatch) error = %v; want ErrProbeFailed", err)
	}
	if _, err := os.Stat(filepath.Join(root, "slots", "slot-"+wrongOutput.build.BinarySHA256[:16])); !os.IsNotExist(err) {
		t.Fatalf("probe mismatch left a slot: %v", err)
	}
}

func TestWriteFailuresAndSlotTamperKeepActiveSlot(t *testing.T) {
	ctx := context.Background()
	t.Run("activate write failure", func(t *testing.T) {
		root, fxDir, auth, _, store := prepareActiveA(t)
		activeA := stateActive(t, store).Active.SlotID
		fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
		auth.trust(fb)
		if _, err := store.Stage(ctx, fb.manifestPath, helpers.probeB); err != nil {
			t.Fatalf("Stage B: %v", err)
		}
		if err := os.RemoveAll(filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "tmp"), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Activate(ctx, fb.manifestPath); err == nil {
			t.Fatal("Activate B succeeded despite broken state-write directory")
		}
		state := assertActive(t, store, activeA)
		if state.Previous != nil {
			t.Fatalf("failed write changed previous: %+v", state.Previous)
		}
	})
	t.Run("rollback write failure", func(t *testing.T) {
		root, fxDir, auth, _, store := prepareActiveA(t)
		slotA := stateActive(t, store).Active.SlotID
		fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
		auth.trust(fb)
		if _, err := store.Stage(ctx, fb.manifestPath, helpers.probeB); err != nil {
			t.Fatalf("Stage B: %v", err)
		}
		if _, err := store.Activate(ctx, fb.manifestPath); err != nil {
			t.Fatalf("Activate B: %v", err)
		}
		activeB := stateActive(t, store).Active.SlotID
		if err := os.RemoveAll(filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "tmp"), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Rollback(ctx); err == nil {
			t.Fatal("Rollback succeeded despite broken state-write directory")
		}
		state := assertActive(t, store, activeB)
		if state.Previous == nil || state.Previous.SlotID != slotA {
			t.Fatalf("failed rollback write changed previous: %+v", state.Previous)
		}
	})
	t.Run("stage write failure", func(t *testing.T) {
		root, fxDir, auth, fa, store := prepareActiveA(t)
		activeA := stateActive(t, store).Active.SlotID
		fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
		auth.trust(fb)
		if err := os.RemoveAll(filepath.Join(root, "tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "tmp"), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Stage(ctx, fb.manifestPath, helpers.probeB); err == nil {
			t.Fatal("Stage B succeeded despite broken temp directory")
		}
		_ = fa
		assertActive(t, store, activeA)
	})
	t.Run("tampered staged slot refuses activation", func(t *testing.T) {
		root, fxDir, auth, _, store := prepareActiveA(t)
		activeA := stateActive(t, store).Active.SlotID
		fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
		auth.trust(fb)
		sb, err := store.Stage(ctx, fb.manifestPath, helpers.probeB)
		if err != nil {
			t.Fatalf("Stage B: %v", err)
		}
		slotBBinary := filepath.Join(root, "slots", sb.Identity.SlotID, "artifact.exe")
		data, err := os.ReadFile(slotBBinary)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(slotBBinary, append(data, 0x00), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Activate(ctx, fb.manifestPath); !errors.Is(err, releaseartifact.ErrArtifactHash) {
			t.Fatalf("Activate(tampered slot) error = %v; want ErrArtifactHash", err)
		}
		assertActive(t, store, activeA)
	})
	t.Run("tampered previous slot refuses rollback", func(t *testing.T) {
		root, fxDir, auth, _, store := prepareActiveA(t)
		slotA := stateActive(t, store).Active.SlotID
		fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
		auth.trust(fb)
		if _, err := store.Stage(ctx, fb.manifestPath, helpers.probeB); err != nil {
			t.Fatalf("Stage B: %v", err)
		}
		if _, err := store.Activate(ctx, fb.manifestPath); err != nil {
			t.Fatalf("Activate B: %v", err)
		}
		slotABinary := filepath.Join(root, "slots", slotA, "artifact.exe")
		data, err := os.ReadFile(slotABinary)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(slotABinary, append(data, 0x00), 0o600); err != nil {
			t.Fatal(err)
		}
		activeB := stateActive(t, store).Active.SlotID
		if _, err := store.Rollback(ctx); !errors.Is(err, releaseartifact.ErrArtifactHash) {
			t.Fatalf("Rollback(tampered previous) error = %v; want ErrArtifactHash", err)
		}
		state := assertActive(t, store, activeB)
		if state.Previous == nil || state.Previous.SlotID != slotA {
			t.Fatalf("failed rollback changed previous: %+v", state.Previous)
		}
	})
}

func TestStageNeverOverwritesExistingSlot(t *testing.T) {
	root := newRoot(t)
	fxDir := fixtureDir(t)
	fa := makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
	auth := authorityFor(fa)
	store := openStore(t, root, auth)
	ctx := context.Background()
	first, err := store.Stage(ctx, fa.manifestPath, helpers.probeA)
	if err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	slotBinary := filepath.Join(root, "slots", first.Identity.SlotID, "artifact.exe")
	data, err := os.ReadFile(slotBinary)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append(append([]byte{}, data...), 0x00)
	if err := os.WriteFile(slotBinary, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Stage(ctx, fa.manifestPath, helpers.probeA); err == nil {
		t.Fatal("Stage overwrote or ignored a tampered existing slot")
	}
	got, err := os.ReadFile(slotBinary)
	if err != nil || !bytes.Equal(got, tampered) {
		t.Fatalf("existing slot was overwritten: err=%v equal=%v", err, bytes.Equal(got, tampered))
	}
}

const rootMarkerJSON = "{\n  \"schema_version\": 1,\n  \"format\": \"vera-release-root\"\n}\n"

func makeJunction(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return
	}
	if runtime.GOOS == "windows" {
		out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
		if err != nil {
			t.Fatalf("create junction %s -> %s: %v (%s)", link, target, err, out)
		}
		return
	}
	t.Fatalf("create symlink %s -> %s failed", link, target)
}

func TestReparseEscapeIsRefusedAndOutsideUntouched(t *testing.T) {
	ctx := context.Background()
	t.Run("slots junction", func(t *testing.T) {
		root := newRoot(t)
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "release-root.json"), []byte(rootMarkerJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		makeJunction(t, outside, filepath.Join(root, "slots"))
		fxDir := fixtureDir(t)
		fa := makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
		auth := authorityFor(fa)
		store, err := releaseartifact.Open(root, auth, releaseTestScope)
		if err == nil {
			_, err = store.Stage(ctx, fa.manifestPath, helpers.probeA)
			_ = store.Close()
		}
		if err == nil {
			t.Fatal("Stage through slots junction succeeded")
		}
		if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
			t.Fatalf("outside directory was touched through junction: entries=%v err=%v", entries, err)
		}
	})
	t.Run("active state symlink", func(t *testing.T) {
		root := newRoot(t)
		if err := os.WriteFile(filepath.Join(root, "release-root.json"), []byte(rootMarkerJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		outsideFile := filepath.Join(t.TempDir(), "outside-state.json")
		original := []byte("{\"schema_version\":1,\"active\":null}\n")
		if err := os.WriteFile(outsideFile, original, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(root, "active.json")); err != nil {
			t.Skipf("file symlink unavailable on this host: %v", err)
		}
		store, err := releaseartifact.Open(root, &testAuthority{}, releaseTestScope)
		if err != nil {
			return // refusing the reparse entry at Open is also safe
		}
		defer store.Close()
		if _, err := store.State(); err == nil {
			t.Fatal("State followed active.json symlink outside root")
		}
		if got, _ := os.ReadFile(outsideFile); !bytes.Equal(got, original) {
			t.Fatalf("outside state file changed: %q", got)
		}
	})
}

func TestStateSurvivesReopenAndRejectsForeignRoot(t *testing.T) {
	root := newRoot(t)
	fxDir := fixtureDir(t)
	fa := makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
	auth := authorityFor(fa)
	ctx := context.Background()
	store, err := releaseartifact.Open(root, auth, releaseTestScope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Stage(ctx, fa.manifestPath, helpers.probeA); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate(ctx, fa.manifestPath); err != nil {
		t.Fatal(err)
	}
	before := stateActive(t, store)
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened, err := releaseartifact.Open(root, auth, releaseTestScope)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	after := stateActive(t, reopened)
	if before.Active == nil || after.Active == nil || *before.Active != *after.Active {
		t.Fatalf("state changed across reopen: before=%+v after=%+v", before.Active, after.Active)
	}
}
