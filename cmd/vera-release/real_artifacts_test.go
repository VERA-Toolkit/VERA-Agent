// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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

const releaseTestScope = sessioninput.Scope("test-scope:non-human-fixture")

type realArtifactMeta struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	TreeSHA   string `json:"tree_sha256"`
	GoVersion string `json:"go_version"`
}

type realArtifactsFile struct {
	Revision string           `json:"revision"`
	A        realArtifactMeta `json:"a"`
	B        realArtifactMeta `json:"b"`
}

type realFixture struct {
	manifestPath string
	key          m3workspace.CandidateKey
	record       m3review.Record
	binding      controlledchange.ReviewBinding
	build        releaseartifact.BuildRecord
}

type realAuthority struct {
	decisions     map[string]releaseartifact.ReviewSource
	builds        map[string]releaseartifact.BuildRecord
	verifications map[string]m3verify.Result
}

func (a *realAuthority) ReviewDecision(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.ReviewSource, error) {
	source, ok := a.decisions[key.ManifestSHA256]
	if !ok {
		return releaseartifact.ReviewSource{}, errors.New("test authority: no trusted decision")
	}
	return source, nil
}

func (a *realAuthority) BuildRecord(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.BuildRecord, error) {
	record, ok := a.builds[key.ManifestSHA256]
	if !ok {
		return releaseartifact.BuildRecord{}, errors.New("test authority: no trusted build record")
	}
	return record, nil
}

func (a *realAuthority) FixedVerification(_ context.Context, key m3workspace.CandidateKey) (m3verify.Result, error) {
	result, ok := a.verifications[key.ManifestSHA256]
	if !ok {
		return m3verify.Result{}, nil
	}
	return result, nil
}

func sumHex(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func makeRealFixture(t *testing.T, dir, taskID, rev string, meta realArtifactMeta) realFixture {
	t.Helper()
	manifest := m3workspace.CandidateManifest{
		SchemaVersion: 1, TaskID: taskID, RepoRef: "vera-agent-local-fixture", BaselineCommit: "baseline-" + taskID,
		SingleRepo: true, GitlinkBumpIncluded: false, WriteSetDigest: "sha256:" + sumHex([]byte("write-set-"+taskID)),
		DiffSHA256: sumHex([]byte("diff-" + taskID)), DiffBytes: len("diff-" + taskID),
	}
	canonical, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	candidate := m3workspace.Candidate{TaskID: manifest.TaskID, BaselineCommit: manifest.BaselineCommit, RepoRef: manifest.RepoRef, DiffSHA256: manifest.DiffSHA256, ManifestJSON: canonical}
	key := candidate.Key()
	manifestPath := filepath.Join(dir, taskID+"-manifest.json")
	if err := os.WriteFile(manifestPath, canonical, 0o600); err != nil {
		t.Fatal(err)
	}
	evidenceDigest := "sha256:" + sumHex([]byte("non-human-evidence-view-"+taskID))
	var evidence []m3review.EvidenceRef
	var boundRefs []journal.EvidenceRef
	for _, kind := range m3review.EvidenceKinds() {
		classDigest := "sha256:" + sumHex([]byte("non-human-class-"+taskID+"-"+string(kind)))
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
		evidence = append(evidence, m3review.EvidenceRef{Kind: kind, Ref: ref, Content: string(content)})
		boundRefs = append(boundRefs, journal.EvidenceRef{Kind: contracts.EvidenceKind(string(kind)), Ref: ref, SHA256: sumHex(content)})
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID: "op-real-" + taskID, CandidateManifest: canonical, Evidence: evidence,
		Decision: m3review.DecisionAccept, Reason: "test-only fixture; not a human decision", Actor: "test-double:non-human-real-artifact-e2e",
	}, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	binding := controlledchange.ReviewBinding{
		SchemaVersion: controlledchange.SchemaVersion, TaskID: taskID, Generation: 1,
		OperationID: record.OperationID, DecisionID: record.DecisionID, Candidate: record.Candidate,
		Decision: record.Decision, RecordSHA256: record.RecordSHA256,
		EvidenceSHA256: evidenceDigest, Bound: true, RecordedAt: record.DecidedAt,
		EvidenceRefs: boundRefs,
	}
	build := releaseartifact.BuildRecord{
		SchemaVersion: 1, CandidateManifestSHA256: key.ManifestSHA256, SourceRevision: rev,
		SourceTreeSHA256: meta.TreeSHA, GoVersion: meta.GoVersion, BinarySHA256: meta.SHA256, BinaryBytes: meta.Bytes,
	}
	return realFixture{manifestPath: manifestPath, key: key, record: record, binding: binding, build: build}
}

func readFileHash(t *testing.T, path string) (string, int64) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sumHex(data), int64(len(data))
}

func runCLI(t *testing.T, args []string, authority releaseartifact.TrustedAuthority) (int, string, string) {
	t.Helper()
	stdout := captureReleaseStream(t, &os.Stdout)
	stderr := captureReleaseStream(t, &os.Stderr)
	code := run(context.Background(), args, authority, releaseTestScope)
	return code, stdout(), stderr()
}

// TestRunWithInjectedNonHumanAuthorityRealArtifacts is the mechanical
// end-to-end test. It is skipped unless RELEASE_REAL_ARTIFACTS points to the
// metadata produced by scripts/build_real_artifacts.py. The two artifacts are
// real locally built vera-agent-dev binaries; the accept/build records are
// injected only by this test fixture and are explicitly non-human.
func TestRunWithInjectedNonHumanAuthorityRealArtifacts(t *testing.T) {
	metaPath := os.Getenv("RELEASE_REAL_ARTIFACTS")
	if metaPath == "" {
		t.Skip("RELEASE_REAL_ARTIFACTS not set; real artifact mechanical e2e not requested")
	}
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("read artifact metadata: %v", err)
	}
	var meta realArtifactsFile
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatalf("decode artifact metadata: %v", err)
	}
	fxDir := t.TempDir()
	fa := makeRealFixture(t, fxDir, "task-real-a", meta.Revision, meta.A)
	fb := makeRealFixture(t, fxDir, "task-real-b", meta.Revision, meta.B)
	auth := &realAuthority{
		decisions: map[string]releaseartifact.ReviewSource{
			fa.key.ManifestSHA256: {Scope: releaseTestScope, Record: fa.record, Binding: fa.binding},
			fb.key.ManifestSHA256: {Scope: releaseTestScope, Record: fb.record, Binding: fb.binding},
		},
		builds: map[string]releaseartifact.BuildRecord{fa.key.ManifestSHA256: fa.build, fb.key.ManifestSHA256: fb.build},
		verifications: map[string]m3verify.Result{
			fa.key.ManifestSHA256: {SchemaVersion: 1, TaskID: fa.key.TaskID, Candidate: fa.key, Outcome: m3verify.OutcomePassed, CandidateStillCurrent: true, ResultSHA256: "sha256:" + sumHex([]byte("test-passed-real-a"))},
			fb.key.ManifestSHA256: {SchemaVersion: 1, TaskID: fb.key.TaskID, Candidate: fb.key, Outcome: m3verify.OutcomePassed, CandidateStillCurrent: true, ResultSHA256: "sha256:" + sumHex([]byte("test-passed-real-b"))},
		},
	}
	root := filepath.Join(t.TempDir(), "real-release-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI(t, []string{"verify", "-root", root, "-manifest", fa.manifestPath, "-artifact", meta.A.Path}, auth)
	if code != 0 || errOut != "" {
		t.Fatalf("verify A = (%d, %q, %q)", code, out, errOut)
	}
	var verified releaseartifact.VerifyResult
	if err := json.Unmarshal([]byte(out), &verified); err != nil {
		t.Fatalf("decode verify output: %v\n%s", err, out)
	}
	if verified.Identity.BinarySHA256 != meta.A.SHA256 || verified.Identity.SourceTreeSHA256 != meta.A.TreeSHA || verified.Identity.GoVersion != meta.A.GoVersion {
		t.Fatalf("verified A identity = %+v", verified.Identity)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("verify wrote root entries: %v", entries)
	}

	code, out, errOut = runCLI(t, []string{"stage", "-root", root, "-manifest", fa.manifestPath, "-artifact", meta.A.Path}, auth)
	if code != 0 || errOut != "" {
		t.Fatalf("stage A = (%d, %q, %q)", code, out, errOut)
	}
	var stagedA releaseartifact.StageResult
	if err := json.Unmarshal([]byte(out), &stagedA); err != nil {
		t.Fatalf("decode stage A output: %v\n%s", err, out)
	}
	if !stagedA.Created || stagedA.Identity.BinarySHA256 != meta.A.SHA256 {
		t.Fatalf("stage A result = %+v", stagedA)
	}
	slotABinary := filepath.Join(root, "slots", stagedA.Identity.SlotID, "artifact.exe")
	if got, size := readFileHash(t, slotABinary); got != meta.A.SHA256 || size != meta.A.Bytes {
		t.Fatalf("slot A binary = (%s,%d); want meta (%s,%d)", got, size, meta.A.SHA256, meta.A.Bytes)
	}
	if _, err := os.Stat(filepath.Join(root, "active.json")); !os.IsNotExist(err) {
		t.Fatalf("stage A must not create active.json: %v", err)
	}

	code, out, errOut = runCLI(t, []string{"stage", "-root", root, "-manifest", fa.manifestPath, "-artifact", meta.A.Path}, auth)
	if code != 0 || errOut != "" {
		t.Fatalf("idempotent stage A = (%d, %q, %q)", code, out, errOut)
	}
	var stagedAAgain releaseartifact.StageResult
	if err := json.Unmarshal([]byte(out), &stagedAAgain); err != nil || stagedAAgain.Created || stagedAAgain.Identity.SlotID != stagedA.Identity.SlotID {
		t.Fatalf("idempotent stage A result = (%+v, %v)", stagedAAgain, err)
	}

	code, out, errOut = runCLI(t, []string{"activate", "-root", root, "-manifest", fa.manifestPath}, auth)
	if code != 0 || errOut != "" {
		t.Fatalf("activate A = (%d, %q, %q)", code, out, errOut)
	}
	var activeA releaseartifact.ActivateResult
	if err := json.Unmarshal([]byte(out), &activeA); err != nil {
		t.Fatalf("decode activate A output: %v\n%s", err, out)
	}
	if !activeA.Changed || activeA.Active.SlotID != stagedA.Identity.SlotID || activeA.Previous != nil {
		t.Fatalf("activate A result = %+v", activeA)
	}
	activeRaw, err := os.ReadFile(filepath.Join(root, "active.json"))
	if err != nil || !bytes.Contains(activeRaw, []byte(stagedA.Identity.SlotID)) {
		t.Fatalf("active.json does not point to A: %q err=%v", activeRaw, err)
	}
	probe, err := exec.Command(slotABinary, "-version").CombinedOutput()
	if err != nil || !bytes.Contains(probe, []byte(meta.A.TreeSHA+"\n")) || !bytes.Contains(probe, []byte("source_revision="+meta.Revision+"\n")) {
		t.Fatalf("selected A slot probe = %q err=%v", probe, err)
	}

	code, out, errOut = runCLI(t, []string{"stage", "-root", root, "-manifest", fb.manifestPath, "-artifact", meta.B.Path}, auth)
	if code != 0 || errOut != "" {
		t.Fatalf("stage B = (%d, %q, %q)", code, out, errOut)
	}
	var stagedB releaseartifact.StageResult
	if err := json.Unmarshal([]byte(out), &stagedB); err != nil || !stagedB.Created || stagedB.Identity.BinarySHA256 != meta.B.SHA256 {
		t.Fatalf("stage B result = (%+v, %v)", stagedB, err)
	}
	store, err := releaseartifact.Open(root, auth, releaseTestScope)
	if err != nil {
		t.Fatalf("Open for state: %v", err)
	}
	state, err := store.State()
	_ = store.Close()
	if err != nil || state.Active == nil || state.Active.SlotID != stagedA.Identity.SlotID {
		t.Fatalf("state after stage B = (%+v, %v); want A still active", state, err)
	}

	code, out, errOut = runCLI(t, []string{"activate", "-root", root, "-manifest", fb.manifestPath}, auth)
	if code != 0 || errOut != "" {
		t.Fatalf("activate B = (%d, %q, %q)", code, out, errOut)
	}
	var activeB releaseartifact.ActivateResult
	if err := json.Unmarshal([]byte(out), &activeB); err != nil {
		t.Fatalf("decode activate B output: %v\n%s", err, out)
	}
	if !activeB.Changed || activeB.Active.SlotID != stagedB.Identity.SlotID || activeB.Previous == nil || activeB.Previous.BinarySHA256 != meta.A.SHA256 {
		t.Fatalf("activate B result = %+v", activeB)
	}
	slotBBinary := filepath.Join(root, "slots", stagedB.Identity.SlotID, "artifact.exe")
	if got, _ := readFileHash(t, slotBBinary); got != meta.B.SHA256 {
		t.Fatalf("slot B binary hash = %s; want %s", got, meta.B.SHA256)
	}
	probe, err = exec.Command(slotBBinary, "-version").CombinedOutput()
	if err != nil || !bytes.Contains(probe, []byte(meta.B.TreeSHA+"\n")) {
		t.Fatalf("selected B slot probe = %q err=%v", probe, err)
	}

	code, out, errOut = runCLI(t, []string{"rollback", "-root", root}, auth)
	if code != 0 || errOut != "" {
		t.Fatalf("rollback = (%d, %q, %q)", code, out, errOut)
	}
	var rolled releaseartifact.ActivateResult
	if err := json.Unmarshal([]byte(out), &rolled); err != nil {
		t.Fatalf("decode rollback output: %v\n%s", err, out)
	}
	if !rolled.Changed || rolled.Active.SlotID != stagedA.Identity.SlotID || rolled.Active.BinarySHA256 != meta.A.SHA256 || rolled.Previous != nil {
		t.Fatalf("rollback result = %+v", rolled)
	}
	if got, size := readFileHash(t, slotABinary); got != meta.A.SHA256 || size != meta.A.Bytes {
		t.Fatalf("restored A binary hash = (%s,%d); want original (%s,%d)", got, size, meta.A.SHA256, meta.A.Bytes)
	}
	probe, err = exec.Command(slotABinary, "-version").CombinedOutput()
	if err != nil || !bytes.Contains(probe, []byte(meta.A.TreeSHA+"\n")) || !strings.Contains(string(probe), "go="+meta.A.GoVersion+"\n") {
		t.Fatalf("restored A slot probe = %q err=%v", probe, err)
	}
	activeRaw, _ = os.ReadFile(filepath.Join(root, "active.json"))
	if !bytes.Contains(activeRaw, []byte(stagedA.Identity.SlotID)) || bytes.Contains(activeRaw, []byte(stagedB.Identity.SlotID)) {
		t.Fatalf("active.json after rollback = %q", activeRaw)
	}
	if got, _ := readFileHash(t, slotBBinary); got != meta.B.SHA256 {
		t.Fatalf("rolled-back slot B changed: %s", got)
	}

	// A missing trusted decision now refuses activation of B and leaves A active.
	delete(auth.decisions, fb.key.ManifestSHA256)
	code, out, errOut = runCLI(t, []string{"activate", "-root", root, "-manifest", fb.manifestPath}, auth)
	if code != 1 || out != "" || !strings.Contains(errOut, "trusted review decision") {
		t.Fatalf("activate B without decision = (%d, %q, %q); want refusal", code, out, errOut)
	}
	store, err = releaseartifact.Open(root, auth, releaseTestScope)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.State()
	_ = store.Close()
	if err != nil || state.Active == nil || state.Active.BinarySHA256 != meta.A.SHA256 {
		t.Fatalf("state after refused activation = (%+v, %v); want A unchanged", state, err)
	}
}
