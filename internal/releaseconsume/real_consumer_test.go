// SPDX-License-Identifier: Apache-2.0

package releaseconsume_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseconsume"
)

type realStep struct {
	Name                   string   `json:"name"`
	OK                     bool     `json:"ok"`
	ActiveSlot             string   `json:"active_slot,omitempty"`
	PreviousSlot           string   `json:"previous_slot,omitempty"`
	BinarySHA256           string   `json:"binary_sha256,omitempty"`
	SourceTreeSHA256       string   `json:"source_tree_sha256,omitempty"`
	ManifestSHA256         string   `json:"manifest_sha256,omitempty"`
	VersionStdout          string   `json:"version_stdout,omitempty"`
	VersionExecuted        bool     `json:"version_executed"`
	ErrorClasses           []string `json:"error_classes,omitempty"`
	Error                  string   `json:"error,omitempty"`
	ActivePointerUnchanged bool     `json:"active_pointer_unchanged,omitempty"`
}

type realReport struct {
	Batch               string     `json:"batch"`
	Kind                string     `json:"kind"`
	DistinctSourceTrees bool       `json:"distinct_source_trees"`
	DistinctBinaries    bool       `json:"distinct_binaries"`
	Steps               []realStep `json:"steps"`
	Notes               []string   `json:"notes"`
}

func loadRealCandidate(t *testing.T, dir, label string) producedCandidate {
	t.Helper()
	manifestPath := filepath.Join(dir, "manifest.json")
	recordPath := filepath.Join(dir, "build-record.json")
	sourceTreeDir := filepath.Join(dir, "source")
	artifactPath := filepath.Join(dir, "artifact.exe")
	manifestRaw := mustRead(t, manifestPath)
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("%s manifest decode: %v", label, err)
	}
	candidate := m3workspace.Candidate{
		TaskID: manifest.TaskID, BaselineCommit: manifest.BaselineCommit, RepoRef: manifest.RepoRef,
		DiffSHA256: manifest.DiffSHA256, ManifestJSON: manifestRaw,
	}
	key := candidate.Key()
	var record releaseartifact.BuildRecord
	if err := json.Unmarshal(mustRead(t, recordPath), &record); err != nil {
		t.Fatalf("%s record decode: %v", label, err)
	}
	if record.CandidateManifestSHA256 != key.ManifestSHA256 {
		t.Fatalf("%s record manifest %s != candidate key manifest %s", label, record.CandidateManifestSHA256, key.ManifestSHA256)
	}
	artifactBytes := mustRead(t, artifactPath)
	if shaHexBytes(artifactBytes) != record.BinarySHA256 || int64(len(artifactBytes)) != record.BinaryBytes {
		t.Fatalf("%s artifact bytes do not match its record", label)
	}
	return producedCandidate{
		label: label, manifestPath: manifestPath, manifestRaw: manifestRaw, recordPath: recordPath,
		sourceTreeDir: sourceTreeDir, artifactPath: artifactPath, record: record,
		review: makeReviewFixture(t, manifestRaw, key, manifest.TaskID), key: key,
		expectedOutput: expectedVersionOutput(record), artifactSHA256: record.BinarySHA256,
	}
}

func stateStep(t *testing.T, store *releaseartifact.Store) realStep {
	t.Helper()
	state, err := store.State()
	if err != nil {
		t.Fatalf("store.State: %v", err)
	}
	step := realStep{OK: true}
	if state.Active != nil {
		step.ActiveSlot = state.Active.SlotID
		step.BinarySHA256 = state.Active.BinarySHA256
		step.SourceTreeSHA256 = state.Active.SourceTreeSHA256
		step.ManifestSHA256 = state.Active.CandidateManifestSHA256
	}
	if state.Previous != nil {
		step.PreviousSlot = state.Previous.SlotID
	}
	return step
}

func assertRealCandidate(t *testing.T, result releaseconsume.Result, c producedCandidate) {
	t.Helper()
	if result.Record != c.record {
		t.Fatalf("%s resolved record differs: %+v want %+v", c.label, result.Record, c.record)
	}
	if result.Active.BinarySHA256 != c.record.BinarySHA256 ||
		result.Active.CandidateManifestSHA256 != c.record.CandidateManifestSHA256 ||
		result.Active.SourceRevision != c.record.SourceRevision ||
		result.Active.SourceTreeSHA256 != c.record.SourceTreeSHA256 ||
		result.Active.GoVersion != c.record.GoVersion ||
		result.Active.SlotID != "slot-"+c.record.BinarySHA256[:16] {
		t.Fatalf("%s active slot does not match record: %+v", c.label, result.Active)
	}
}

// TestRealActiveSlotRollbackAndRefusals is the opt-in real acceptance: two
// candidates A and B produced from distinct real source trees are staged,
// activated and rolled back by the existing releaseartifact state machine
// under an explicit non-human test injection.
// Every readback runs Resolve in a fresh process; -version runs only after a
// successful resolution and only on the self-built vera-agent-dev artifact.
// A refusal never starts anything and never falls back to previous A.
func TestRealActiveSlotRollbackAndRefusals(t *testing.T) {
	if os.Getenv("CONSUMER_REAL_ACCEPTANCE") != "1" {
		t.Skip("CONSUMER_REAL_ACCEPTANCE not set; real consumer acceptance not requested")
	}
	required := []string{"CONSUMER_REAL_A", "CONSUMER_REAL_B", "CONSUMER_REAL_OUT", "CONSUMER_REAL_REPORT"}
	for _, name := range required {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			t.Fatalf("missing %s", name)
		}
	}
	candA := loadRealCandidate(t, os.Getenv("CONSUMER_REAL_A"), "A")
	candB := loadRealCandidate(t, os.Getenv("CONSUMER_REAL_B"), "B")
	if candA.record.SourceTreeSHA256 == candB.record.SourceTreeSHA256 || candA.record.BinarySHA256 == candB.record.BinarySHA256 ||
		candA.record.CandidateManifestSHA256 == candB.record.CandidateManifestSHA256 {
		t.Fatalf("real A and B must have distinct source trees, binaries and manifests: A=%+v B=%+v", candA.record, candB.record)
	}
	report := realReport{
		Batch: "consumer-candidate", Kind: "non-authoritative offline consumer acceptance; test-only injected authority; -version probe only",
		DistinctSourceTrees: true, DistinctBinaries: true,
		Notes: []string{
			"A and B are produced offline by the real build-side producer from two distinct source trees.",
			"Every Resolve call runs in a fresh Go test helper process; -version is executed only after a successful resolution on the verified active slot artifact.",
			"The authority injected into releaseartifact is a synthetic non-human test fixture; no real review, task, producer identity or production CLI authority is created.",
		},
	}

	outDir := os.Getenv("CONSUMER_REAL_OUT")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(outDir, "isolated-release-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("real root must be fresh: %v", err)
	}
	store := openTestStore(t, root, authorityFor(candA, candB))
	ctx := context.Background()
	evidence := evidenceMap(candA, candB)
	activePath := filepath.Join(root, "active.json")
	versionRuns := 0
	refusals := 0
	corruptTreeRoot := t.TempDir()

	readback := func(name string, c producedCandidate) {
		t.Helper()
		before := mustRead(t, activePath)
		rootBefore := snapshotTree(t, root)
		result := mustResolve(t, root, evidence)
		assertRealCandidate(t, result, c)
		assertSnapshotEqual(t, name+" Resolve read-only", rootBefore, snapshotTree(t, root))
		if after := mustRead(t, activePath); !bytes.Equal(before, after) {
			t.Fatalf("%s: successful Resolve changed active.json", name)
		}
		stdout := runVersionProbe(t, result.ArtifactPath)
		versionRuns++
		if stdout != c.expectedOutput {
			t.Fatalf("%s -version = %q; want %q", name, stdout, c.expectedOutput)
		}
		step := stateStep(t, store)
		step.Name = name
		step.VersionStdout = stdout
		step.VersionExecuted = true
		report.Steps = append(report.Steps, step)
	}
	refusal := func(name string, ev map[string]releaseconsume.Evidence, wantClass string) realStep {
		t.Helper()
		activeBefore := mustRead(t, activePath)
		outcome, err := runConsumerProcess(t, root, ev)
		if err == nil || outcome.OK || outcome.Result != nil {
			t.Fatalf("%s: fresh consumer unexpectedly succeeded: %+v", name, outcome)
		}
		found := false
		for _, class := range outcome.Classes {
			if class == wantClass {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: classes=%v want %s (error=%s)", name, outcome.Classes, wantClass, outcome.Error)
		}
		unchanged := bytes.Equal(activeBefore, mustRead(t, activePath))
		if !unchanged {
			t.Fatalf("%s: refusal changed active.json", name)
		}
		state := stateStep(t, store)
		if state.ActiveSlot != "slot-"+candB.record.BinarySHA256[:16] || state.PreviousSlot != "slot-"+candA.record.BinarySHA256[:16] {
			t.Fatalf("%s: refusal changed active/previous to %+v", name, state)
		}
		refusals++
		step := realStep{
			Name: name, OK: true, ActiveSlot: state.ActiveSlot, PreviousSlot: state.PreviousSlot,
			BinarySHA256: state.BinarySHA256, SourceTreeSHA256: state.SourceTreeSHA256, ManifestSHA256: state.ManifestSHA256,
			VersionExecuted: false, ErrorClasses: outcome.Classes, Error: outcome.Error, ActivePointerUnchanged: unchanged,
		}
		report.Steps = append(report.Steps, step)
		return step
	}

	// A -> B -> explicit rollback to A, each read back in a fresh process.
	if _, err := store.Stage(ctx, candA.manifestPath, candA.artifactPath); err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	if _, err := store.Activate(ctx, candA.manifestPath); err != nil {
		t.Fatalf("Activate A: %v", err)
	}
	stateA := stateStep(t, store)
	if stateA.ActiveSlot != "slot-"+candA.record.BinarySHA256[:16] || stateA.PreviousSlot != "" {
		t.Fatalf("state after Activate A = %+v", stateA)
	}
	readback("readback_active_A", candA)

	if _, err := store.Stage(ctx, candB.manifestPath, candB.artifactPath); err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	if _, err := store.Activate(ctx, candB.manifestPath); err != nil {
		t.Fatalf("Activate B: %v", err)
	}
	stateB := stateStep(t, store)
	if stateB.ActiveSlot != "slot-"+candB.record.BinarySHA256[:16] || stateB.PreviousSlot != "slot-"+candA.record.BinarySHA256[:16] {
		t.Fatalf("state after Activate B = %+v", stateB)
	}
	readback("readback_active_B", candB)

	rollback, err := store.Rollback(ctx)
	if err != nil {
		t.Fatalf("explicit Rollback: %v", err)
	}
	if rollback.Active.SlotID != "slot-"+candA.record.BinarySHA256[:16] || rollback.Previous != nil {
		t.Fatalf("Rollback result = %+v", rollback)
	}
	stateRolledBack := stateStep(t, store)
	if stateRolledBack.ActiveSlot != "slot-"+candA.record.BinarySHA256[:16] || stateRolledBack.PreviousSlot != "" {
		t.Fatalf("state after Rollback = %+v", stateRolledBack)
	}
	readback("readback_explicit_rollback_A", candA)

	// Re-activate B so active=B and previous=A; every refusal below must keep
	// that pointer unchanged and must never resolve or run previous A.
	if _, err := store.Activate(ctx, candB.manifestPath); err != nil {
		t.Fatalf("re-Activate B: %v", err)
	}
	resolvedB := mustResolve(t, root, evidence)
	assertRealCandidate(t, resolvedB, candB)
	slotBPath := filepath.Join(root, "slots", resolvedB.Active.SlotID, "artifact.exe")
	slotBOriginal := mustRead(t, slotBPath)

	// N1: active slot binary corruption -> refuse, no fallback, restore.
	corrupt := append([]byte(nil), slotBOriginal...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := os.WriteFile(slotBPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	refusal("refuse_corrupt_active_slot_binary", evidence, "ErrArtifactMismatch")
	if err := os.WriteFile(slotBPath, slotBOriginal, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := shaHexBytes(mustRead(t, slotBPath)); got != candB.artifactSHA256 {
		t.Fatalf("restored B slot digest = %s", got)
	}

	// N2: record binary digest mismatch.
	var decodedRecord map[string]any
	if err := json.Unmarshal(mustRead(t, candB.recordPath), &decodedRecord); err != nil {
		t.Fatal(err)
	}
	decodedRecord["binary_sha256"] = flipHexFirst(decodedRecord["binary_sha256"].(string))
	mutatedRecord, err := json.MarshalIndent(decodedRecord, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	mutatedRecordPath := filepath.Join(t.TempDir(), "mutated-record.json")
	if err := os.WriteFile(mutatedRecordPath, mutatedRecord, 0o600); err != nil {
		t.Fatal(err)
	}
	evRecord := evidenceMap(candA, candB)
	evRecord[candB.record.CandidateManifestSHA256] = releaseconsume.Evidence{
		ManifestPath: candB.manifestPath, RecordPath: mutatedRecordPath, SourceTreeDir: candB.sourceTreeDir,
	}
	refusal("refuse_record_binary_mismatch", evRecord, "ErrArtifactMismatch")

	// N3: source tree file tamper -> tree mismatch.
	tamperedTree := filepath.Join(corruptTreeRoot, "tampered-B-source")
	copyTreeDir(t, candB.sourceTreeDir, tamperedTree)
	mainFile := filepath.Join(tamperedTree, "cmd", "vera-agent-dev", "main.go")
	if err := os.WriteFile(mainFile, append(mustRead(t, mainFile), []byte("// tamper control\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	evTree := evidenceMap(candA, candB)
	evTree[candB.record.CandidateManifestSHA256] = releaseconsume.Evidence{
		ManifestPath: candB.manifestPath, RecordPath: candB.recordPath, SourceTreeDir: tamperedTree,
	}
	refusal("refuse_source_tree_tamper", evTree, "ErrTreeMismatch")

	// N4: missing record.
	evMissingRecord := evidenceMap(candA, candB)
	evMissingRecord[candB.record.CandidateManifestSHA256] = releaseconsume.Evidence{
		ManifestPath: candB.manifestPath, RecordPath: filepath.Join(t.TempDir(), "absent-record.json"), SourceTreeDir: candB.sourceTreeDir,
	}
	refusal("refuse_missing_record", evMissingRecord, "ErrRecordMissing")

	// N5: missing evidence for the active candidate.
	refusal("refuse_missing_evidence", evidenceMap(candA), "ErrEvidenceMissing")

	// N6: active pointer field disagrees with verified record.
	activeBefore := mustRead(t, activePath)
	var state releaseartifact.State
	if err := json.Unmarshal(activeBefore, &state); err != nil {
		t.Fatal(err)
	}
	activeCopy := *state.Active
	activeCopy.GoVersion = "go0.0.0"
	state.Active = &activeCopy
	mutatedActive, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(activePath, mutatedActive, 0o600); err != nil {
		t.Fatal(err)
	}
	outcome, runErr := runConsumerProcess(t, root, evidence)
	// Compare the mutated active pointer only AFTER the refused consumer run:
	// a pre-run comparison would be tautologically true and prove nothing.
	activeUnchanged := bytes.Equal(mutatedActive, mustRead(t, activePath))
	if runErr == nil || outcome.OK || outcome.Result != nil {
		t.Fatalf("refuse_active_pointer_mismatch: unexpected success: %+v", outcome)
	}
	classFound := false
	for _, class := range outcome.Classes {
		if class == "ErrActiveMismatch" {
			classFound = true
		}
	}
	if !classFound || !activeUnchanged {
		t.Fatalf("refuse_active_pointer_mismatch: classes=%v err=%s", outcome.Classes, outcome.Error)
	}
	refusals++
	report.Steps = append(report.Steps, realStep{
		Name: "refuse_active_pointer_mismatch", OK: true, ActiveSlot: state.Active.SlotID, PreviousSlot: "slot-" + candA.record.BinarySHA256[:16],
		BinarySHA256: state.Active.BinarySHA256, SourceTreeSHA256: state.Active.SourceTreeSHA256, ManifestSHA256: state.Active.CandidateManifestSHA256,
		VersionExecuted: false, ErrorClasses: outcome.Classes, Error: outcome.Error, ActivePointerUnchanged: true,
	})
	if err := os.WriteFile(activePath, activeBefore, 0o600); err != nil {
		t.Fatal(err)
	}

	// Healthy B resolves again after restoring every mutation.
	readback("readback_recovered_B_after_refusals", candB)
	if versionRuns != 4 || refusals != 6 {
		t.Fatalf("counts: versionRuns=%d refusals=%d; want 4 and 6", versionRuns, refusals)
	}
	report.Notes = append(report.Notes, "version probes executed: 4 (A, B, explicit rollback A, recovered B after refusals); refusals: 6 with zero executions and active pointer unchanged.")
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("CONSUMER_REAL_REPORT"), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("REAL_CONSUMER_OK steps=%d versionRuns=%d refusals=%d A=%s B=%s", len(report.Steps), versionRuns, refusals, candA.record.SourceTreeSHA256, candB.record.SourceTreeSHA256)
}
