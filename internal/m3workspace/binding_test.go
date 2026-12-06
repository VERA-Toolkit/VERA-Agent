// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"context"
	"encoding/json"
	"testing"
)

// candidateFixture creates one real candidate in a temporary real Git
// repository: one modified tracked file inside the write set.
func candidateFixture(t *testing.T) *Task {
	t.Helper()
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt"}})
	current, err := task.FileVersion("readme.txt")
	if err != nil {
		t.Fatalf("FileVersion: %v", err)
	}
	params := `{"path":"readme.txt","expected_version":"` + current + `","old_text":"hello","new_text":"goodbye"}`
	result := execute(t, task, ToolPatchFile, params)
	if !result.OK {
		t.Fatalf("patch_file: %+v", result.Error)
	}
	return task
}

func TestCandidateKeyBindsLiveCandidate(t *testing.T) {
	task := candidateFixture(t)
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	key := candidate.Key()
	if key.TaskID != task.ID() || key.BaselineCommit != task.BaselineCommit() {
		t.Fatalf("key baseline facts: %+v", key)
	}
	if key.WriteSetDigest != task.WriteSetDigest() {
		t.Fatalf("key write-set digest %q != task digest %q", key.WriteSetDigest, task.WriteSetDigest())
	}
	if key.DiffSHA256 == "" || key.ManifestSHA256 == "" || key.Zero() {
		t.Fatalf("key is missing its digests: %+v", key)
	}
	if !candidate.Binds(key) {
		t.Fatal("fresh candidate does not bind its own key")
	}
	if candidate.Binds(CandidateKey{}) {
		t.Fatal("zero key must not bind")
	}
	if candidate.Binds((&Candidate{}).Key()) {
		// A different candidate identity must not bind.
		t.Fatal("empty candidate key must not bind")
	}

	// The key is reproducible: computing twice over the same document yields the
	// same value.
	again, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate (second): %v", err)
	}
	if again.Key() != key {
		t.Fatalf("candidate key is not reproducible: %+v != %+v", again.Key(), key)
	}
}

func TestCandidateKeyChangesWithCandidate(t *testing.T) {
	task := candidateFixture(t)
	before, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	key := before.Key()

	current, err := task.FileVersion("readme.txt")
	if err != nil {
		t.Fatalf("FileVersion: %v", err)
	}
	params := `{"path":"readme.txt","expected_version":"` + current + `","old_text":"goodbye","new_text":"farewell"}`
	result := execute(t, task, ToolPatchFile, params)
	if !result.OK {
		t.Fatalf("patch_file: %+v", result.Error)
	}
	after, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate (after): %v", err)
	}
	if after.Binds(key) {
		t.Fatal("old key still binds after the candidate changed")
	}
	if after.Key() == key {
		t.Fatal("candidate key did not change with the diff")
	}
	if !after.Binds(after.Key()) {
		t.Fatal("new candidate does not bind its own key")
	}
}

func TestCandidateManifestDecodes(t *testing.T) {
	task := candidateFixture(t)
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	manifest, err := candidate.Manifest()
	if err != nil {
		t.Fatalf("Manifest: %v", err)
	}
	if manifest.SchemaVersion != candidateManifestSchemaVersion {
		t.Fatalf("schema version = %d", manifest.SchemaVersion)
	}
	if manifest.TaskID != task.ID() || manifest.BaselineCommit != task.BaselineCommit() {
		t.Fatalf("manifest binding facts: %+v", manifest)
	}
	if !manifest.SingleRepo || manifest.GitlinkBumpIncluded {
		t.Fatalf("manifest single-repo facts: single=%v gitlink=%v", manifest.SingleRepo, manifest.GitlinkBumpIncluded)
	}
	if manifest.DiffSHA256 != candidate.DiffSHA256 || manifest.DiffBytes != len(candidate.Diff) {
		t.Fatalf("manifest diff facts: %+v", manifest)
	}
	if len(manifest.Files) != 1 || manifest.Files[0].Path != "readme.txt" || manifest.Files[0].Status != "modified" {
		t.Fatalf("manifest files: %+v", manifest.Files)
	}
}

func TestCandidateManifestRefusesUnknownSchema(t *testing.T) {
	task := candidateFixture(t)
	candidate, err := task.Candidate(context.Background())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(candidate.ManifestJSON, &document); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	document["schema_version"] = 99
	tampered, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	candidate.ManifestJSON = tampered
	if _, err := candidate.Manifest(); err == nil {
		t.Fatal("unknown schema version was accepted")
	}
}
