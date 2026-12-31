// SPDX-License-Identifier: Apache-2.0

package buildartifact_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// TestProduceRealBaselineAcceptance runs the build-side producer on an
// externally supplied clean baseline repository, candidate manifest and real
// diff. It is opt-in so ordinary package tests stay hermetic and fast.
func TestProduceRealBaselineAcceptance(t *testing.T) {
	if os.Getenv("BUILDARTIFACT_REAL_ACCEPTANCE") != "1" {
		t.Skip("BUILDARTIFACT_REAL_ACCEPTANCE not set; real producer acceptance not requested")
	}
	required := []string{"BUILDARTIFACT_REAL_BASELINE_REPO", "BUILDARTIFACT_REAL_MANIFEST", "BUILDARTIFACT_REAL_DIFF", "BUILDARTIFACT_REAL_OUTPUT"}
	for _, name := range required {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			t.Fatalf("missing %s", name)
		}
	}
	output := os.Getenv("BUILDARTIFACT_REAL_OUTPUT")
	workRoot := filepath.Join(output, "work")
	recordDir := filepath.Join(output, "records")
	if err := os.MkdirAll(output, 0o700); err != nil {
		t.Fatalf("create output root: %v", err)
	}
	if err := os.Mkdir(workRoot, 0o700); err != nil {
		t.Fatalf("create fresh work root: %v", err)
	}
	if err := os.Mkdir(recordDir, 0o700); err != nil {
		t.Fatalf("create fresh record dir: %v", err)
	}
	manifestPath := os.Getenv("BUILDARTIFACT_REAL_MANIFEST")
	manifestRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read real manifest: %v", err)
	}
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("decode real manifest: %v", err)
	}
	cfg := buildartifact.Config{
		BaselineRepo: os.Getenv("BUILDARTIFACT_REAL_BASELINE_REPO"), WorkRoot: workRoot, RecordDir: recordDir,
		ManifestPath: manifestPath, DiffPath: os.Getenv("BUILDARTIFACT_REAL_DIFF"),
		GoBinary: goExecutable(t), GOROOT: runtime.GOROOT(),
		GOCACHE: os.Getenv("GOCACHE"), GOPATH: os.Getenv("GOPATH"), GOMODCACHE: os.Getenv("GOMODCACHE"),
	}
	result, err := buildartifact.Produce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Produce real candidate: %v", err)
	}
	candidate := m3workspace.Candidate{
		TaskID: manifest.TaskID, BaselineCommit: manifest.BaselineCommit, RepoRef: manifest.RepoRef,
		DiffSHA256: manifest.DiffSHA256, ManifestJSON: manifestRaw,
	}
	key := candidate.Key()
	if result.Record.CandidateManifestSHA256 != key.ManifestSHA256 ||
		result.Record.SourceRevision != manifest.BaselineCommit ||
		result.Record.SourceTreeSHA256 != result.SourceTreeSHA256 {
		t.Fatalf("real record does not bind the supplied manifest/tree: %+v", result.Record)
	}
	options := buildartifact.VerifyOptions{
		RecordPath: result.RecordPath, ManifestPath: cfg.ManifestPath,
		ArtifactPath: result.ArtifactPath, SourceTreeDir: result.SourceTreeDir,
	}
	verified, err := buildartifact.ReadOnlyVerify(options)
	if err != nil || verified != result.Record {
		t.Fatalf("ReadOnlyVerify real candidate = (%+v, %v)", verified, err)
	}
	out := runReadbackHelper(t, options)
	if !strings.Contains(string(out), "READ_ONLY_VERIFY_OK") {
		t.Fatalf("new process readback failed: %s", out)
	}
	t.Logf("REAL_PRODUCER_OK artifact=%s bytes=%d sha256=%s record=%s manifest_sha256=%s tree_sha256=%s",
		result.ArtifactPath, result.ArtifactBytes, result.Record.BinarySHA256,
		result.RecordPath, result.Record.CandidateManifestSHA256, result.Record.SourceTreeSHA256)
}
