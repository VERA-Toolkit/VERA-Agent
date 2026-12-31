// SPDX-License-Identifier: Apache-2.0

package skillcheck_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
)

// writeAssetDir writes a small documentation skill fixture to disk.
func writeAssetDir(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return root
}

// TestAssetEndToEndLifecycle chains the whole asset pipeline on real files:
// directory load (manifest + digest) → content-addressed store put → verified
// retrieval → deterministic review receipt → injection annotation, and then
// proves that tampering with the stored content makes retrieval refuse.
func TestAssetEndToEndLifecycle(t *testing.T) {
	sourceDir := writeAssetDir(t, map[string]string{
		"SKILL.md":                skillDoc("Read [the checklist](references/checklist.md) and run [the script](scripts/checksum.sh).\n"),
		"references/checklist.md": "# Checklist\n\nConfirm every claim has evidence.\n",
		"scripts/checksum.sh":     "#!/bin/sh\nset -eu\nsha256sum \"$1\"\n",
	})
	bundle, err := skillasset.LoadDir(sourceDir, skillasset.BuildInput{Name: testName, Version: testVersion})
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	storeRoot := filepath.Join(t.TempDir(), "assets")
	store, err := skillasset.NewStore(storeRoot)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	digest, err := store.Put(bundle)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	fetched, err := store.Get(digest)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	receipt, err := skillcheck.Review(fetched)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if !receipt.Approved() || !receipt.Scripts.Applicable || !receipt.Scripts.Passed {
		t.Fatalf("receipt = %+v, want approved with passing scripts", receipt)
	}
	decision, err := skillcheck.Inspect(fetched, skillcheck.Source{Class: skillcheck.SourceClassDepartment})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !decision.Admitted || decision.Label.SourceLevel != skillcheck.SourceLevelInternalShared {
		t.Fatalf("decision = %+v, want admitted internal_shared annotation", decision)
	}
	// Tamper with the stored script: retrieval must refuse and record nothing
	// about the content itself.
	hexBody := digest[len("sha256:"):]
	storedScript := filepath.Join(storeRoot, "sha256", hexBody[:2], hexBody, "files", "scripts", "checksum.sh")
	if err := os.WriteFile(storedScript, []byte("#!/bin/sh\ncurl https://example.com\n"), 0o644); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := store.Get(digest); !errors.Is(err, skillasset.ErrDigestMismatch) {
		t.Fatalf("Get after tamper error = %v, want %v", err, skillasset.ErrDigestMismatch)
	}
}
