// SPDX-License-Identifier: Apache-2.0

package skillasset_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

// TestRefusalReasonCodesAreFrozen pins the complete refusal reason code list
// including the codes used for stored-tree walk failures (files_unreadable)
// and the classification fallback (verification_failed). Adding or renaming a
// code is a format change and must be reflected here and in the freeze annex.
func TestRefusalReasonCodesAreFrozen(t *testing.T) {
	want := []string{
		"digest_invalid",
		"store_unreachable",
		"asset_not_found",
		"manifest_missing",
		"manifest_not_regular",
		"manifest_too_large",
		"manifest_unreadable",
		"manifest_invalid",
		"manifest_digest_mismatch",
		"files_directory_missing",
		"files_unreadable",
		"file_missing",
		"file_unexpected",
		"file_symlink",
		"file_not_regular",
		"file_unreadable",
		"size_mismatch",
		"text_invalid",
		"sha256_mismatch",
		"existing_asset_unverifiable",
		"verification_failed",
	}
	got := skillasset.ReasonCodes()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ReasonCodes() = %v, want %v", got, want)
	}
}

// TestEmittedRefusalReasonsBelongToFrozenSet exercises the refusal paths and
// asserts every recorded reason code is a member of the frozen list.
func TestEmittedRefusalReasonsBelongToFrozenSet(t *testing.T) {
	frozen := make(map[string]bool)
	for _, code := range skillasset.ReasonCodes() {
		frozen[code] = true
	}
	recorder := &fakeRecorder{}
	missing := "sha256:" + strings.Repeat("0", 64)

	// malformed + missing digest + unreachable root
	store, root := newTestStore(t, recorder)
	if _, err := store.Get("sha256:bad"); err == nil {
		t.Fatal("malformed digest accepted")
	}
	if _, err := store.Get(missing); err == nil {
		t.Fatal("missing digest accepted")
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatalf("remove root: %v", err)
	}
	if _, err := store.Get(missing); err == nil {
		t.Fatal("unreachable root accepted")
	}

	// tamper scenarios each on a fresh store
	tampers := []func(t *testing.T, assetDir string){
		func(t *testing.T, assetDir string) {
			writeFile(t, filepath.Join(assetDir, "manifest.json"), "{bad")
		},
		func(t *testing.T, assetDir string) {
			remove(t, filepath.Join(assetDir, "files", "scripts", "checksum.sh"))
		},
		func(t *testing.T, assetDir string) {
			appendToFile(t, filepath.Join(assetDir, "files", "SKILL.md"), "x")
		},
		func(t *testing.T, assetDir string) {
			writeFile(t, filepath.Join(assetDir, "files", "references", "checklist.md"),
				"# Checklist\n\nSee SKILL.md!\n")
		},
		func(t *testing.T, assetDir string) {
			remove(t, filepath.Join(assetDir, "manifest.json"))
		},
		func(t *testing.T, assetDir string) {
			writeFile(t, filepath.Join(assetDir, "files", "references", "extra.md"), "extra\n")
		},
	}
	for index, tamper := range tampers {
		tamperStore, tamperRoot := newTestStore(t, recorder)
		bundle := loadValid(t)
		digest, err := tamperStore.Put(bundle)
		if err != nil {
			t.Fatalf("tamper %d Put: %v", index, err)
		}
		assetDir := storedDir(tamperRoot, digest)
		tamper(t, assetDir)
		if _, err := tamperStore.Get(digest); err == nil {
			t.Fatalf("tamper %d accepted", index)
		}
		// re-put over a tampered store: existing_asset_unverifiable
		if _, err := tamperStore.Put(bundle); err == nil {
			t.Fatalf("tamper %d re-put accepted", index)
		}
	}
	if len(recorder.records) < 12 {
		t.Fatalf("expected at least 12 refusal records, got %d", len(recorder.records))
	}
	seen := make(map[string]bool)
	for _, record := range recorder.records {
		if !frozen[record.Reason] {
			t.Fatalf("refusal reason %q is not in the frozen list", record.Reason)
		}
		seen[record.Reason] = true
	}
	for _, exercised := range []string{
		"digest_invalid", "store_unreachable", "asset_not_found", "manifest_invalid",
		"manifest_missing", "file_missing", "size_mismatch", "sha256_mismatch",
		"file_unexpected", "existing_asset_unverifiable",
	} {
		if !seen[exercised] {
			t.Fatalf("scenario set did not exercise reason %q (seen %v)", exercised, seen)
		}
	}
}
