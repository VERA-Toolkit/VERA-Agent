// SPDX-License-Identifier: Apache-2.0

package skillasset_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

type fakeRecorder struct {
	records []skillasset.Rejection
	err     error
}

func (f *fakeRecorder) RecordRejection(record skillasset.Rejection) error {
	f.records = append(f.records, record)
	return f.err
}

func fixedClock() time.Time { return time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC) }

func newTestStore(t *testing.T, recorder skillasset.RejectionRecorder) (*skillasset.Store, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "asset-store")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir store root: %v", err)
	}
	opts := []skillasset.Option{
		skillasset.WithClock(fixedClock),
	}
	if recorder != nil {
		opts = append(opts, skillasset.WithRejectionRecorder(recorder))
	}
	store, err := skillasset.NewStore(root, opts...)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store, root
}

func storedDir(root, digest string) string {
	hexBody := strings.TrimPrefix(digest, "sha256:")
	return filepath.Join(root, "sha256", hexBody[:2], hexBody)
}

func TestStorePutGetRoundTrip(t *testing.T) {
	recorder := &fakeRecorder{}
	store, root := newTestStore(t, recorder)
	bundle := loadValid(t)
	digest, err := store.Put(bundle)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if digest != bundle.Digest {
		t.Fatalf("Put digest = %s, want %s", digest, bundle.Digest)
	}
	got, err := store.Get(digest)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Digest != bundle.Digest || got.Manifest.Name != testName || got.Manifest.Version != testVersion {
		t.Fatalf("Get returned different asset: %+v", got.Manifest)
	}
	for path, want := range bundle.Files {
		if string(got.Files[path]) != string(want) {
			t.Fatalf("Get content differs for %s", path)
		}
	}
	if len(recorder.records) != 0 {
		t.Fatalf("valid round trip recorded rejections: %+v", recorder.records)
	}
	// Idempotent Put and no staging directories left behind.
	if _, err := store.Put(bundle); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(storedDir(root, digest)))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != strings.TrimPrefix(digest, "sha256:") {
		t.Fatalf("store parent directory has leftovers: %v", entries)
	}
}

func TestStoreRejectsTamperedContent(t *testing.T) {
	cases := []struct {
		name       string
		tamper     func(t *testing.T, assetDir string)
		wantPath   string
		wantReason string
	}{
		{
			name: "modified file size",
			tamper: func(t *testing.T, assetDir string) {
				appendToFile(t, filepath.Join(assetDir, "files", "SKILL.md"), "tampered")
			},
			wantPath:   "SKILL.md",
			wantReason: "size_mismatch",
		},
		{
			name: "modified file same size",
			tamper: func(t *testing.T, assetDir string) {
				writeFile(t, filepath.Join(assetDir, "files", "references", "checklist.md"),
					"# Checklist\n\nSee SKILL.md!\n")
			},
			wantPath:   "references/checklist.md",
			wantReason: "sha256_mismatch",
		},
		{
			name: "deleted file",
			tamper: func(t *testing.T, assetDir string) {
				remove(t, filepath.Join(assetDir, "files", "scripts", "checksum.sh"))
			},
			wantPath:   "scripts/checksum.sh",
			wantReason: "file_missing",
		},
		{
			name: "extra file",
			tamper: func(t *testing.T, assetDir string) {
				writeFile(t, filepath.Join(assetDir, "files", "references", "extra.md"), "extra\n")
			},
			wantPath:   "references/extra.md",
			wantReason: "file_unexpected",
		},
		{
			name: "manifest changed valid JSON",
			tamper: func(t *testing.T, assetDir string) {
				path := filepath.Join(assetDir, "manifest.json")
				content, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("read manifest: %v", err)
				}
				writeFile(t, path, strings.Replace(string(content), `"v1"`, `"v2"`, 1))
			},
			wantPath:   "",
			wantReason: "manifest_digest_mismatch",
		},
		{
			name: "manifest corrupt JSON",
			tamper: func(t *testing.T, assetDir string) {
				writeFile(t, filepath.Join(assetDir, "manifest.json"), "{not json")
			},
			wantPath:   "",
			wantReason: "manifest_invalid",
		},
		{
			name: "manifest deleted",
			tamper: func(t *testing.T, assetDir string) {
				remove(t, filepath.Join(assetDir, "manifest.json"))
			},
			wantPath:   "",
			wantReason: "manifest_missing",
		},
		{
			name: "invalid UTF-8 content",
			tamper: func(t *testing.T, assetDir string) {
				path := filepath.Join(assetDir, "files", "references", "checklist.md")
				info, err := os.Stat(path)
				if err != nil {
					t.Fatalf("stat: %v", err)
				}
				if err := os.WriteFile(path, []byte(strings.Repeat("\xff", int(info.Size()))), 0o644); err != nil {
					t.Fatalf("write: %v", err)
				}
			},
			wantPath:   "references/checklist.md",
			wantReason: "text_invalid",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := &fakeRecorder{}
			store, root := newTestStore(t, recorder)
			bundle := loadValid(t)
			digest, err := store.Put(bundle)
			if err != nil {
				t.Fatalf("Put: %v", err)
			}
			tc.tamper(t, storedDir(root, digest))
			_, err = store.Get(digest)
			if !errors.Is(err, skillasset.ErrDigestMismatch) {
				t.Fatalf("Get error = %v, want %v", err, skillasset.ErrDigestMismatch)
			}
			if len(recorder.records) != 1 {
				t.Fatalf("recorded rejections = %d, want 1", len(recorder.records))
			}
			record := recorder.records[0]
			if record.Operation != "get" || record.Digest != digest || record.Path != tc.wantPath ||
				record.Reason != tc.wantReason || !record.At.Equal(fixedClock()) {
				t.Fatalf("rejection = %+v, want path=%q reason=%q", record, tc.wantPath, tc.wantReason)
			}
			payload, err := json.Marshal(record)
			if err != nil {
				t.Fatalf("marshal rejection: %v", err)
			}
			for _, marker := range []string{"Checklist", "Body line", "sha256sum"} {
				if strings.Contains(string(payload), marker) {
					t.Fatalf("rejection record leaked content marker %q: %s", marker, payload)
				}
			}
		})
	}
}

func TestStoreRejectsSymlinkInsideStoredAsset(t *testing.T) {
	if err := trySymlink(t.TempDir()); err != nil {
		t.Fatalf("platform cannot create symlinks for this test: %v", err)
	}
	recorder := &fakeRecorder{}
	store, root := newTestStore(t, recorder)
	bundle := loadValid(t)
	digest, err := store.Put(bundle)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	target := filepath.Join(t.TempDir(), "outside.txt")
	writeFile(t, target, "outside")
	linkPath := filepath.Join(storedDir(root, digest), "files", "references", "checklist.md")
	remove(t, linkPath)
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := store.Get(digest); !errors.Is(err, skillasset.ErrDigestMismatch) {
		t.Fatalf("Get error = %v, want %v", err, skillasset.ErrDigestMismatch)
	}
	if len(recorder.records) != 1 || recorder.records[0].Reason != "file_symlink" {
		t.Fatalf("rejection = %+v, want reason file_symlink", recorder.records)
	}
}

func TestStoreRefusalReasonsForMissingAndMalformedDigests(t *testing.T) {
	recorder := &fakeRecorder{}
	store, root := newTestStore(t, recorder)
	if _, err := store.Get("sha256:not-hex"); !errors.Is(err, skillasset.ErrDigestInvalid) {
		t.Fatalf("Get malformed digest error = %v", err)
	}
	missing := "sha256:" + strings.Repeat("0", 64)
	if _, err := store.Get(missing); !errors.Is(err, skillasset.ErrAssetNotFound) {
		t.Fatalf("Get missing digest error = %v", err)
	}
	if len(recorder.records) != 2 ||
		recorder.records[0].Reason != "digest_invalid" ||
		recorder.records[1].Reason != "asset_not_found" {
		t.Fatalf("rejections = %+v", recorder.records)
	}
	// Removing the configured root makes retrieval unreachable: fail closed.
	if err := os.RemoveAll(root); err != nil {
		t.Fatalf("remove root: %v", err)
	}
	if _, err := store.Get(missing); !errors.Is(err, skillasset.ErrStoreUnreachable) {
		t.Fatalf("Get with missing root error = %v, want %v", err, skillasset.ErrStoreUnreachable)
	}
	if len(recorder.records) != 3 || recorder.records[2].Reason != "store_unreachable" {
		t.Fatalf("rejections after root removal = %+v", recorder.records)
	}
	// A file at the root path is not a usable store either.
	writeFile(t, root, "not a directory")
	if _, err := store.Get(missing); !errors.Is(err, skillasset.ErrStoreUnreachable) {
		t.Fatalf("Get with file root error = %v, want %v", err, skillasset.ErrStoreUnreachable)
	}
}

func TestStoreDoesNotFallBackToAnotherRoot(t *testing.T) {
	storeA, _ := newTestStore(t, nil)
	bundle := loadValid(t)
	digest, err := storeA.Put(bundle)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	storeB, _ := newTestStore(t, nil)
	if _, err := storeB.Get(digest); !errors.Is(err, skillasset.ErrAssetNotFound) {
		t.Fatalf("Get on other root error = %v, want %v", err, skillasset.ErrAssetNotFound)
	}
}

func TestStorePutRefusesUnverifiableExistingContent(t *testing.T) {
	recorder := &fakeRecorder{}
	store, root := newTestStore(t, recorder)
	bundle := loadValid(t)
	digest, err := store.Put(bundle)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	writeFile(t, filepath.Join(storedDir(root, digest), "files", "references", "checklist.md"),
		"# Checklist\n\nSee SKILL.md!\n")
	if _, err := store.Put(bundle); !errors.Is(err, skillasset.ErrDigestMismatch) {
		t.Fatalf("Put over tampered asset error = %v, want %v", err, skillasset.ErrDigestMismatch)
	}
	if len(recorder.records) != 1 || recorder.records[0].Operation != "put" ||
		recorder.records[0].Reason != "existing_asset_unverifiable" {
		t.Fatalf("rejections = %+v", recorder.records)
	}
}

func TestStoreRequiresAbsoluteConfiguredRoot(t *testing.T) {
	for _, root := range []string{"", "   ", "relative/store", "./store"} {
		if _, err := skillasset.NewStore(root); !errors.Is(err, skillasset.ErrSourceInvalid) {
			t.Fatalf("NewStore(%q) error = %v, want %v", root, err, skillasset.ErrSourceInvalid)
		}
	}
}

func TestStorePropagatesRecorderFailure(t *testing.T) {
	recorder := &fakeRecorder{err: errors.New("sink down")}
	store, _ := newTestStore(t, recorder)
	missing := "sha256:" + strings.Repeat("1", 64)
	_, err := store.Get(missing)
	if !errors.Is(err, skillasset.ErrAssetNotFound) {
		t.Fatalf("Get error lost the refusal identity: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "sink down") {
		t.Fatalf("Get error did not surface the recorder failure: %v", err)
	}
}

func appendToFile(t *testing.T, path, suffix string) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	writeFile(t, path, string(content)+suffix)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove %s: %v", path, err)
	}
}

// TestStorePersistsAcrossStoreRestart proves the content-addressed store is
// durable on disk: a fresh Store on the same root (a process restart) returns
// the same verified bundle, and tampering after the restart is still refused.
func TestStorePersistsAcrossStoreRestart(t *testing.T) {
	recorderA := &fakeRecorder{}
	storeA, root := newTestStore(t, recorderA)
	bundle := loadValid(t)
	digest, err := storeA.Put(bundle)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	// A new Store instance on the same root models a process restart: no
	// in-memory state carries over.
	recorderB := &fakeRecorder{}
	storeB, err := skillasset.NewStore(root, skillasset.WithRejectionRecorder(recorderB), skillasset.WithClock(fixedClock))
	if err != nil {
		t.Fatalf("NewStore after restart: %v", err)
	}
	got, err := storeB.Get(digest)
	if err != nil {
		t.Fatalf("Get after restart: %v", err)
	}
	if got.Digest != bundle.Digest || got.Manifest.Name != testName {
		t.Fatalf("Get after restart returned %+v", got.Manifest)
	}
	for path, want := range bundle.Files {
		if string(got.Files[path]) != string(want) {
			t.Fatalf("content differs after restart for %s", path)
		}
	}
	// Tampering after the restart is still refused and recorded.
	writeFile(t, filepath.Join(storedDir(root, digest), "files", "references", "checklist.md"),
		"# Checklist\n\nTampered after restart.\n")
	if _, err := storeB.Get(digest); !errors.Is(err, skillasset.ErrDigestMismatch) {
		t.Fatalf("Get after restart + tamper error = %v, want %v", err, skillasset.ErrDigestMismatch)
	}
	if len(recorderB.records) != 1 || recorderB.records[0].Reason != "size_mismatch" {
		t.Fatalf("rejection records after restart = %+v", recorderB.records)
	}
}
