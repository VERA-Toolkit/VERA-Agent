// SPDX-License-Identifier: Apache-2.0

package skillasset_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

const (
	testName    = "evidence-checklist"
	testVersion = "v1"
)

// writeTree creates a directory with the given slash-separated files.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	writeFiles(t, root, files)
	return root
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
}

func validFiles() map[string]string {
	return map[string]string{
		"SKILL.md":                "---\nname: evidence-checklist\ndescription: Checklist for evidence.\n---\n\nBody line.\n",
		"references/checklist.md": "# Checklist\n\nSee SKILL.md.\n",
		"scripts/checksum.sh":     "#!/bin/sh\nsha256sum \"$1\"\n",
	}
}

func loadValid(t *testing.T) skillasset.Bundle {
	t.Helper()
	root := writeTree(t, validFiles())
	bundle, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
	if err != nil {
		t.Fatalf("LoadDir valid asset: %v", err)
	}
	return bundle
}

func TestLoadDirBuildsSortedManifestWithDigests(t *testing.T) {
	bundle := loadValid(t)
	wantPaths := []string{"SKILL.md", "references/checklist.md", "scripts/checksum.sh"}
	if len(bundle.Manifest.Files) != len(wantPaths) {
		t.Fatalf("manifest files = %d, want %d", len(bundle.Manifest.Files), len(wantPaths))
	}
	for index, want := range wantPaths {
		entry := bundle.Manifest.Files[index]
		if entry.Path != want {
			t.Fatalf("files[%d].path = %q, want %q", index, entry.Path, want)
		}
		content := validFiles()[want]
		if entry.Bytes != int64(len(content)) {
			t.Fatalf("%s bytes = %d, want %d", want, entry.Bytes, len(content))
		}
		if entry.SHA256 != skillasset.DigestOf([]byte(content)) {
			t.Fatalf("%s sha256 = %q, want %q", want, entry.SHA256, skillasset.DigestOf([]byte(content)))
		}
	}
	if bundle.Manifest.Name != testName || bundle.Manifest.Version != testVersion {
		t.Fatalf("manifest identity = %q %q", bundle.Manifest.Name, bundle.Manifest.Version)
	}
	digest, err := bundle.Manifest.Digest()
	if err != nil {
		t.Fatalf("Manifest.Digest: %v", err)
	}
	if bundle.Digest != digest {
		t.Fatalf("bundle digest %q != manifest digest %q", bundle.Digest, digest)
	}
	if _, err := skillasset.ParseDigest(bundle.Digest); err != nil {
		t.Fatalf("digest %q is not well formed: %v", bundle.Digest, err)
	}
}

func TestLoadDirIsDeterministic(t *testing.T) {
	first := loadValid(t)
	second := loadValid(t)
	if first.Digest != second.Digest {
		t.Fatalf("digest not stable: %s vs %s", first.Digest, second.Digest)
	}
	if string(first.Manifest.Files[0].SHA256) != string(second.Manifest.Files[0].SHA256) {
		t.Fatalf("manifest entries differ between identical loads")
	}
}

// TestLoadDirGoldenDigest pins the canonical manifest digest of the fixed
// fixture bundle. A change here means the frozen digest algorithm changed.
func TestLoadDirGoldenDigest(t *testing.T) {
	bundle := loadValid(t)
	const golden = "sha256:d311cff67bb5412030b9e379bd1ee5fa812913cf1d057b0220ba69967fda4f87"
	if bundle.Digest != golden {
		t.Fatalf("digest = %s, want golden %s", bundle.Digest, golden)
	}
}

func TestDigestChangesWithAnyInput(t *testing.T) {
	base := loadValid(t)
	baseDigest := base.Digest
	t.Run("content byte", func(t *testing.T) {
		files := validFiles()
		files["references/checklist.md"] = "# Checklist\n\nSee SKILL.md!\n"
		bundle, err := skillasset.LoadDir(writeTree(t, files), skillasset.BuildInput{Name: testName, Version: testVersion})
		if err != nil {
			t.Fatalf("LoadDir: %v", err)
		}
		if bundle.Digest == baseDigest {
			t.Fatalf("digest unchanged after content edit")
		}
	})
	t.Run("version", func(t *testing.T) {
		bundle, err := skillasset.LoadDir(writeTree(t, validFiles()), skillasset.BuildInput{Name: testName, Version: "v2"})
		if err != nil {
			t.Fatalf("LoadDir: %v", err)
		}
		if bundle.Digest == baseDigest {
			t.Fatalf("digest unchanged after version change")
		}
	})
	t.Run("name", func(t *testing.T) {
		bundle, err := skillasset.LoadDir(writeTree(t, validFiles()), skillasset.BuildInput{Name: "other-skill", Version: testVersion})
		if err != nil {
			t.Fatalf("LoadDir: %v", err)
		}
		if bundle.Digest == baseDigest {
			t.Fatalf("digest unchanged after name change")
		}
	})
	t.Run("extra file", func(t *testing.T) {
		files := validFiles()
		files["references/extra.md"] = "extra\n"
		bundle, err := skillasset.LoadDir(writeTree(t, files), skillasset.BuildInput{Name: testName, Version: testVersion})
		if err != nil {
			t.Fatalf("LoadDir: %v", err)
		}
		if bundle.Digest == baseDigest {
			t.Fatalf("digest unchanged after adding a file")
		}
	})
	t.Run("renamed file", func(t *testing.T) {
		files := validFiles()
		files["references/checklist-v2.md"] = files["references/checklist.md"]
		delete(files, "references/checklist.md")
		bundle, err := skillasset.LoadDir(writeTree(t, files), skillasset.BuildInput{Name: testName, Version: testVersion})
		if err != nil {
			t.Fatalf("LoadDir: %v", err)
		}
		if bundle.Digest == baseDigest {
			t.Fatalf("digest unchanged after rename")
		}
	})
}

func TestLoadDirRejectsInvalidLayout(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		wantErr error
	}{
		{
			name:    "missing entry",
			files:   map[string]string{"references/a.md": "x"},
			wantErr: skillasset.ErrMissingEntry,
		},
		{
			name:    "unexpected top-level file",
			files:   map[string]string{"SKILL.md": "x", "README.md": "x"},
			wantErr: skillasset.ErrUnexpectedEntry,
		},
		{
			name:    "unexpected top-level directory",
			files:   map[string]string{"SKILL.md": "x", "other/a.md": "x"},
			wantErr: skillasset.ErrUnexpectedEntry,
		},
		{
			name:    "hidden reference",
			files:   map[string]string{"SKILL.md": "x", "references/.hidden.md": "x"},
			wantErr: skillasset.ErrPathInvalid,
		},
		{
			name:    "reserved device name",
			files:   map[string]string{"SKILL.md": "x", "references/con.txt": "x"},
			wantErr: skillasset.ErrPathInvalid,
		},
		{
			name:    "non UTF-8 content",
			files:   map[string]string{"SKILL.md": "x", "references/bad.md": string([]byte{0xff, 0xfe, 0x41})},
			wantErr: skillasset.ErrNotUTF8,
		},
		{
			name:    "nul byte content",
			files:   map[string]string{"SKILL.md": "x", "scripts/a.sh": "echo a\x00b"},
			wantErr: skillasset.ErrBinaryContent,
		},
		{
			name:    "too deep path",
			files:   map[string]string{"SKILL.md": "x", "references/a/b/c/d/e/f/g/h.md": "x"},
			wantErr: skillasset.ErrLimitExceeded,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeTree(t, tc.files)
			_, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("LoadDir error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestManifestRejectsCaseInsensitiveDuplicateNames pins duplicate detection at
// the manifest layer so it holds on case-insensitive filesystems too.
func TestManifestRejectsCaseInsensitiveDuplicateNames(t *testing.T) {
	digest := skillasset.DigestOf([]byte("x"))
	manifest := skillasset.Manifest{
		Name:    testName,
		Version: testVersion,
		Files: []skillasset.File{
			{Path: "references/SAME.md", SHA256: digest, Bytes: 1},
			{Path: "references/same.md", SHA256: digest, Bytes: 1},
			{Path: "SKILL.md", SHA256: digest, Bytes: 1},
		},
	}
	err := manifest.Validate()
	if !errors.Is(err, skillasset.ErrDuplicatePath) {
		t.Fatalf("Validate error = %v, want %v", err, skillasset.ErrDuplicatePath)
	}
}

func TestLoadDirRejectsSymlinks(t *testing.T) {
	if err := trySymlink(t.TempDir()); err != nil {
		t.Fatalf("platform cannot create symlinks for this test: %v", err)
	}
	t.Run("leaf symlink escaping asset", func(t *testing.T) {
		outside := writeTree(t, map[string]string{"secret.txt": "secret"})
		root := writeTree(t, map[string]string{"SKILL.md": "x"})
		if err := os.MkdirAll(filepath.Join(root, "references"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "references", "leak.md")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
		if !errors.Is(err, skillasset.ErrSymlinkNotAllowed) {
			t.Fatalf("LoadDir error = %v, want %v", err, skillasset.ErrSymlinkNotAllowed)
		}
	})
	t.Run("directory symlink", func(t *testing.T) {
		outside := writeTree(t, map[string]string{"dir/a.md": "a"})
		root := writeTree(t, map[string]string{"SKILL.md": "x"})
		if err := os.Symlink(filepath.Join(outside, "dir"), filepath.Join(root, "references")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
		if !errors.Is(err, skillasset.ErrSymlinkNotAllowed) {
			t.Fatalf("LoadDir error = %v, want %v", err, skillasset.ErrSymlinkNotAllowed)
		}
	})
	t.Run("entry symlink", func(t *testing.T) {
		outside := writeTree(t, map[string]string{"SKILL.md": "external"})
		root := t.TempDir()
		if err := os.Symlink(filepath.Join(outside, "SKILL.md"), filepath.Join(root, "SKILL.md")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
		if !errors.Is(err, skillasset.ErrSymlinkNotAllowed) {
			t.Fatalf("LoadDir error = %v, want %v", err, skillasset.ErrSymlinkNotAllowed)
		}
	})
	t.Run("root symlink", func(t *testing.T) {
		target := writeTree(t, validFiles())
		link := filepath.Join(t.TempDir(), "linked")
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err := skillasset.LoadDir(link, skillasset.BuildInput{Name: testName, Version: testVersion})
		if !errors.Is(err, skillasset.ErrSymlinkNotAllowed) {
			t.Fatalf("LoadDir error = %v, want %v", err, skillasset.ErrSymlinkNotAllowed)
		}
	})
}

// trySymlink reports whether the platform allows creating symlinks.
func trySymlink(dir string) error {
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		return err
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		return err
	}
	return os.Remove(link)
}

func TestLoadDirEnforcesLimits(t *testing.T) {
	t.Run("oversize file", func(t *testing.T) {
		big := strings.Repeat("a", skillasset.MaxFileBytes+1)
		root := writeTree(t, map[string]string{"SKILL.md": "x", "references/big.md": big})
		_, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
		if !errors.Is(err, skillasset.ErrLimitExceeded) {
			t.Fatalf("LoadDir error = %v, want %v", err, skillasset.ErrLimitExceeded)
		}
	})
	t.Run("too many files", func(t *testing.T) {
		files := map[string]string{"SKILL.md": "x"}
		for index := 0; index < skillasset.MaxFiles; index++ {
			files["references/f"+pad(index)+".md"] = "x"
		}
		root := writeTree(t, files)
		_, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
		if !errors.Is(err, skillasset.ErrLimitExceeded) {
			t.Fatalf("LoadDir error = %v, want %v", err, skillasset.ErrLimitExceeded)
		}
	})
	t.Run("total size", func(t *testing.T) {
		chunk := strings.Repeat("b", 900*1024)
		files := map[string]string{"SKILL.md": "x"}
		for index := 0; index < 5; index++ {
			files["references/part"+pad(index)+".md"] = chunk
		}
		root := writeTree(t, files)
		_, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: testVersion})
		if !errors.Is(err, skillasset.ErrLimitExceeded) {
			t.Fatalf("LoadDir error = %v, want %v", err, skillasset.ErrLimitExceeded)
		}
	})
	t.Run("invalid identity", func(t *testing.T) {
		root := writeTree(t, validFiles())
		if _, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: "Bad_Name", Version: "v1"}); !errors.Is(err, skillasset.ErrManifestInvalid) {
			t.Fatalf("bad name error = %v", err)
		}
		if _, err := skillasset.LoadDir(root, skillasset.BuildInput{Name: testName, Version: "v 1"}); !errors.Is(err, skillasset.ErrManifestInvalid) {
			t.Fatalf("bad version error = %v", err)
		}
	})
}

func pad(value int) string {
	if value < 10 {
		return "0" + itoa(value)
	}
	return itoa(value)
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits []byte
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
