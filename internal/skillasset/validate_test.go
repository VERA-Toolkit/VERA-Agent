// SPDX-License-Identifier: Apache-2.0

package skillasset_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

func TestValidatePathTable(t *testing.T) {
	valid := []string{
		"SKILL.md",
		"references/a.md",
		"references/sub/a-b_c.1.md",
		"scripts/x.py",
		"references/规范说明.md",
	}
	for _, path := range valid {
		if err := skillasset.ValidatePath(path); err != nil {
			t.Fatalf("ValidatePath(%q) = %v, want nil", path, err)
		}
	}
	invalid := []struct {
		path    string
		wantErr error
	}{
		{"", skillasset.ErrPathInvalid},
		{"/etc/passwd", skillasset.ErrPathInvalid},
		{"../outside.md", skillasset.ErrPathInvalid},
		{"references/../outside.md", skillasset.ErrPathInvalid},
		{"references//a.md", skillasset.ErrPathInvalid},
		{"references/./a.md", skillasset.ErrPathInvalid},
		{"references\\a.md", skillasset.ErrPathInvalid},
		{"C:/windows/a.md", skillasset.ErrPathInvalid},
		{"references/a:b.md", skillasset.ErrPathInvalid},
		{".hidden/a.md", skillasset.ErrPathInvalid},
		{"references/.hidden.md", skillasset.ErrPathInvalid},
		{"references/con.txt", skillasset.ErrPathInvalid},
		{"references/nul", skillasset.ErrPathInvalid},
		{"references/trailing.", skillasset.ErrPathInvalid},
		{"references/trailing ", skillasset.ErrPathInvalid},
		{"references/a\x00b", skillasset.ErrPathInvalid},
		{"references/a\x7fb", skillasset.ErrPathInvalid},
		{"references/a\nb", skillasset.ErrPathInvalid},
		{strings.Repeat("a", skillasset.MaxPathBytes+1), skillasset.ErrLimitExceeded},
		{"references/a/b/c/d/e/f/g/h.md", skillasset.ErrLimitExceeded},
	}
	for _, tc := range invalid {
		if err := skillasset.ValidatePath(tc.path); !errors.Is(err, tc.wantErr) {
			t.Fatalf("ValidatePath(%q) = %v, want %v", tc.path, err, tc.wantErr)
		}
	}
}

func TestParseDigestRejectsMalformed(t *testing.T) {
	valid := "sha256:" + strings.Repeat("a1", 32)
	if _, err := skillasset.ParseDigest(valid); err != nil {
		t.Fatalf("ParseDigest(valid) = %v", err)
	}
	for _, bad := range []string{
		"", "sha256:", "sha256:abc", "sha512:" + strings.Repeat("a", 64),
		"sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("g", 64),
		strings.Repeat("a", 64),
	} {
		if _, err := skillasset.ParseDigest(bad); !errors.Is(err, skillasset.ErrDigestInvalid) {
			t.Fatalf("ParseDigest(%q) = %v, want %v", bad, err, skillasset.ErrDigestInvalid)
		}
	}
}

func TestManifestValidateRejections(t *testing.T) {
	valid := skillasset.Manifest{
		Name:    testName,
		Version: testVersion,
		Files: []skillasset.File{
			{Path: "SKILL.md", SHA256: skillasset.DigestOf([]byte("x")), Bytes: 1},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	digest := skillasset.DigestOf([]byte("x"))
	cases := []struct {
		name    string
		mutate  func(*skillasset.Manifest)
		wantErr error
	}{
		{"unsorted files", func(m *skillasset.Manifest) {
			m.Files = append(m.Files, skillasset.File{Path: "references/a.md", SHA256: digest, Bytes: 1})
			m.Files[0], m.Files[1] = m.Files[1], m.Files[0]
		}, skillasset.ErrManifestInvalid},
		{"duplicate path", func(m *skillasset.Manifest) {
			m.Files = append(m.Files, m.Files[0])
		}, skillasset.ErrManifestInvalid},
		{"missing entry", func(m *skillasset.Manifest) {
			m.Files = []skillasset.File{{Path: "references/a.md", SHA256: digest, Bytes: 1}}
		}, skillasset.ErrMissingEntry},
		{"unexpected path", func(m *skillasset.Manifest) {
			m.Files = []skillasset.File{{Path: "other/a.md", SHA256: digest, Bytes: 1}, m.Files[0]}
		}, skillasset.ErrUnexpectedEntry},
		{"bad sha", func(m *skillasset.Manifest) { m.Files[0].SHA256 = "sha256:xyz" }, skillasset.ErrManifestInvalid},
		{"negative bytes", func(m *skillasset.Manifest) { m.Files[0].Bytes = -1 }, skillasset.ErrLimitExceeded},
		{"oversize bytes", func(m *skillasset.Manifest) { m.Files[0].Bytes = skillasset.MaxFileBytes + 1 }, skillasset.ErrLimitExceeded},
		{"empty files", func(m *skillasset.Manifest) { m.Files = nil }, skillasset.ErrManifestInvalid},
		{"bad name", func(m *skillasset.Manifest) { m.Name = "Bad Name" }, skillasset.ErrManifestInvalid},
		{"bad version", func(m *skillasset.Manifest) { m.Version = "" }, skillasset.ErrManifestInvalid},
		{"traversal path", func(m *skillasset.Manifest) {
			m.Files = []skillasset.File{{Path: "../SKILL.md", SHA256: digest, Bytes: 1}}
		}, skillasset.ErrPathInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manifest := valid
			manifest.Files = append([]skillasset.File(nil), valid.Files...)
			tc.mutate(&manifest)
			if err := manifest.Validate(); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestDecodeManifestStrict(t *testing.T) {
	bundle := loadValid(t)
	canonical, err := bundle.Manifest.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	decoded, err := skillasset.DecodeManifest(canonical)
	if err != nil {
		t.Fatalf("DecodeManifest(canonical): %v", err)
	}
	if decoded.Name != bundle.Manifest.Name || len(decoded.Files) != len(bundle.Manifest.Files) {
		t.Fatalf("decoded manifest differs: %+v", decoded)
	}
	reencoded, err := decoded.CanonicalJSON()
	if err != nil {
		t.Fatalf("re-encode: %v", err)
	}
	if string(reencoded) != string(canonical) {
		t.Fatalf("canonical encoding not stable")
	}
	trailing := append(append([]byte(nil), canonical...), []byte(" extra")...)
	if _, err := skillasset.DecodeManifest(trailing); !errors.Is(err, skillasset.ErrManifestInvalid) {
		t.Fatalf("trailing data error = %v", err)
	}
	unknown := []byte(`{"name":"a","version":"v1","unknown":true,"files":[]}`)
	if _, err := skillasset.DecodeManifest(unknown); !errors.Is(err, skillasset.ErrManifestInvalid) {
		t.Fatalf("unknown field error = %v", err)
	}
	if _, err := skillasset.DecodeManifest([]byte("not json")); !errors.Is(err, skillasset.ErrManifestInvalid) {
		t.Fatalf("garbage error = %v", err)
	}
	duplicate := []byte(`{"name":"evidence-checklist","version":"v1","name":"other","files":[{"path":"SKILL.md","sha256":"` + strings.Repeat("a", 64) + `","bytes":1}]}`)
	if _, err := skillasset.DecodeManifest(duplicate); !errors.Is(err, skillasset.ErrManifestInvalid) {
		t.Fatalf("duplicate key error = %v, want ErrManifestInvalid", err)
	}
}

func TestNewBundleChecksContentAgainstManifest(t *testing.T) {
	manifest := skillasset.Manifest{
		Name:    testName,
		Version: testVersion,
		Files: []skillasset.File{
			{Path: "SKILL.md", SHA256: skillasset.DigestOf([]byte("hello")), Bytes: 5},
		},
	}
	bundle, err := skillasset.NewBundle(manifest, map[string][]byte{"SKILL.md": []byte("hello")})
	if err != nil {
		t.Fatalf("NewBundle valid: %v", err)
	}
	if bundle.Digest == "" {
		t.Fatalf("NewBundle returned empty digest")
	}
	cases := []struct {
		name    string
		files   map[string][]byte
		wantErr error
	}{
		{"missing content", map[string][]byte{}, skillasset.ErrManifestInvalid},
		{"wrong bytes", map[string][]byte{"SKILL.md": []byte("hell")}, skillasset.ErrDigestMismatch},
		{"wrong digest", map[string][]byte{"SKILL.md": []byte("world")}, skillasset.ErrDigestMismatch},
		{"non UTF-8", map[string][]byte{"SKILL.md": {0xff, 0xfe}}, skillasset.ErrNotUTF8},
		{"extra content", map[string][]byte{"SKILL.md": []byte("hello"), "references/x.md": []byte("x")}, skillasset.ErrManifestInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := skillasset.NewBundle(manifest, tc.files); !errors.Is(err, tc.wantErr) {
				t.Fatalf("NewBundle error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestFrozenConstantsArePinned records the frozen format constants so an
// accidental edit fails loudly here.
func TestFrozenConstantsArePinned(t *testing.T) {
	pins := []struct {
		name string
		got  int
		want int
	}{
		{"MaxNameBytes", skillasset.MaxNameBytes, 64},
		{"MaxVersionBytes", skillasset.MaxVersionBytes, 64},
		{"MaxPathBytes", skillasset.MaxPathBytes, 255},
		{"MaxPathSegments", skillasset.MaxPathSegments, 8},
		{"MaxFiles", skillasset.MaxFiles, 256},
		{"MaxFileBytes", skillasset.MaxFileBytes, 1 << 20},
		{"MaxTotalBytes", skillasset.MaxTotalBytes, 4 << 20},
		{"MaxManifestBytes", skillasset.MaxManifestBytes, 1 << 20},
	}
	for _, pin := range pins {
		if pin.got != pin.want {
			t.Fatalf("%s = %d, want pinned %d", pin.name, pin.got, pin.want)
		}
	}
	if skillasset.EntryFile != "SKILL.md" || skillasset.ReferencesDir != "references" ||
		skillasset.ScriptsDir != "scripts" || skillasset.DigestPrefix != "sha256:" {
		t.Fatalf("frozen layout names changed")
	}
}
