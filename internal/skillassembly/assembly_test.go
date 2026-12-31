// SPDX-License-Identifier: Apache-2.0

package skillassembly_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillassembly"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

func refBundle(t *testing.T, name, version string, files map[string]string) skillasset.Bundle {
	t.Helper()
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	for i := 1; i < len(paths); i++ {
		for j := i; j > 0 && paths[j] < paths[j-1]; j-- {
			paths[j], paths[j-1] = paths[j-1], paths[j]
		}
	}
	entries := make([]skillasset.File, 0, len(paths))
	content := make(map[string][]byte, len(paths))
	for _, path := range paths {
		data := []byte(files[path])
		entries = append(entries, skillasset.File{Path: path, SHA256: skillasset.DigestOf(data), Bytes: int64(len(data))})
		content[path] = data
	}
	bundle, err := skillasset.NewBundle(skillasset.Manifest{Name: name, Version: version, Files: entries}, content)
	if err != nil {
		t.Fatalf("NewBundle: %v", err)
	}
	return bundle
}

func validFiles() map[string]string {
	return map[string]string{
		"SKILL.md":                "---\nname: evidence-checklist\ndescription: Checklist.\n---\n\nRead the checklist.\n",
		"references/checklist.md": "# Checklist\n\nOne item.\n",
		"scripts/checksum.sh":     "#!/bin/sh\nsha256sum \"$1\"\n",
	}
}

func TestBuildContentCarriesLabelsAndBounds(t *testing.T) {
	bundle := refBundle(t, "evidence-checklist", "v1", validFiles())
	content, err := skillassembly.BuildContent(bundle, skillassembly.Labels{
		SourceLevel: "internal_shared", Freshness: "current",
	})
	if err != nil {
		t.Fatalf("BuildContent: %v", err)
	}
	if content.Ref.ID != "evidence-checklist" || content.Ref.Version != "v1" || content.Ref.Digest != bundle.Digest {
		t.Fatalf("content ref = %+v, want exact ref with digest %s", content.Ref, bundle.Digest)
	}
	if content.SourceLevel != "internal_shared" || content.Freshness != "current" || content.LowTrust {
		t.Fatalf("labels = %s/%s/%v", content.SourceLevel, content.Freshness, content.LowTrust)
	}
	if content.Entry != validFiles()["SKILL.md"] {
		t.Fatalf("entry was altered")
	}
	if len(content.Files) != 1 || content.Files[0].Path != "references/checklist.md" {
		t.Fatalf("files = %+v, want the one reference", content.Files)
	}
	// Scripts are listed by path only and never inlined.
	if len(content.Scripts) != 1 || content.Scripts[0] != "scripts/checksum.sh" {
		t.Fatalf("scripts = %+v", content.Scripts)
	}
	rendered := skillassembly.RenderText(content)
	if strings.Contains(rendered, "sha256sum") {
		t.Fatalf("rendered text inlined script content")
	}
	if !strings.Contains(rendered, "--- reference: references/checklist.md ---") {
		t.Fatalf("rendered text missing the reference heading: %q", rendered)
	}
	if content.Truncated {
		t.Fatalf("small asset reported truncated")
	}
}

func TestBuildContentRefusesOversizeEntry(t *testing.T) {
	files := validFiles()
	files["SKILL.md"] = "---\nname: evidence-checklist\ndescription: Checklist.\n---\n\n" + strings.Repeat("a", skillassembly.MaxEntryBytes)
	bundle := refBundle(t, "evidence-checklist", "v1", files)
	_, err := skillassembly.BuildContent(bundle, skillassembly.Labels{SourceLevel: "internal_shared", Freshness: "current"})
	if !errors.Is(err, skillassembly.ErrEntryTooLarge) {
		t.Fatalf("BuildContent error = %v, want %v", err, skillassembly.ErrEntryTooLarge)
	}
}

func TestBuildContentTruncatesAtBudget(t *testing.T) {
	files := validFiles()
	entry := files["SKILL.md"]
	room := skillassembly.MaxBlockBytes - len(entry)
	// Two references: the first fits, the second does not.
	files["references/a-first.md"] = strings.Repeat("b", room-10)
	files["references/z-last.md"] = strings.Repeat("c", 64)
	bundle := refBundle(t, "evidence-checklist", "v1", files)
	content, err := skillassembly.BuildContent(bundle, skillassembly.Labels{SourceLevel: "internal_shared", Freshness: "current"})
	if err != nil {
		t.Fatalf("BuildContent: %v", err)
	}
	if !content.Truncated {
		t.Fatalf("expected truncation at the block budget")
	}
	if len(content.Files) != 1 || content.Files[0].Path != "references/a-first.md" {
		t.Fatalf("files = %+v, want only the fitting first reference", content.Files)
	}
	rendered := skillassembly.RenderText(content)
	if !strings.Contains(rendered, "[references omitted: skill block size limit reached]") {
		t.Fatalf("truncation marker missing from rendered text")
	}
	if strings.Contains(rendered, "cccc") {
		t.Fatalf("omitted reference leaked into rendered text")
	}
}

func TestBuildContentRequiresEntry(t *testing.T) {
	// A direct bundle literal (no manifest validation) proves the entry guard
	// inside BuildContent itself.
	bundle := skillasset.Bundle{
		Manifest: skillasset.Manifest{Name: "evidence-checklist", Version: "v1"},
		Files:    map[string][]byte{"references/only.md": []byte("x")},
		Digest:   skillasset.DigestOf([]byte("x")),
	}
	if _, err := skillassembly.BuildContent(bundle, skillassembly.Labels{}); err == nil {
		t.Fatal("BuildContent accepted a bundle without SKILL.md")
	}
}
