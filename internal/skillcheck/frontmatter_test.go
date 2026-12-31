// SPDX-License-Identifier: Apache-2.0

package skillcheck_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
)

const (
	testName    = "evidence-checklist"
	testVersion = "v1"
)

// makeBundle builds a validated in-memory bundle for the given files.
func makeBundle(t *testing.T, files map[string]string) skillasset.Bundle {
	t.Helper()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sortStrings(paths)
	entries := make([]skillasset.File, 0, len(paths))
	content := make(map[string][]byte, len(paths))
	for _, p := range paths {
		c := []byte(files[p])
		entries = append(entries, skillasset.File{Path: p, SHA256: skillasset.DigestOf(c), Bytes: int64(len(c))})
		content[p] = c
	}
	manifest := skillasset.Manifest{Name: testName, Version: testVersion, Files: entries}
	bundle, err := skillasset.NewBundle(manifest, content)
	if err != nil {
		t.Fatalf("NewBundle: %v", err)
	}
	return bundle
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func skillDoc(body string) string {
	return "---\nname: " + testName + "\ndescription: Checklist for evidence.\n---\n\n" + body
}

func TestParseFrontmatterAcceptsFrozenSubset(t *testing.T) {
	doc := "---\n" +
		"name: evidence-checklist\n" +
		"description: \"Checklist: evidence, with colon\"\n" +
		"version: 'v1'\n" +
		"license: Apache-2.0\n" +
		"allowed-tools: read_file shell_tool\n" +
		"compatibility: ver-a\n" +
		"---\n\nBody text.\n"
	fm, err := skillcheck.ParseFrontmatter([]byte(doc))
	if err != nil {
		t.Fatalf("ParseFrontmatter valid: %v", err)
	}
	if fm.Name != testName || fm.Description != "Checklist: evidence, with colon" ||
		fm.Version != "v1" || fm.License != "Apache-2.0" ||
		fm.AllowedTools != "read_file shell_tool" || fm.Compatibility != "ver-a" {
		t.Fatalf("parsed frontmatter = %+v", fm)
	}
	if !strings.Contains(fm.Body, "Body text.") {
		t.Fatalf("body = %q", fm.Body)
	}
}

func TestParseFrontmatterAcceptsCRLF(t *testing.T) {
	doc := "---\r\nname: evidence-checklist\r\ndescription: Checklist.\r\n---\r\n\r\nBody.\r\n"
	fm, err := skillcheck.ParseFrontmatter([]byte(doc))
	if err != nil {
		t.Fatalf("ParseFrontmatter CRLF: %v", err)
	}
	if fm.Name != testName || fm.Description != "Checklist." {
		t.Fatalf("parsed frontmatter = %+v", fm)
	}
}

func TestParseFrontmatterRejectsOutsideFrozenSubset(t *testing.T) {
	header := func(lines ...string) string {
		return "---\n" + strings.Join(lines, "\n") + "\n---\n\nBody.\n"
	}
	cases := []struct {
		name string
		doc  string
	}{
		{"missing opening delimiter", "name: x\ndescription: y\n---\nBody\n"},
		{"missing closing delimiter", "---\nname: x\ndescription: y\n"},
		{"blank header line", header("name: evidence-checklist", "", "description: y")},
		{"tab in header", header("name:\tevidence-checklist", "description: y")},
		{"indented key", header("name: evidence-checklist", " description: y")},
		{"unknown key", header("name: evidence-checklist", "description: y", "owner: someone")},
		{"duplicate key", header("name: evidence-checklist", "description: y", "description: z")},
		{"flow value", header("name: evidence-checklist", "description: [a, b]")},
		{"block scalar value", header("name: evidence-checklist", "description: |")},
		{"anchor value", header("name: evidence-checklist", "description: &anchor y")},
		{"unterminated quote", header("name: evidence-checklist", "description: \"unterminated")},
		{"comment line", header("name: evidence-checklist", "# comment", "description: y")},
		{"no colon", header("name: evidence-checklist", "description y")},
		{"inner double quote", header("name: evidence-checklist", "description: \"a \"b\" c\"")},
		{"inner single quote", header("name: evidence-checklist", "description: 'it's'")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := skillcheck.ParseFrontmatter([]byte(tc.doc)); !errors.Is(err, skillcheck.ErrFrontmatterInvalid) {
				t.Fatalf("ParseFrontmatter error = %v, want %v", err, skillcheck.ErrFrontmatterInvalid)
			}
		})
	}
}

func TestParseFrontmatterRejectsOversizeHeader(t *testing.T) {
	long := strings.Repeat("a", skillcheck.MaxFrontmatterBytes)
	doc := "---\ndescription: " + long + "\nname: " + testName + "\n---\nBody.\n"
	if _, err := skillcheck.ParseFrontmatter([]byte(doc)); !errors.Is(err, skillcheck.ErrFrontmatterInvalid) {
		t.Fatalf("ParseFrontmatter error = %v, want %v", err, skillcheck.ErrFrontmatterInvalid)
	}
}
