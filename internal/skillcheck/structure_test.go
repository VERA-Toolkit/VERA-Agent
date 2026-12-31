// SPDX-License-Identifier: Apache-2.0

package skillcheck_test

import (
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
)

// allowedImports is the complete import allowlist of the skillcheck package.
// The rule layer is a pure function over an in-memory bundle: it must not
// import os, any networking package, os/exec, unsafe, plugin, syscall or
// reflection.
var allowedImports = map[string]bool{
	"bytes": true, "crypto/sha256": true, "encoding/hex": true, "encoding/json": true,
	"errors": true, "fmt": true, "path": true, "regexp": true, "sort": true,
	"strings": true, "unicode/utf8": true,
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset": true,
}

func TestPackageImportsStayWithinAllowlist(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	scanned := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		scanned++
		for _, spec := range file.Imports {
			path := strings.Trim(spec.Path.Value, `"`)
			if !allowedImports[path] {
				t.Fatalf("%s imports %q outside the allowlist", name, path)
			}
		}
	}
	if scanned == 0 {
		t.Fatal("no production source files scanned")
	}
}

// TestRuleVersionConstantsArePinned records the frozen rule-set identifiers.
func TestRuleVersionConstantsArePinned(t *testing.T) {
	pins := map[string]string{
		skillcheck.FrontmatterRuleVersion: "skill-frontmatter-v1",
		skillcheck.LightRuleVersion:       "skill-light-v1",
		skillcheck.ScriptRuleVersion:      "skill-scripts-v1",
		skillcheck.InjectionRuleVersion:   "skill-injection-v1",
		skillcheck.ReviewRuleVersion:      "skill-review-v1",
	}
	for got, want := range pins {
		if got != want {
			t.Fatalf("rule version constant = %q, want %q", got, want)
		}
	}
}
