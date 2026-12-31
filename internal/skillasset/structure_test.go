// SPDX-License-Identifier: Apache-2.0

package skillasset_test

import (
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// allowedImports is the complete import allowlist of the skillasset package.
// It documents that the package is pure local logic: no network, no
// subprocess, no plugin loading, no unsafe code and no reflection.
var allowedImports = map[string]bool{
	"bytes": true, "crypto/sha256": true, "encoding/hex": true, "encoding/json": true,
	"errors": true, "fmt": true, "io": true, "io/fs": true, "os": true,
	"path/filepath": true, "regexp": true, "slices": true, "sort": true,
	"strings": true, "time": true, "unicode/utf8": true,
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
