// SPDX-License-Identifier: Apache-2.0

package skillcatalog_test

import (
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// allowedImports is the import allowlist of the skillcatalog package. The
// loader/authorization layer is pure orchestration over injected ports and
// verified data: no execution, no network, no unsafe code, no reflection and
// no governance implementation import (proving no second authorization path
// and no implicit script execution surface).
var allowedImports = map[string]bool{
	"context": true, "errors": true, "fmt": true, "sort": true, "strings": true,
	"time": true, "unicode/utf8": true,
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset":    true,
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillassembly": true,
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck":    true,
	"github.com/VERA-Toolkit/VERA-Core/contracts":               true,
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
