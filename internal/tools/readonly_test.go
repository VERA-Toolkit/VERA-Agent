// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// packageDirectory returns this package's source directory so the structural
// test reads the real non-test source, not a copy.
func packageDirectory(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(file)
}

// TestTableExposesOnlyReadOnlyOperations proves the public surface has no
// write-shaped method at all, rather than hiding one behind a capability flag.
func TestTableExposesOnlyReadOnlyOperations(t *testing.T) {
	forbiddenWords := []string{"write", "create", "patch", "delete", "remove", "rename", "mkdir", "unlink", "truncate"}
	allowedTableMethods := map[string]bool{"Execute": true, "Tool": true, "Tools": true}
	tableType := reflect.TypeOf((*Table)(nil))
	for index := 0; index < tableType.NumMethod(); index++ {
		method := tableType.Method(index).Name
		if !allowedTableMethods[method] {
			t.Errorf("unexpected exported Table method %q", method)
		}
		for _, word := range forbiddenWords {
			if strings.Contains(strings.ToLower(method), word) {
				t.Errorf("Table method %q is write-shaped", method)
			}
		}
	}
	if tableType.NumMethod() != len(allowedTableMethods) {
		t.Errorf("Table has %d methods, want exactly %d read-only methods", tableType.NumMethod(), len(allowedTableMethods))
	}
	infoType := reflect.TypeOf(ToolInfo{})
	for index := 0; index < infoType.NumMethod(); index++ {
		method := infoType.Method(index).Name
		for _, word := range forbiddenWords {
			if strings.Contains(strings.ToLower(method), word) {
				t.Errorf("ToolInfo method %q is write-shaped", method)
			}
		}
	}
}

// TestPackageSourceHasNoWriteSurface scans the real package source: the import
// set, the filesystem entry points and the exported function/type names must all
// be read-only. It fails if a future edit adds a write path.
func TestPackageSourceHasNoWriteSurface(t *testing.T) {
	directory := packageDirectory(t)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", directory, err)
	}
	allowedImports := map[string]bool{
		"bytes": true, "crypto/sha256": true, "encoding/json": true, "errors": true, "fmt": true,
		"io": true, "io/fs": true, "os": true, "path": true, "path/filepath": true,
		"sort": true, "strconv": true, "strings": true, "unicode/utf8": true,
	}
	allowedOSCalls := map[string]bool{"Open": true, "Stat": true, "ReadDir": true}
	forbiddenCalls := map[string]bool{
		"WriteFile": true, "OpenFile": true, "Create": true, "CreateTemp": true,
		"Mkdir": true, "MkdirAll": true, "MkdirTemp": true, "Remove": true,
		"RemoveAll": true, "Rename": true, "Chmod": true, "Chown": true, "Chtimes": true,
		"Symlink": true, "Link": true, "Truncate": true, "Write": true, "WriteAt": true,
		"WriteString": true, "WriteByte": true, "WriteRune": true,
	}
	forbiddenWords := []string{"write", "create", "patch", "delete", "remove", "rename", "mkdir", "unlink"}
	parsed := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fileSet := token.NewFileSet()
		file, err := parser.ParseFile(fileSet, filepath.Join(directory, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed++
		for _, importSpec := range file.Imports {
			importPath := strings.Trim(importSpec.Path.Value, `"`)
			if !allowedImports[importPath] {
				t.Errorf("%s imports %q, which is outside the read-only package allowlist", name, importPath)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.CallExpr:
				selector, ok := typed.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if receiver, ok := selector.X.(*ast.Ident); ok && receiver.Name == "os" {
					if !allowedOSCalls[selector.Sel.Name] {
						t.Errorf("%s calls os.%s, which is not a read-only entry point", name, selector.Sel.Name)
					}
				}
				if forbiddenCalls[selector.Sel.Name] {
					t.Errorf("%s calls %s, which is write-shaped", name, selector.Sel.Name)
				}
			case *ast.FuncDecl:
				if typed.Name.IsExported() {
					checkReadOnlyIdentifier(t, name, typed.Name.Name, forbiddenWords)
				}
			case *ast.TypeSpec:
				if typed.Name.IsExported() {
					checkReadOnlyIdentifier(t, name, typed.Name.Name, forbiddenWords)
				}
			}
			return true
		})
	}
	if parsed < 9 {
		t.Fatalf("scanned %d package source files, expected at least 9", parsed)
	}
}

func checkReadOnlyIdentifier(t *testing.T, file, identifier string, forbiddenWords []string) {
	t.Helper()
	lower := strings.ToLower(identifier)
	for _, word := range forbiddenWords {
		if strings.Contains(lower, word) {
			t.Errorf("%s exports %q, which is write-shaped", file, identifier)
		}
	}
}
