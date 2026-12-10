// SPDX-License-Identifier: Apache-2.0

package kernel_test

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/VERA-Toolkit/VERA-Agent"

// importsIn parses the non-test .go files directly in dir and returns one entry
// per imported package path, valued by the importing file name.
func importsIn(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	imports := map[string]string{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, spec := range file.Imports {
			imports[strings.Trim(spec.Path.Value, `"`)] = name
		}
	}
	return imports
}

// isPathUnder reports whether pkg is dir itself or a subpackage of dir.
func isPathUnder(pkg, dir string) bool {
	return pkg == dir || strings.HasPrefix(pkg, dir+"/")
}

func TestKernelRootDoesNotImportHostOrGroup(t *testing.T) {
	forbidden := []string{modulePath + "/internal", modulePath + "/group", modulePath + "/devhttp", modulePath + "/cmd"}
	for pkg, file := range importsIn(t, ".") {
		for _, dir := range forbidden {
			if isPathUnder(pkg, dir) {
				t.Errorf("kernel/%s imports %s; the kernel root must not depend on %s**", file, pkg, dir)
			}
		}
	}
}

func TestKernelRunflowDoesNotImportHostOrGroup(t *testing.T) {
	forbidden := []string{modulePath + "/group", modulePath + "/internal/devhttp", modulePath + "/cmd"}
	for pkg, file := range importsIn(t, "runflow") {
		for _, dir := range forbidden {
			if isPathUnder(pkg, dir) {
				t.Errorf("kernel/runflow/%s imports %s; the kernel implementation must not depend on %s", file, pkg, dir)
			}
		}
	}
}

func TestGroupImportsOnlyKernelRunflowFromKernel(t *testing.T) {
	imports := importsIn(t, filepath.Join("..", "group"))
	if _, ok := imports[modulePath+"/kernel/runflow"]; !ok {
		t.Fatalf("group does not import %s/kernel/runflow; the allowed group→kernel edge disappeared", modulePath)
	}
	for pkg, file := range imports {
		if isPathUnder(pkg, modulePath+"/kernel") && pkg != modulePath+"/kernel/runflow" {
			t.Errorf("group/%s imports %s; group may only import kernel/runflow from kernel", file, pkg)
		}
	}
}

func TestLegacyInternalRunflowDirectoryIsGone(t *testing.T) {
	legacy := filepath.Join("..", "internal", "runflow")
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy %s still exists (stat err: %v); the implementation must live in kernel/runflow", legacy, err)
	}
	if info, err := os.Stat("runflow"); err != nil || !info.IsDir() {
		t.Fatalf("kernel/runflow is not a directory (err: %v); the kernel implementation home is missing", err)
	}
}
