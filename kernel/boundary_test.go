// SPDX-License-Identifier: Apache-2.0

package kernel_test

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/VERA-Toolkit/VERA-Agent"

// Guard scope. Every Go package physically under kernel/ is scanned, and
// _test.go files are included, so a host-layer import cannot hide in a test
// seam either. The blanket rule is the one-way dependency: no package under
// kernel/ may import group, devhttp or cmd. The kernel root additionally may not
// import internal/**; kernel subpackages may import internal seams
// (kernel/runflow currently imports internal/{sessioninput,storeid,tools}),
// which is the known residual tracked for contract extraction — that is why the
// internal/** ban is not blanket-applied. A new kernel subpackage needs no edit
// here: the walk picks its package directory up.

// importsIn parses every .go file in dir (test files included) and returns one
// imported package path -> importing file name entry.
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
		if entry.IsDir() || !strings.HasSuffix(name, ".go") {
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

// kernelPackageDirs returns every directory under the current package directory
// that contains at least one .go file, including "." itself.
func kernelPackageDirs(t *testing.T) []string {
	t.Helper()
	dirs := []string{"."}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || path == "." {
			return err
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") {
				dirs = append(dirs, path)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk kernel packages: %v", err)
	}
	return dirs
}

// hostLayers are the packages the kernel must never depend on: the group layer
// and the dev host assemble the kernel, so the dependency is one-way.
func hostLayers() []string {
	return []string{modulePath + "/group", modulePath + "/devhttp", modulePath + "/internal/devhttp", modulePath + "/cmd"}
}

func TestKernelPackagesDoNotImportHostLayers(t *testing.T) {
	for _, dir := range kernelPackageDirs(t) {
		for pkg, file := range importsIn(t, dir) {
			for _, host := range hostLayers() {
				if isPathUnder(pkg, host) {
					t.Errorf("kernel/%s imports %s; no package under kernel/ may depend on %s", filepath.Join(dir, file), pkg, host)
				}
			}
		}
	}
}

func TestKernelRootDoesNotImportInternal(t *testing.T) {
	for pkg, file := range importsIn(t, ".") {
		if isPathUnder(pkg, modulePath+"/internal") {
			t.Errorf("kernel/%s imports %s; the kernel root must not depend on internal/**", file, pkg)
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
