// SPDX-License-Identifier: Apache-2.0

package capabilitybuiltin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// moduleRoot resolves the vera-agent module root from this test file.
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root %s has no go.mod: %v", root, err)
	}
	return root
}

type productionFile struct {
	rel     string
	imports []string
	file    *ast.File
}

func productionFiles(t *testing.T) []productionFile {
	t.Helper()
	root := moduleRoot(t)
	var files []productionFile
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if name == ".git" || name == ".scratch" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		parsed, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		imports := make([]string, 0, len(parsed.Imports))
		for _, imp := range parsed.Imports {
			value, _ := strconv.Unquote(imp.Path.Value)
			imports = append(imports, value)
		}
		files = append(files, productionFile{rel: rel, imports: imports, file: parsed})
		return nil
	})
	if err != nil {
		t.Fatalf("walk module: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no production Go files found")
	}
	return files
}

func TestCapabilityImportDirection(t *testing.T) {
	const capabilityModule = "github.com/VERA-Toolkit/VERA-Capability"
	allowedImporters := map[string]bool{
		"cmd/vera-agent-dev/main.go":            true,
		"cmd/vera-agent-dev/capability.go":      true,
		"cmd/vera-agent-maintain/main.go":       true,
		"cmd/vera-agent-maintain/capability.go": true,
		// The skill governance maintenance surface (skill-put/register/review/
		// grant/revoke-release) is the maintenance root's skill authority seam.
		"cmd/vera-agent-maintain/skill.go": true,
	}
	for _, pf := range productionFiles(t) {
		for _, imp := range pf.imports {
			if imp != capabilityModule && !strings.HasPrefix(imp, capabilityModule+"/") {
				continue
			}
			if !allowedImporters[pf.rel] {
				t.Errorf("%s imports the capability authority implementation; only the composition/maintenance root may import it", pf.rel)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(moduleRoot(t), "internal", "capabilitybuiltin", "catalog.go")); err != nil {
		t.Fatalf("capabilitybuiltin catalog missing: %v", err)
	}
	// The static adapter itself must not import the authority implementation or
	// any agent executor/runtime package.
	for _, pf := range productionFiles(t) {
		if !strings.HasPrefix(pf.rel, "internal/capabilitybuiltin/") {
			continue
		}
		for _, imp := range pf.imports {
			if strings.HasPrefix(imp, capabilityModule) ||
				strings.Contains(imp, "/kernel/runflow") ||
				strings.Contains(imp, "/internal/devhttp") ||
				strings.HasPrefix(imp, "github.com/VERA-Toolkit/VERA-Agent/group") {
				t.Errorf("%s imports forbidden package %q", pf.rel, imp)
			}
		}
	}
}

// TestNoDuplicatedCapabilityContractTypes pins that the agent consumes the
// neutral contracts types instead of declaring a second local shape.
func TestNoDuplicatedCapabilityContractTypes(t *testing.T) {
	forbidden := map[string]bool{
		"CapabilityToolRef":       true,
		"AuthorizationDecision":   true,
		"AuthorizationReason":     true,
		"AuthorizationReasons":    true,
		"TrustedCaller":           true,
		"TrustedActor":            true,
		"CapabilityAuthorizer":    true,
		"ValidateCapabilityAlias": true,
	}
	root := moduleRoot(t)
	for _, pf := range productionFiles(t) {
		path := filepath.Join(root, filepath.FromSlash(pf.rel))
		parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", pf.rel, err)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch decl := node.(type) {
			case *ast.TypeSpec:
				if forbidden[decl.Name.Name] {
					t.Errorf("%s declares duplicate capability contract type %s", pf.rel, decl.Name.Name)
				}
			case *ast.FuncDecl:
				if forbidden[decl.Name.Name] {
					t.Errorf("%s declares duplicate capability contract function %s", pf.rel, decl.Name.Name)
				}
			}
			return true
		})
	}
}

// TestDirectToolRouteIsScopeCheckedAndDisabledInCapabilityMode pins the only
// remaining direct table Execute call site: the m3Tool handler must check the
// trusted scope before execution and disable the route in capability mode. No
// other production code may call a tool table's Execute directly.
func TestDirectToolRouteIsScopeCheckedAndDisabledInCapabilityMode(t *testing.T) {
	root := moduleRoot(t)
	var directSites []string
	for _, pf := range productionFiles(t) {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(pf.rel)))
		if err != nil {
			t.Fatalf("read %s: %v", pf.rel, err)
		}
		if strings.Contains(string(body), "Tools().Execute(") {
			directSites = append(directSites, pf.rel)
		}
	}
	if len(directSites) != 1 || directSites[0] != "internal/devhttp/m3host.go" {
		t.Fatalf("direct tool table Execute call sites = %v; want only internal/devhttp/m3host.go", directSites)
	}
	body, err := os.ReadFile(filepath.Join(root, "internal", "devhttp", "m3host.go"))
	if err != nil {
		t.Fatalf("read m3host.go: %v", err)
	}
	text := string(body)
	scopeCheck := strings.Index(text, "h.access(r).GrantedScope != state.domain.Scope")
	disabledCheck := strings.Index(text, "h.cfg.M3.Capability != nil")
	execute := strings.Index(text, "Tools().Execute(")
	if scopeCheck < 0 || disabledCheck < 0 || execute < 0 {
		t.Fatalf("m3Tool guards missing: scope=%d capability=%d execute=%d", scopeCheck, disabledCheck, execute)
	}
	if !(scopeCheck < execute && disabledCheck < execute) {
		t.Fatal("m3Tool scope/capability guards must precede direct table execution")
	}
	if !strings.Contains(text, "direct_tool_route_disabled") {
		t.Fatal("m3Tool capability-mode refusal reason missing")
	}
	// Every production tool executor must expose ResolveCapability so the
	// runtime resolver can bind the exact compiled identity.
	for path, needle := range map[string]string{
		"internal/devhttp/m3run.go":    "func (e *m3RunExecutor) ResolveCapability(",
		"internal/devhttp/toolhost.go": "NewToolsExecutorWithResolver(",
		"group/worker.go":              "NewToolsExecutorWithResolver(",
	} {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !strings.Contains(string(body), needle) {
			t.Errorf("%s does not wire the capability resolver (%q missing)", path, needle)
		}
	}
}
