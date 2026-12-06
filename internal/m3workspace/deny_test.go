// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestProductCapabilities proves AC5's checkable product capability table: the
// three write tools are the whole registered surface, and git/commit/push/deploy/
// network-write/shell capabilities are explicitly denied.
func TestProductCapabilities(t *testing.T) {
	capabilities := ProductCapabilities()
	if strings.Join(capabilities.WriteTools, ",") != "create_file,delete_file,patch_file" {
		t.Fatalf("write tools = %v", capabilities.WriteTools)
	}
	if capabilities.AutoCommit || capabilities.AutoPush {
		t.Fatalf("M3 must not auto commit or auto push: %+v", capabilities)
	}
	if len(capabilities.NetworkWriteTools) != 0 {
		t.Fatalf("network write tools = %v", capabilities.NetworkWriteTools)
	}
	for _, required := range []string{"git", "git_commit", "git_push", "commit", "push", "deploy", "network_write", "http_request", "shell"} {
		if !IsDeniedTool(required) {
			t.Fatalf("capability %q must be denied", required)
		}
	}
	for _, tool := range capabilities.WriteTools {
		if IsDeniedTool(tool) {
			t.Fatalf("write tool %q must not be a denied capability", tool)
		}
	}
	forbiddenGit := map[string]bool{"commit": true, "push": true, "fetch": true, "pull": true, "clone": true, "remote": true, "checkout": true, "reset": true, "clean": true, "tag": true, "branch": true, "merge": true, "rebase": true, "submodule": true}
	for _, operation := range capabilities.HostGitOperations {
		if forbiddenGit[operation] {
			t.Fatalf("host git operations must not include %q", operation)
		}
	}
	joined := strings.Join(capabilities.HostGitOperations, ",")
	for _, allowed := range []string{"add", "diff", "prune", "rev-parse", "status", "symbolic-ref", "worktree"} {
		if !strings.Contains(joined, allowed) {
			t.Fatalf("host git operations missing %q: %s", allowed, joined)
		}
	}
}

// TestWriteTableRefusesDeniedAndUnknownTools proves the deny is a real refusal
// with zero writes, not just an absent table row.
func TestWriteTableRefusesDeniedAndUnknownTools(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt"}})
	snapshot := treeFingerprint(t, task.Worktree())
	for _, denied := range ProductCapabilities().DeniedTools {
		result := task.Tools().Execute(denied, []byte(`{}`))
		if result.OK || result.Error == nil || result.Error.Code != CodeDeniedTool {
			t.Fatalf("denied tool %q = %+v", denied, result)
		}
	}
	for _, unknown := range []string{"read_file", "write_file", "read_many_files", "run_shell", "git_status"} {
		result := task.Tools().Execute(unknown, []byte(`{}`))
		if result.OK || result.Error == nil || result.Error.Code != CodeUnknownTool {
			t.Fatalf("unknown tool %q = %+v", unknown, result)
		}
	}
	if fingerprint := treeFingerprint(t, task.Worktree()); fingerprint != snapshot {
		t.Fatalf("a denied or unknown tool performed a write")
	}
}

// TestPackageSurfaceHasNoNetworkOrGitProductCapability is the structural
// counterexample: the package imports no network package and contains no Git
// commit/push/deploy literal. Only host.go/git.go/candidate.go may name Git
// subcommands, and only the compiled host lifecycle set. deny.go is the deny
// list itself, so its refusal literals are expected.
func TestPackageSurfaceHasNoNetworkOrGitProductCapability(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	forbiddenImports := map[string]bool{
		"net": true, "net/http": true, "net/url": true, "net/rpc": true, "net/smtp": true, "net/mail": true,
	}
	allowedGitLiterals := make(map[string]bool, len(hostGitSubcommands))
	for _, operation := range hostGitSubcommands {
		allowedGitLiterals[operation] = true
	}
	forbiddenLiterals := map[string]bool{
		"commit": true, "push": true, "fetch": true, "pull": true, "clone": true,
		"remote": true, "checkout": true, "reset": true, "clean": true, "tag": true,
		"branch": true, "merge": true, "rebase": true, "submodule": true,
		"deploy": true, "publish": true, "release": true, "upload": true,
	}
	knownGitSubcommands := map[string]bool{
		"add": true, "apply": true, "branch": true, "checkout": true, "clean": true,
		"clone": true, "commit": true, "config": true, "diff": true, "fetch": true,
		"init": true, "log": true, "ls-files": true, "merge": true, "mv": true,
		"prune": true, "pull": true, "push": true, "rebase": true, "remote": true,
		"reset": true, "restore": true, "rev-list": true, "rev-parse": true, "rm": true,
		"show": true, "show-ref": true, "stash": true, "status": true, "submodule": true,
		"switch": true, "symbolic-ref": true, "tag": true, "update-index": true,
		"worktree": true,
	}
	parsed := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		fileSet := token.NewFileSet()
		parsedFile, err := parser.ParseFile(fileSet, file, source, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		parsed++
		for _, importSpec := range parsedFile.Imports {
			importPath := strings.Trim(importSpec.Path.Value, `"`)
			if forbiddenImports[importPath] {
				t.Fatalf("%s imports network package %q", file, importPath)
			}
		}
		if file == "deny.go" {
			continue
		}
		ast.Inspect(parsedFile, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, err := strconv.Unquote(literal.Value)
			if err != nil {
				return true
			}
			if forbiddenLiterals[value] {
				t.Errorf("%s contains forbidden capability literal %q", file, value)
			}
			if knownGitSubcommands[value] && !allowedGitLiterals[value] {
				t.Errorf("%s contains Git subcommand literal %q outside the host lifecycle set", file, value)
			}
			return true
		})
	}
	if parsed == 0 {
		t.Fatalf("no package sources were scanned")
	}
}
