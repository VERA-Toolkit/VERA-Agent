// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreatePatchDeleteAllowedPaths(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt", "notes.txt", "twice.txt"}})

	// create_file inside the write set succeeds and returns a content token.
	created := decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"notes.txt","content":"hello world","expected_version":"absent"}`))
	if created.Path != "notes.txt" || created.Version != contentVersion([]byte("hello world")) || created.Bytes != len("hello world") {
		t.Fatalf("create output = %+v", created)
	}
	body, err := os.ReadFile(filepath.Join(task.Worktree(), "notes.txt"))
	if err != nil || string(body) != "hello world" {
		t.Fatalf("created file = %q, err = %v", body, err)
	}
	if version := fileVersionForTest(t, task, "notes.txt"); version != created.Version {
		t.Fatalf("FileVersion = %s, output version = %s", version, created.Version)
	}

	// Creating an existing path with expected_version "absent" is stale and
	// performs zero writes.
	result := execute(t, task, ToolCreateFile, `{"path":"notes.txt","content":"clobber","expected_version":"absent"}`)
	if result.OK || result.Error.Code != CodeStaleVersion {
		t.Fatalf("create over existing = %+v", result)
	}
	if body, _ := os.ReadFile(filepath.Join(task.Worktree(), "notes.txt")); string(body) != "hello world" {
		t.Fatalf("stale create modified the file: %q", body)
	}
	result = execute(t, task, ToolCreateFile, `{"path":"notes.txt","content":"clobber","expected_version":"`+created.Version+`"}`)
	if result.OK || result.Error.Code != CodeStaleVersion {
		t.Fatalf("create with a content token = %+v", result)
	}

	// patch_file with the current token succeeds and reports the old and new
	// versions.
	patched := decodeOutput(t, execute(t, task, ToolPatchFile, `{"path":"notes.txt","expected_version":"`+created.Version+`","old":"hello","new":"goodbye"}`))
	if patched.PreviousVersion != created.Version || patched.Version != contentVersion([]byte("goodbye world")) {
		t.Fatalf("patch output = %+v", patched)
	}
	if body, _ := os.ReadFile(filepath.Join(task.Worktree(), "notes.txt")); string(body) != "goodbye world" {
		t.Fatalf("patched file = %q", body)
	}

	// Replaying the old token is stale and performs zero writes.
	snapshot := treeFingerprint(t, task.Worktree())
	result = execute(t, task, ToolPatchFile, `{"path":"notes.txt","expected_version":"`+created.Version+`","old":"goodbye","new":"stale"}`)
	if result.OK || result.Error.Code != CodeStaleVersion {
		t.Fatalf("stale patch = %+v", result)
	}
	if fingerprint := treeFingerprint(t, task.Worktree()); fingerprint != snapshot {
		t.Fatalf("stale patch performed a write")
	}

	// A missing or ambiguous anchor is refused with zero writes.
	result = execute(t, task, ToolPatchFile, `{"path":"notes.txt","expected_version":"`+patched.Version+`","old":"not present","new":"x"}`)
	if result.OK || result.Error.Code != CodePatchMismatch {
		t.Fatalf("missing anchor patch = %+v", result)
	}
	createdTwice := decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"twice.txt","content":"x x","expected_version":"absent"}`))
	result = execute(t, task, ToolPatchFile, `{"path":"twice.txt","expected_version":"`+createdTwice.Version+`","old":"x","new":"y"}`)
	if result.OK || result.Error.Code != CodePatchMismatch {
		t.Fatalf("ambiguous anchor patch = %+v", result)
	}
	if body, _ := os.ReadFile(filepath.Join(task.Worktree(), "twice.txt")); string(body) != "x x" {
		t.Fatalf("ambiguous patch modified the file: %q", body)
	}

	// patch_file on a path outside the write set is refused before any I/O.
	result = execute(t, task, ToolPatchFile, `{"path":"missing.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000","old":"x","new":"y"}`)
	if result.OK || result.Error.Code != CodeWriteSetViolation {
		t.Fatalf("patch outside write set = %+v", result)
	}

	// delete_file with the current token succeeds.
	deleted := decodeOutput(t, execute(t, task, ToolDeleteFile, `{"path":"notes.txt","expected_version":"`+patched.Version+`"}`))
	if deleted.Path != "notes.txt" || deleted.Version != versionTokenAbsent {
		t.Fatalf("delete output = %+v", deleted)
	}
	if _, err := os.Stat(filepath.Join(task.Worktree(), "notes.txt")); !os.IsNotExist(err) {
		t.Fatalf("deleted file still exists (err=%v)", err)
	}
	result = execute(t, task, ToolDeleteFile, `{"path":"notes.txt","expected_version":"`+patched.Version+`"}`)
	if result.OK || result.Error.Code != CodeNotFound {
		t.Fatalf("delete of an absent file = %+v", result)
	}
}

func TestWriteSetAndSecretRefusalsRecordViolations(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt"}})
	snapshot := treeFingerprint(t, task.Worktree())

	outside := execute(t, task, ToolCreateFile, `{"path":"cmd/evil.go","content":"package cmd","expected_version":"absent"}`)
	if outside.OK || outside.Error.Code != CodeWriteSetViolation {
		t.Fatalf("out-of-set create = %+v", outside)
	}
	if fingerprint := treeFingerprint(t, task.Worktree()); fingerprint != snapshot {
		t.Fatalf("out-of-set create performed a write")
	}
	violations := task.Violations()
	if len(violations) != 1 {
		t.Fatalf("violations = %+v", violations)
	}
	if violations[0].Code != CodeWriteSetViolation || violations[0].Path != "cmd/evil.go" || violations[0].TaskID != "task-1" {
		t.Fatalf("violation = %+v", violations[0])
	}

	if result := execute(t, task, ToolDeleteFile, `{"path":"readme.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}`); result.OK || result.Error.Code != CodeStaleVersion {
		t.Fatalf("stale delete = %+v", result)
	}
	if result := execute(t, task, ToolDeleteFile, `{"path":"evil.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}`); result.OK || result.Error.Code != CodeWriteSetViolation {
		t.Fatalf("out-of-set delete = %+v", result)
	}
	if fingerprint := treeFingerprint(t, task.Worktree()); fingerprint != snapshot {
		t.Fatalf("refused calls performed writes")
	}
	if len(task.Violations()) < 2 {
		t.Fatalf("write-set refusals must be recorded: %+v", task.Violations())
	}
}

func TestGeneratedCacheAndSecretPathsAreRefusedByDefault(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"**"}})
	snapshot := treeFingerprint(t, task.Worktree())
	cases := []struct {
		path string
		code ErrorCode
	}{
		{"bin/app.exe", CodeExcludedPath},
		{"build/generated.go", CodeExcludedPath},
		{"dist/bundle.js", CodeExcludedPath},
		{"node_modules/pkg/index.js", CodeExcludedPath},
		{".scratch/notes.md", CodeExcludedPath},
		{".cache/state.json", CodeExcludedPath},
		{".env", CodeSecretPath},
		{"config/server.pem", CodeSecretPath},
		{".git/config", CodeExcludedPath},
	}
	for _, testCase := range cases {
		arguments := `{"path":"` + testCase.path + `","content":"x","expected_version":"absent"}`
		result := execute(t, task, ToolCreateFile, arguments)
		if result.OK || result.Error.Code != testCase.code {
			t.Fatalf("create %s = %+v, want %s", testCase.path, result, testCase.code)
		}
	}
	if fingerprint := treeFingerprint(t, task.Worktree()); fingerprint != snapshot {
		t.Fatalf("a default-excluded or secret create performed a write")
	}
	if len(task.Violations()) != len(cases) {
		t.Fatalf("every policy refusal must be recorded: %+v", task.Violations())
	}
}

func TestExplicitExactAllowOverridesDefaultExclusion(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"report.log", "readme.txt"}})
	created := decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"report.log","content":"report","expected_version":"absent"}`))
	if created.Version != contentVersion([]byte("report")) {
		t.Fatalf("override create output = %+v", created)
	}
	if _, err := os.Stat(filepath.Join(task.Worktree(), "report.log")); err != nil {
		t.Fatalf("explicitly allowed default-excluded path was not written: %v", err)
	}
}

func TestToolParameterValidation(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt", "notes.txt"}})
	snapshot := treeFingerprint(t, task.Worktree())
	cases := []struct {
		name      string
		tool      string
		arguments string
		code      ErrorCode
	}{
		{"unknown field", ToolCreateFile, `{"path":"notes.txt","content":"x","expected_version":"absent","extra":"y"}`, CodeInvalidArguments},
		{"missing content", ToolCreateFile, `{"path":"notes.txt","expected_version":"absent"}`, CodeInvalidArguments},
		{"missing token", ToolCreateFile, `{"path":"notes.txt","content":"x"}`, CodeInvalidArguments},
		{"malformed token", ToolCreateFile, `{"path":"notes.txt","content":"x","expected_version":"deadbeef"}`, CodeInvalidArguments},
		{"empty path", ToolCreateFile, `{"path":"","content":"x","expected_version":"absent"}`, CodeInvalidArguments},
		{"absolute path", ToolCreateFile, `{"path":"C:/Windows/x.txt","content":"x","expected_version":"absent"}`, CodePathOutsideRoot},
		{"escaping path", ToolCreateFile, `{"path":"../escape.txt","content":"x","expected_version":"absent"}`, CodePathOutsideRoot},
		{"oversized content", ToolCreateFile, "", CodeInvalidArguments},
		{"patch missing old", ToolPatchFile, `{"path":"readme.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000","new":"y"}`, CodeInvalidArguments},
		{"patch empty old", ToolPatchFile, `{"path":"readme.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000","old":"","new":"y"}`, CodeInvalidArguments},
		{"patch missing new", ToolPatchFile, `{"path":"readme.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000","old":"hello"}`, CodeInvalidArguments},
		{"patch legacy old_text field", ToolPatchFile, `{"path":"readme.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000","old_text":"hello","new":"y"}`, CodeInvalidArguments},
		{"patch legacy new_text field", ToolPatchFile, `{"path":"readme.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000","old":"hello","new_text":"y"}`, CodeInvalidArguments},
		{"patch unknown field", ToolPatchFile, `{"path":"readme.txt","expected_version":"sha256:0000000000000000000000000000000000000000000000000000000000000000","old":"hello","new":"y","extra":"z"}`, CodeInvalidArguments},
		{"delete missing token", ToolDeleteFile, `{"path":"readme.txt"}`, CodeInvalidArguments},
		{"not one object", ToolCreateFile, `[]`, CodeInvalidArguments},
		{"trailing input", ToolCreateFile, `{"path":"notes.txt","content":"x","expected_version":"absent"} {}`, CodeInvalidArguments},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			arguments := testCase.arguments
			if testCase.name == "oversized content" {
				arguments = `{"path":"notes.txt","content":"` + strings.Repeat("a", maxWriteBytes+1) + `","expected_version":"absent"}`
			}
			result := execute(t, task, testCase.tool, arguments)
			if result.OK || result.Error == nil || result.Error.Code != testCase.code {
				t.Fatalf("%s = %+v, want %s", testCase.name, result, testCase.code)
			}
		})
	}
	if fingerprint := treeFingerprint(t, task.Worktree()); fingerprint != snapshot {
		t.Fatalf("parameter refusals performed writes")
	}
}

func TestWriteTableNamesAreCompiled(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt"}})
	names := task.Tools().Names()
	if strings.Join(names, ",") != "create_file,delete_file,patch_file" {
		t.Fatalf("tool names = %v", names)
	}
	result := task.Tools().Execute("read_file", []byte(`{}`))
	if result.OK || result.Error == nil || result.Error.Code != CodeUnknownTool {
		t.Fatalf("unknown tool = %+v", result)
	}
}

// TestValidateToolIsDecodeOnly pins the validate-only entrance a lifecycle
// precheck uses: it accepts exactly the compiled decode shape of the three write
// tools, refuses every other name and malformed parameter document, and performs
// no policy or filesystem work — a deep policy refusal (such as a path outside
// the write set) is still a valid decode and is reported by Execute as a
// structured zero-write refusal.
func TestValidateToolIsDecodeOnly(t *testing.T) {
	current := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	cases := []struct {
		name      string
		tool      string
		arguments string
		want      bool
	}{
		{"create valid", ToolCreateFile, `{"path":"notes.txt","content":"x","expected_version":"absent"}`, true},
		{"create unknown field", ToolCreateFile, `{"path":"notes.txt","content":"x","expected_version":"absent","extra":"y"}`, false},
		{"create wrong type", ToolCreateFile, `{"path":7,"content":"x","expected_version":"absent"}`, false},
		{"create not one object", ToolCreateFile, `[]`, false},
		{"create trailing input", ToolCreateFile, `{"path":"notes.txt","content":"x","expected_version":"absent"} {}`, false},
		{"create empty document", ToolCreateFile, ``, false},
		{"create deep policy not checked", ToolCreateFile, `{"path":"../escape.txt","content":"x","expected_version":"absent"}`, true},
		{"patch valid", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + current + `","old":"hello","new":"bye"}`, true},
		{"patch legacy anchor", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + current + `","old_text":"hello","new":"bye"}`, false},
		{"delete valid", ToolDeleteFile, `{"path":"readme.txt","expected_version":"` + current + `"}`, true},
		{"delete missing token", ToolDeleteFile, `{"path":"readme.txt"}`, true},
		{"read-only name", "read_file", `{"path":"readme.txt"}`, false},
		{"denied name", "git_commit", `{}`, false},
		{"unknown name", "write_everything", `{}`, false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := ValidateTool(testCase.tool, []byte(testCase.arguments)); got != testCase.want {
				t.Fatalf("ValidateTool(%q, %s) = %t; want %t", testCase.tool, testCase.arguments, got, testCase.want)
			}
		})
	}
}
