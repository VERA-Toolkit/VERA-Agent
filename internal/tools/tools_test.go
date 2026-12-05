// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func newTestTable(t *testing.T) (*Table, string) {
	t.Helper()
	directory := t.TempDir()
	root, err := NewRoot(directory)
	if err != nil {
		t.Fatalf("NewRoot(%q): %v", directory, err)
	}
	table, err := New(root)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return table, directory
}

func writeTestFile(t *testing.T, rootDirectory, rel, content string) string {
	t.Helper()
	full := filepath.Join(rootDirectory, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", full, err)
	}
	return full
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if errors.Is(err, fs.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "privilege") {
			t.Skipf("symlinks are unavailable in this environment: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}
}

func callTool(t *testing.T, table *Table, name string, params any) Result {
	t.Helper()
	var raw json.RawMessage
	switch value := params.(type) {
	case json.RawMessage:
		raw = value
	case string:
		raw = json.RawMessage(value)
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal params %#v: %v", params, err)
		}
		raw = encoded
	}
	return table.Execute(name, raw)
}

func decodeToolOutput[T any](t *testing.T, result Result) T {
	t.Helper()
	requireToolSuccess(t, result)
	var output T
	if err := json.Unmarshal(result.Output, &output); err != nil {
		t.Fatalf("decode output %s: %v", result.Output, err)
	}
	return output
}

func requireToolSuccess(t *testing.T, result Result) {
	t.Helper()
	if !result.OK {
		t.Fatalf("expected success, got error %v", result.Error)
	}
	if result.Error != nil {
		t.Fatalf("success result carries an error: %v", result.Error)
	}
	if len(result.Output) == 0 {
		t.Fatal("success result carries no output")
	}
}

func requireToolError(t *testing.T, result Result, want ErrorCode) {
	t.Helper()
	if result.OK {
		t.Fatalf("expected error %s, got success: %s", want, result.Output)
	}
	if result.Error == nil {
		t.Fatalf("expected error %s, got nil error", want)
	}
	if result.Error.Code != want {
		t.Fatalf("expected error %s, got %s (%s)", want, result.Error.Code, result.Error.Message)
	}
	if len(result.Output) != 0 {
		t.Fatalf("error result must not carry output: %s", result.Output)
	}
}

func TestNewRejectsInvalidRoot(t *testing.T) {
	if _, err := NewRoot(""); !errors.Is(err, ErrRootInvalid) {
		t.Errorf("NewRoot(empty) = %v, want ErrRootInvalid", err)
	}
	if _, err := NewRoot("relative/dir"); !errors.Is(err, ErrRootInvalid) {
		t.Errorf("NewRoot(relative) = %v, want ErrRootInvalid", err)
	}
	filePath := writeTestFile(t, t.TempDir(), "file.txt", "x")
	if _, err := NewRoot(filePath); !errors.Is(err, ErrRootInvalid) {
		t.Errorf("NewRoot(file) = %v, want ErrRootInvalid", err)
	}
	if _, err := NewRoot(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, ErrRootInvalid) {
		t.Errorf("NewRoot(missing) = %v, want ErrRootInvalid", err)
	}
	if _, err := New(Root{}); !errors.Is(err, ErrRootInvalid) {
		t.Errorf("New(zero Root) = %v, want ErrRootInvalid", err)
	}
}

func TestRootSymlinkIsResolved(t *testing.T) {
	realDirectory := t.TempDir()
	writeTestFile(t, realDirectory, "a.txt", "hello")
	linkDirectory := filepath.Join(t.TempDir(), "root-link")
	mustSymlink(t, realDirectory, linkDirectory)
	root, err := NewRoot(linkDirectory)
	if err != nil {
		t.Fatalf("NewRoot(symlink): %v", err)
	}
	table, err := New(root)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	output := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "a.txt"}))
	if output.Content != "hello" {
		t.Fatalf("content = %q, want %q", output.Content, "hello")
	}
}

func TestTableHasExactlyThreeReadOnlyTools(t *testing.T) {
	table, _ := newTestTable(t)
	infos := table.Tools()
	expected := []string{"list_files", "read_file", "search_text"}
	if len(infos) != len(expected) {
		t.Fatalf("table has %d tools, want %d", len(infos), len(expected))
	}
	for index, info := range infos {
		if info.Name != expected[index] {
			t.Errorf("tool %d = %q, want %q", index, info.Name, expected[index])
		}
		if info.Version != toolVersion {
			t.Errorf("%s version = %d, want %d", info.Name, info.Version, toolVersion)
		}
		if info.Description == "" {
			t.Errorf("%s has an empty description", info.Name)
		}
		if info.Params.Kind != KindObject || info.Output.Kind != KindObject {
			t.Errorf("%s parameter/output schema must be an object", info.Name)
		}
		if len(info.Errors) == 0 {
			t.Errorf("%s declares no error codes", info.Name)
		}
		for _, code := range info.Errors {
			if code == CodeUnknownTool {
				t.Errorf("%s declares the envelope-level code %s", info.Name, code)
			}
		}
		if _, ok := table.Tool(info.Name); !ok {
			t.Errorf("Tool(%q) not found after Tools()", info.Name)
		}
		lower := strings.ToLower(info.Name)
		for _, word := range []string{"write", "create", "patch", "delete", "remove"} {
			if strings.Contains(lower, word) {
				t.Errorf("tool table entry %q is write-shaped", info.Name)
			}
		}
	}
	for _, name := range []string{"write_file", "create_file", "patch_file", "delete_file", "register_tool"} {
		if _, ok := table.Tool(name); ok {
			t.Errorf("unexpected tool table entry %q", name)
		}
	}
	// Tools() must hand out copies: mutating the description of one call must
	// not change the compiled table.
	mutable := table.Tools()
	mutable[0].Name = "mutated"
	mutable[0].Params.Fields[0].Name = "mutated"
	if fresh := table.Tools(); fresh[0].Name != expected[0] || fresh[0].Params.Fields[0].Name != "path" {
		t.Errorf("Tools() leaked a mutable compiled description: %+v", fresh[0].Params.Fields[0])
	}
}

func TestUnknownToolIsRefusedWithoutExecution(t *testing.T) {
	table, _ := newTestTable(t)
	names := []string{"write_file", "create_file", "patch_file", "delete_file", "register_tool", "", strings.Repeat("x", 500)}
	for _, name := range names {
		result := table.Execute(name, nil)
		requireToolError(t, result, CodeUnknownTool)
		if result.ToolVersion != 0 {
			t.Errorf("unknown tool %q reported version %d", name, result.ToolVersion)
		}
		if result.Tool == "" {
			t.Errorf("unknown tool %q produced an empty tool field", name)
		}
		if len([]byte(result.Tool)) > maxToolNameBytes {
			t.Errorf("unknown tool %q produced %d tool bytes", name, len([]byte(result.Tool)))
		}
		if len(name) <= maxToolNameBytes && name != "" && result.Tool != name {
			t.Errorf("unknown tool field = %q, want %q", result.Tool, name)
		}
	}
	if len(table.Tools()) != 3 {
		t.Errorf("unknown calls changed the table size to %d", len(table.Tools()))
	}
}

func TestInvalidParametersAreRefusedWithoutExecution(t *testing.T) {
	table, _ := newTestTable(t)
	cases := []struct {
		name   string
		tool   string
		params string
	}{
		{"missing required path", "read_file", `{}`},
		{"unknown field", "read_file", `{"path":"a.txt","mode":"rb"}`},
		{"wrong member type", "read_file", `{"path":42}`},
		{"limit wrong type", "list_files", `{"limit":"ten"}`},
		{"limit below minimum", "list_files", `{"limit":0}`},
		{"limit above maximum", "list_files", `{"limit":1001}`},
		{"negative offset", "read_file", `{"path":"a.txt","offset_bytes":-1}`},
		{"max bytes above cap", "read_file", `{"path":"a.txt","max_bytes":65537}`},
		{"empty query", "search_text", `{"query":""}`},
		{"query too long", "search_text", `{"query":"` + strings.Repeat("x", maxSearchQueryBytes+1) + `"}`},
		{"max matches below minimum", "search_text", `{"query":"x","max_matches":0}`},
		{"not json", "read_file", `not json`},
		{"truncated json", "read_file", `{"path":"a.txt"`},
		{"trailing value", "read_file", `{"path":"a.txt"} {}`},
		{"null parameters", "read_file", `null`},
		{"array parameters", "read_file", `[]`},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result := callTool(t, table, testCase.tool, testCase.params)
			requireToolError(t, result, CodeInvalidArguments)
			if result.Tool != testCase.tool {
				t.Errorf("result tool = %q, want %q", result.Tool, testCase.tool)
			}
			if result.ToolVersion != toolVersion {
				t.Errorf("result version = %d, want %d", result.ToolVersion, toolVersion)
			}
		})
	}
}

func TestHalfParametersAreNotExecuted(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "a.txt", "hello")
	cases := []struct {
		name   string
		tool   string
		params string
		want   ErrorCode
	}{
		{"extra field on a call that would otherwise succeed", "read_file", `{"path":"a.txt","mode":"rb"}`, CodeInvalidArguments},
		{"wrong optional field on a valid path", "read_file", `{"path":"a.txt","offset_bytes":"1"}`, CodeInvalidArguments},
		{"valid schema but escaping path", "search_text", `{"query":"hello","path":"../outside"}`, CodePathOutsideRoot},
		{"out-of-range optional field on a valid path", "list_files", `{"path":"a.txt","limit":0}`, CodeInvalidArguments},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			requireToolError(t, callTool(t, table, testCase.tool, testCase.params), testCase.want)
		})
	}
}

func TestAbsoluteAndTraversalPathsAreRefused(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "a.txt", "hello")
	badPaths := []string{
		filepath.Join(root, "a.txt"),
		filepath.ToSlash(filepath.Join(root, "a.txt")),
		"/etc/passwd",
		"C:/Windows/win.ini",
		"//server/share/file",
		"\\\\server\\share\\file",
		"../outside.txt",
		"sub/../../outside.txt",
		"./../outside.txt",
		"..",
	}
	tools := []struct {
		name   string
		params func(path string) map[string]any
	}{
		{"read_file", func(path string) map[string]any { return map[string]any{"path": path} }},
		{"list_files", func(path string) map[string]any { return map[string]any{"path": path} }},
		{"search_text", func(path string) map[string]any { return map[string]any{"query": "x", "path": path} }},
	}
	for _, tool := range tools {
		for _, path := range badPaths {
			t.Run(tool.name+"/"+path, func(t *testing.T) {
				requireToolError(t, callTool(t, table, tool.name, tool.params(path)), CodePathOutsideRoot)
			})
		}
	}
	// A two-character "x:" prefix is treated as a drive specification; any other
	// colon (for example an NTFS alternate-data-stream suffix) is an invalid
	// relative path rather than a file name.
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "a:b"}), CodePathOutsideRoot)
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "file.txt:stream"}), CodeInvalidArguments)
}

func TestRelativeTraversalInsideRootIsNormalized(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "a.txt", "hello")
	writeTestFile(t, root, "sub/b.txt", "world")
	output := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "sub/../a.txt"}))
	if output.Content != "hello" || output.Path != "a.txt" {
		t.Fatalf("read_file(sub/../a.txt) = %+v", output)
	}
	listing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{"path": "sub/."}))
	if listing.Path != "sub" || len(listing.Entries) != 1 || listing.Entries[0].Path != "sub/b.txt" {
		t.Fatalf("list_files(sub/.) = %+v", listing)
	}
	matches := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "world", "path": "./sub/../"}))
	if len(matches.Matches) != 1 || matches.Matches[0].Path != "sub/b.txt" {
		t.Fatalf("search_text(./sub/../) = %+v", matches)
	}
}

func TestSecretAndIgnoredPathsAreRefused(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, ".env", "TOPSECRET=1")
	writeTestFile(t, root, "secret.key", "TOPSECRET=2")
	writeTestFile(t, root, "nested/.env.local", "TOPSECRET=3")
	writeTestFile(t, root, ".git/config", "[core]\nTOPSECRET=4")
	writeTestFile(t, root, "node_modules/pkg/index.js", "TOPSECRET=5")
	writeTestFile(t, root, ".ssh/id_rsa", "TOPSECRET=6")
	writeTestFile(t, root, "visible.txt", "VISIBLE")
	cases := []struct {
		path string
		want ErrorCode
	}{
		{".env", CodeSecretPath},
		{"secret.key", CodeSecretPath},
		{"nested/.env.local", CodeSecretPath},
		{".git/config", CodeIgnoredPath},
		{"node_modules/pkg/index.js", CodeIgnoredPath},
		{".ssh/id_rsa", CodeSecretPath},
	}
	for _, testCase := range cases {
		t.Run("read_"+testCase.path, func(t *testing.T) {
			requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": testCase.path}), testCase.want)
		})
	}
	requireToolError(t, callTool(t, table, "list_files", map[string]any{"path": ".git"}), CodeIgnoredPath)
	requireToolError(t, callTool(t, table, "search_text", map[string]any{"query": "TOPSECRET", "path": ".ssh"}), CodeSecretPath)

	listing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{}))
	listed := make(map[string]bool, len(listing.Entries))
	for _, entry := range listing.Entries {
		listed[entry.Path] = true
	}
	for _, hidden := range []string{".env", "secret.key", ".git", "node_modules", ".ssh"} {
		if listed[hidden] {
			t.Errorf("list_files exposed excluded entry %q", hidden)
		}
	}
	if !listed["visible.txt"] || !listed["nested"] {
		t.Errorf("list_files omitted readable entries: %v", listed)
	}
	nestedListing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{"path": "nested"}))
	if len(nestedListing.Entries) != 0 {
		t.Errorf("list_files(nested) exposed excluded entries: %+v", nestedListing.Entries)
	}
	matches := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "TOPSECRET"}))
	if len(matches.Matches) != 0 || matches.Truncated {
		t.Errorf("search_text leaked or truncated on excluded content: %+v", matches)
	}
}

func TestDenyPolicyDoesNotRefuseSimilarNames(t *testing.T) {
	table, root := newTestTable(t)
	for _, name := range []string{"monkey.txt", "keyboard.go", "environment.md", "note.pem.txt", "secrets.md", "id_rsa.pub"} {
		writeTestFile(t, root, name, "plain")
		output := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": name}))
		if output.Content != "plain" {
			t.Errorf("read_file(%q) content = %q", name, output.Content)
		}
	}
}

func TestSymlinkBoundary(t *testing.T) {
	table, root := newTestTable(t)
	outsideDirectory := t.TempDir()
	writeTestFile(t, outsideDirectory, "secret.txt", "OUTSIDE_SECRET")
	mustSymlink(t, filepath.Join(outsideDirectory, "secret.txt"), filepath.Join(root, "escape.txt"))
	mustSymlink(t, outsideDirectory, filepath.Join(root, "outdir"))
	writeTestFile(t, root, "real.txt", "INSIDE_CONTENT")
	mustSymlink(t, filepath.Join(root, "real.txt"), filepath.Join(root, "alias.txt"))

	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "escape.txt"}), CodeSymlinkEscape)
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "outdir/secret.txt"}), CodeSymlinkEscape)
	requireToolError(t, callTool(t, table, "list_files", map[string]any{"path": "outdir"}), CodeSymlinkEscape)

	output := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "alias.txt"}))
	if output.Content != "INSIDE_CONTENT" || output.Path != "real.txt" {
		t.Fatalf("read_file(alias.txt) = %+v", output)
	}
	inside := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "INSIDE_CONTENT"}))
	if inside.Truncated || len(inside.Matches) != 2 {
		t.Fatalf("search_text(INSIDE_CONTENT) = %+v, want 2 complete matches", inside)
	}
	matchedPaths := map[string]bool{}
	for _, match := range inside.Matches {
		matchedPaths[match.Path] = true
	}
	if !matchedPaths["real.txt"] || !matchedPaths["alias.txt"] {
		t.Errorf("search_text paths = %v, want real.txt and alias.txt", matchedPaths)
	}
	outside := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "OUTSIDE_SECRET"}))
	if len(outside.Matches) != 0 || outside.Truncated {
		t.Errorf("search_text followed an out-of-root symlink: %+v", outside)
	}
	listing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{}))
	kinds := map[string]string{}
	for _, entry := range listing.Entries {
		kinds[entry.Path] = entry.Kind
	}
	if kinds["escape.txt"] != "link" || kinds["outdir"] != "link" || kinds["real.txt"] != "file" {
		t.Errorf("list_files kinds = %v", kinds)
	}
}

func TestListFilesBehaviour(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "a.txt", "a")
	writeTestFile(t, root, "b.txt", "b")
	writeTestFile(t, root, "sub/c.txt", "c")
	if err := os.MkdirAll(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	listing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{}))
	if listing.Path != "." {
		t.Errorf("list_files(.) path = %q", listing.Path)
	}
	want := []struct {
		path string
		kind string
	}{
		{"a.txt", "file"},
		{"b.txt", "file"},
		{"empty", "dir"},
		{"sub", "dir"},
	}
	if len(listing.Entries) != len(want) {
		t.Fatalf("list_files(.) entries = %+v", listing.Entries)
	}
	for index, expected := range want {
		if listing.Entries[index].Path != expected.path || listing.Entries[index].Kind != expected.kind {
			t.Errorf("entry %d = %+v, want %+v", index, listing.Entries[index], expected)
		}
	}
	subListing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{"path": "sub"}))
	if subListing.Path != "sub" || len(subListing.Entries) != 1 || subListing.Entries[0].Path != "sub/c.txt" {
		t.Errorf("list_files(sub) = %+v", subListing)
	}
	emptyListing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{"path": "empty"}))
	if len(emptyListing.Entries) != 0 || emptyListing.Truncated {
		t.Errorf("list_files(empty) = %+v", emptyListing)
	}
	rawEmpty := callTool(t, table, "list_files", map[string]any{"path": "empty"})
	if !strings.Contains(string(rawEmpty.Output), `"entries":[]`) {
		t.Errorf("empty listing JSON must use an empty array, got %s", rawEmpty.Output)
	}
	requireToolError(t, callTool(t, table, "list_files", map[string]any{"path": "a.txt"}), CodeNotADirectory)
	requireToolError(t, callTool(t, table, "list_files", map[string]any{"path": "missing"}), CodeNotFound)
}

func TestReadFileBehaviour(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "sub/notes.txt", "hello\nworld\n")
	writeTestFile(t, root, "binary.dat", string([]byte{0x00, 0x01}))
	writeTestFile(t, root, "invalid.txt", string([]byte{0xff, 0xfe, 0xfd}))
	writeTestFile(t, root, "empty.txt", "")
	mustSymlink(t, filepath.Join(root, "sub"), filepath.Join(root, "linkdir"))

	output := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "sub/notes.txt"}))
	if output.Content != "hello\nworld\n" || output.Path != "sub/notes.txt" || output.Truncated {
		t.Fatalf("read_file(sub/notes.txt) = %+v", output)
	}
	throughLink := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "linkdir/notes.txt"}))
	if throughLink.Content != "hello\nworld\n" || throughLink.Path != "sub/notes.txt" {
		t.Fatalf("read_file(linkdir/notes.txt) = %+v", throughLink)
	}
	empty := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "empty.txt"}))
	if empty.Content != "" || empty.Truncated {
		t.Fatalf("read_file(empty.txt) = %+v", empty)
	}
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "missing.txt"}), CodeNotFound)
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "."}), CodeNotAFile)
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "sub"}), CodeNotAFile)
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "binary.dat"}), CodeNotText)
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "invalid.txt"}), CodeNotText)
}

func TestSearchTextBehaviour(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "a.txt", "alpha\nBeta alpha\n")
	writeTestFile(t, root, "sub/b.txt", "nothing\nalpha\n")
	writeTestFile(t, root, "bin.dat", string([]byte{0x00, 0x01})+" alpha")
	writeTestFile(t, root, "regex.txt", "axb\na.b\n")
	writeTestFile(t, root, "crlf.txt", "one\r\ntwo\r\n")
	writeTestFile(t, root, "trailing.txt", "trailing_marker\n")
	writeTestFile(t, root, "empty.txt", "")
	if err := os.MkdirAll(filepath.Join(root, "empty_dir"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	output := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "alpha"}))
	if output.Truncated {
		t.Fatalf("search_text(alpha) unexpectedly truncated: %+v", output)
	}
	wantMatches := []struct {
		path string
		line int64
		text string
	}{
		{"a.txt", 1, "alpha"},
		{"a.txt", 2, "Beta alpha"},
		{"sub/b.txt", 2, "alpha"},
	}
	if len(output.Matches) != len(wantMatches) {
		t.Fatalf("search_text(alpha) matches = %+v", output.Matches)
	}
	for index, expected := range wantMatches {
		match := output.Matches[index]
		if match.Path != expected.path || match.Line != expected.line || match.Text != expected.text {
			t.Errorf("match %d = %+v, want %+v", index, match, expected)
		}
	}
	if caseSensitive := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "Alpha"})); len(caseSensitive.Matches) != 0 {
		t.Errorf("search_text must be case-sensitive, got %+v", caseSensitive.Matches)
	}
	literal := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "a.b"}))
	if len(literal.Matches) != 1 || literal.Matches[0].Path != "regex.txt" || literal.Matches[0].Line != 2 {
		t.Errorf("search_text(a.b) = %+v, want one literal match", literal.Matches)
	}
	explicitFile := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "Beta", "path": "a.txt"}))
	if len(explicitFile.Matches) != 1 || explicitFile.Matches[0].Line != 2 {
		t.Errorf("search_text(Beta, a.txt) = %+v", explicitFile.Matches)
	}
	subdir := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "alpha", "path": "sub"}))
	if len(subdir.Matches) != 1 || subdir.Matches[0].Path != "sub/b.txt" {
		t.Errorf("search_text(alpha, sub) = %+v", subdir.Matches)
	}
	crlf := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "two"}))
	if len(crlf.Matches) != 1 || crlf.Matches[0].Path != "crlf.txt" || crlf.Matches[0].Line != 2 || crlf.Matches[0].Text != "two" {
		t.Errorf("search_text(two) = %+v", crlf.Matches)
	}
	trailing := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "trailing_marker"}))
	if len(trailing.Matches) != 1 || trailing.Matches[0].Line != 1 {
		t.Errorf("search_text(trailing_marker) = %+v", trailing.Matches)
	}
	emptyDir := callTool(t, table, "search_text", map[string]any{"query": "alpha", "path": "empty_dir"})
	requireToolSuccess(t, emptyDir)
	if !strings.Contains(string(emptyDir.Output), `"matches":[]`) {
		t.Errorf("empty search must use an empty array, got %s", emptyDir.Output)
	}
	requireToolError(t, callTool(t, table, "search_text", map[string]any{"query": "alpha", "path": "missing"}), CodeNotFound)
}

func TestOutputCapsAndTruncation(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "ten.txt", "0123456789")
	readLimited := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "ten.txt", "max_bytes": 4}))
	if readLimited.Content != "0123" || !readLimited.Truncated {
		t.Fatalf("read_file(max_bytes=4) = %+v", readLimited)
	}
	readOffset := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "ten.txt", "offset_bytes": 6, "max_bytes": 100}))
	if readOffset.Content != "6789" || readOffset.Truncated {
		t.Fatalf("read_file(offset=6) = %+v", readOffset)
	}
	readPastEnd := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "ten.txt", "offset_bytes": 20}))
	if readPastEnd.Content != "" || readPastEnd.Truncated {
		t.Fatalf("read_file(offset=20) = %+v", readPastEnd)
	}
	writeTestFile(t, root, "utf8.txt", strings.Repeat("é", 100))
	runeBoundary := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "utf8.txt", "max_bytes": 5}))
	if !runeBoundary.Truncated || !utf8.ValidString(runeBoundary.Content) || len(runeBoundary.Content) > 5 || len(runeBoundary.Content) == 0 {
		t.Fatalf("read_file must cut on a rune boundary: %+v", runeBoundary)
	}
	writeTestFile(t, root, "large.txt", strings.Repeat("A", 20*1024))
	defaultCapped := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "large.txt"}))
	if !defaultCapped.Truncated || len(defaultCapped.Content) != defaultReadBytes {
		t.Fatalf("read_file default cap = %d bytes truncated=%v", len(defaultCapped.Content), defaultCapped.Truncated)
	}

	for index := 1; index <= 6; index++ {
		writeTestFile(t, root, "many/f"+string(rune('0'+index))+".txt", "x")
	}
	limitedListing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{"path": "many", "limit": 2}))
	if len(limitedListing.Entries) != 2 || !limitedListing.Truncated {
		t.Fatalf("list_files(limit=2) = %+v", limitedListing)
	}
	fullListing := decodeToolOutput[listFilesOutput](t, callTool(t, table, "list_files", map[string]any{"path": "many", "limit": 6}))
	if len(fullListing.Entries) != 6 || fullListing.Truncated {
		t.Fatalf("list_files(limit=6) = %+v", fullListing)
	}

	var needles strings.Builder
	for index := 1; index <= 10; index++ {
		needles.WriteString("needle ")
		needles.WriteString(string(rune('0' + index)))
		needles.WriteString("\n")
	}
	writeTestFile(t, root, "search/needles.txt", needles.String())
	limitedSearch := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "needle", "path": "search", "max_matches": 3}))
	if len(limitedSearch.Matches) != 3 || !limitedSearch.Truncated {
		t.Fatalf("search_text(max_matches=3) = %+v", limitedSearch)
	}
	fullSearch := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "needle", "path": "search", "max_matches": 10}))
	if len(fullSearch.Matches) != 10 || fullSearch.Truncated {
		t.Fatalf("search_text(max_matches=10) = %+v", fullSearch)
	}
	writeTestFile(t, root, "longline/long.txt", strings.Repeat("x", 400)+"needle")
	longLine := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "needle", "path": "longline"}))
	if len(longLine.Matches) != 1 || !longLine.Truncated || len(longLine.Matches[0].Text) > maxSearchLineBytes {
		t.Fatalf("search_text long line = %+v", longLine)
	}
	writeTestFile(t, root, "oversize/big.txt", strings.Repeat("a", maxSearchFileBytes+1))
	writeTestFile(t, root, "oversize/small.txt", "needle")
	oversize := decodeToolOutput[searchTextOutput](t, callTool(t, table, "search_text", map[string]any{"query": "needle", "path": "oversize"}))
	if len(oversize.Matches) != 1 || !oversize.Truncated {
		t.Fatalf("search_text oversize skip = %+v", oversize)
	}
}

func TestResultCanonicalShape(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "a.txt", "hello")
	success := callTool(t, table, "read_file", map[string]any{"path": "a.txt"})
	requireToolSuccess(t, success)
	if success.Tool != "read_file" || success.ToolVersion != toolVersion {
		t.Fatalf("success envelope = %+v", success)
	}
	encoded, err := json.Marshal(success)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if len(envelope) != 4 {
		t.Errorf("success envelope keys = %v, want exactly tool, tool_version, ok, output", mapKeys(envelope))
	}
	info, ok := table.Tool("read_file")
	if !ok {
		t.Fatal("read_file description missing")
	}
	if err := info.Output.ValidateRaw(success.Output); err != nil {
		t.Errorf("success output does not match its canonical schema: %v", err)
	}

	failure := callTool(t, table, "read_file", map[string]any{"path": "missing"})
	requireToolError(t, failure, CodeNotFound)
	encodedFailure, err := json.Marshal(failure)
	if err != nil {
		t.Fatalf("marshal failure: %v", err)
	}
	var failureEnvelope map[string]json.RawMessage
	if err := json.Unmarshal(encodedFailure, &failureEnvelope); err != nil {
		t.Fatalf("unmarshal failure: %v", err)
	}
	if len(failureEnvelope) != 4 {
		t.Errorf("error envelope keys = %v, want exactly tool, tool_version, ok, error", mapKeys(failureEnvelope))
	}
	encodedError, err := json.Marshal(failure.Error)
	if err != nil {
		t.Fatalf("marshal error payload: %v", err)
	}
	if err := info.ErrorSchema().ValidateRaw(encodedError); err != nil {
		t.Errorf("error payload does not match the per-tool error schema: %v", err)
	}
	if !info.hasErrorCode(failure.Error.Code) {
		t.Errorf("error code %s is not in the per-tool error schema", failure.Error.Code)
	}

	successCalls := map[string]map[string]any{
		"list_files":  {},
		"read_file":   {"path": "a.txt"},
		"search_text": {"query": "hello"},
	}
	errorCalls := map[string]map[string]any{
		"list_files":  {"path": "missing"},
		"read_file":   {"path": "missing"},
		"search_text": {"query": "hello", "path": "missing"},
	}
	for _, toolInfo := range table.Tools() {
		toolSuccess := callTool(t, table, toolInfo.Name, successCalls[toolInfo.Name])
		requireToolSuccess(t, toolSuccess)
		if err := toolInfo.Output.ValidateRaw(toolSuccess.Output); err != nil {
			t.Errorf("%s success output does not validate: %v", toolInfo.Name, err)
		}
		toolError := callTool(t, table, toolInfo.Name, errorCalls[toolInfo.Name])
		if toolError.OK || toolError.Error == nil {
			t.Fatalf("%s expected a structured error, got %+v", toolInfo.Name, toolError)
		}
		if !toolInfo.hasErrorCode(toolError.Error.Code) {
			t.Errorf("%s returned undeclared error code %s", toolInfo.Name, toolError.Error.Code)
		}
		encodedToolError, err := json.Marshal(toolError.Error)
		if err != nil {
			t.Fatalf("marshal %s error: %v", toolInfo.Name, err)
		}
		if err := toolInfo.ErrorSchema().ValidateRaw(encodedToolError); err != nil {
			t.Errorf("%s error payload does not validate: %v", toolInfo.Name, err)
		}
	}
}

func TestErrorMessagesDoNotLeakWorkspaceRoot(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "a.txt", "hello")
	results := []Result{
		callTool(t, table, "read_file", map[string]any{"path": filepath.Join(root, "a.txt")}),
		callTool(t, table, "search_text", map[string]any{"query": "x", "path": "../outside"}),
		callTool(t, table, "list_files", map[string]any{"path": "missing"}),
	}
	for _, result := range results {
		if result.Error == nil {
			t.Fatalf("expected a structured error, got %+v", result)
		}
		if strings.Contains(result.Error.Message, root) || strings.Contains(result.Error.Message, filepath.ToSlash(root)) {
			t.Errorf("error message leaks the workspace root: %q", result.Error.Message)
		}
	}
}

func mapKeys(values map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}
