// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
)

// writableToolRoot creates one temporary workspace root with a readable file.
func writableToolRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha hello\n"), 0o600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	return root
}

func TestBuildToolSeamDisabled(t *testing.T) {
	seam, err := BuildToolSeam(ToolHostConfig{}, testScope)
	if err != nil {
		t.Fatalf("BuildToolSeam(empty) = %v; want nil", err)
	}
	if seam.Enabled() {
		t.Fatalf("empty config assembled a seam: %+v", seam)
	}
	if seam.Executor != nil || seam.Permit != nil {
		t.Fatalf("disabled seam = %+v; want no executor and no permit", seam)
	}
	if line := seam.StatusLine(); !strings.Contains(line, "disabled") || !strings.Contains(line, "M1") {
		t.Fatalf("disabled status line = %q; want the fail-closed M1-preserving statement", line)
	}
}

// TestBuildToolSeamBindsRootPermitAndToolSet proves the injected configuration
// becomes one compiled read-only table plus a range permit that lists only the
// compiled tools, and that the permit carries the trusted scope, version and
// non-secret root reference.
func TestBuildToolSeamBindsRootPermitAndToolSet(t *testing.T) {
	root := writableToolRoot(t)
	authorizer, caller := fixtureToolHostCapability()
	seam, err := BuildToolSeam(ToolHostConfig{
		WorkspaceRoot:    root,
		PermitVersion:    7,
		RootRef:          "workspace-ref-7",
		Capability:       authorizer,
		CapabilityCaller: caller,
	}, testScope)
	if err != nil {
		t.Fatalf("BuildToolSeam: %v", err)
	}
	if !seam.Enabled() {
		t.Fatal("enabled config produced a disabled seam")
	}
	permit := seam.Permit
	if permit.Scope != testScope || permit.Version != 7 || permit.RootRef != "workspace-ref-7" {
		t.Fatalf("permit binding = %+v", permit)
	}
	want := []string{"list_files", "read_file", "search_text"}
	if len(permit.Tools) != len(want) {
		t.Fatalf("permit tools = %v; want exactly %v", permit.Tools, want)
	}
	for index, name := range want {
		if permit.Tools[index] != name {
			t.Fatalf("permit tools = %v; want %v", permit.Tools, want)
		}
	}
	for _, name := range want {
		if version, ok := seam.Executor.Lookup(name); !ok || version != 1 {
			t.Fatalf("executor Lookup(%q) = %d,%v; want 1,true", name, version, ok)
		}
	}

	// A permit-covered read executes through the real table inside the root.
	execution := seam.Executor.Execute("read_file", json.RawMessage(`{"path":"a.txt"}`))
	if !execution.OK || execution.Unknown {
		t.Fatalf("execution = %+v; want a canonical read", execution)
	}
	var output struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(execution.Output, &output); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if output.Path != "a.txt" || output.Content != "alpha hello\n" {
		t.Fatalf("output = %+v; want a.txt content", output)
	}

	// The startup status line names the configuration but never the absolute
	// workspace path.
	line := seam.StatusLine()
	if strings.Contains(line, root) || strings.Contains(line, filepath.ToSlash(root)) {
		t.Fatalf("status line leaked the workspace root: %q", line)
	}
	if !strings.Contains(line, "workspace-ref-7") || !strings.Contains(line, "read_file") {
		t.Fatalf("status line = %q; want the root ref and tool set", line)
	}
}

// TestBuildToolSeamDefaults proves the zero version and empty root reference
// resolve to the documented defaults instead of an unusable permit.
func TestBuildToolSeamDefaults(t *testing.T) {
	root := writableToolRoot(t)
	authorizer, caller := fixtureToolHostCapability()
	seam, err := BuildToolSeam(ToolHostConfig{WorkspaceRoot: root, Capability: authorizer, CapabilityCaller: caller}, testScope)
	if err != nil {
		t.Fatalf("BuildToolSeam: %v", err)
	}
	if seam.Permit.Version != 1 {
		t.Fatalf("default permit version = %d; want 1", seam.Permit.Version)
	}
	if seam.Permit.RootRef != DefaultToolRootRef {
		t.Fatalf("default root ref = %q; want %q", seam.Permit.RootRef, DefaultToolRootRef)
	}
}

// TestBuildToolSeamFailsClosed pins the startup validation: a partial or
// unusable configuration is an error, never a silently half-enabled seam.
func TestBuildToolSeamFailsClosed(t *testing.T) {
	root := writableToolRoot(t)
	file := filepath.Join(root, "a.txt")
	cases := []struct {
		name   string
		config ToolHostConfig
		scope  sessioninput.Scope
	}{
		{name: "permit without root", config: ToolHostConfig{PermitVersion: 1}, scope: testScope},
		{name: "root ref without root", config: ToolHostConfig{RootRef: "ref"}, scope: testScope},
		{name: "negative version", config: ToolHostConfig{WorkspaceRoot: root, PermitVersion: -1}, scope: testScope},
		{name: "missing scope", config: ToolHostConfig{WorkspaceRoot: root}},
		{name: "relative root", config: ToolHostConfig{WorkspaceRoot: "relative/dir"}, scope: testScope},
		{name: "missing root directory", config: ToolHostConfig{WorkspaceRoot: filepath.Join(root, "absent")}, scope: testScope},
		{name: "root is a file", config: ToolHostConfig{WorkspaceRoot: file}, scope: testScope},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seam, err := BuildToolSeam(tc.config, tc.scope)
			if err == nil {
				t.Fatalf("BuildToolSeam(%+v) = %+v, nil; want an error", tc.config, seam)
			}
			if seam.Enabled() {
				t.Fatalf("refused config assembled a seam: %+v", seam)
			}
		})
	}

	// An invalid root keeps the tools package's sentinel class.
	_, err := BuildToolSeam(ToolHostConfig{WorkspaceRoot: "relative/dir"}, testScope)
	if !errors.Is(err, tools.ErrRootInvalid) {
		t.Fatalf("error = %v; want ErrRootInvalid classification", err)
	}
}
