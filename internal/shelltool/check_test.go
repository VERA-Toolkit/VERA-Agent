// SPDX-License-Identifier: Apache-2.0

package shelltool

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// TestCheckMatchesTheExecutionDecision proves the validate-only decision
// entrance used by the execution-policy face returns exactly the refusal Run
// would return, without touching the backend or mutating the proposal.
func TestCheckMatchesTheExecutionDecision(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		cwd   string
		code  string
		hint  string
		valid bool
	}{
		{name: "valid", argv: []string{"ls", "-la"}, valid: true},
		{name: "shell syntax", argv: []string{"echo", "a|b"}, code: CodeInvalidCommand, hint: HintShellSyntax},
		{name: "forbidden command", argv: []string{"sh", "-c", "ls"}, code: CodeForbiddenCommand, hint: HintForbiddenCommand},
		{name: "absolute cwd", argv: []string{"ls"}, cwd: "/tmp", code: CodeInvalidCommand, hint: HintRelativeCwd},
		{name: "escaping cwd", argv: []string{"ls"}, cwd: "../outside", code: CodeInvalidCommand, hint: HintWriteDomain},
		{name: "window drive cwd", argv: []string{"ls"}, cwd: `C:\Windows`, code: CodeInvalidCommand, hint: HintRelativeCwd},
		{name: "missing cwd", argv: []string{"ls"}, cwd: "missing-dir", code: CodeInvalidCommand, hint: HintCwdMissing},
	}
	tool, backend, _ := newTestTool(t, testGrant(&fakeBackend{}))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			arguments := shellArgs(t, tc.argv, tc.cwd)
			original := string(arguments)
			refusal := tool.Check(arguments)
			if string(arguments) != original {
				t.Fatal("Check mutated the proposal arguments")
			}
			if tc.valid {
				if refusal != nil {
					t.Fatalf("Check = %+v; want admitted", refusal)
				}
				return
			}
			if refusal == nil {
				t.Fatalf("Check = nil; want %s", tc.code)
			}
			if refusal.Code != tc.code || refusal.Hint != tc.hint {
				t.Fatalf("Check = %+v; want code %s hint %s", refusal, tc.code, tc.hint)
			}
			result := tool.Run(context.Background(), shellArgs(t, tc.argv, tc.cwd))
			if result.OK || result.Error == nil || result.Error.Code != tc.code || result.Error.Hint != tc.hint {
				t.Fatalf("Run = %+v; want the same refusal as Check", result)
			}
			if specs := backend.runs(); len(specs) != 0 {
				t.Fatalf("a structurally refused command reached the backend: %d runs", len(specs))
			}
		})
	}
}

// TestAvailableReportsTheProbeFactAndReProbes proves the policy-facing
// availability fact re-probes a failed backend once instead of staying sticky.
func TestAvailableReportsTheProbeFactAndReProbes(t *testing.T) {
	backend := &fakeBackend{probeErr: errors.New("podman is not running")}
	tool, _, _ := newTestTool(t, testGrant(backend))
	if available, reason := tool.Available(context.Background()); available || reason == "" {
		t.Fatalf("Available = %v, %q; want unavailable with a reason", available, reason)
	}
	backend.setProbeErr(nil)
	if available, reason := tool.Available(context.Background()); !available || reason != "" {
		t.Fatalf("Available after a successful re-probe = %v, %q; want available", available, reason)
	}
}

// TestWriteDomainAndCommandTarget prove the bounded facts the policy face reads:
// the resolved write domain and a non-secret command target.
func TestWriteDomainAndCommandTarget(t *testing.T) {
	tool, _, _ := newTestTool(t, testGrant(&fakeBackend{}))
	if got := tool.WriteDomain(); got != "src" {
		t.Fatalf("WriteDomain = %q; want src", got)
	}
	rootGrant := testGrant(&fakeBackend{})
	rootGrant.WriteDomain = "."
	rootTool, _, _ := newTestTool(t, rootGrant)
	if got := rootTool.WriteDomain(); got != "." {
		t.Fatalf("whole-root WriteDomain = %q; want .", got)
	}
	cases := map[string]string{
		`{"argv":["ls","-la"]}`:       "ls",
		`{"argv":["sh","-c","true"]}`: "sh",
		`{"argv":"ls"}`:               "",
		`{"cwd":"src"}`:               "",
		``:                            "",
	}
	for raw, want := range cases {
		if got := CommandTarget(json.RawMessage(raw)); got != want {
			t.Errorf("CommandTarget(%s) = %q; want %q", raw, got, want)
		}
	}
}
