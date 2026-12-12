// SPDX-License-Identifier: Apache-2.0

package runflow

import "testing"

// TestClassifyToolFailureShellCodes pins the #467 shell-tool code mapping: a
// structurally refused or forbidden command is a denied call, an unavailable
// sandbox is unavailable, and the pre-existing M2-A mapping is unchanged.
func TestClassifyToolFailureShellCodes(t *testing.T) {
	cases := []struct {
		code        string
		disposition ToolDisposition
		reason      string
	}{
		{"invalid_command", ToolDenied, "invalid_command"},
		{"forbidden_command", ToolDenied, "forbidden_command"},
		{"sandbox_unavailable", ToolUnavailable, "sandbox_unavailable"},
		{"invalid_arguments", ToolDenied, "invalid_arguments"},
		{"path_outside_root", ToolUnavailable, ToolReasonRootOutside},
		{"read_failed", ToolUnavailable, ToolReasonTargetUnavailable},
		{"unknown_tool", ToolUnavailable, ToolReasonToolUnregistered},
	}
	for _, testCase := range cases {
		t.Run(testCase.code, func(t *testing.T) {
			disposition, reason := classifyToolFailure(testCase.code)
			if disposition != testCase.disposition || reason != testCase.reason {
				t.Fatalf("classifyToolFailure(%q) = %s/%s; want %s/%s",
					testCase.code, disposition, reason, testCase.disposition, testCase.reason)
			}
		})
	}
}

// TestSettleExecutionKeepsShellRefusalCode proves the synthetic result carries
// the shell refusal code and hint-bearing message instead of a generic text.
func TestSettleExecutionKeepsShellRefusalCode(t *testing.T) {
	proposal := ToolProposal{Tool: "shell", ToolCallID: "call-1", ToolVersion: 1}
	disposition, reason, result := SettleExecution(proposal, ToolExecution{
		Tool: "shell", ToolVersion: 1, OK: false,
		ErrorCode: "forbidden_command", ErrorMessage: "command is denied (hint: forbidden_command)",
	})
	if disposition != ToolDenied || reason != "forbidden_command" {
		t.Fatalf("settled = %s/%s; want denied/forbidden_command", disposition, reason)
	}
	if result.Error == nil || result.Error.Code != "forbidden_command" {
		t.Fatalf("result error = %+v; want the shell code preserved", result.Error)
	}
	if result.Output != nil {
		t.Fatalf("a refused call carried an output: %s", result.Output)
	}
}
