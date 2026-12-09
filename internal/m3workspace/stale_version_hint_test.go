// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"strings"
	"testing"
)

// TestVersionRefusalNamesCurrentToken is #366's acceptance: a version refusal
// must name the current content token, because the model-visible read tools do
// not expose it. Without the hint a real model can only guess a hash and the
// write loop degrades to create-only.
func TestVersionRefusalNamesCurrentToken(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt", "notes.txt"}})
	created := decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"notes.txt","content":"hello world","expected_version":"absent"}`))

	zeroToken := "sha256:" + strings.Repeat("0", 64)
	tests := []struct {
		name   string
		tool   string
		params string
	}{
		{
			name:   "patch with absent names the token",
			tool:   ToolPatchFile,
			params: `{"path":"notes.txt","expected_version":"absent","old":"hello","new":"bye"}`,
		},
		{
			name:   "patch with a wrong token names the token",
			tool:   ToolPatchFile,
			params: `{"path":"notes.txt","expected_version":"` + zeroToken + `","old":"hello","new":"bye"}`,
		},
		{
			name:   "delete with absent names the token",
			tool:   ToolDeleteFile,
			params: `{"path":"notes.txt","expected_version":"absent"}`,
		},
		{
			name:   "create over an existing file names the token",
			tool:   ToolCreateFile,
			params: `{"path":"notes.txt","content":"clobber","expected_version":"absent"}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := execute(t, task, tc.tool, tc.params)
			if result.OK || result.Error == nil || result.Error.Code != CodeStaleVersion {
				t.Fatalf("result = %+v; want a stale_version refusal", result)
			}
			if !strings.Contains(result.Error.Message, created.Version) {
				t.Fatalf("message %q does not name the current token %s", result.Error.Message, created.Version)
			}
		})
	}

	// The suggested token is actionable: the same value performs the patch, so
	// a model can retry the operation after reading it once.
	patched := decodeOutput(t, execute(t, task, ToolPatchFile,
		`{"path":"notes.txt","expected_version":"`+created.Version+`","old":"hello","new":"goodbye"}`))
	if patched.PreviousVersion != created.Version || patched.Version != contentVersion([]byte("goodbye world")) {
		t.Fatalf("patch output = %+v", patched)
	}
}
