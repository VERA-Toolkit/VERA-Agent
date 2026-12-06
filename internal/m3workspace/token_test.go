// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"strings"
	"testing"
)

// TestValidTaskIDLexicon pins the one TaskID token rule the workspace host and
// the fixed-verification layer share. Mixed-case IDs are valid; path-like,
// spaced and over-long values are not.
func TestValidTaskIDLexicon(t *testing.T) {
	valid := []string{"task-1", "Task-1", "TASK_1.2", "a", "0", "t.a-s_k"}
	for _, value := range valid {
		if !ValidTaskID(value) {
			t.Fatalf("ValidTaskID(%q) = false, want true", value)
		}
	}
	invalid := []string{"", ".", "..", "task 1", "task/1", "task\\1", "../evil", strings.Repeat("a", maxTaskIDBytes+1), "tâche"}
	for _, value := range invalid {
		if ValidTaskID(value) {
			t.Fatalf("ValidTaskID(%q) = true, want false", value)
		}
	}
}
