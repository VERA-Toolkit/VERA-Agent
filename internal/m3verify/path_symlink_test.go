// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"os"
	"path/filepath"
	"testing"
)

// TestResolveInsideWorktreeRefusesSymlinkEscape proves the verification path
// resolver refuses a real symlink that leaves the worktree and a real symlink that
// aliases another worktree path, and still resolves an ordinary path. It runs on
// every host that can create symlinks; a host that cannot skips explicitly.
func TestResolveInsideWorktreeRefusesSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "plan.md"), []byte("plan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("host cannot create a symlink (%v); symlink resolver coverage needs symlink support", err)
	}
	if err := os.Symlink(filepath.Join(root, "docs"), filepath.Join(root, "alias")); err != nil {
		t.Skipf("host cannot create a symlink (%v); symlink resolver coverage needs symlink support", err)
	}
	if _, err := resolveInsideWorktree(root, "docs/plan.md"); err != nil {
		t.Fatalf("an ordinary path was refused: %v", err)
	}
	for _, rel := range []string{"escape", "escape/secret.txt", "alias/plan.md"} {
		if resolved, err := resolveInsideWorktree(root, rel); err == nil {
			t.Fatalf("resolveInsideWorktree(%q) = %q, want a symlink refusal", rel, resolved)
		}
	}
}
