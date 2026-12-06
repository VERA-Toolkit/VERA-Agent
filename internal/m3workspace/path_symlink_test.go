// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// symlinkOrSkip creates target -> link. A host that refuses symlink creation (for
// example an unprivileged Windows account without Developer Mode) skips the test
// explicitly: the skip message names the OS error, so the security branch is never
// silently counted as covered.
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("host cannot create a symlink (%v); symlink escape coverage needs symlink support", err)
	}
}

// toolErrorHasCode reports whether err is one canonical M3 tool error with code.
func toolErrorHasCode(err error, code ErrorCode) bool {
	var toolErr *ToolError
	return errors.As(err, &toolErr) && toolErr.Code == code
}

// assertFileContent fails when path does not hold exactly want.
func assertFileContent(t *testing.T, path, want string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil || string(body) != want {
		t.Fatalf("content = %q, err = %v, want %q", body, err, want)
	}
}

// TestWriteToolsRefuseSymlinkEscapes proves the real-path write boundary with real
// symlinks: a link inside the worktree, a directory link that resolves outside the
// worktree, and a directory link that aliases another worktree path are all refused
// with zero writes.
func TestWriteToolsRefuseSymlinkEscapes(t *testing.T) {
	repo := initTestRepo(t)
	writeTestFile(t, filepath.Join(repo, "docs", "plan.md"), "plan stays\n")
	gitFixture(t, repo, "add", "-A")
	gitFixture(t, repo, "commit", "-q", "-m", "docs directory")
	task := openTestTask(t, repo, WriteSet{Allow: []string{"**"}})
	worktree := task.Worktree()
	outside := t.TempDir()
	writeTestFile(t, filepath.Join(outside, "secret.txt"), "outside secret stays\n")
	symlinkOrSkip(t, filepath.Join(worktree, "readme.txt"), filepath.Join(worktree, "link-file.txt"))
	symlinkOrSkip(t, outside, filepath.Join(worktree, "link-out"))
	symlinkOrSkip(t, filepath.Join(worktree, "docs"), filepath.Join(worktree, "link-alias"))
	fakeVersion := "sha256:" + strings.Repeat("0", 64)
	cases := []struct {
		name      string
		tool      string
		arguments string
	}{
		{"create over a symlink target", ToolCreateFile, `{"path":"link-file.txt","content":"x","expected_version":"absent"}`},
		{"patch a symlink target", ToolPatchFile, `{"path":"link-file.txt","expected_version":"` + fakeVersion + `","old":"hello","new":"bye"}`},
		{"delete a symlink target", ToolDeleteFile, `{"path":"link-file.txt","expected_version":"` + fakeVersion + `"}`},
		{"create below an escaping directory symlink", ToolCreateFile, `{"path":"link-out/new.txt","content":"x","expected_version":"absent"}`},
		{"patch through an escaping directory symlink", ToolPatchFile, `{"path":"link-out/secret.txt","expected_version":"` + fakeVersion + `","old":"outside","new":"changed"}`},
		{"create below an aliasing directory symlink", ToolCreateFile, `{"path":"link-alias/new.txt","content":"x","expected_version":"absent"}`},
		{"patch through an aliasing directory symlink", ToolPatchFile, `{"path":"link-alias/plan.md","expected_version":"` + fakeVersion + `","old":"plan","new":"changed"}`},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result := execute(t, task, testCase.tool, testCase.arguments)
			if result.OK || result.Error == nil || result.Error.Code != CodeSymlinkEscape {
				t.Fatalf("%s = %+v, want %s", testCase.name, result, CodeSymlinkEscape)
			}
		})
	}
	// The read side of the host uses the same real-path boundary.
	for _, rel := range []string{"link-file.txt", "link-out/secret.txt", "link-alias/plan.md"} {
		if _, err := task.FileVersion(rel); !toolErrorHasCode(err, CodeSymlinkEscape) {
			t.Fatalf("FileVersion(%s) error = %v, want %s", rel, err, CodeSymlinkEscape)
		}
	}
	// Zero writes: every target inside and outside the worktree is unchanged and no
	// aliased path was materialized.
	assertFileContent(t, filepath.Join(worktree, "readme.txt"), "hello\n")
	assertFileContent(t, filepath.Join(worktree, "docs", "plan.md"), "plan stays\n")
	assertFileContent(t, filepath.Join(outside, "secret.txt"), "outside secret stays\n")
	for _, path := range []string{filepath.Join(outside, "new.txt"), filepath.Join(worktree, "docs", "new.txt")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a refused symlink write materialized %s (err=%v)", path, err)
		}
	}
	if info, err := os.Lstat(filepath.Join(worktree, "link-file.txt")); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the refused calls changed the symlink: %+v, %v", info, err)
	}
	if len(task.Violations()) < len(cases) {
		t.Fatalf("every symlink refusal must be recorded: %+v", task.Violations())
	}
}

// TestWriteToolsRefuseNonRegularFiles proves a directory is not accepted as a
// writable file: patch, delete and the host FileVersion all report not_a_file and
// leave the directory in place.
func TestWriteToolsRefuseNonRegularFiles(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"**"}})
	directory := filepath.Join(task.Worktree(), "packages")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeVersion := "sha256:" + strings.Repeat("0", 64)
	cases := []struct {
		name      string
		tool      string
		arguments string
	}{
		{"patch a directory", ToolPatchFile, `{"path":"packages","expected_version":"` + fakeVersion + `","old":"x","new":"y"}`},
		{"delete a directory", ToolDeleteFile, `{"path":"packages","expected_version":"` + fakeVersion + `"}`},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result := execute(t, task, testCase.tool, testCase.arguments)
			if result.OK || result.Error == nil || result.Error.Code != CodeNotAFile {
				t.Fatalf("%s = %+v, want %s", testCase.name, result, CodeNotAFile)
			}
		})
	}
	if _, err := task.FileVersion("packages"); !toolErrorHasCode(err, CodeNotAFile) {
		t.Fatalf("FileVersion(directory) error = %v, want %s", err, CodeNotAFile)
	}
	if info, err := os.Stat(directory); err != nil || !info.IsDir() {
		t.Fatalf("a refused non-regular write changed the directory: %+v, %v", info, err)
	}
}
