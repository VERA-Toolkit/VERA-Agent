// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCandidateRealDiffSingleRepository proves AC3's candidate core: a real Git
// diff of the detached worktree against the recorded baseline, changed-file
// statuses with object version tokens, and a manifest binding the baseline,
// write-set digest and diff digest.
func TestCandidateRealDiffSingleRepository(t *testing.T) {
	repo := initTestRepo(t)
	writeTestFile(t, filepath.Join(repo, "docs", "plan.md"), "line one\nline two\n")
	writeTestFile(t, filepath.Join(repo, "old.txt"), "delete me\n")
	gitFixture(t, repo, "add", "-A")
	gitFixture(t, repo, "commit", "-q", "-m", "candidate base")
	baseline := headOf(t, repo)

	task := openTestTask(t, repo, WriteSet{Allow: []string{"docs/plan.md", "new.txt", "old.txt"}})
	planVersion := fileVersionForTest(t, task, "docs/plan.md")
	patched := decodeOutput(t, execute(t, task, ToolPatchFile, `{"path":"docs/plan.md","expected_version":"`+planVersion+`","old":"line two","new":"line two changed"}`))
	created := decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"new.txt","content":"created content\n","expected_version":"absent"}`))
	oldVersion := fileVersionForTest(t, task, "old.txt")
	if deleted := decodeOutput(t, execute(t, task, ToolDeleteFile, `{"path":"old.txt","expected_version":"`+oldVersion+`"}`)); deleted.Version != versionTokenAbsent {
		t.Fatalf("delete output = %+v", deleted)
	}

	candidate, err := task.Candidate(t.Context())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	if candidate.BaselineCommit != baseline {
		t.Fatalf("candidate baseline = %s, want %s", candidate.BaselineCommit, baseline)
	}
	if candidate.RepoRef != filepath.Base(repo) {
		t.Fatalf("candidate repo ref = %q", candidate.RepoRef)
	}
	statuses := make(map[string]CandidateFile, len(candidate.Files))
	for _, file := range candidate.Files {
		statuses[file.Path] = file
	}
	wantStatus := map[string]string{"docs/plan.md": "modified", "new.txt": "added", "old.txt": "deleted"}
	for path, status := range wantStatus {
		file, found := statuses[path]
		if !found {
			t.Fatalf("candidate file %s missing: %+v", path, candidate.Files)
		}
		if file.Status != status {
			t.Fatalf("candidate file %s status = %q, want %q", path, file.Status, status)
		}
	}
	if statuses["docs/plan.md"].Version != patched.Version {
		t.Fatalf("plan version = %s, want %s", statuses["docs/plan.md"].Version, patched.Version)
	}
	if statuses["new.txt"].Version != created.Version {
		t.Fatalf("new.txt version = %s, want %s", statuses["new.txt"].Version, created.Version)
	}
	if statuses["old.txt"].Version != versionTokenAbsent {
		t.Fatalf("old.txt version = %s, want absent", statuses["old.txt"].Version)
	}
	for _, expected := range []string{
		"diff --git a/docs/plan.md b/docs/plan.md",
		"-line two",
		"+line two changed",
		"new file mode 100644",
		"+++ b/new.txt",
		"+created content",
		"deleted file mode 100644",
		"-delete me",
	} {
		if !strings.Contains(candidate.Diff, expected) {
			t.Fatalf("candidate diff does not contain %q:\n%s", expected, candidate.Diff)
		}
	}
	sum := sha256.Sum256([]byte(candidate.Diff))
	if candidate.DiffSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("candidate diff digest = %s", candidate.DiffSHA256)
	}
	var manifest CandidateManifest
	if err := json.Unmarshal(candidate.ManifestJSON, &manifest); err != nil {
		t.Fatalf("decode candidate manifest: %v", err)
	}
	if manifest.BaselineCommit != baseline || manifest.DiffSHA256 != candidate.DiffSHA256 || manifest.WriteSetDigest != task.WriteSetDigest() {
		t.Fatalf("manifest binding mismatch: %+v", manifest)
	}
	if !manifest.SingleRepo || manifest.GitlinkBumpIncluded {
		t.Fatalf("manifest single-repo boundary = single:%v gitlink:%v", manifest.SingleRepo, manifest.GitlinkBumpIncluded)
	}
	if manifest.DiffBytes != len(candidate.Diff) || manifest.RepoRef != candidate.RepoRef {
		t.Fatalf("manifest diff/repo mismatch: %+v", manifest)
	}
	if len(manifest.DefaultExcluded) == 0 {
		t.Fatalf("manifest must record the default exclusions")
	}
	if head := headOf(t, repo); head != baseline {
		t.Fatalf("target repository HEAD moved to %s", head)
	}
	if status := gitFixture(t, repo, "status", "--porcelain"); status != "" {
		t.Fatalf("target repository work tree is dirty: %q", status)
	}
}

// TestCandidateRefusesChangesOutsideWriteSet proves host enforcement is
// independent of the write tools: an external write outside a narrow write set
// is recorded and invalidates the candidate, and an external write into a
// default-excluded generated tree is recorded with its exclusion code. No diff
// is published in either case.
func TestCandidateRefusesChangesOutsideWriteSet(t *testing.T) {
	repo := initTestRepo(t)

	narrow := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt"}})
	writeTestFile(t, filepath.Join(narrow.Worktree(), "rogue.txt"), "outside the write set\n")
	if _, err := narrow.Candidate(t.Context()); !errors.Is(err, ErrCandidateInvalid) {
		t.Fatalf("Candidate with an outside write = %v, want ErrCandidateInvalid", err)
	}
	violations := narrow.Violations()
	if len(violations) == 0 || violations[0].Path != "rogue.txt" || violations[0].Code != CodeWriteSetViolation {
		t.Fatalf("outside write was not recorded: %+v", violations)
	}
	if err := os.Remove(filepath.Join(narrow.Worktree(), "rogue.txt")); err != nil {
		t.Fatal(err)
	}
	candidate, err := narrow.Candidate(t.Context())
	if err != nil {
		t.Fatalf("Candidate after cleanup: %v", err)
	}
	if len(candidate.Files) != 0 || candidate.Diff != "" {
		t.Fatalf("clean worktree candidate = files %+v diff %q", candidate.Files, candidate.Diff)
	}

	broad := openTestTask(t, repo, WriteSet{Allow: []string{"**"}})
	writeTestFile(t, filepath.Join(broad.Worktree(), "bin", "generated.exe"), "binary\n")
	if _, err := broad.Candidate(t.Context()); !errors.Is(err, ErrCandidateInvalid) {
		t.Fatalf("Candidate with an excluded write = %v, want ErrCandidateInvalid", err)
	}
	if code := broad.Violations()[len(broad.Violations())-1].Code; code != CodeExcludedPath {
		t.Fatalf("generated write violation code = %s, want %s", code, CodeExcludedPath)
	}
}

// TestCandidateEmptyWorktreeIsValid proves a task that wrote nothing has a
// well-formed empty candidate instead of an error.
func TestCandidateEmptyWorktreeIsValid(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt"}})
	candidate, err := task.Candidate(t.Context())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	if candidate.BaselineCommit != task.BaselineCommit() || candidate.Files == nil || len(candidate.Files) != 0 {
		t.Fatalf("empty candidate = %+v", candidate)
	}
	if candidate.DiffSHA256 != sha256Hex(nil) {
		t.Fatalf("empty diff digest = %s", candidate.DiffSHA256)
	}
}

// TestCandidateRefusesGitlinkChange proves a submodule gitlink change is never
// part of an M3 candidate.
func TestCandidateRefusesGitlinkChange(t *testing.T) {
	mainRepo, subRepo, _ := newRepoWithSubmodule(t)
	baseline := headOf(t, mainRepo)
	task := openTestTaskAt(t, newTestHost(t), mainRepo, baseline, WriteSet{Allow: []string{"modules/sub"}})
	// Advance the submodule repository and stage a different gitlink in the
	// detached worktree, simulating a change the host must refuse.
	writeTestFile(t, filepath.Join(subRepo, "second.txt"), "second\n")
	gitFixture(t, subRepo, "add", "-A")
	gitFixture(t, subRepo, "commit", "-q", "-m", "advance submodule")
	advanced := headOf(t, subRepo)
	gitFixture(t, task.Worktree(), "update-index", "--cacheinfo", "160000", advanced, "modules/sub")
	if _, err := task.Candidate(t.Context()); !errors.Is(err, ErrGitlinkInCandidate) {
		t.Fatalf("Candidate with a gitlink change = %v, want ErrGitlinkInCandidate", err)
	}
	if head := headOf(t, mainRepo); head != baseline {
		t.Fatalf("main repository HEAD moved to %s", head)
	}
}

// TestSubrepoCandidateLeavesMainRepositoryGitlinkUntouched proves AC3's
// main-repository half: a candidate targeting a subrepository contains only that
// repository's real diff and never bumps the main repository gitlink.
func TestSubrepoCandidateLeavesMainRepositoryGitlinkUntouched(t *testing.T) {
	mainRepo, subRepo, subSHA := newRepoWithSubmodule(t)
	if head := headOf(t, subRepo); head != subSHA {
		t.Fatalf("submodule HEAD = %s, want %s", head, subSHA)
	}
	mainHeadBefore := headOf(t, mainRepo)
	mainStatusBefore := gitFixture(t, mainRepo, "status", "--porcelain")
	mainLinkBefore := gitFixture(t, mainRepo, "rev-parse", "HEAD:modules/sub")
	task := openTestTaskAt(t, newTestHost(t), subRepo, subSHA, WriteSet{Allow: []string{"readme.txt", "new.txt"}})
	version := fileVersionForTest(t, task, "readme.txt")
	if patched := decodeOutput(t, execute(t, task, ToolPatchFile, `{"path":"readme.txt","expected_version":"`+version+`","old":"hello","new":"hello from m3"}`)); patched.Version == version {
		t.Fatalf("patch did not change the version")
	}
	decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"new.txt","content":"created in subrepo\n","expected_version":"absent"}`))
	candidate, err := task.Candidate(t.Context())
	if err != nil {
		t.Fatalf("Candidate: %v", err)
	}
	if candidate.RepoRef != filepath.Base(subRepo) {
		t.Fatalf("candidate repo ref = %q", candidate.RepoRef)
	}
	if !strings.Contains(candidate.Diff, "readme.txt") || !strings.Contains(candidate.Diff, "+hello from m3") {
		t.Fatalf("subrepo candidate diff = %q", candidate.Diff)
	}
	if strings.Contains(candidate.Diff, "modules/sub") {
		t.Fatalf("subrepo candidate diff leaked the main-repository path: %q", candidate.Diff)
	}
	var manifest CandidateManifest
	if err := json.Unmarshal(candidate.ManifestJSON, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.GitlinkBumpIncluded || !manifest.SingleRepo {
		t.Fatalf("manifest boundary = %+v", manifest)
	}
	if head := headOf(t, mainRepo); head != mainHeadBefore {
		t.Fatalf("main repository HEAD moved to %s", head)
	}
	if status := gitFixture(t, mainRepo, "status", "--porcelain"); status != mainStatusBefore {
		t.Fatalf("main repository work tree changed: %q -> %q", mainStatusBefore, status)
	}
	if link := gitFixture(t, mainRepo, "rev-parse", "HEAD:modules/sub"); link != mainLinkBefore {
		t.Fatalf("main repository gitlink moved: %s -> %s", mainLinkBefore, link)
	}
	if body, err := os.ReadFile(filepath.Join(subRepo, "readme.txt")); err != nil || string(body) != "hello\n" {
		t.Fatalf("main repository submodule work tree changed: %q, %v", body, err)
	}
}

// TestCandidateAcceptsGitlinkTextAndPath proves the gitlink refusal is structural:
// a changed path whose name contains the gitlink mode digits and changed content
// that mentions the raw-diff mode and the "Subproject commit" marker is a
// legitimate candidate, not a gitlink change.
func TestCandidateAcceptsGitlinkTextAndPath(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"notes-160000.md", "readme.txt"}})
	created := decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"notes-160000.md","content":"mode 160000 is not a submodule\nSubproject commit\n","expected_version":"absent"}`))
	if created.Path != "notes-160000.md" {
		t.Fatalf("create output = %+v", created)
	}
	version := fileVersionForTest(t, task, "readme.txt")
	patched := decodeOutput(t, execute(t, task, ToolPatchFile, `{"path":"readme.txt","expected_version":"`+version+`","old":"hello","new":"a note about 160000 and Subproject commit"}`))
	candidate, err := task.Candidate(t.Context())
	if err != nil {
		t.Fatalf("a legitimate candidate that mentions 160000 was refused: %v", err)
	}
	if candidate.DiffSHA256 == "" {
		t.Fatal("candidate has no diff digest")
	}
	byPath := make(map[string]CandidateFile, len(candidate.Files))
	for _, file := range candidate.Files {
		byPath[file.Path] = file
	}
	if byPath["notes-160000.md"].Version != created.Version || byPath["readme.txt"].Version != patched.Version {
		t.Fatalf("candidate files = %+v", candidate.Files)
	}
	var manifest CandidateManifest
	if err := json.Unmarshal(candidate.ManifestJSON, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.GitlinkBumpIncluded {
		t.Fatalf("manifest reports a gitlink bump: %+v", manifest)
	}
	if !strings.Contains(candidate.Diff, "160000") || !strings.Contains(candidate.Diff, "Subproject commit") {
		t.Fatalf("fixture does not exercise the gitlink text: %q", candidate.Diff)
	}
}
