// SPDX-License-Identifier: Apache-2.0

package buildartifact_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

const fixtureGoMod = "module github.com/VERA-Toolkit/VERA-Agent\n\ngo 1.27.4\n"

const fixtureBaselineMain = `package main

import "fmt"

var sourceRevision = "uninjected"
var sourceTreeSHA256 = "uninjected"

func main() {
	fmt.Println("fixture baseline", sourceRevision, sourceTreeSHA256)
}
`

const fixtureChangedMain = `package main

import "fmt"

var sourceRevision = "uninjected"
var sourceTreeSHA256 = "uninjected"

func main() {
	fmt.Println("fixture changed", sourceRevision, sourceTreeSHA256)
}
`

const fixtureBrokenMain = `package main

import "fmt"

var sourceRevision = "uninjected"
var sourceTreeSHA256 = "uninjected"

func main() {
	fmt.Println("fixture broken"
`

const fixtureExtra = `package main

const fixtureAddedFile = "fixture-added-by-diff"
`

type fixture struct {
	base         string
	repo         string
	workRoot     string
	recordDir    string
	manifestPath string
	diffPath     string
	baseline     string
	cfg          buildartifact.Config
}

func gitRun(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func writeText(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func goExecutable(t *testing.T) string {
	t.Helper()
	name := "go"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(runtime.GOROOT(), "bin", name)
	if _, err := os.Stat(path); err != nil {
		t.Skipf("local Go toolchain unavailable at %s: %v", path, err)
	}
	return path
}

func newFixture(t *testing.T, broken bool) *fixture {
	t.Helper()
	// Place the fixture beneath an unrelated outer Git worktree so git apply
	// must be isolated from the enclosing repository, as in project scratch dirs.
	outer := t.TempDir()
	gitRun(t, outer, "init", "-q")
	gitRun(t, outer, "config", "user.email", "fixture-outer")
	gitRun(t, outer, "config", "user.name", "Outer Fixture")
	writeText(t, filepath.Join(outer, "OUTER_MARKER.txt"), "outer repository marker\n")
	gitRun(t, outer, "add", "-A")
	gitRun(t, outer, "commit", "-q", "-m", "outer baseline")
	base := filepath.Join(outer, "fixture-tree")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(base, "vera-agent")
	if err := os.Mkdir(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	gitRun(t, repo, "init", "-q")
	gitRun(t, repo, "config", "user.email", "fixture")
	gitRun(t, repo, "config", "user.name", "Fixture Author")
	gitRun(t, repo, "config", "core.autocrlf", "false")
	writeText(t, filepath.Join(repo, "go.mod"), fixtureGoMod)
	writeText(t, filepath.Join(repo, "cmd", "vera-agent-dev", "main.go"), fixtureBaselineMain)
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-q", "-m", "fixture baseline")
	baseline := strings.TrimSpace(gitRun(t, repo, "rev-parse", "HEAD"))

	changedMain := fixtureChangedMain
	if broken {
		changedMain = fixtureBrokenMain
	}
	writeText(t, filepath.Join(repo, "cmd", "vera-agent-dev", "main.go"), changedMain)
	writeText(t, filepath.Join(repo, "cmd", "vera-agent-dev", "extra.go"), fixtureExtra)
	gitRun(t, repo, "add", "-N", "cmd/vera-agent-dev/extra.go")
	diff := []byte(gitRun(t, repo, "diff", "--no-color", "--no-ext-diff", baseline, "--"))
	if len(diff) == 0 {
		t.Fatal("fixture diff is empty")
	}
	diffPath := filepath.Join(base, "fixture-diff.patch")
	if err := os.WriteFile(diffPath, diff, 0o600); err != nil {
		t.Fatal(err)
	}
	files := []m3workspace.CandidateFile{
		{Path: "cmd/vera-agent-dev/extra.go", Status: "added", Version: versionFor(t, repo, "cmd/vera-agent-dev/extra.go")},
		{Path: "cmd/vera-agent-dev/main.go", Status: "modified", Version: versionFor(t, repo, "cmd/vera-agent-dev/main.go")},
	}
	manifest := m3workspace.CandidateManifest{
		SchemaVersion: 1, TaskID: "offline-fixture-probe", RepoRef: "vera-agent", BaselineCommit: baseline,
		SingleRepo: true, GitlinkBumpIncluded: false, WriteSetDigest: "sha256:" + strings.Repeat("a", 64),
		WriteSetAllow:   []string{"cmd/vera-agent-dev/extra.go", "cmd/vera-agent-dev/main.go"},
		DefaultExcluded: []string{".git/"}, Files: files,
		DiffSHA256: shaHex(diff), DiffBytes: len(diff),
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(base, "candidate-manifest.json")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, repo, "reset", "--hard", baseline)
	gitRun(t, repo, "clean", "-fd")
	if status := strings.TrimSpace(gitRun(t, repo, "status", "--porcelain=v1", "--untracked-files=all")); status != "" {
		t.Fatalf("fixture baseline repo is not clean: %q", status)
	}
	workRoot := filepath.Join(base, "work-root")
	recordDir := filepath.Join(base, "record-dir")
	if err := os.Mkdir(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := buildartifact.Config{
		BaselineRepo: repo, WorkRoot: workRoot, RecordDir: recordDir, ManifestPath: manifestPath, DiffPath: diffPath,
		GoBinary: goExecutable(t), GOROOT: runtime.GOROOT(),
		GOCACHE: os.Getenv("GOCACHE"), GOPATH: os.Getenv("GOPATH"), GOMODCACHE: os.Getenv("GOMODCACHE"),
	}
	return &fixture{base: base, repo: repo, workRoot: workRoot, recordDir: recordDir, manifestPath: manifestPath, diffPath: diffPath, baseline: baseline, cfg: cfg}
}

func versionFor(t *testing.T, repo, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return "sha256:" + shaHex(data)
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func freshCaseConfig(t *testing.T, fx *fixture, manifestPath string) buildartifact.Config {
	t.Helper()
	caseBase := t.TempDir()
	work := filepath.Join(caseBase, "work")
	record := filepath.Join(caseBase, "record")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(record, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := fx.cfg
	cfg.WorkRoot, cfg.RecordDir, cfg.ManifestPath = work, record, manifestPath
	return cfg
}

func assertRecordDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("record dir is not empty after refusal: %v", entries)
	}
}

func TestProduceNormalDuplicateAndReadOnlyNewProcess(t *testing.T) {
	fx := newFixture(t, false)
	cfg := fx.cfg
	result, err := buildartifact.Produce(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Produce: %v", err)
	}
	manifestRaw, err := os.ReadFile(fx.manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if result.Record.SchemaVersion != buildartifact.SchemaVersion ||
		result.Record.CandidateManifestSHA256 != shaHex(manifestRaw) ||
		result.Record.SourceRevision != fx.baseline ||
		result.Record.SourceTreeSHA256 != result.SourceTreeSHA256 ||
		!strings.HasPrefix(result.Record.GoVersion, "go") {
		t.Fatalf("unexpected BuildRecord: %+v", result.Record)
	}
	if result.CandidateKey.ManifestSHA256 != result.Record.CandidateManifestSHA256 ||
		result.CandidateKey.DiffSHA256 != manifest.DiffSHA256 ||
		result.CandidateKey.WriteSetDigest != manifest.WriteSetDigest {
		t.Fatalf("candidate key does not bind the manifest: %+v", result.CandidateKey)
	}
	artifactBytes, err := os.ReadFile(result.ArtifactPath)
	if err != nil {
		t.Fatal(err)
	}
	if result.Record.BinarySHA256 != shaHex(artifactBytes) || result.Record.BinaryBytes != int64(len(artifactBytes)) {
		t.Fatalf("record does not measure the artifact: %+v", result.Record)
	}
	if result.RecordPath != filepath.Join(cfg.RecordDir, buildartifact.RecordFileName) {
		t.Fatalf("record path = %q", result.RecordPath)
	}
	if within(result.SourceTreeDir, result.RecordPath) || within(result.SourceTreeDir, result.ArtifactPath) {
		t.Fatal("record or artifact is inside the candidate source tree")
	}
	recordRaw, err := os.ReadFile(result.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	options := buildartifact.VerifyOptions{RecordPath: result.RecordPath, ManifestPath: cfg.ManifestPath, ArtifactPath: result.ArtifactPath, SourceTreeDir: result.SourceTreeDir}
	verified, err := buildartifact.ReadOnlyVerify(options)
	if err != nil || verified != result.Record {
		t.Fatalf("ReadOnlyVerify = (%+v, %v)", verified, err)
	}
	before := readOnlySnapshot(t, fx, result)
	out := runReadbackHelper(t, options)
	if !bytes.Contains(out, []byte("READ_ONLY_VERIFY_OK")) {
		t.Fatalf("new process did not report read-only verification: %s", out)
	}
	after := readOnlySnapshot(t, fx, result)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("read-only verification changed files: before=%v after=%v", before, after)
	}

	if _, err := buildartifact.Produce(context.Background(), cfg); !errors.Is(err, buildartifact.ErrRecordExists) {
		t.Fatalf("duplicate Produce error = %v; want ErrRecordExists", err)
	}
	if got, _ := os.ReadFile(result.RecordPath); !bytes.Equal(got, recordRaw) {
		t.Fatal("duplicate Produce overwrote the existing record")
	}
	if got, _ := os.ReadFile(result.ArtifactPath); !bytes.Equal(got, artifactBytes) {
		t.Fatal("duplicate Produce changed the artifact")
	}

	tamperedArtifact := filepath.Join(t.TempDir(), "tampered-artifact.exe")
	tampered := append([]byte(nil), artifactBytes...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(tamperedArtifact, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildartifact.ReadOnlyVerify(buildartifact.VerifyOptions{RecordPath: result.RecordPath, ManifestPath: cfg.ManifestPath, ArtifactPath: tamperedArtifact, SourceTreeDir: result.SourceTreeDir}); !errors.Is(err, buildartifact.ErrArtifactMismatch) {
		t.Fatalf("tampered artifact error = %v; want ErrArtifactMismatch", err)
	}

	tamperedTree := copyTree(t, result.SourceTreeDir, t.TempDir())
	if err := os.WriteFile(filepath.Join(tamperedTree, "cmd", "vera-agent-dev", "main.go"), []byte(fixtureChangedMain+"// tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildartifact.ReadOnlyVerify(buildartifact.VerifyOptions{RecordPath: result.RecordPath, ManifestPath: cfg.ManifestPath, ArtifactPath: result.ArtifactPath, SourceTreeDir: tamperedTree}); !errors.Is(err, buildartifact.ErrTreeMismatch) {
		t.Fatalf("tampered tree error = %v; want ErrTreeMismatch", err)
	}

	missing := filepath.Join(t.TempDir(), "missing-record.json")
	if _, err := buildartifact.ReadOnlyVerify(buildartifact.VerifyOptions{RecordPath: missing, ManifestPath: cfg.ManifestPath, ArtifactPath: result.ArtifactPath, SourceTreeDir: result.SourceTreeDir}); !errors.Is(err, buildartifact.ErrRecordMissing) {
		t.Fatalf("missing record error = %v; want ErrRecordMissing", err)
	}
}

func TestProduceRejectsManifestMismatchAndBuildFailure(t *testing.T) {
	fx := newFixture(t, false)
	manifestRaw, err := os.ReadFile(fx.manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   error
	}{
		{"diff_sha_mismatch", func(m map[string]any) {
			m["diff_sha256"] = flipHex(m["diff_sha256"].(string))
		}, buildartifact.ErrDiffMismatch},
		{"file_version_mismatch", func(m map[string]any) {
			files := m["files"].([]any)
			entry := files[0].(map[string]any)
			entry["version"] = "sha256:" + strings.Repeat("0", 64)
		}, buildartifact.ErrManifestMismatch},
		{"baseline_mismatch", func(m map[string]any) {
			m["baseline_commit"] = strings.Repeat("f", 40)
		}, buildartifact.ErrBaselineInvalid},
		{"unknown_manifest_field", func(m map[string]any) {
			m["unexpected_field"] = true
		}, buildartifact.ErrManifestInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var decoded map[string]any
			if err := json.Unmarshal(manifestRaw, &decoded); err != nil {
				t.Fatal(err)
			}
			tc.mutate(decoded)
			mutated, err := json.MarshalIndent(decoded, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			variantPath := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(variantPath, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := freshCaseConfig(t, fx, variantPath)
			if _, err := buildartifact.Produce(context.Background(), cfg); !errors.Is(err, tc.want) {
				t.Fatalf("Produce error = %v; want %v", err, tc.want)
			}
			assertRecordDirEmpty(t, cfg.RecordDir)
		})
	}

	broken := newFixture(t, true)
	if _, err := buildartifact.Produce(context.Background(), broken.cfg); !errors.Is(err, buildartifact.ErrBuildFailed) {
		t.Fatalf("broken fixture Produce error = %v; want ErrBuildFailed", err)
	}
	assertRecordDirEmpty(t, broken.recordDir)
	artifactPath := filepath.Join(broken.workRoot, "artifact", executableName())
	if _, err := os.Stat(artifactPath); !os.IsNotExist(err) {
		t.Fatalf("failed build left an artifact: %v", err)
	}
	if _, err := buildartifact.ReadOnlyVerify(buildartifact.VerifyOptions{
		RecordPath: filepath.Join(broken.recordDir, buildartifact.RecordFileName), ManifestPath: broken.manifestPath,
		ArtifactPath: artifactPath, SourceTreeDir: filepath.Join(broken.workRoot, "source"),
	}); !errors.Is(err, buildartifact.ErrRecordMissing) {
		t.Fatalf("missing record after failed build = %v; want ErrRecordMissing", err)
	}
}

func TestProduceRejectsUnsafeLayoutAndNonEmptyDirectories(t *testing.T) {
	fx := newFixture(t, false)
	inside := fx.cfg
	inside.RecordDir = filepath.Join(fx.workRoot, "records")
	if err := os.Mkdir(inside.RecordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := buildartifact.Produce(context.Background(), inside); !errors.Is(err, buildartifact.ErrUnsafeLayout) {
		t.Fatalf("record inside work root error = %v; want ErrUnsafeLayout", err)
	}
	nonEmptyRecord := freshCaseConfig(t, fx, fx.manifestPath)
	if err := os.WriteFile(filepath.Join(nonEmptyRecord.RecordDir, "stray.txt"), []byte("stray\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildartifact.Produce(context.Background(), nonEmptyRecord); !errors.Is(err, buildartifact.ErrRecordDirNotEmpty) {
		t.Fatalf("non-empty record dir error = %v; want ErrRecordDirNotEmpty", err)
	}
	nonEmptyWork := freshCaseConfig(t, fx, fx.manifestPath)
	if err := os.WriteFile(filepath.Join(nonEmptyWork.WorkRoot, "stray.txt"), []byte("stray\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildartifact.Produce(context.Background(), nonEmptyWork); !errors.Is(err, buildartifact.ErrWorkRootNotEmpty) {
		t.Fatalf("non-empty work root error = %v; want ErrWorkRootNotEmpty", err)
	}
}

func runReadbackHelper(t *testing.T, options buildartifact.VerifyOptions) []byte {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestReadOnlyVerifyHelperProcess$", "-test.v=false")
	cmd.Env = append(os.Environ(),
		"READBACK_HELPER=1",
		"READBACK_RECORD_PATH="+options.RecordPath,
		"READBACK_MANIFEST_PATH="+options.ManifestPath,
		"READBACK_ARTIFACT_PATH="+options.ArtifactPath,
		"READBACK_SOURCE_TREE_DIR="+options.SourceTreeDir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("readback helper: %v\n%s", err, out)
	}
	return out
}

// TestReadOnlyVerifyHelperProcess is a helper invoked as a fresh process by
// TestProduceNormalDuplicateAndReadOnlyNewProcess.
func TestReadOnlyVerifyHelperProcess(t *testing.T) {
	if os.Getenv("READBACK_HELPER") != "1" {
		return
	}
	record, err := buildartifact.ReadOnlyVerify(buildartifact.VerifyOptions{
		RecordPath: os.Getenv("READBACK_RECORD_PATH"), ManifestPath: os.Getenv("READBACK_MANIFEST_PATH"),
		ArtifactPath: os.Getenv("READBACK_ARTIFACT_PATH"), SourceTreeDir: os.Getenv("READBACK_SOURCE_TREE_DIR"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	raw, _ := json.Marshal(record)
	fmt.Printf("READ_ONLY_VERIFY_OK %s\n", raw)
	os.Exit(0)
}

func readOnlySnapshot(t *testing.T, fx *fixture, result buildartifact.Result) map[string]string {
	t.Helper()
	snap := map[string]string{}
	for _, pair := range [][2]string{{"record", fx.recordDir}, {"source", result.SourceTreeDir}} {
		files := snapshotFiles(t, pair[1])
		for rel, digest := range files {
			snap[pair[0]+"/"+rel] = digest
		}
	}
	data, err := os.ReadFile(result.ArtifactPath)
	if err != nil {
		t.Fatal(err)
	}
	snap["artifact"] = shaHex(data)
	return snap
}

func snapshotFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = shaHex(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func copyTree(t *testing.T, src, dstRoot string) string {
	t.Helper()
	dst := filepath.Join(dstRoot, "copied-tree")
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func flipHex(value string) string {
	if strings.HasPrefix(value, "sha256:") {
		return "sha256:" + flipHex(strings.TrimPrefix(value, "sha256:"))
	}
	if value[0] == '0' {
		return "1" + value[1:]
	}
	return "0" + value[1:]
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

func executableName() string {
	if runtime.GOOS == "windows" {
		return "vera-agent-dev.exe"
	}
	return "vera-agent-dev"
}

const leakyFakeGoSource = `package main

import (
	"os"
	"path/filepath"
	"strings"
)

func main() {
	out := ""
	for i := 0; i < len(os.Args)-1; i++ {
		if os.Args[i] == "-o" {
			out = os.Args[i+1]
		}
	}
	if out == "" {
		os.Exit(2)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		os.Exit(3)
	}
	leak := strings.Join([]string{"Z:", "placeholder-root", "fixture-area", "main.go"}, "/")
	payload := "MZ\x00prefix\x00" + leak + "\x00suffix"
	if err := os.WriteFile(out, []byte(payload), 0o700); err != nil {
		os.Exit(4)
	}
}
`

// buildLeakyFakeGo compiles a stand-in Go toolchain whose "build -o" produces a
// non-empty artifact containing a local absolute path, so Produce reaches its
// post-build path-leak rejection end to end.
func buildLeakyFakeGo(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module leakyfakego\n\ngo 1.27.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(leakyFakeGoSource), 0o600); err != nil {
		t.Fatal(err)
	}
	name := "leaky-go"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	out := filepath.Join(t.TempDir(), name)
	cmd := exec.Command(goExecutable(t), "build", "-trimpath", "-o", out, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build leaky fake go: %v\n%s", err, combined)
	}
	return out
}

func TestProducePathLeakDeletesArtifactAndWritesNoRecord(t *testing.T) {
	fx := newFixture(t, false)
	cfg := fx.cfg
	cfg.GoBinary = buildLeakyFakeGo(t)
	_, err := buildartifact.Produce(context.Background(), cfg)
	if !errors.Is(err, buildartifact.ErrArtifactPathLeak) {
		t.Fatalf("Produce(path-leaking fake build) error = %v; want ErrArtifactPathLeak", err)
	}
	assertRecordDirEmpty(t, cfg.RecordDir)
	artifactPath := filepath.Join(cfg.WorkRoot, "artifact", executableName())
	if _, statErr := os.Stat(artifactPath); !os.IsNotExist(statErr) {
		t.Fatalf("path-leaking artifact was not deleted: %v", statErr)
	}
	if _, verifyErr := buildartifact.ReadOnlyVerify(buildartifact.VerifyOptions{
		RecordPath: filepath.Join(cfg.RecordDir, buildartifact.RecordFileName), ManifestPath: cfg.ManifestPath,
		ArtifactPath: artifactPath, SourceTreeDir: filepath.Join(cfg.WorkRoot, "source"),
	}); !errors.Is(verifyErr, buildartifact.ErrRecordMissing) {
		t.Fatalf("read-only verify after path-leak refusal = %v; want ErrRecordMissing", verifyErr)
	}
}
