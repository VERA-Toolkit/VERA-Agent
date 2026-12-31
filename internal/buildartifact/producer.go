// SPDX-License-Identifier: Apache-2.0

package buildartifact

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

type measuredArtifact struct {
	SHA256    string
	Bytes     int64
	GoVersion string
}

// Produce runs the complete offline build-side candidate for one explicit
// candidate manifest and actual diff. It never reads a task/review authority,
// never creates trusted producer identity, and never overwrites an existing
// record. On any pre-record failure the record directory stays empty.
func Produce(ctx context.Context, cfg Config) (Result, error) {
	cfg, err := resolveConfig(cfg)
	if err != nil {
		return Result{}, err
	}
	recordPath := filepath.Join(cfg.RecordDir, RecordFileName)
	if err := ensureFreshDirectories(cfg.RecordDir, cfg.WorkRoot, recordPath); err != nil {
		return Result{}, err
	}
	loaded, err := loadManifest(cfg.ManifestPath)
	if err != nil {
		return Result{}, err
	}
	if loaded.Manifest.RepoRef != filepath.Base(cfg.BaselineRepo) {
		return Result{}, fmt.Errorf("%w: manifest repo_ref does not match the baseline repository", ErrManifestInvalid)
	}
	diff, err := readActualDiff(loaded.Manifest, cfg.DiffPath)
	if err != nil {
		return Result{}, err
	}
	if err := verifyCleanBaseline(ctx, cfg.BaselineRepo, loaded.Manifest.BaselineCommit); err != nil {
		return Result{}, err
	}
	sourceDir := filepath.Join(cfg.WorkRoot, "source")
	if err := extractBaselineArchive(ctx, cfg.BaselineRepo, loaded.Manifest.BaselineCommit, sourceDir); err != nil {
		return Result{}, err
	}
	baselineFiles, err := scanTree(sourceDir)
	if err != nil {
		return Result{}, err
	}
	if err := applyDiff(ctx, sourceDir, diff); err != nil {
		return Result{}, err
	}
	resultFiles, err := scanTree(sourceDir)
	if err != nil {
		return Result{}, err
	}
	if err := verifyTreeAgainstManifest(baselineFiles, resultFiles, loaded.Manifest); err != nil {
		return Result{}, err
	}
	sourceTreeSHA256 := treeDigest(resultFiles)
	artifactPath := filepath.Join(cfg.WorkRoot, "artifact", artifactExecutableName())
	if err := runControlledBuild(ctx, cfg, sourceDir, artifactPath, loaded.Manifest.BaselineCommit, sourceTreeSHA256); err != nil {
		return Result{}, err
	}
	measured, err := measureArtifact(artifactPath, loaded.Manifest.BaselineCommit, sourceTreeSHA256)
	if err != nil {
		return Result{}, err
	}
	record := releaseartifact.BuildRecord{
		SchemaVersion:           SchemaVersion,
		CandidateManifestSHA256: loaded.SHA256,
		SourceRevision:          loaded.Manifest.BaselineCommit,
		SourceTreeSHA256:        sourceTreeSHA256,
		GoVersion:               measured.GoVersion,
		BinarySHA256:            measured.SHA256,
		BinaryBytes:             measured.Bytes,
	}
	candidate := m3workspace.Candidate{
		TaskID: loaded.Manifest.TaskID, BaselineCommit: loaded.Manifest.BaselineCommit,
		RepoRef: loaded.Manifest.RepoRef, DiffSHA256: loaded.Manifest.DiffSHA256,
		ManifestJSON: loaded.Canonical,
	}
	key := candidate.Key()
	if key.Zero() || key.ManifestSHA256 != loaded.SHA256 || key.WriteSetDigest != loaded.Manifest.WriteSetDigest {
		return Result{}, fmt.Errorf("%w: candidate key cannot be derived from the manifest", ErrManifestInvalid)
	}
	if err := writeRecordExclusive(recordPath, record); err != nil {
		return Result{}, err
	}
	return Result{
		Record: record, RecordPath: recordPath, ArtifactPath: artifactPath, SourceTreeDir: sourceDir,
		CandidateKey: key, SourceTreeSHA256: sourceTreeSHA256, ArtifactBytes: measured.Bytes,
	}, nil
}

func resolveConfig(cfg Config) (Config, error) {
	required := map[string]string{
		"BaselineRepo": cfg.BaselineRepo, "WorkRoot": cfg.WorkRoot, "RecordDir": cfg.RecordDir,
		"ManifestPath": cfg.ManifestPath, "DiffPath": cfg.DiffPath, "GoBinary": cfg.GoBinary,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" || !filepath.IsAbs(value) {
			return Config{}, fmt.Errorf("%w: %s must be an absolute path", ErrInvalidInput, name)
		}
	}
	for _, pair := range []struct {
		name string
		path *string
	}{
		{"BaselineRepo", &cfg.BaselineRepo}, {"WorkRoot", &cfg.WorkRoot}, {"RecordDir", &cfg.RecordDir},
	} {
		info, err := os.Stat(*pair.path)
		if err != nil || !info.IsDir() {
			return Config{}, fmt.Errorf("%w: %s must be an existing directory", ErrInvalidInput, pair.name)
		}
		resolved, err := filepath.EvalSymlinks(*pair.path)
		if err != nil {
			return Config{}, fmt.Errorf("%w: %s cannot be resolved", ErrInvalidInput, pair.name)
		}
		*pair.path = filepath.Clean(resolved)
	}
	for _, pair := range [][2]string{{cfg.BaselineRepo, cfg.WorkRoot}, {cfg.BaselineRepo, cfg.RecordDir}, {cfg.WorkRoot, cfg.RecordDir}} {
		if sameOrWithin(pair[0], pair[1]) || sameOrWithin(pair[1], pair[0]) {
			return Config{}, fmt.Errorf("%w: baseline, work and record directories must be disjoint", ErrUnsafeLayout)
		}
	}
	info, err := os.Stat(cfg.GoBinary)
	if err != nil || info.IsDir() {
		return Config{}, fmt.Errorf("%w: GoBinary must be an existing executable file", ErrInvalidInput)
	}
	if cfg.GOROOT == "" {
		cfg.GOROOT = filepath.Dir(filepath.Dir(cfg.GoBinary))
	}
	if !filepath.IsAbs(cfg.GOROOT) {
		return Config{}, fmt.Errorf("%w: GOROOT must be absolute", ErrInvalidInput)
	}
	return cfg, nil
}

func ensureFreshDirectories(recordDir, workRoot, recordPath string) error {
	if _, err := os.Lstat(recordPath); err == nil {
		return ErrRecordExists
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%w: existing record path cannot be inspected", ErrRecordWriteFailed)
	}
	entries, err := os.ReadDir(workRoot)
	if err != nil {
		return fmt.Errorf("%w: work root cannot be read", ErrInvalidInput)
	}
	if len(entries) != 0 {
		return ErrWorkRootNotEmpty
	}
	entries, err = os.ReadDir(recordDir)
	if err != nil {
		return fmt.Errorf("%w: record directory cannot be read", ErrInvalidInput)
	}
	if len(entries) != 0 {
		return ErrRecordDirNotEmpty
	}
	return nil
}

func artifactExecutableName() string {
	if runtime.GOOS == "windows" {
		return "vera-agent-dev.exe"
	}
	return "vera-agent-dev"
}

func runControlledBuild(ctx context.Context, cfg Config, sourceDir, artifactPath, revision, treeSHA256 string) error {
	if err := os.MkdirAll(filepath.Dir(artifactPath), 0o700); err != nil {
		return fmt.Errorf("%w: artifact directory cannot be created", ErrInvalidInput)
	}
	ldflags := fmt.Sprintf("-X main.sourceRevision=%s -X main.sourceTreeSHA256=%s", revision, treeSHA256)
	args := []string{"build", "-p=2", "-trimpath", "-o", artifactPath, "-ldflags", ldflags, fixedBuildPackage}
	cmd := exec.CommandContext(ctx, cfg.GoBinary, args...)
	cmd.Dir = sourceDir
	cmd.Env = buildEnvironment(cfg)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		return removeFailedArtifact(artifactPath, fmt.Errorf("%w: %v: %s", ErrBuildFailed, err, boundedOutput(output.Bytes())))
	}
	if err := verifyArtifactPaths(artifactPath, cfg, sourceDir); err != nil {
		return removeFailedArtifact(artifactPath, err)
	}
	return nil
}

// removeFailedArtifact removes an artifact produced by a failed build or
// rejected by the artifact guard. A removal failure is surfaced instead of
// being swallowed, so a caller can tell that the artifact was not removed.
func removeFailedArtifact(artifactPath string, cause error) error {
	if err := os.Remove(artifactPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w (artifact removal failed: %v)", cause, err)
	}
	return cause
}

func buildEnvironment(cfg Config) []string {
	values := make(map[string]string)
	for _, entry := range os.Environ() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			values[strings.ToUpper(key)] = value
		}
	}
	for key, value := range map[string]string{
		"GOROOT": cfg.GOROOT, "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local",
		"GOPROXY": "off", "GOSUMDB": "off", "CGO_ENABLED": "0", "GO111MODULE": "on",
		"GOTELEMETRY": "off", "GOFLAGS": "-buildvcs=false -mod=readonly", "GOMAXPROCS": "2",
	} {
		values[key] = value
	}
	for key, value := range map[string]string{
		"GOCACHE": cfg.GOCACHE, "GOPATH": cfg.GOPATH, "GOMODCACHE": cfg.GOMODCACHE,
	} {
		if value != "" {
			values[key] = value
		}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}

func measureArtifact(path, revision, treeSHA256 string) (measuredArtifact, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return measuredArtifact{}, fmt.Errorf("%w: artifact is missing or not a non-empty regular file", ErrArtifactInvalid)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return measuredArtifact{}, fmt.Errorf("%w: artifact cannot be read", ErrArtifactInvalid)
	}
	build, err := buildinfo.ReadFile(path)
	if err != nil {
		return measuredArtifact{}, fmt.Errorf("%w: artifact build info cannot be read", ErrArtifactInvalid)
	}
	if build.Path != fixedBuildPath || !goVersionPattern.MatchString(build.GoVersion) {
		return measuredArtifact{}, fmt.Errorf("%w: artifact main package or Go version is unexpected", ErrArtifactInvalid)
	}
	ldflags := ""
	trimpath := false
	for _, setting := range build.Settings {
		switch setting.Key {
		case "-ldflags":
			ldflags = setting.Value
		case "-trimpath":
			trimpath = setting.Value == "true"
		}
	}
	if trimpath && ldflags == "" {
		// With -trimpath the Go build info intentionally omits -ldflags. The
		// injected identity is still compiled into the artifact as its literal
		// values, so require exactly one occurrence of each expected digest.
		if bytes.Count(data, []byte(revision)) != 1 || bytes.Count(data, []byte(treeSHA256)) != 1 {
			return measuredArtifact{}, fmt.Errorf("%w: trimmed artifact does not carry exactly one injected revision and tree digest", ErrArtifactInvalid)
		}
	} else {
		embeddedRevision, embeddedTree, err := parseInjectedIdentity(ldflags)
		if err != nil {
			return measuredArtifact{}, fmt.Errorf("%w: %v", ErrArtifactInvalid, err)
		}
		if embeddedRevision != revision || embeddedTree != treeSHA256 {
			return measuredArtifact{}, fmt.Errorf("%w: embedded source identity differs from the build tree", ErrArtifactInvalid)
		}
	}
	return measuredArtifact{SHA256: sha256HexBytes(data), Bytes: int64(len(data)), GoVersion: build.GoVersion}, nil
}

// localPathRunPattern matches a local absolute path inside a printable binary
// string: drive-letter paths with two real path components, UNC roots or Unix
// home directories. Scanning only printable runs and requiring path component
// structure avoids random binary byte matches.
var localPathRunPattern = regexp.MustCompile(`(^|[^A-Za-z0-9_])[A-Za-z]:[\\/][A-Za-z0-9._-]{2,}[\\/][A-Za-z0-9._-]{2,}|\\\\[A-Za-z0-9][A-Za-z0-9._-]*\\[A-Za-z0-9]|/(Users|home)/[A-Za-z0-9._-]+/`)

func printableRuns(data []byte, minLen int) [][]byte {
	runs := make([][]byte, 0)
	start := -1
	for i, b := range data {
		if b >= 0x20 && b <= 0x7e {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minLen {
			runs = append(runs, data[start:i])
		}
		start = -1
	}
	if start >= 0 && len(data)-start >= minLen {
		runs = append(runs, data[start:])
	}
	return runs
}

func localPathVariants(root string) []string {
	clean := filepath.Clean(root)
	if len(clean) < 4 {
		return nil
	}
	slash := filepath.ToSlash(clean)
	variants := []string{clean, slash, strings.ReplaceAll(slash, "/", `\`), strings.ReplaceAll(slash, "/", `\\`)}
	unique := make([]string, 0, len(variants))
	seen := map[string]bool{}
	for _, variant := range variants {
		if !seen[variant] {
			seen[variant] = true
			unique = append(unique, variant)
		}
	}
	return unique
}

// verifyArtifactPaths rejects a produced artifact that embeds any configured
// local build path, a user home/temp directory, or a printable local absolute
// path. It is a build-time privacy guard: a non-trimpath regression cannot
// silently persist a path-leaking binary or build record.
func verifyArtifactPaths(artifactPath string, cfg Config, sourceDir string) error {
	data, err := os.ReadFile(artifactPath)
	if err != nil {
		return fmt.Errorf("%w: artifact cannot be read for the path check", ErrArtifactInvalid)
	}
	roots := []string{sourceDir, cfg.WorkRoot, cfg.RecordDir, cfg.BaselineRepo, cfg.GOCACHE, cfg.GOPATH, cfg.GOMODCACHE, cfg.GOROOT}
	roots = append(roots, os.TempDir())
	if home, homeErr := os.UserHomeDir(); homeErr == nil {
		roots = append(roots, home)
	}
	for _, root := range roots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		for _, variant := range localPathVariants(root) {
			if bytes.Contains(data, []byte(variant)) {
				return fmt.Errorf("%w: artifact contains a configured local path", ErrArtifactPathLeak)
			}
		}
	}
	for _, run := range printableRuns(data, 8) {
		if localPathRunPattern.Match(run) {
			return fmt.Errorf("%w: artifact contains a local absolute path string", ErrArtifactPathLeak)
		}
	}
	return nil
}

func parseInjectedIdentity(ldflags string) (string, string, error) {
	value := strings.TrimSpace(ldflags)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
	}
	fields := strings.Fields(value)
	revision, tree := "", ""
	revisionCount, treeCount := 0, 0
	for index := 0; index < len(fields); index++ {
		if fields[index] != "-X" || index+1 >= len(fields) {
			continue
		}
		index++
		name, assigned, ok := strings.Cut(fields[index], "=")
		if !ok {
			continue
		}
		switch name {
		case "main.sourceRevision":
			revision = assigned
			revisionCount++
		case "main.sourceTreeSHA256":
			tree = assigned
			treeCount++
		}
	}
	if revisionCount != 1 || treeCount != 1 || revision == "" || tree == "" {
		return "", "", fmt.Errorf("artifact does not carry exactly one injected revision and tree digest")
	}
	return revision, tree, nil
}

func writeRecordExclusive(path string, record releaseartifact.BuildRecord) error {
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: record cannot be encoded", ErrRecordWriteFailed)
	}
	raw = append(raw, '\n')
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return ErrRecordExists
		}
		return fmt.Errorf("%w: %v", ErrRecordWriteFailed, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = file.Close()
			_ = os.Remove(path)
		}
	}()
	written, writeErr := file.Write(raw)
	if writeErr != nil || written != len(raw) {
		return fmt.Errorf("%w: short or failed record write", ErrRecordWriteFailed)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("%w: record sync failed", ErrRecordWriteFailed)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("%w: record close failed", ErrRecordWriteFailed)
	}
	committed = true
	return nil
}
