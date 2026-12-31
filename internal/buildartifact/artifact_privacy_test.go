// SPDX-License-Identifier: Apache-2.0

package buildartifact_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
)

func caseConfigAt(t *testing.T, fx *fixture, label string) buildartifact.Config {
	t.Helper()
	base := filepath.Join(t.TempDir(), label)
	workRoot := filepath.Join(base, "work")
	recordDir := filepath.Join(base, "records")
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := fx.cfg
	cfg.WorkRoot, cfg.RecordDir, cfg.ManifestPath = workRoot, recordDir, fx.manifestPath
	return cfg
}

func pathMarkers(root string) []string {
	clean := filepath.Clean(root)
	if len(clean) < 4 {
		return nil
	}
	variants := []string{clean, filepath.ToSlash(clean), strings.ReplaceAll(filepath.ToSlash(clean), "/", `\`)}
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

// localAbsolutePathPattern matches drive-letter absolute paths with real path
// components, UNC shares, and common Unix home directories inside a printable
// binary run. Clean binaries carry none of these local host paths.
var localAbsolutePathPattern = regexp.MustCompile(`(^|[^A-Za-z0-9_])[A-Za-z]:[\\/][A-Za-z0-9._-]{2,}[\\/][A-Za-z0-9._-]{2,}|\\\\[A-Za-z0-9][A-Za-z0-9._-]*\\[A-Za-z0-9]|/(Users|home)/[A-Za-z0-9._-]+/`)

func printableRunsForScan(data []byte, minLen int) [][]byte {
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

// TestProduceReproducibleTrimpathAndPathFree builds the same candidate twice
// from two different absolute work directories and checks that the resulting
// binaries are byte-identical and carry no local absolute paths. It is red on a
// builder without -trimpath and green once the builder strips build paths.
func TestProduceReproducibleTrimpathAndPathFree(t *testing.T) {
	fx := newFixture(t, false)
	firstCfg := caseConfigAt(t, fx, "a")
	secondCfg := caseConfigAt(t, fx, "second-build-directory-with-a-longer-name")
	if len(firstCfg.WorkRoot) == len(secondCfg.WorkRoot) || firstCfg.WorkRoot == secondCfg.WorkRoot {
		t.Fatalf("test requires two different absolute work directories: %q and %q", firstCfg.WorkRoot, secondCfg.WorkRoot)
	}
	first, err := buildartifact.Produce(context.Background(), firstCfg)
	if err != nil {
		t.Fatalf("first Produce: %v", err)
	}
	second, err := buildartifact.Produce(context.Background(), secondCfg)
	if err != nil {
		t.Fatalf("second Produce: %v", err)
	}
	firstBytes, err := os.ReadFile(first.ArtifactPath)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := os.ReadFile(second.ArtifactPath)
	if err != nil {
		t.Fatal(err)
	}
	if first.Record.BinarySHA256 != second.Record.BinarySHA256 || first.Record.BinaryBytes != second.Record.BinaryBytes || !bytes.Equal(firstBytes, secondBytes) {
		t.Errorf("same candidate in two absolute directories is not reproducible: first=%s/%d second=%s/%d",
			first.Record.BinarySHA256, first.Record.BinaryBytes, second.Record.BinarySHA256, second.Record.BinaryBytes)
	}
	markers := []string{firstCfg.WorkRoot, secondCfg.WorkRoot, firstCfg.RecordDir, secondCfg.RecordDir, firstCfg.BaselineRepo,
		first.SourceTreeDir, second.SourceTreeDir, firstCfg.GOCACHE, firstCfg.GOPATH, firstCfg.GOMODCACHE, firstCfg.GOROOT, os.TempDir()}
	for _, artifact := range []struct {
		name string
		data []byte
	}{{"first", firstBytes}, {"second", secondBytes}} {
		reported := 0
		for _, marker := range markers {
			for _, variant := range pathMarkers(marker) {
				if bytes.Contains(artifact.data, []byte(variant)) {
					t.Errorf("%s artifact embeds local path marker %q", artifact.name, variant)
					reported++
					break
				}
			}
			if reported >= 4 {
				break
			}
		}
		for _, run := range printableRunsForScan(artifact.data, 8) {
			if loc := localAbsolutePathPattern.FindIndex(run); loc != nil {
				start, end := loc[0], loc[1]
				if end-start > 160 {
					end = start + 160
				}
				t.Errorf("%s artifact embeds a local absolute path pattern: %q", artifact.name, run[start:end])
				break
			}
		}
	}
	if first.Record.SourceRevision != fx.baseline || first.Record.SourceTreeSHA256 != first.SourceTreeSHA256 ||
		first.Record.CandidateManifestSHA256 != second.Record.CandidateManifestSHA256 {
		t.Fatalf("record binding changed: first=%+v second=%+v baseline=%s tree=%s", first.Record, second.Record, fx.baseline, first.SourceTreeSHA256)
	}
}
