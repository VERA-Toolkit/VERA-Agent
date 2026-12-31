// SPDX-License-Identifier: Apache-2.0

package buildartifact

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyArtifactPathsRejectsLocalPathLeaks(t *testing.T) {
	base := t.TempDir()
	cfg := Config{
		WorkRoot: filepath.Join(base, "work"), RecordDir: filepath.Join(base, "records"),
		BaselineRepo: filepath.Join(base, "baseline", "vera-agent"), GOCACHE: filepath.Join(base, "cache"),
		GOPATH: filepath.Join(base, "gopath"), GOMODCACHE: filepath.Join(base, "gomodcache"), GOROOT: filepath.Join(base, "goroot"),
	}
	sourceDir := filepath.Join(cfg.WorkRoot, "source")
	write := func(name string, data []byte) string {
		path := filepath.Join(base, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	clean := write("clean.exe", []byte("MZ\x00github.com/VERA-Toolkit/VERA-Agent/cmd/vera-agent-dev\x00program=vera-agent-dev\x00"))
	if err := verifyArtifactPaths(clean, cfg, sourceDir); err != nil {
		t.Fatalf("verifyArtifactPaths(clean) = %v; want nil", err)
	}
	configured := write("configured.exe", []byte("prefix\x00"+filepath.ToSlash(filepath.Join(sourceDir, "cmd", "vera-agent-dev", "main.go"))+"\x00suffix"))
	if err := verifyArtifactPaths(configured, cfg, sourceDir); !errors.Is(err, ErrArtifactPathLeak) {
		t.Fatalf("verifyArtifactPaths(configured leak) = %v; want ErrArtifactPathLeak", err)
	}
	genericPath := "Z:" + "/" + strings.Join([]string{"placeholder-root", "fixture-area", "main.go"}, "/")
	generic := write("generic.exe", []byte("prefix\x00"+genericPath+"\x00suffix"))
	if err := verifyArtifactPaths(generic, cfg, sourceDir); !errors.Is(err, ErrArtifactPathLeak) {
		t.Fatalf("verifyArtifactPaths(generic leak) = %v; want ErrArtifactPathLeak", err)
	}
	uncPath := `\\` + strings.Join([]string{"fileserver", "share", "main.go"}, `\`)
	unc := write("unc.exe", []byte("prefix\x00"+uncPath+"\x00suffix"))
	if err := verifyArtifactPaths(unc, cfg, sourceDir); !errors.Is(err, ErrArtifactPathLeak) {
		t.Fatalf("verifyArtifactPaths(UNC leak) = %v; want ErrArtifactPathLeak", err)
	}
}
