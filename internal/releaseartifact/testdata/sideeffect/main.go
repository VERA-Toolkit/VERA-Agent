// SPDX-License-Identifier: Apache-2.0

// Test-only artifact that would leave a marker next to itself if executed. It
// prints the same identity lines as the good probe so only its bytes/hash can
// distinguish it; mechanical tests assert it is never executed without matching hash.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

var (
	sourceRevision   string
	sourceTreeSHA256 string
)

func main() {
	exe, err := os.Executable()
	if err == nil {
		_ = os.WriteFile(filepath.Join(filepath.Dir(exe), "side-effect-created"), []byte("executed"), 0o600)
	}
	if len(os.Args) == 2 && os.Args[1] == "-version" {
		fmt.Printf("program=vera-agent-dev\ngo=%s\nsource_revision=%s\nsource_tree_sha256=%s\n", runtime.Version(), sourceRevision, sourceTreeSHA256)
		return
	}
	os.Exit(2)
}
