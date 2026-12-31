// SPDX-License-Identifier: Apache-2.0

// Test-only version probe artifact for mechanical tests. It is not a
// product binary and is never installed.
package main

import (
	"fmt"
	"os"
	"runtime"
)

var (
	sourceRevision   string
	sourceTreeSHA256 string
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "-version" {
		fmt.Fprintln(os.Stderr, "probe: only -version is supported")
		os.Exit(2)
	}
	fmt.Printf("program=vera-agent-dev\ngo=%s\nsource_revision=%s\nsource_tree_sha256=%s\n", runtime.Version(), sourceRevision, sourceTreeSHA256)
}
