// SPDX-License-Identifier: Apache-2.0

// Test-only long-running probe artifact for deterministic probeVersion
// cancellation and deadline tests. It is never installed or released.
//
// Before sleeping it writes "<executable>.started" next to its own executable
// (inside the test's temporary directory). The test waits for that marker
// before it requests cancellation, so the stop always lands on a probe process
// that is actually running, regardless of how slow the host was to start it.
package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "slowprobe: cannot resolve executable:", err)
		os.Exit(3)
	}
	if err := os.WriteFile(exe+".started", []byte("started\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "slowprobe: cannot write start marker:", err)
		os.Exit(3)
	}
	time.Sleep(60 * time.Second)
	os.Exit(0)
}
