// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"fmt"
	"os"
	"testing"
)

// TestMain doubles as the helper-process entry point for the M3 host-wire
// verification test. The fixed-verification runner starts this same test binary
// with M3HOST_HELPER=1; the helper branches before the test framework runs, so
// the HTTP-level test drives a real child process exactly like a host-configured
// check entry without depending on a shell. There is exactly one TestMain in this
// test binary; the external devhttp_test package does not define one.
func TestMain(m *testing.M) {
	if os.Getenv("M3HOST_HELPER") == "1" {
		os.Exit(runM3HostHelperProcess())
	}
	os.Exit(m.Run())
}

// runM3HostHelperProcess implements the deterministic helper modes.
func runM3HostHelperProcess() int {
	switch os.Getenv("M3HOST_MODE") {
	case "exit0":
		fmt.Fprint(os.Stdout, "m3 host helper ok")
		return 0
	case "exit3":
		fmt.Fprint(os.Stderr, "m3 host helper failure")
		return 3
	default:
		fmt.Fprint(os.Stderr, "m3 host helper mode is missing")
		return 7
	}
}
