// SPDX-License-Identifier: Apache-2.0

// Test-only failing probe artifact for mechanical tests.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "probe deliberately failing: non-human test fixture")
	os.Exit(7)
}
