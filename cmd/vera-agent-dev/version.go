// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"regexp"
	"runtime"
)

// Source identity is supplied only by offline build flags, for example:
//
//	-ldflags "-X main.sourceRevision=<revision> -X main.sourceTreeSHA256=<64-lowercase-hex>"
//
// The defaults are empty. An absent or malformed value is reported as
// "uninjected" and is never replaced by a guessed revision, tree digest or
// local filesystem path.
var (
	sourceRevision   string
	sourceTreeSHA256 string
)

const (
	versionUninjected = "uninjected"
	versionGoUnknown  = "unknown"
)

var (
	versionRevisionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	versionTreePattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionGoPattern       = regexp.MustCompile(`^go[0-9][0-9A-Za-z._+-]*$`)
)

// writeVersion emits the bounded, machine-readable build identity of this
// binary. It reads only compiled-in values and runtime.Version(): it opens no
// file, reads no environment, store or credential, starts no listener and
// sends no request.
func writeVersion(w io.Writer) error {
	revision := versionUninjected
	if versionRevisionPattern.MatchString(sourceRevision) {
		revision = sourceRevision
	}
	tree := versionUninjected
	if versionTreePattern.MatchString(sourceTreeSHA256) {
		tree = sourceTreeSHA256
	}
	goVersion := versionGoUnknown
	if versionGoPattern.MatchString(runtime.Version()) {
		goVersion = runtime.Version()
	}
	_, err := fmt.Fprintf(w,
		"program=vera-agent-dev\ngo=%s\nsource_revision=%s\nsource_tree_sha256=%s\n",
		goVersion, revision, tree)
	return err
}
