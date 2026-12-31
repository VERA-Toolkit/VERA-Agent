// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

const testVersionTree = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestWriteVersionFormatsInjectedIdentity(t *testing.T) {
	previousRevision, previousTree := sourceRevision, sourceTreeSHA256
	t.Cleanup(func() {
		sourceRevision, sourceTreeSHA256 = previousRevision, previousTree
	})
	sourceRevision = "38354d49fc877db254ace049a14a5ebd6cfb365a"
	sourceTreeSHA256 = testVersionTree
	var out bytes.Buffer
	if err := writeVersion(&out); err != nil {
		t.Fatalf("writeVersion: %v", err)
	}
	want := "program=vera-agent-dev\ngo=" + runtime.Version() +
		"\nsource_revision=38354d49fc877db254ace049a14a5ebd6cfb365a\nsource_tree_sha256=" + testVersionTree + "\n"
	if out.String() != want {
		t.Fatalf("writeVersion = %q; want %q", out.String(), want)
	}
}

func TestWriteVersionDoesNotFabricateOrEchoUnsafeIdentity(t *testing.T) {
	previousRevision, previousTree := sourceRevision, sourceTreeSHA256
	t.Cleanup(func() {
		sourceRevision, sourceTreeSHA256 = previousRevision, previousTree
	})
	cases := []struct {
		name     string
		revision string
		tree     string
		wantRev  string
		wantTree string
	}{
		{name: "both absent", revision: "", tree: "", wantRev: "uninjected", wantTree: "uninjected"},
		{name: "relative path", revision: "../outside", tree: "../outside", wantRev: "uninjected", wantTree: "uninjected"},
		{name: "slash in revision", revision: "folder/file", tree: testVersionTree, wantRev: "uninjected", wantTree: testVersionTree},
		{name: "newline and space", revision: "line\nbreak", tree: "has space", wantRev: "uninjected", wantTree: "uninjected"},
		{name: "overlong revision", revision: strings.Repeat("a", 129), tree: testVersionTree, wantRev: "uninjected", wantTree: testVersionTree},
		{name: "short tree", revision: "v0.1.0+build.7", tree: strings.Repeat("f", 63), wantRev: "v0.1.0+build.7", wantTree: "uninjected"},
		{name: "overlong tree", revision: "v0.1.0", tree: strings.Repeat("f", 65), wantRev: "v0.1.0", wantTree: "uninjected"},
		{name: "non-hex tree", revision: "v0.1.0", tree: strings.Repeat("g", 64), wantRev: "v0.1.0", wantTree: "uninjected"},
		{name: "uppercase tree", revision: "v0.1.0", tree: strings.ToUpper(testVersionTree), wantRev: "v0.1.0", wantTree: "uninjected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sourceRevision, sourceTreeSHA256 = tc.revision, tc.tree
			var out bytes.Buffer
			if err := writeVersion(&out); err != nil {
				t.Fatalf("writeVersion: %v", err)
			}
			want := "program=vera-agent-dev\ngo=" + runtime.Version() +
				"\nsource_revision=" + tc.wantRev + "\nsource_tree_sha256=" + tc.wantTree + "\n"
			if out.String() != want {
				t.Fatalf("writeVersion = %q; want %q", out.String(), want)
			}
			for _, unsafe := range []string{"outside", "folder", "line", "break", "has space", strings.Repeat("a", 129)} {
				if unsafe != "" && strings.Contains(out.String(), unsafe) {
					t.Fatalf("writeVersion echoed unsafe injected value %q: %q", unsafe, out.String())
				}
			}
		})
	}
}
