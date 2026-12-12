// SPDX-License-Identifier: Apache-2.0

package shelltool

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestWriteDomainFailureClasses pins the exported write-domain failure classes:
// every normalize/resolve failure wraps exactly one ErrWriteDomain* sentinel, so
// a host can classify a startup/task-open configuration failure with errors.Is
// instead of matching error text (go-subrepository-standards §9, #55 review).
func TestWriteDomainFailureClasses(t *testing.T) {
	root := testWorkspace(t)
	backend := &fakeBackend{}
	outside := t.TempDir()
	writeDomainLinkOrSkip(t, outside, filepath.Join(root, "link-out"))

	cases := []struct {
		name  string
		grant Grant
		want  error
	}{
		{name: "required", grant: Grant{WriteDomain: "  ", Backend: backend}, want: ErrWriteDomainRequired},
		{name: "absolute is not relative", grant: Grant{WriteDomain: filepath.Join(root, "src"), Backend: backend}, want: ErrWriteDomainNotRelative},
		{name: "parent escape", grant: Grant{WriteDomain: "../outside", Backend: backend}, want: ErrWriteDomainEscape},
		{name: "colon is forbidden", grant: Grant{WriteDomain: "bad:name", Backend: backend}, want: ErrWriteDomainInvalid},
		{name: "nul is forbidden", grant: Grant{WriteDomain: "bad\x00name", Backend: backend}, want: ErrWriteDomainInvalid},
		{name: "missing directory", grant: Grant{WriteDomain: "absent", Backend: backend}, want: ErrWriteDomainMissing},
		{name: "a file is not a domain", grant: Grant{WriteDomain: "hello.txt", Backend: backend}, want: ErrWriteDomainNotDir},
		{name: "symlink resolves outside", grant: Grant{WriteDomain: "link-out", Backend: backend}, want: ErrWriteDomainOutside},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewTool(context.Background(), root, tc.grant)
			if err == nil {
				t.Fatalf("NewTool accepted write domain %q", tc.grant.WriteDomain)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("NewTool error = %v; want the %v class", err, tc.want)
			}
		})
	}
}

// TestValidateGrantWriteDomainClasses pins the validate-only entrance: the
// lexical classes are observable there as well, before any workspace root is
// resolved.
func TestValidateGrantWriteDomainClasses(t *testing.T) {
	backend := &fakeBackend{}
	for name, want := range map[string]error{
		"":         ErrWriteDomainRequired,
		"/abs":     ErrWriteDomainNotRelative,
		"../up":    ErrWriteDomainEscape,
		"bad:name": ErrWriteDomainInvalid,
	} {
		err := ValidateGrant(Grant{WriteDomain: name, Backend: backend})
		if !errors.Is(err, want) {
			t.Fatalf("ValidateGrant(%q) = %v; want the %v class", name, err, want)
		}
	}
}

// writeDomainLinkOrSkip creates one directory link target -> link. A plain
// symlink is tried first; on Windows a junction (mklink /J) is the unprivileged
// fallback. When neither works the test skips explicitly instead of silently
// counting the escape branch as covered.
func writeDomainLinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return
	}
	if runtime.GOOS == "windows" {
		if output, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err == nil {
			return
		} else {
			t.Skipf("host cannot create a symlink or junction (%v; %s); symlink escape coverage needs link support",
				err, strings.TrimSpace(string(output)))
		}
	}
	t.Skip("host cannot create a symlink; symlink escape coverage needs symlink support")
}
