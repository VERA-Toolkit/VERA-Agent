// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// validManifest builds one valid manifest for the current test binary.
func validManifest(t *testing.T) Manifest {
	t.Helper()
	return Manifest{Entries: []Entry{helperEntry(t, "check", EntryKindCheckScript, "exit0", 30*time.Second)}}
}

func TestManifestValidate(t *testing.T) {
	base := validManifest(t)
	if err := base.Validate(); err != nil {
		t.Fatalf("valid manifest: %v", err)
	}
	if digest := base.Digest(); digest == "" || digest[:7] != "sha256:" {
		t.Fatalf("manifest digest = %q", digest)
	}
	if _, ok := base.CheckEntry(); !ok {
		t.Fatal("check entry not found")
	}
	if ordered := base.OrderedEntries(); len(ordered) != 1 || ordered[0].Kind != EntryKindCheckScript {
		t.Fatalf("ordered entries = %+v", ordered)
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cases := map[string]Manifest{
		"relative program": {Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: "bash", Cwd: ".", Timeout: 30 * time.Second}}},
		"unknown kind":     {Entries: []Entry{{Name: "check", Kind: "shell", Program: executable, Cwd: ".", Timeout: 30 * time.Second}}},
		"escape cwd":       {Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: "../outside", Timeout: 30 * time.Second}}},
		"reserved env":     {Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Env: []string{"GOPROXY=http://proxy"}, Timeout: 30 * time.Second}}},
		"bad env":          {Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Env: []string{"NO_EQUALS"}, Timeout: 30 * time.Second}}},
		"short timeout":    {Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Timeout: 10 * time.Millisecond}}},
		"long timeout":     {Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Timeout: 11 * time.Minute}}},
		"bad name":         {Entries: []Entry{{Name: "Check Script", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Timeout: 30 * time.Second}}},
		"duplicate kind": {Entries: []Entry{
			{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Timeout: 30 * time.Second},
			{Name: "check2", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Timeout: 30 * time.Second},
		}},
		"duplicate name": {Entries: []Entry{
			{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", Timeout: 30 * time.Second},
			{Name: "check", Kind: EntryKindTargetTest, Program: executable, Cwd: ".", Timeout: 30 * time.Second},
		}},
		"escape require file": {Entries: []Entry{{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: ".", RequireFile: "../secret", Timeout: 30 * time.Second}}},
	}
	for name, manifest := range cases {
		if err := manifest.Validate(); !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("%s: error = %v, want ErrManifestInvalid", name, err)
		}
	}
}

func TestManifestOrderedEntries(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	manifest := Manifest{Entries: []Entry{
		{Name: "target", Kind: EntryKindTargetTest, Program: executable, Cwd: filepath.Clean("."), Timeout: 30 * time.Second},
		{Name: "check", Kind: EntryKindCheckScript, Program: executable, Cwd: filepath.Clean("."), Timeout: 30 * time.Second},
	}}
	if err := manifest.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	ordered := manifest.OrderedEntries()
	if len(ordered) != 2 || ordered[0].Kind != EntryKindCheckScript || ordered[1].Kind != EntryKindTargetTest {
		t.Fatalf("ordered entries = %+v", ordered)
	}
}
