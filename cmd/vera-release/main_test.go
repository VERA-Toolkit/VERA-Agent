// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureReleaseStream(t *testing.T, target **os.File) func() string {
	t.Helper()
	previous := *target
	file, err := os.CreateTemp(t.TempDir(), "stream-*.log")
	if err != nil {
		t.Fatalf("create capture: %v", err)
	}
	*target = file
	t.Cleanup(func() {
		*target = previous
		_ = file.Close()
	})
	return func() string {
		_ = file.Sync()
		body, readErr := os.ReadFile(file.Name())
		if readErr != nil {
			t.Fatalf("read capture: %v", readErr)
		}
		return string(body)
	}
}

func TestRunRefusesWithoutTrustedAuthorityAndSelfAuthoredAccept(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		args []string
	}{
		{"verify", []string{"verify", "-manifest", "manifest.json", "-artifact", "artifact.exe"}},
		{"stage", []string{"stage", "-manifest", "manifest.json", "-artifact", "artifact.exe"}},
		{"activate", []string{"activate", "-manifest", "manifest.json"}},
		{"rollback", []string{"rollback"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			args := append([]string{tc.args[0], "-root", root}, tc.args[1:]...)
			stdout := captureReleaseStream(t, &os.Stdout)
			stderr := captureReleaseStream(t, &os.Stderr)
			code := run(ctx, args, nil, "")
			out, errOut := stdout(), stderr()
			if code != 1 {
				t.Fatalf("run(%v) = %d; want 1 (stderr=%q)", args, code, errOut)
			}
			if out != "" {
				t.Fatalf("run(%v) stdout = %q; want empty", args, out)
			}
			if !strings.Contains(errOut, "no trusted review authority configured") {
				t.Fatalf("run(%v) stderr = %q; want trusted-authority refusal", args, errOut)
			}
			if entries, _ := os.ReadDir(root); len(entries) != 0 {
				t.Fatalf("refusal touched root: %v", entries)
			}
		})
	}
	// A caller-supplied accept/authority file is not a product input: an
	// unknown bypass flag is a usage error even before any root is opened.
	root := t.TempDir()
	stdout := captureReleaseStream(t, &os.Stdout)
	stderr := captureReleaseStream(t, &os.Stderr)
	code := run(ctx, []string{"stage", "-root", root, "-manifest", "m.json", "-artifact", "a.exe", "-accept", "self-authored.json"}, nil, "")
	if code != 2 || stdout() != "" || !strings.Contains(stderr(), "flag provided but not defined") {
		t.Fatalf("self-authored accept flag result = (%d, %q, %q); want usage refusal", code, stdout(), stderr())
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("usage refusal touched root: %v", entries)
	}
}

func TestUsageAndParameterErrors(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		args []string
	}{
		{"no arguments", nil},
		{"unknown command", []string{"publish"}},
		{"missing root", []string{"rollback"}},
		{"verify missing manifest", []string{"verify", "-root", "R", "-artifact", "a.exe"}},
		{"verify missing artifact", []string{"verify", "-root", "R", "-manifest", "m.json"}},
		{"stage missing artifact", []string{"stage", "-root", "R", "-manifest", "m.json"}},
		{"activate missing manifest", []string{"activate", "-root", "R"}},
		{"unknown flag", []string{"rollback", "-root", "R", "-force", "yes"}},
		{"unexpected positional", []string{"rollback", "-root", "R", "extra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout := captureReleaseStream(t, &os.Stdout)
			stderr := captureReleaseStream(t, &os.Stderr)
			code := run(ctx, tc.args, nil, "")
			if code != 2 || stdout() != "" || stderr() == "" {
				t.Fatalf("run(%v) = (%d, %q, %q); want usage error 2 with empty stdout", tc.args, code, stdout(), stderr())
			}
			if bytes.Contains([]byte(stdout()), []byte("authority")) {
				t.Fatalf("usage error unexpectedly reached authority refusal: %q", stdout())
			}
		})
	}
}

func TestKnownCommandWithValidShapeReachesOnlyTrustedRefusal(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(t.TempDir(), "manifest.json")
	artifact := filepath.Join(t.TempDir(), "artifact.exe")
	stdout := captureReleaseStream(t, &os.Stdout)
	stderr := captureReleaseStream(t, &os.Stderr)
	code := run(context.Background(), []string{"stage", "-root", root, "-manifest", manifest, "-artifact", artifact}, nil, "")
	if code != 1 || stdout() != "" || !strings.Contains(stderr(), "no trusted review authority configured") {
		t.Fatalf("stage with non-existent inputs = (%d, %q, %q); want authority refusal first", code, stdout(), stderr())
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("root touched before authority refusal: %v", entries)
	}
}
