// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// captureVersionStream redirects one standard stream for the duration of a
// test and returns a reader for everything written to it.
func captureVersionStream(t *testing.T, target **os.File) func() string {
	t.Helper()
	previous := *target
	file, err := os.CreateTemp(t.TempDir(), "stream-*.log")
	if err != nil {
		t.Fatalf("create stream capture: %v", err)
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
			t.Fatalf("read stream capture: %v", readErr)
		}
		return string(body)
	}
}

// TestVersionFlagExitsZeroWithIdentityOnly pins the read-only -version entry:
// it prints only the fixed program name, the Go runtime version and the two
// source identity fields (uninjected in an ordinary test build), exits 0 and
// stops before the startup validation, store selection or any listener.
func TestVersionFlagExitsZeroWithIdentityOnly(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "never-created.db")
	t.Setenv(dsnEnv, "postgres://nobody@127.0.0.1:1/nope?sslmode=disable")
	t.Setenv(sqlitePathEnv, dbPath)
	stdout := captureVersionStream(t, &os.Stdout)
	stderr := captureVersionStream(t, &os.Stderr)

	code := run([]string{"-version"})
	out, errOut := stdout(), stderr()
	if code != 0 {
		t.Fatalf("run(-version) = %d; want 0 (stderr=%q)", code, errOut)
	}
	if errOut != "" {
		t.Fatalf("run(-version) stderr = %q; want empty", errOut)
	}
	want := "program=vera-agent-dev\ngo=" + runtime.Version() +
		"\nsource_revision=uninjected\nsource_tree_sha256=uninjected\n"
	if out != want {
		t.Fatalf("run(-version) stdout = %q; want %q", out, want)
	}
	if strings.ContainsAny(out, "\\/") {
		t.Fatalf("version output looks path-like: %q", out)
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("sqlite path %q was touched by -version: %v", dbPath, err)
	}
}

// TestVersionFlagStopsOnMalformedArguments pins that explicit version mode
// never masks a parameter error: an invalid boolean value or an unknown flag
// still exits 2 with the flag package's error and prints no identity.
func TestVersionFlagStopsOnMalformedArguments(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		mentions string
	}{
		{name: "invalid boolean", args: []string{"--version=not-a-bool"}, mentions: "-version"},
		{name: "unknown flag after version", args: []string{"--version", "--unknown-version-flag"}, mentions: "unknown-version-flag"},
		{name: "missing value", args: []string{"--version", "--addr"}, mentions: "addr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "never-created.db")
			t.Setenv(dsnEnv, "")
			t.Setenv(sqlitePathEnv, dbPath)
			stdout := captureVersionStream(t, &os.Stdout)
			stderr := captureVersionStream(t, &os.Stderr)

			code := run(tc.args)
			out, errOut := stdout(), stderr()
			if code != 2 {
				t.Fatalf("run(%v) = %d; want 2", tc.args, code)
			}
			if out != "" {
				t.Fatalf("run(%v) stdout = %q; want empty on parameter error", tc.args, out)
			}
			if !strings.Contains(errOut, tc.mentions) {
				t.Fatalf("run(%v) stderr = %q; want it to mention %q", tc.args, errOut, tc.mentions)
			}
			if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
				t.Fatalf("sqlite path %q was touched by parameter error: %v", dbPath, err)
			}
		})
	}
}

// TestVersionFlagPreservesExistingNoServicePaths pins that the original usage
// help and startup refusals keep their exit codes and messages when version
// mode is absent or explicitly false.
func TestVersionFlagPreservesExistingNoServicePaths(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		mentions string
	}{
		{name: "help", args: []string{"--help"}, mentions: "Usage of vera-agent-dev:"},
		{name: "no arguments", args: nil, mentions: "--dev-unauthenticated is required"},
		{name: "version explicitly false", args: []string{"--version=false"}, mentions: "--dev-unauthenticated is required"},
		{name: "non-loopback address", args: []string{"--dev-unauthenticated", "--addr", "0.0.0.0:8080"}, mentions: "invalid listen address"},
		{name: "missing access file", args: []string{"--dev-unauthenticated", "--addr", "127.0.0.1:0"}, mentions: "--access-file is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "never-created.db")
			t.Setenv(dsnEnv, "")
			t.Setenv(sqlitePathEnv, dbPath)
			stdout := captureVersionStream(t, &os.Stdout)
			stderr := captureVersionStream(t, &os.Stderr)

			code := run(tc.args)
			out, errOut := stdout(), stderr()
			if code != 2 {
				t.Fatalf("run(%v) = %d; want 2", tc.args, code)
			}
			if out != "" {
				t.Fatalf("run(%v) stdout = %q; want empty", tc.args, out)
			}
			if !strings.Contains(errOut, tc.mentions) {
				t.Fatalf("run(%v) stderr = %q; want it to mention %q", tc.args, errOut, tc.mentions)
			}
			if tc.name == "help" && !strings.Contains(errOut, "\n  -version\n") {
				t.Fatalf("help output does not list the -version flag: %q", errOut)
			}
			if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
				t.Fatalf("sqlite path %q was touched by %q: %v", dbPath, tc.name, err)
			}
		})
	}
}
