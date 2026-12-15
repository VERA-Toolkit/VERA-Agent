// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
)

// TestSelectM3TiersRejectsNetworkAllowlist pins the startup tier gate on the
// command path: every allowlist declaration is refused with ErrTierNotSupported
// and never returns a usable tier or a silent none mapping.
func TestSelectM3TiersRejectsNetworkAllowlist(t *testing.T) {
	for _, fileTier := range []string{"", "read-only", "workspace-write"} {
		for _, shellExposed := range []bool{false, true} {
			tiers, line, err := selectM3Tiers(fileTier, "allowlist", shellExposed)
			if tiers != nil {
				t.Fatalf("selectM3Tiers(%q, allowlist, %v) returned tiers %+v; want none", fileTier, shellExposed, tiers)
			}
			if line != "" {
				t.Fatalf("selectM3Tiers(%q, allowlist, %v) returned startup line %q; want none", fileTier, shellExposed, line)
			}
			if !errors.Is(err, execpolicy.ErrTierNotSupported) {
				t.Fatalf("selectM3Tiers(%q, allowlist, %v) = %v; want ErrTierNotSupported", fileTier, shellExposed, err)
			}
			if !strings.Contains(err.Error(), "allowlist") || !strings.Contains(err.Error(), "not enabled") {
				t.Fatalf("selectM3Tiers(%q, allowlist, %v) error = %q; want the allowlist value and not-enabled reason", fileTier, shellExposed, err)
			}
		}
	}
}

// TestSelectM3SurfaceRefusesNetworkAllowlistTier proves the surface assembly
// fails closed for allowlist with a shell grant, without one, without an
// enabled M3 surface and alongside a read-only file declaration.
func TestSelectM3SurfaceRefusesNetworkAllowlistTier(t *testing.T) {
	repo := m3ShellTestRepo(t)

	t.Run("without shell grant", func(t *testing.T) {
		opts := m3ShellOpts(t, repo, "", "", nil)
		opts.networkTier = "allowlist"
		config, line, err := selectM3Surface(opts)
		if config != nil || line != "" {
			t.Fatalf("selectM3Surface = (%+v, %q, %v); want no config and no startup line", config, line, err)
		}
		if !errors.Is(err, execpolicy.ErrTierNotSupported) || !strings.Contains(err.Error(), "allowlist") {
			t.Fatalf("selectM3Surface err = %v; want ErrTierNotSupported naming allowlist", err)
		}
	})

	t.Run("with shell grant", func(t *testing.T) {
		opts := m3ShellOpts(t, repo, "workspace", "podman", (&fakeM3ShellBackend{}).factory)
		opts.networkTier = "allowlist"
		config, line, err := selectM3Surface(opts)
		if config != nil || line != "" {
			t.Fatalf("selectM3Surface = (%+v, %q, %v); want no config and no startup line", config, line, err)
		}
		if !errors.Is(err, execpolicy.ErrTierNotSupported) || !errors.Is(err, errM3ShellConfig) {
			t.Fatalf("selectM3Surface err = %v; want the shell-config class wrapping ErrTierNotSupported", err)
		}
		if !strings.Contains(err.Error(), "allowlist") {
			t.Fatalf("selectM3Surface err = %q; want it to name allowlist", err)
		}
	})

	t.Run("without M3 host surface", func(t *testing.T) {
		config, line, err := selectM3Surface(m3SurfaceOptions{
			ctx:             context.Background(),
			reviewerVerdict: "none",
			networkTier:     "allowlist",
		})
		if config != nil || line != "" {
			t.Fatalf("selectM3Surface = (%+v, %q, %v); want no config and no startup line", config, line, err)
		}
		if !errors.Is(err, execpolicy.ErrTierNotSupported) || !strings.Contains(err.Error(), "allowlist") {
			t.Fatalf("selectM3Surface err = %v; want ErrTierNotSupported naming allowlist even without M3 flags", err)
		}
	})

	t.Run("read-only file with allowlist network", func(t *testing.T) {
		opts := m3ShellOpts(t, repo, "", "", nil)
		opts.fileTier = "read-only"
		opts.networkTier = "allowlist"
		config, _, err := selectM3Surface(opts)
		if config != nil || !errors.Is(err, execpolicy.ErrTierNotSupported) || !strings.Contains(err.Error(), "allowlist") {
			t.Fatalf("selectM3Surface = (%+v, %v); want ErrTierNotSupported naming allowlist", config, err)
		}
	})
}

// TestRunRefusesNetworkAllowlistTier drives the real command path: an allowlist
// declaration exits non-zero before the listener starts and prints the explicit
// unsupported reason on stderr, with or without M3 host and shell flags.
func TestRunRefusesNetworkAllowlistTier(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	accessPath := filepath.Join(t.TempDir(), "access.json")
	access := `{"subject":"dev:local","scope":"dev:local","expires_at":"2099-01-01T00:00:00Z"}`
	if err := os.WriteFile(accessPath, []byte(access), 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}
	repo := m3ShellTestRepo(t)
	base := t.TempDir()
	manifest := writeM3ManifestFile(t)
	m3Flags := []string{"--m3-worktree-base", base, "--m3-target-repo", repo, "--m3-verify-manifest", manifest}

	cases := []struct {
		name string
		args []string
	}{
		{name: "bare allowlist flag", args: []string{"--m3-network-tier", "allowlist"}},
		{name: "allowlist with M3 host flags", args: append(append([]string{}, m3Flags...), "--m3-network-tier", "allowlist")},
		{name: "read-only file with allowlist network", args: append(append([]string{}, m3Flags...), "--m3-file-tier", "read-only", "--m3-network-tier", "allowlist")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0", "--access-file", accessPath}, tc.args...)
			stderr := captureStderr(t)
			code := run(args)
			output := stderr()
			if code == 0 {
				t.Fatalf("run(%v) = 0; want non-zero startup refusal", tc.args)
			}
			if !strings.Contains(output, "allowlist") {
				t.Fatalf("stderr = %q; want it to name allowlist", output)
			}
			if !strings.Contains(output, "not enabled") && !strings.Contains(output, "not supported") {
				t.Fatalf("stderr = %q; want the explicit unsupported/not-enabled reason", output)
			}
		})
	}
}

// captureStderr redirects os.Stderr for the duration of the returned read
// function, restoring the original stream on cleanup.
func captureStderr(t *testing.T) func() string {
	t.Helper()
	previous := os.Stderr
	file, err := os.CreateTemp(t.TempDir(), "stderr-*.log")
	if err != nil {
		t.Fatalf("create stderr capture: %v", err)
	}
	os.Stderr = file
	t.Cleanup(func() {
		os.Stderr = previous
		_ = file.Close()
	})
	return func() string {
		_ = file.Sync()
		body, readErr := os.ReadFile(file.Name())
		if readErr != nil {
			t.Fatalf("read stderr capture: %v", readErr)
		}
		return string(body)
	}
}
