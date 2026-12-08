// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// m3Verdict is the accept/refuse conclusion of one M3 validation, so the
// development host's startup check and the m3workspace rules can be compared as
// verdicts rather than error text.
type m3Verdict int

const (
	m3Accepted m3Verdict = iota
	m3Refused
)

func (v m3Verdict) String() string {
	if v == m3Accepted {
		return "accepted"
	}
	return "refused"
}

// hostStartupVerdict runs the development host's real M3 startup validation for
// one worktree-base / target-repo pair and reports whether the surface is
// enabled or refused as not_configured. The manifest is valid, so a refusal can
// only come from the target-repository or worktree-base placement check.
func hostStartupVerdict(t *testing.T, worktreeBase, targetRepo, manifestPath string) m3Verdict {
	t.Helper()
	cfg, line := selectM3Host(worktreeBase, targetRepo, manifestPath, "none")
	if cfg != nil {
		if !strings.Contains(line, "enabled") {
			t.Fatalf("M3 host line = %q; want the enabled state", line)
		}
		return m3Accepted
	}
	if !strings.Contains(line, "not configured") {
		t.Fatalf("M3 host refusal line = %q; want the not_configured state", line)
	}
	return m3Refused
}

// m3workspaceOpenVerdict runs one m3workspace task open for targetRepo below
// worktreeBase. A nil error means m3workspace accepted the pair; otherwise the
// error identity proves which rule refused it.
func m3workspaceOpenVerdict(t *testing.T, targetRepo, worktreeBase string) error {
	t.Helper()
	host, err := m3workspace.NewHost(worktreeBase)
	if err != nil {
		t.Fatalf("m3workspace.NewHost(%q): %v", worktreeBase, err)
	}
	task, err := host.Open(context.Background(), m3workspace.TaskSpec{
		TaskID:         "cross-check",
		TargetRepo:     targetRepo,
		BaselineCommit: "HEAD",
		WriteSet:       m3workspace.WriteSet{Allow: []string{"**"}},
	})
	if err != nil {
		return err
	}
	if err := task.Close(context.Background()); err != nil {
		t.Fatalf("close the opened cross-check task: %v", err)
	}
	return nil
}

// TestM3StartupTargetValidationMatchesWorkspace cross-checks the development
// host's startup target-repository validation against the m3workspace rules on
// the same fixtures. The two implementations are textual twins, so without this
// table they can drift silently on relative paths, plain directories,
// repository subdirectories and symlinked paths. A change to either side's
// verdict makes this test fail.
func TestM3StartupTargetValidationMatchesWorkspace(t *testing.T) {
	repo := m3TestTargetRepo(t)
	plainDir := t.TempDir()
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("create repository subdirectory: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "absent")
	linkDir := t.TempDir()
	repoLink := filepath.Join(linkDir, "repo-link")
	subLink := filepath.Join(linkDir, "sub-link")
	var symlinkErr error
	if symlinkErr = os.Symlink(repo, repoLink); symlinkErr == nil {
		symlinkErr = os.Symlink(subDir, subLink)
	}
	manifestPath := writeM3ManifestFile(t)
	// The worktree base stays outside the target repository for every case, so
	// only the target-repository rule can refuse.
	worktreeBase := t.TempDir()

	cases := []struct {
		name         string
		target       string
		needsSymlink bool
		want         m3Verdict
	}{
		{name: "absolute work tree root is accepted by both", target: repo, want: m3Accepted},
		{name: "relative path is refused by both", target: "relative/repo", want: m3Refused},
		{name: "non-git directory is refused by both", target: plainDir, want: m3Refused},
		{name: "repository subdirectory is refused by both", target: subDir, want: m3Refused},
		{name: "missing path is refused by both", target: missing, want: m3Refused},
		{name: "symlink to the work tree root is accepted by both", target: repoLink, needsSymlink: true, want: m3Accepted},
		{name: "symlink to a repository subdirectory is refused by both", target: subLink, needsSymlink: true, want: m3Refused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needsSymlink && symlinkErr != nil {
				t.Skipf("host cannot create a symlink (%v); symlink coverage needs symlink support", symlinkErr)
			}
			hostVerdict := hostStartupVerdict(t, worktreeBase, tc.target, manifestPath)

			m3Err := m3workspaceOpenVerdict(t, tc.target, t.TempDir())
			m3VerdictValue := m3Accepted
			if m3Err != nil {
				m3VerdictValue = m3Refused
				if !errors.Is(m3Err, m3workspace.ErrTargetRepoInvalid) {
					t.Fatalf("m3workspace refused target %q for a non-target reason: %v", tc.target, m3Err)
				}
			}

			if hostVerdict != tc.want || m3VerdictValue != tc.want {
				t.Fatalf("target %q verdicts = host %s / m3workspace %s; want both %s",
					tc.target, hostVerdict, m3VerdictValue, tc.want)
			}
		})
	}
}

// TestM3StartupBasePlacementMatchesWorkspace cross-checks the development host's
// worktree-base placement check (m3PathWithin after symlink resolution) against
// the m3workspace rule applied when a task is opened. A base inside the target
// repository must be refused by both sides, including through a symlink; a base
// outside it must be accepted by both.
func TestM3StartupBasePlacementMatchesWorkspace(t *testing.T) {
	repo := m3TestTargetRepo(t)
	manifestPath := writeM3ManifestFile(t)

	outsideBase := t.TempDir()
	insideBase := filepath.Join(repo, "worktrees")
	if err := os.MkdirAll(insideBase, 0o755); err != nil {
		t.Fatalf("create worktree base inside the repository: %v", err)
	}
	siblingBase := repo + "-sibling"
	if err := os.MkdirAll(siblingBase, 0o755); err != nil {
		t.Fatalf("create sibling worktree base: %v", err)
	}
	linkDir := t.TempDir()
	insideLink := filepath.Join(linkDir, "inside-link")
	outsideLink := filepath.Join(linkDir, "outside-link")
	var symlinkErr error
	if symlinkErr = os.Symlink(insideBase, insideLink); symlinkErr == nil {
		symlinkErr = os.Symlink(outsideBase, outsideLink)
	}

	cases := []struct {
		name         string
		worktreeBase string
		needsSymlink bool
		want         m3Verdict
	}{
		{name: "base beside the repository is accepted by both", worktreeBase: outsideBase, want: m3Accepted},
		{name: "base inside the repository is refused by both", worktreeBase: insideBase, want: m3Refused},
		{name: "sibling base sharing the repository prefix is accepted by both", worktreeBase: siblingBase, want: m3Accepted},
		{name: "base symlink resolving inside the repository is refused by both", worktreeBase: insideLink, needsSymlink: true, want: m3Refused},
		{name: "base symlink resolving outside the repository is accepted by both", worktreeBase: outsideLink, needsSymlink: true, want: m3Accepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needsSymlink && symlinkErr != nil {
				t.Skipf("host cannot create a symlink (%v); symlink coverage needs symlink support", symlinkErr)
			}
			hostVerdict := hostStartupVerdict(t, tc.worktreeBase, repo, manifestPath)

			m3Err := m3workspaceOpenVerdict(t, repo, tc.worktreeBase)
			m3VerdictValue := m3Accepted
			if m3Err != nil {
				m3VerdictValue = m3Refused
				if !errors.Is(m3Err, m3workspace.ErrHostInvalid) {
					t.Fatalf("m3workspace refused worktree base %q for a non-placement reason: %v", tc.worktreeBase, m3Err)
				}
			}

			if hostVerdict != tc.want || m3VerdictValue != tc.want {
				t.Fatalf("worktree base %q verdicts = host %s / m3workspace %s; want both %s",
					tc.worktreeBase, hostVerdict, m3VerdictValue, tc.want)
			}
		})
	}
}
