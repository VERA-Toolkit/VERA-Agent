// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// fakeM3ShellBackend is the injected sandbox backend of the dev-host wiring
// tests. It performs no I/O: the probe reports a version, one run returns a
// bounded zero-exit result, and a sweep reports nothing removed. It also counts
// factory constructions, so the default-off tests can prove no backend is built.
type fakeM3ShellBackend struct {
	mu                   sync.Mutex
	probes, sweeps, runs int
	constructions        int
	probeErr             error
}

// Probe reports the scripted availability fact.
func (b *fakeM3ShellBackend) Probe(context.Context) (sandbox.BackendInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probes++
	if b.probeErr != nil {
		return sandbox.BackendInfo{}, b.probeErr
	}
	return sandbox.BackendInfo{Version: "fake-podman"}, nil
}

// Run records one execution and returns a bounded zero-exit result.
func (b *fakeM3ShellBackend) Run(context.Context, sandbox.RunSpec) (sandbox.RunResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.runs++
	return sandbox.RunResult{
		ExitCode:       0,
		Classification: sandbox.CodeOK,
		Enforcement:    sandbox.EnforcementFacts{File: sandbox.LevelPartial, Network: sandbox.LevelFull, Process: sandbox.LevelPartial, Cleanup: sandbox.LevelPartial},
	}, nil
}

// Sweep records one sweep and reports nothing removed.
func (b *fakeM3ShellBackend) Sweep(context.Context) (sandbox.SweepReport, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweeps++
	return sandbox.SweepReport{}, nil
}

// factory returns the fake as the selected backend and records that the
// production selection actually asked for a backend.
func (b *fakeM3ShellBackend) factory() (sandbox.Backend, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.constructions++
	return b, nil
}

// counts returns the probe/sweep/run counters of the fake.
func (b *fakeM3ShellBackend) counts() (probes, sweeps, runs int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.probes, b.sweeps, b.runs
}

// factoryCalls returns how often the selection called the backend factory.
func (b *fakeM3ShellBackend) factoryCalls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.constructions
}

// m3ShellTestRepo creates one real temporary Git repository whose baseline commit
// contains a "workspace" directory. The startup validation needs the selected
// write domain to exist inside the M3 target repository.
func m3ShellTestRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("the M3 shell host-config tests require a real git executable on PATH: %v", err)
	}
	repo := m3TestTargetRepo(t)
	if err := os.MkdirAll(filepath.Join(repo, "workspace"), 0o755); err != nil {
		t.Fatalf("create workspace dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "workspace", "keep.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatalf("write workspace fixture: %v", err)
	}
	m3TestGit(t, repo, "add", "-A")
	m3TestGit(t, repo, "commit", "-q", "-m", "workspace")
	return repo
}

// m3ShellTestModel is a no-I/O model seam for the host-config tests. It returns
// one text completion and never proposes a tool.
type m3ShellTestModel struct{}

func (m3ShellTestModel) Generate(context.Context, runflow.GenerateRequest, func(string) error) (runflow.GenerateResult, error) {
	return runflow.GenerateResult{Text: "done"}, nil
}

// m3ShellOpts builds the complete M3 host options used by the surface tests: a
// real target repository, a usable worktree base and a valid verification
// manifest. The shell flags are supplied per test.
func m3ShellOpts(t *testing.T, repo, writeDomain, backend string, factory m3ShellBackendFactory) m3SurfaceOptions {
	t.Helper()
	return m3SurfaceOptions{
		ctx:              context.Background(),
		worktreeBase:     t.TempDir(),
		targetRepo:       repo,
		manifestPath:     writeM3ManifestFile(t),
		reviewerVerdict:  "none",
		shellWriteDomain: writeDomain,
		shellBackend:     backend,
		model:            m3ShellTestModel{},
		newShellBackend:  factory,
	}
}

// TestSelectM3ShellClasses pins the six startup classes of the two shell flags:
// both empty (default off), write domain only, backend only, the valid
// combination, unknown values and unusable write domains. Every failure is an
// explicit classified error, never a silent disable.
func TestSelectM3ShellClasses(t *testing.T) {
	repo := m3ShellTestRepo(t)
	fake := &fakeM3ShellBackend{}
	absolute := filepath.Join(repo, "workspace")
	escape := ".." + string(filepath.Separator) + "outside"

	cases := []struct {
		name        string
		writeDomain string
		backend     string
		wantErr     error
		wantText    string
		wantGrant   bool
		wantDomain  string
	}{
		{name: "both empty is the default off", wantGrant: false},
		{name: "explicit none backend is the default off", backend: "none", wantGrant: false},
		{name: "write domain without backend", writeDomain: "workspace", wantErr: errM3ShellConfig, wantText: "--m3-shell-backend podman"},
		{name: "write domain with none backend", writeDomain: "workspace", backend: "none", wantErr: errM3ShellConfig, wantText: "requires"},
		{name: "backend without write domain", backend: "podman", wantErr: errM3ShellConfig, wantText: "--m3-shell-write-domain"},
		{name: "valid combination", writeDomain: "workspace", backend: "podman", wantGrant: true, wantDomain: "workspace"},
		{name: "unknown backend", writeDomain: "workspace", backend: "docker", wantErr: errM3ShellConfig, wantText: "only implemented backend is podman"},
		{name: "unknown backend without domain", backend: "bubblewrap", wantErr: errM3ShellConfig, wantText: "only implemented backend is podman"},
		{name: "missing write domain", writeDomain: "absent", backend: "podman", wantErr: errM3ShellConfig, wantText: "does not exist"},
		{name: "write domain is a file", writeDomain: "readme.txt", backend: "podman", wantErr: errM3ShellConfig, wantText: "is not a directory"},
		{name: "write domain escapes the worktree", writeDomain: escape, backend: "podman", wantErr: errM3ShellConfig, wantText: "must stay inside"},
		{name: "absolute write domain", writeDomain: absolute, backend: "podman", wantErr: errM3ShellConfig, wantText: "must be relative"},
		{name: "write domain with a forbidden character", writeDomain: "bad:name", backend: "podman", wantErr: errM3ShellConfig, wantText: "forbidden character"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			grant, backendName, err := selectM3Shell(context.Background(), tc.writeDomain, tc.backend, repo, fake.factory)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("selectM3Shell = %v; want no error", err)
				}
			} else {
				if err == nil {
					t.Fatalf("selectM3Shell accepted the configuration; want %v", tc.wantErr)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("selectM3Shell error = %v; want class %v", err, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantText) {
					t.Fatalf("selectM3Shell error = %q; want it to mention %q", err, tc.wantText)
				}
			}
			if tc.wantGrant {
				if grant == nil || grant.Backend == nil {
					t.Fatalf("grant = %+v; want a grant with the backend", grant)
				}
				if grant.WriteDomain != tc.wantDomain {
					t.Fatalf("grant write domain = %q; want the canonical %q", grant.WriteDomain, tc.wantDomain)
				}
				if backendName != m3ShellBackendPodman {
					t.Fatalf("backend name = %q; want podman", backendName)
				}
				return
			}
			if grant != nil {
				t.Fatalf("grant = %+v; want no grant on the disabled path", grant)
			}
		})
	}
	if probes, _, _ := fake.counts(); probes != 1 {
		t.Fatalf("backend probes = %d; want exactly the one valid combination probed", probes)
	}
}

// TestSelectM3ShellCanonicalizesWriteDomain pins the path handling: a Windows
// spelling, a "./" prefix and the whole-worktree "." all become one canonical
// task-worktree-relative slash domain.
func TestSelectM3ShellCanonicalizesWriteDomain(t *testing.T) {
	repo := m3ShellTestRepo(t)
	fake := &fakeM3ShellBackend{}
	for value, want := range map[string]string{
		"workspace":   "workspace",
		`workspace\`:  "workspace",
		"./workspace": "workspace",
		"workspace/":  "workspace",
		".":           ".",
		"./.":         ".",
	} {
		grant, _, err := selectM3Shell(context.Background(), value, "podman", repo, fake.factory)
		if err != nil {
			t.Fatalf("selectM3Shell(%q) = %v", value, err)
		}
		if grant.WriteDomain != want {
			t.Fatalf("selectM3Shell(%q) write domain = %q; want %q", value, grant.WriteDomain, want)
		}
	}
}

// TestSelectM3ShellBackendUnavailableFailsClosed proves an unavailable sandbox
// backend is an explicit classified startup failure (never a dead shell tool or a
// bare-host execution fallback).
func TestSelectM3ShellBackendUnavailableFailsClosed(t *testing.T) {
	repo := m3ShellTestRepo(t)
	fake := &fakeM3ShellBackend{probeErr: errors.New("cannot connect to the podman socket")}
	if _, _, err := selectM3Shell(context.Background(), "workspace", "podman", repo, fake.factory); !errors.Is(err, errM3ShellBackend) {
		t.Fatalf("selectM3Shell = %v; want the backend-unavailable class %v", err, errM3ShellBackend)
	}
	failing := func() (sandbox.Backend, error) { return nil, errors.New("podman client could not be built") }
	if _, _, err := selectM3Shell(context.Background(), "workspace", "podman", repo, failing); !errors.Is(err, errM3ShellBackend) {
		t.Fatalf("selectM3Shell with a failing factory = %v; want the backend-unavailable class", err)
	}
}

// TestSelectM3ShellSymlinkEscapeFailsClosed pins the real-path double check the
// README promises: a domain directory that lives inside the target repository but
// is a symlink/junction to an outside directory is refused at startup, never
// mounted.
func TestSelectM3ShellSymlinkEscapeFailsClosed(t *testing.T) {
	repo := m3ShellTestRepo(t)
	outside := t.TempDir()
	m3ShellLinkDirOrSkip(t, outside, filepath.Join(repo, "link-out"))
	if _, _, err := selectM3Shell(context.Background(), "link-out", "podman", repo, (&fakeM3ShellBackend{}).factory); err == nil {
		t.Fatal("selectM3Shell accepted a write domain that resolves outside the target repository")
	} else if !errors.Is(err, errM3ShellConfig) || !strings.Contains(err.Error(), "resolves outside") {
		t.Fatalf("selectM3Shell = %v; want the config class naming the outside resolution", err)
	}
}

// TestM3ShellDomainFailureClasses pins the sentinel-based classification: each
// exported shelltool write-domain class maps onto its own host message and the
// host config class, and an unrelated error falls back to the generic message
// without pretending to be a domain class (#55 review std-1).
func TestM3ShellDomainFailureClasses(t *testing.T) {
	cases := []struct {
		name  string
		cause error
		want  string
	}{
		{name: "missing", cause: shelltool.ErrWriteDomainMissing, want: "does not exist"},
		{name: "not a directory", cause: shelltool.ErrWriteDomainNotDir, want: "is not a directory"},
		{name: "resolves outside", cause: shelltool.ErrWriteDomainOutside, want: "resolves outside"},
		{name: "escape", cause: shelltool.ErrWriteDomainEscape, want: "must stay inside"},
		{name: "not relative", cause: shelltool.ErrWriteDomainNotRelative, want: "must be relative"},
		{name: "invalid", cause: shelltool.ErrWriteDomainInvalid, want: "forbidden character"},
		{name: "required", cause: shelltool.ErrWriteDomainRequired, want: "required"},
		{name: "unrelated error", cause: errors.New("workspace root is required"), want: "not usable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := m3ShellDomainFailure(fmt.Errorf("shelltool: wrapped: %w", tc.cause))
			if !errors.Is(err, errM3ShellConfig) {
				t.Fatalf("classified error = %v; want the host config class", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("classified error = %q; want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestSelectM3ShellUnusableRootFallsBackToGenericClass pins the default branch:
// a shelltool failure outside the write-domain classes (here an unusable
// workspace root) is still an explicit config-class startup error with the
// generic message, never a misclassified domain class.
func TestSelectM3ShellUnusableRootFallsBackToGenericClass(t *testing.T) {
	_, _, err := selectM3Shell(context.Background(), "workspace", "podman", "", (&fakeM3ShellBackend{}).factory)
	if !errors.Is(err, errM3ShellConfig) || !strings.Contains(err.Error(), "not usable") {
		t.Fatalf("selectM3Shell with an unusable workspace root = %v; want the generic config class", err)
	}
}

// m3ShellLinkDirOrSkip creates one directory link target -> link. A plain
// symlink is tried first; on Windows a junction (mklink /J) is the unprivileged
// fallback; when neither works the test skips explicitly instead of silently
// counting the escape branch as covered.
func m3ShellLinkDirOrSkip(t *testing.T, target, link string) {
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

// TestSelectM3SurfaceDefaultOff pins the unchanged default: an incomplete M3 flag
// set keeps the whole /m3 namespace not configured exactly as before.
func TestSelectM3SurfaceDefaultOffStaysNotConfigured(t *testing.T) {
	config, line, err := selectM3Surface(m3SurfaceOptions{ctx: context.Background(), reviewerVerdict: "none"})
	if err != nil {
		t.Fatalf("selectM3Surface = %v; want no error", err)
	}
	if config != nil {
		t.Fatalf("M3 config = %+v; want the not-configured nil surface", config)
	}
	if !strings.Contains(line, "not configured") || !strings.Contains(line, "--m3-worktree-base") {
		t.Fatalf("startup line = %q; want the not-configured line naming the missing flags", line)
	}
}

// TestSelectM3SurfaceDefaultOffDeclaresNoShell pins the default-off declaration
// and that no backend is constructed or probed when both shell flags are empty.
func TestSelectM3SurfaceDefaultOffDeclaresNoShell(t *testing.T) {
	repo := m3ShellTestRepo(t)
	fake := &fakeM3ShellBackend{}
	config, line, err := selectM3Surface(m3ShellOpts(t, repo, "", "", fake.factory))
	if err != nil {
		t.Fatalf("selectM3Surface = %v", err)
	}
	if config == nil || config.Shell != nil {
		t.Fatalf("M3 config shell = %+v; want nil (default off)", config)
	}
	if probes, sweeps, _ := fake.counts(); probes != 0 || sweeps != 0 {
		t.Fatalf("backend probes/sweeps = %d/%d; the default-off path must not touch the backend", probes, sweeps)
	}
	if calls := fake.factoryCalls(); calls != 0 {
		t.Fatalf("backend factory calls = %d; the default-off path must not construct a backend", calls)
	}
	if !strings.Contains(line, "M3 shell tool: disabled") {
		t.Fatalf("startup line = %q; want the explicit default-off shell declaration", line)
	}
	if !strings.Contains(line, "execution policy: tiers file=workspace-write") || !strings.Contains(line, "enforcement file=full") {
		t.Fatalf("startup line = %q; want the task-contract tiers and file=full without a shell mount", line)
	}
	if config.Tiers == nil || *config.Tiers != execpolicy.TaskContractTiers() {
		t.Fatalf("tiers = %+v; want the task-contract baseline", config.Tiers)
	}
}

// TestSelectM3SurfaceGrantOnWiresGrantAndDeclaresEnforcement pins the valid
// combination: the grant reaches M3HostConfig.Shell with the canonical domain and
// the injected backend, the declared tiers keep workspace-write, and the startup
// line declares the enabled shell with backend, write domain and partial file
// enforcement.
func TestSelectM3SurfaceGrantOnWiresGrantAndDeclaresEnforcement(t *testing.T) {
	repo := m3ShellTestRepo(t)
	fake := &fakeM3ShellBackend{}
	config, line, err := selectM3Surface(m3ShellOpts(t, repo, "workspace", "podman", fake.factory))
	if err != nil {
		t.Fatalf("selectM3Surface = %v", err)
	}
	if config == nil || config.Shell == nil {
		t.Fatalf("M3 config shell = %+v; want the selected grant", config)
	}
	if config.Shell.WriteDomain != "workspace" || config.Shell.Backend != fake {
		t.Fatalf("grant = %+v; want write domain workspace and the injected backend", config.Shell)
	}
	if config.Tiers == nil || !config.Tiers.SupportsExecution() {
		t.Fatalf("tiers = %+v; want a workspace-write grant that admits execution", config.Tiers)
	}
	for _, want := range []string{
		"M3 shell tool: enabled",
		"backend=podman",
		"write_domain=workspace",
		"file=partial",
		"network=full",
		"process=partial",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("startup line = %q; want it to contain %q", line, want)
		}
	}
	if probes, _, _ := fake.counts(); probes == 0 {
		t.Fatal("the selected backend was never probed at startup")
	}
	if calls := fake.factoryCalls(); calls != 1 {
		t.Fatalf("backend factory calls = %d; want exactly one construction", calls)
	}
	if hits := strings.Count(line, "disabled"); hits != 0 {
		t.Fatalf("startup line = %q; the enabled declaration reports the shell disabled", line)
	}
}

// TestSelectM3SurfaceValidTierKeepsShellEnabled pins the actual (documented)
// semantics of a *valid* tier that cannot execute the shell: read-only and
// network-allowlist declarations do not fail startup, the shell stays exposed,
// and the startup line reports the file axis as full (the mount can never
// execute, so no mount-based partial is claimed). The refused-at-the-policy-face
// leg is pinned by the e2e read-only test.
func TestSelectM3SurfaceValidTierKeepsShellEnabled(t *testing.T) {
	repo := m3ShellTestRepo(t)
	cases := []struct {
		name        string
		fileTier    string
		networkTier string
		wantTiers   execpolicy.Tiers
	}{
		{name: "read-only file tier", fileTier: "read-only",
			wantTiers: execpolicy.Tiers{File: execpolicy.FileReadOnly, Network: execpolicy.NetworkNone, Process: execpolicy.ProcessSharedHost}},
		{name: "network allowlist tier", networkTier: "allowlist",
			wantTiers: execpolicy.Tiers{File: execpolicy.FileWorkspaceWrite, Network: execpolicy.NetworkAllowlist, Process: execpolicy.ProcessSharedHost}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := m3ShellOpts(t, repo, "workspace", "podman", (&fakeM3ShellBackend{}).factory)
			opts.fileTier = tc.fileTier
			opts.networkTier = tc.networkTier
			config, line, err := selectM3Surface(opts)
			if err != nil {
				t.Fatalf("selectM3Surface = %v; a valid tier must not fail startup", err)
			}
			if config == nil || config.Shell == nil {
				t.Fatalf("M3 config shell = %+v; want the grant exposed", config)
			}
			if config.Tiers == nil || *config.Tiers != tc.wantTiers {
				t.Fatalf("tiers = %+v; want the declared %+v", config.Tiers, tc.wantTiers)
			}
			for _, want := range []string{
				"M3 shell tool: enabled",
				"file=full",
			} {
				if !strings.Contains(line, want) {
					t.Fatalf("startup line = %q; want it to contain %q", line, want)
				}
			}
			if strings.Contains(line, "M3 shell tool: enabled (backend=podman; write_domain=workspace; file=partial") {
				t.Fatalf("startup line = %q; a non-executable shell mount must not claim file=partial", line)
			}
		})
	}
}

// TestSelectM3SurfaceShellFailuresAreExplicit pins that a requested-but-unusable
// shell fails startup instead of being silently dropped: without a usable M3 host
// surface, with an unavailable backend and with an unusable tier declaration.
func TestSelectM3SurfaceShellFailuresAreExplicit(t *testing.T) {
	repo := m3ShellTestRepo(t)

	t.Run("shell flags without the M3 host surface", func(t *testing.T) {
		unused := &fakeM3ShellBackend{}
		config, _, err := selectM3Surface(m3SurfaceOptions{
			ctx:              context.Background(),
			reviewerVerdict:  "none",
			shellWriteDomain: "workspace",
			shellBackend:     "podman",
			newShellBackend:  unused.factory,
		})
		if config != nil || !errors.Is(err, errM3ShellConfig) {
			t.Fatalf("config = %+v, err = %v; want the config-error class naming the missing M3 surface", config, err)
		}
		if !strings.Contains(err.Error(), "require a usable M3 host surface") || !strings.Contains(err.Error(), "--m3-worktree-base") {
			t.Fatalf("error = %q; want it to name the missing M3 host surface and its concrete reason", err)
		}
		if calls := unused.factoryCalls(); calls != 0 {
			t.Fatalf("backend factory calls = %d; the M3 surface check must run before backend construction", calls)
		}
		if m3ShellExitCode(err) != 2 {
			t.Fatalf("exit code = %d; want the configuration class 2", m3ShellExitCode(err))
		}
	})

	t.Run("shell flags with an unusable M3 host configuration keep the reason", func(t *testing.T) {
		unused := &fakeM3ShellBackend{}
		noCheckScript := filepath.Join(t.TempDir(), "manifest.json")
		if err := os.WriteFile(noCheckScript, []byte(`{"entries":[]}`), 0o600); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
		opts := m3ShellOpts(t, repo, "workspace", "podman", unused.factory)
		opts.manifestPath = noCheckScript
		config, _, err := selectM3Surface(opts)
		if config != nil || !errors.Is(err, errM3ShellConfig) {
			t.Fatalf("config = %+v, err = %v; want the config-error class", config, err)
		}
		// The concrete selectM3Host reason must survive instead of being replaced
		// by a generic "missing flags" sentence (#55 review spec-3).
		if !strings.Contains(err.Error(), "must contain a check_script entry") {
			t.Fatalf("error = %q; want the concrete manifest reason preserved", err)
		}
		if calls := unused.factoryCalls(); calls != 0 {
			t.Fatalf("backend factory calls = %d; the M3 surface check must run before backend construction", calls)
		}
	})

	t.Run("unavailable backend", func(t *testing.T) {
		probeDown := &fakeM3ShellBackend{probeErr: errors.New("podman is not running")}
		config, _, err := selectM3Surface(m3ShellOpts(t, repo, "workspace", "podman", probeDown.factory))
		if config != nil || !errors.Is(err, errM3ShellBackend) {
			t.Fatalf("config = %+v, err = %v; want the backend-unavailable class", config, err)
		}
		if m3ShellExitCode(err) != 1 {
			t.Fatalf("exit code = %d; want the environment class 1", m3ShellExitCode(err))
		}
	})

	t.Run("unusable tier declaration with a requested shell", func(t *testing.T) {
		opts := m3ShellOpts(t, repo, "workspace", "podman", (&fakeM3ShellBackend{}).factory)
		opts.fileTier = "danger-full-access"
		config, _, err := selectM3Surface(opts)
		if config != nil || !errors.Is(err, errM3ShellConfig) {
			t.Fatalf("config = %+v, err = %v; want the config-error class for the tier conflict", config, err)
		}
		if !strings.Contains(err.Error(), "danger-full-access") {
			t.Fatalf("error = %q; want the unusable tier value preserved", err)
		}
		if m3ShellExitCode(err) != 2 {
			t.Fatalf("exit code = %d; want the configuration class 2", m3ShellExitCode(err))
		}
	})
}

// TestNewM3ShellBackendBuildsThePodmanBackend pins that the real factory builds
// the compiled podman backend. Construction performs no I/O; the podman
// integration test is the opt-in leg that actually probes a running machine.
func TestNewM3ShellBackendBuildsThePodmanBackend(t *testing.T) {
	backend, err := newM3ShellBackend()
	if err != nil || backend == nil {
		t.Fatalf("newM3ShellBackend = %T, %v; want the podman backend", backend, err)
	}
}

// TestRunRefusesUnusableM3ShellFlags drives the real command path: a shell flag
// that cannot be enabled exits non-zero before the listener starts instead of
// starting the host with a silently disabled shell tool.
func TestRunRefusesUnusableM3ShellFlags(t *testing.T) {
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
		{name: "shell flags without the M3 host surface", args: []string{"--m3-shell-write-domain", "workspace", "--m3-shell-backend", "podman"}},
		{name: "unknown backend", args: append(append([]string{}, m3Flags...), "--m3-shell-write-domain", "workspace", "--m3-shell-backend", "docker")},
		{name: "backend without write domain", args: append(append([]string{}, m3Flags...), "--m3-shell-backend", "podman")},
		{name: "unusable write domain", args: append(append([]string{}, m3Flags...), "--m3-shell-write-domain", "absent", "--m3-shell-backend", "podman")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0", "--access-file", accessPath}, tc.args...)
			if code := run(args); code != 2 {
				t.Fatalf("run(%v) = %d; want 2 (explicit shell startup refusal)", tc.args, code)
			}
		})
	}
}

// m3ShellScriptedCLI is the injectable podman CLI of the wiring test: the probe
// reads a bounded client version and no other call is made.
type m3ShellScriptedCLI struct{}

// RunWithStreams satisfies sandbox.CLI without running a process.
func (m3ShellScriptedCLI) RunWithStreams(context.Context, []string, io.Writer, io.Writer) (int, error) {
	return 0, nil
}

// Output returns the scripted `podman version` output.
func (m3ShellScriptedCLI) Output(context.Context, []string) ([]byte, int, error) {
	return []byte("6.2.0\n"), 0, nil
}

// TestSelectM3ShellAcceptsPodmanBackendWithInjectedCLI pins the real backend
// constructor seam: the selected backend can be the compiled podman backend with
// an injected CLI (the static podman integration test is the only leg that needs a
// running machine), and the grant still reaches the task-bound tool face.
func TestSelectM3ShellAcceptsPodmanBackendWithInjectedCLI(t *testing.T) {
	repo := m3ShellTestRepo(t)
	factory := func() (sandbox.Backend, error) {
		return sandbox.NewPodmanBackend(sandbox.PodmanConfig{CLI: m3ShellScriptedCLI{}})
	}
	grant, backendName, err := selectM3Shell(context.Background(), "workspace", "podman", repo, factory)
	if err != nil {
		t.Fatalf("selectM3Shell with the podman backend and an injected CLI = %v", err)
	}
	if backendName != m3ShellBackendPodman || grant.WriteDomain != "workspace" || grant.Backend == nil {
		t.Fatalf("grant = %+v, backend = %q; want write domain workspace on the podman backend", grant, backendName)
	}
}

// TestSelectM3ShellPodmanIntegration is the opt-in real-podman leg of the dev
// host shell grant. Without VERA_TEST_PODMAN=1 it is an explicit SKIP, never a
// PASS; with it, the compiled backend must probe successfully and the selected
// grant must carry the canonical write domain.
func TestSelectM3ShellPodmanIntegration(t *testing.T) {
	if os.Getenv("VERA_TEST_PODMAN") != "1" {
		t.Skip("SKIP (podman integration): VERA_TEST_PODMAN is not set; set it to 1 with a running podman to run the real-backend leg")
	}
	repo := m3ShellTestRepo(t)
	grant, backendName, err := selectM3Shell(context.Background(), "workspace", "podman", repo, newM3ShellBackend)
	if err != nil {
		t.Fatalf("selectM3Shell with the real podman backend = %v", err)
	}
	if backendName != m3ShellBackendPodman || grant.WriteDomain != "workspace" {
		t.Fatalf("grant = %+v, backend = %q; want write domain workspace on podman", grant, backendName)
	}
}
