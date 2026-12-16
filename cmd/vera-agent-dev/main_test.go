// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
	"github.com/VERA-Toolkit/VERA-Agent/internal/titlegen"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const parseableDSN = "postgres://nobody@127.0.0.1:1/nope?sslmode=disable"

// TestSelectModelFailsClosedWithoutRouterConfiguration pins the fail-closed
// model selection: without the Router environment the host still starts, but
// every turn fails without contacting a Router, and the log line names only the
// configuration state.
func TestSelectModelFailsClosedWithoutRouterConfiguration(t *testing.T) {
	for _, key := range []string{managedcall.EnvBaseURL, managedcall.EnvCredential, managedcall.EnvModel} {
		t.Setenv(key, "")
	}
	model, line := selectModel()
	if _, ok := model.(*managedcall.Unavailable); !ok {
		t.Fatalf("selected model = %T; want the fail-closed model", model)
	}
	if !strings.Contains(line, "fail-closed") || !strings.Contains(line, managedcall.EnvBaseURL) {
		t.Fatalf("model log line = %q; want the fail-closed state and the missing variable name", line)
	}
}

// TestSelectModelUsesManagedAdapterWithoutLeakingValues pins that a complete
// configuration selects the managed-call adapter and that neither the URL nor
// the credential value appears in the log line.
func TestSelectModelUsesManagedAdapterWithoutLeakingValues(t *testing.T) {
	t.Setenv(managedcall.EnvBaseURL, "http://127.0.0.1:1")
	t.Setenv(managedcall.EnvCredential, "do-not-log-this-credential")
	t.Setenv(managedcall.EnvModel, "deepseek-flash")
	model, line := selectModel()
	if _, ok := model.(*managedcall.Adapter); !ok {
		t.Fatalf("selected model = %T; want the managed-call adapter", model)
	}
	if strings.Contains(line, "do-not-log-this-credential") || strings.Contains(line, "http://127.0.0.1:1") {
		t.Fatalf("model log line leaked a configured value: %q", line)
	}
}

// TestSelectTitleGeneratorIsOffByDefault pins the explicit opt-in: the default
// host wires no title generator, so the first-input title stays deterministic
// and the existing M1/acceptance model_calls=0 evidence is unchanged.
func TestSelectTitleGeneratorIsOffByDefault(t *testing.T) {
	for _, key := range []string{managedcall.EnvBaseURL, managedcall.EnvCredential, managedcall.EnvModel} {
		t.Setenv(key, "")
	}
	gen, line, err := selectTitleGenerator(false)
	if err != nil || gen != nil {
		t.Fatalf("selectTitleGenerator(false) = (%v,%v); want (nil,nil)", gen, err)
	}
	if !strings.Contains(line, "disabled") {
		t.Fatalf("title log line = %q; want the disabled state", line)
	}
}

// TestSelectTitleGeneratorRequiresRouterConfiguration pins the fail-closed
// opt-in: asking for LLM titles without the Router configuration is a startup
// error that names the missing variables and echoes no value.
func TestSelectTitleGeneratorRequiresRouterConfiguration(t *testing.T) {
	for _, key := range []string{managedcall.EnvBaseURL, managedcall.EnvCredential, managedcall.EnvModel} {
		t.Setenv(key, "")
	}
	gen, line, err := selectTitleGenerator(true)
	if err == nil || gen != nil || line != "" {
		t.Fatalf("selectTitleGenerator(true) = (%v,%q,%v); want a startup error", gen, line, err)
	}
	for _, name := range []string{managedcall.EnvBaseURL, managedcall.EnvCredential, managedcall.EnvModel} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("title error = %q; want it to name %s", err, name)
		}
	}
}

// TestSelectTitleGeneratorUsesTheRouterWithoutLeakingValues pins that a complete
// configuration builds the Router-backed generator and that neither the URL nor
// the credential reaches the log line.
func TestSelectTitleGeneratorUsesTheRouterWithoutLeakingValues(t *testing.T) {
	t.Setenv(managedcall.EnvBaseURL, "http://127.0.0.1:1")
	t.Setenv(managedcall.EnvCredential, "do-not-log-this-credential")
	t.Setenv(managedcall.EnvModel, "deepseek-flash")
	gen, line, err := selectTitleGenerator(true)
	if err != nil {
		t.Fatalf("selectTitleGenerator(true): %v", err)
	}
	if _, ok := gen.(*titlegen.RouterGenerator); !ok {
		t.Fatalf("generator = %T; want the Router-backed generator", gen)
	}
	if strings.Contains(line, "do-not-log-this-credential") || strings.Contains(line, "http://127.0.0.1:1") {
		t.Fatalf("title log line leaked a configured value: %q", line)
	}
	if !strings.Contains(line, "enabled") {
		t.Fatalf("title log line = %q; want the enabled state", line)
	}
}

func TestRunRefusesWithoutExplicitDevMode(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d; want 2", code)
	}
}

func TestRunRefusesNonLoopback(t *testing.T) {
	if code := run([]string{"--dev-unauthenticated", "--addr", "0.0.0.0:8080"}); code != 2 {
		t.Fatalf("run(non-loopback) = %d; want 2", code)
	}
}

func TestRunRequiresAccessFile(t *testing.T) {
	t.Setenv(dsnEnv, parseableDSN)
	if code := run([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0"}); code != 2 {
		t.Fatalf("run(no access file) = %d; want 2", code)
	}
}

func TestRunRejectsUnusableAccessFile(t *testing.T) {
	t.Setenv(dsnEnv, parseableDSN)
	absent := filepath.Join(t.TempDir(), "absent.json")
	if code := run([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0", "--access-file", absent}); code != 2 {
		t.Fatalf("run(missing access file) = %d; want 2", code)
	}
}

// Without a PostgreSQL DSN the host selects the single-user SQLite bootstrap
// store instead of refusing to start.
func TestOpenBackendWithoutDSNUsesBootstrapStore(t *testing.T) {
	t.Setenv(dsnEnv, "")
	path := filepath.Join(t.TempDir(), "agent.db")
	t.Setenv(sqlitePathEnv, path)

	backend, signalDB, source, statusLine, err := openBackend(context.Background())
	if err != nil {
		t.Fatalf("openBackend: %v", err)
	}
	if signalDB != nil {
		t.Fatalf("openBackend returned a signal-log seam %T on the SQLite bootstrap path; want nil", signalDB)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if source != sqlitestore.SourceLabel {
		t.Fatalf("source = %q; want %q", source, sqlitestore.SourceLabel)
	}
	if statusLine != sqlitestore.StatusLine {
		t.Fatalf("status line = %q; want the bootstrap status %q", statusLine, sqlitestore.StatusLine)
	}
	if got := backend.SchemaVersion(); got != sqlitestore.SchemaVersion {
		t.Fatalf("schema version = %d; want %d (SQLite bootstrap)", got, sqlitestore.SchemaVersion)
	}
	if err := backend.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if b, ok := backend.(*sqlitestore.Store); !ok || b.Path() != path {
		t.Fatalf("backend = %T; want the SQLite store at %q", backend, path)
	}
}

// The bootstrap path must not assemble a signal sink: the SQLite bootstrap
// store has no signal schema, so a turn generates no trace id and writes no
// signal.
func TestSelectSignalSinkStaysDisabledForBootstrap(t *testing.T) {
	sink, line := selectSignalSink(nil)
	if sink != nil {
		t.Fatalf("selectSignalSink(nil) = %T; want nil", sink)
	}
	if !strings.Contains(line, "disabled") {
		t.Fatalf("selectSignalSink(nil) line = %q; want an explicit disabled line", line)
	}
}

// The reported wire schema_version is the P00-01 contract value for either
// backend, never the internal migration version; an internal migration must not
// force a contract/fixture change. The contract pins agent-postgres -> 4 and
// agent-sqlite-bootstrap -> 1, so this assertion uses the literal contract
// values instead of dynamically following the internal constants.
func TestReportedSchemaVersionKeepsInternalVersionOffWire(t *testing.T) {
	const (
		postgresContractValue = 4
		sqliteContractValue   = 1
	)
	if got := reportedSchemaVersion(pgstore.SourceLabel, pgstore.SchemaVersion); got != postgresContractValue {
		t.Fatalf("PostgreSQL wire schema_version = %d; want contract value %d", got, postgresContractValue)
	}
	if reportedSchemaVersion(pgstore.SourceLabel, pgstore.SchemaVersion) == pgstore.SchemaVersion {
		t.Fatalf("internal pgstore.SchemaVersion %d leaked to the wire", pgstore.SchemaVersion)
	}
	for _, internal := range []int{pgstore.SchemaVersion, pgstore.SchemaVersion + 1, pgstore.SchemaVersion + 42} {
		if got := reportedSchemaVersion(pgstore.SourceLabel, internal); got != postgresContractValue {
			t.Fatalf("wire schema_version for internal %d = %d; want the frozen contract value %d", internal, got, postgresContractValue)
		}
	}
	if got := reportedSchemaVersion(sqlitestore.SourceLabel, sqlitestore.SchemaVersion); got != sqliteContractValue {
		t.Fatalf("SQLite bootstrap wire schema_version = %d; want contract value %d", got, sqliteContractValue)
	}
	if sqlitestore.SchemaVersion == sqliteContractValue {
		t.Fatal("this test no longer proves a mapping: the internal SQLite version already equals the wire value")
	}
	for _, internal := range []int{sqlitestore.SchemaVersion, sqlitestore.SchemaVersion + 1, sqlitestore.SchemaVersion + 42} {
		if got := reportedSchemaVersion(sqlitestore.SourceLabel, internal); got != sqliteContractValue {
			t.Fatalf("wire schema_version for internal SQLite %d = %d; want the frozen contract value %d", internal, got, sqliteContractValue)
		}
	}
	if got := reportedSchemaVersion("agent-unmapped", 9); got != 0 {
		t.Fatalf("unmapped source wire schema_version = %d; want 0 (fail closed, no guessed wire value)", got)
	}
}

// schemaVersionBackend is a store.Backend double whose only meaningful method is
// SchemaVersion. The embedded seam is nil, so a test that reaches any other
// backend method panics instead of silently passing.
type schemaVersionBackend struct {
	store.Backend
	version int
}

// SchemaVersion reports the fixed internal schema version of the double.
func (b schemaVersionBackend) SchemaVersion() int { return b.version }

// validDevHostConfig returns the configuration that passes every devhttp.Config
// validation before SchemaVersion. It is never served, so the nil-store Gate only
// satisfies the non-nil check.
func validDevHostConfig() devhttp.Config {
	return devhttp.Config{
		Enabled:       true,
		Gate:          sessioninput.NewGate(nil, nil, devhttp.AccessBasisVerifier),
		InstanceID:    "test-instance",
		HostAllowlist: []string{"127.0.0.1:0"},
		Access:        &devhttp.AccessFile{},
	}
}

// TestHostWireConfigKeepsInternalSchemaVersionOffWire pins the host wiring, not
// just the mapping function: the devhttp.Config built for the development host
// takes SchemaVersion from reportedSchemaVersion applied to the selected
// backend. A future edit that assigns backend.SchemaVersion() directly (or
// bypasses the mapping) must fail here instead of leaking the internal migration
// version onto the P00-01 wire. A source without a decided wire value yields 0,
// which the handler refuses instead of publishing a guessed value.
func TestHostWireConfigKeepsInternalSchemaVersionOffWire(t *testing.T) {
	const (
		postgresContractValue = 4
		sqliteContractValue   = 1
	)
	for _, tc := range []struct {
		name     string
		source   string
		internal int
		want     int
	}{
		{name: "postgresql source", source: pgstore.SourceLabel, internal: pgstore.SchemaVersion, want: postgresContractValue},
		{name: "postgresql source after a newer internal migration", source: pgstore.SourceLabel, internal: pgstore.SchemaVersion + 1, want: postgresContractValue},
		{name: "sqlite bootstrap source", source: sqlitestore.SourceLabel, internal: sqlitestore.SchemaVersion, want: sqliteContractValue},
		{name: "sqlite bootstrap source after a newer internal migration", source: sqlitestore.SourceLabel, internal: sqlitestore.SchemaVersion + 1, want: sqliteContractValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := schemaVersionBackend{version: tc.internal}
			cfg := hostWireConfig(validDevHostConfig(), tc.source, backend)
			if cfg.SchemaVersion != tc.want {
				t.Fatalf("Config.SchemaVersion = %d; want the frozen contract value %d (internal %d must stay off the wire)",
					cfg.SchemaVersion, tc.want, tc.internal)
			}
			if cfg.SchemaVersion == backend.SchemaVersion() {
				t.Fatalf("internal schema version %d leaked into Config.SchemaVersion", backend.SchemaVersion())
			}
			if cfg.Source != tc.source {
				t.Fatalf("Config.Source = %q; want the selected source %q", cfg.Source, tc.source)
			}
		})
	}

	t.Run("unmapped source is refused by the handler", func(t *testing.T) {
		backend := schemaVersionBackend{version: pgstore.SchemaVersion}
		cfg := hostWireConfig(validDevHostConfig(), "agent-unmapped", backend)
		if cfg.SchemaVersion != 0 {
			t.Fatalf("Config.SchemaVersion = %d; want 0 for a source without a decided wire value", cfg.SchemaVersion)
		}
		if _, err := devhttp.NewHandler(cfg); err == nil {
			t.Fatal("devhttp.NewHandler accepted schema version 0; want the fail-closed refusal")
		} else if !strings.Contains(err.Error(), "schema version is required") {
			t.Fatalf("devhttp.NewHandler error = %v; want the schema-version refusal", err)
		}
	})
}

// TestRunRefusesUnusableWorkspaceRoot pins the tool-seam startup fail-closed
// behaviour: a configured but unusable workspace root refuses the host instead
// of starting with a half-enabled (or silently disabled) tool seam.
func TestRunRefusesUnusableWorkspaceRoot(t *testing.T) {
	t.Setenv(dsnEnv, "")
	t.Setenv(sqlitePathEnv, filepath.Join(t.TempDir(), "agent.db"))
	accessPath := filepath.Join(t.TempDir(), "access.json")
	access := `{"subject":"dev:local","scope":"dev:local","expires_at":"2099-01-01T00:00:00Z"}`
	if err := os.WriteFile(accessPath, []byte(access), 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{name: "relative root", args: []string{"--workspace-root", "relative/dir"}},
		{name: "missing root", args: []string{"--workspace-root", filepath.Join(t.TempDir(), "absent")}},
		{name: "permit without root", args: []string{"--tool-permit-version", "2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--dev-unauthenticated", "--addr", "127.0.0.1:0", "--access-file", accessPath}, tc.args...)
			if code := run(args); code != 2 {
				t.Fatalf("run(%v) = %d; want 2 (unusable tool seam refuses startup)", tc.args, code)
			}
		})
	}
}

// writeM3ManifestFile writes one valid fixed-verification manifest file whose
// entry program is an absolute path, and returns the file path. The manifest
// carries the mandatory check_script entry.
func writeM3ManifestFile(t *testing.T) string {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	return writeM3ManifestEntries(t, []m3verify.Entry{{
		Name:    "check",
		Kind:    m3verify.EntryKindCheckScript,
		Program: program,
		Cwd:     ".",
		Timeout: 30 * time.Second,
	}})
}

// writeM3ManifestEntries writes one verification manifest document with the given
// entries and returns the file path.
func writeM3ManifestEntries(t *testing.T, entries []m3verify.Entry) string {
	t.Helper()
	body, err := json.Marshal(m3verify.Manifest{Entries: entries})
	if err != nil {
		t.Fatalf("marshal verification manifest: %v", err)
	}
	path := filepath.Join(t.TempDir(), "verify-manifest.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write verification manifest: %v", err)
	}
	return path
}

// m3TestTargetRepo creates one real temporary Git repository with a base commit
// and returns its work tree root.
func m3TestTargetRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("M3 host start-up tests require a real git executable on PATH: %v", err)
	}
	repo := t.TempDir()
	m3TestGit(t, repo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "readme.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write fixture file: %v", err)
	}
	m3TestGit(t, repo, "add", "-A")
	m3TestGit(t, repo, "commit", "-q", "-m", "base")
	return repo
}

// m3TestGit runs one real Git command with a deterministic identity.
func m3TestGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	commandArgs := append([]string{
		"-c", "user.name=M3 Host Start Test",
		"-c", "user.email=m3-host-start@example.com",
	}, args...)
	command := exec.Command("git", commandArgs...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "PAGER=cat")
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// TestSelectM3HostStaysNotConfigured pins that an incomplete or unusable M3
// configuration leaves the whole /m3 namespace explicitly not configured: the
// startup line names the missing flag or the unusable item and never echoes an
// absolute host path. Startup validates the target repository shape (real Git
// work tree root), the worktree-base placement and the mandatory check_script
// entry, so those cannot turn into per-request errors later.
func TestSelectM3HostStaysNotConfigured(t *testing.T) {
	repo := m3TestTargetRepo(t)
	base := t.TempDir()
	manifestPath := writeM3ManifestFile(t)
	plainDir := t.TempDir()
	missing := filepath.Join(t.TempDir(), "absent")
	subdir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subdir, 0o755); err != nil {
		t.Fatalf("create repo subdirectory: %v", err)
	}
	baseInsideRepo := filepath.Join(repo, "worktrees")
	if err := os.MkdirAll(baseInsideRepo, 0o755); err != nil {
		t.Fatalf("create worktree base inside the repo: %v", err)
	}
	invalidJSON := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(invalidJSON, []byte("{"), 0o600); err != nil {
		t.Fatalf("write invalid manifest: %v", err)
	}
	invalidContent := filepath.Join(t.TempDir(), "invalid-content.json")
	if err := os.WriteFile(invalidContent, []byte(`{"entries":[{"name":"BAD NAME","kind":"check_script","program":"/bin/true","cwd":".","timeout":1000000000}]}`), 0o600); err != nil {
		t.Fatalf("write invalid-content manifest: %v", err)
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test executable: %v", err)
	}
	targetTestOnly := writeM3ManifestEntries(t, []m3verify.Entry{{
		Name:    "target-test",
		Kind:    m3verify.EntryKindTargetTest,
		Program: program,
		Cwd:     ".",
		Timeout: 30 * time.Second,
	}})

	trackedPaths := []string{base, repo, manifestPath, plainDir, subdir, baseInsideRepo}
	for _, tc := range []struct {
		name     string
		base     string
		repo     string
		manifest string
		reviewer string
		want     string
	}{
		{name: "nothing configured", reviewer: "none", want: "--m3-worktree-base"},
		{name: "missing target repo", base: base, manifest: manifestPath, reviewer: "none", want: "--m3-target-repo"},
		{name: "missing manifest flag", base: base, repo: repo, reviewer: "none", want: "--m3-verify-manifest"},
		{name: "unusable worktree base", base: missing, repo: repo, manifest: manifestPath, reviewer: "none", want: "worktree base is unusable"},
		{name: "relative target repo", base: base, repo: "relative/repo", manifest: manifestPath, reviewer: "none", want: "absolute path"},
		{name: "missing target repo directory", base: base, repo: missing, manifest: manifestPath, reviewer: "none", want: "cannot be resolved"},
		{name: "non-git target repo", base: base, repo: plainDir, manifest: manifestPath, reviewer: "none", want: "not a Git work tree root"},
		{name: "target repo subdirectory", base: base, repo: subdir, manifest: manifestPath, reviewer: "none", want: "must be the Git work tree root itself"},
		{name: "worktree base inside target repo", base: baseInsideRepo, repo: repo, manifest: manifestPath, reviewer: "none", want: "must not be inside the target repository"},
		{name: "manifest missing", base: base, repo: repo, manifest: filepath.Join(t.TempDir(), "absent.json"), reviewer: "none", want: "cannot be read"},
		{name: "manifest invalid json", base: base, repo: repo, manifest: invalidJSON, reviewer: "none", want: "not valid JSON"},
		{name: "manifest invalid content", base: base, repo: repo, manifest: invalidContent, reviewer: "none", want: "content is invalid"},
		{name: "manifest without check script", base: base, repo: repo, manifest: targetTestOnly, reviewer: "none", want: "must contain a check_script entry"},
		{name: "invalid reviewer", base: base, repo: repo, manifest: manifestPath, reviewer: "bogus", want: "unsupported M3 precheck reviewer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, line := selectM3Host(tc.base, tc.repo, tc.manifest, tc.reviewer)
			if cfg != nil {
				t.Fatalf("selectM3Host = %+v; want a not-configured surface", cfg)
			}
			if !strings.Contains(line, "not configured") || !strings.Contains(line, tc.want) {
				t.Fatalf("log line = %q; want not configured and %q", line, tc.want)
			}
			for _, path := range trackedPaths {
				if strings.Contains(line, path) {
					t.Fatalf("log line leaked the absolute path %q: %q", path, line)
				}
			}
		})
	}
}

// TestSelectM3HostBuildsSurface pins the valid assembly: the M3 host, the
// verification manifest and the deterministic reviewer are wired from the host
// flags, and the log line carries no absolute path.
func TestSelectM3HostBuildsSurface(t *testing.T) {
	repo := m3TestTargetRepo(t)
	base := t.TempDir()
	manifestPath := writeM3ManifestFile(t)

	cfg, line := selectM3Host(base, repo, manifestPath, "none")
	if cfg == nil {
		t.Fatalf("selectM3Host = nil; line = %q", line)
	}
	if cfg.Host == nil || cfg.Verifier == nil {
		t.Fatalf("M3 config = %+v; want host and verifier", cfg)
	}
	if cfg.TargetRepo != repo {
		t.Fatalf("TargetRepo = %q; want %q", cfg.TargetRepo, repo)
	}
	if len(cfg.VerifyManifest.Entries) != 1 {
		t.Fatalf("VerifyManifest entries = %d; want 1", len(cfg.VerifyManifest.Entries))
	}
	if cfg.Reviewer != nil {
		t.Fatal("reviewer=none must wire a nil reviewer, not a fake acceptance")
	}
	if !strings.Contains(line, "precheck semantic reviewer: none") {
		t.Fatalf("log line = %q; want the reviewer=none state", line)
	}

	accepted, acceptedLine := selectM3Host(base, repo, manifestPath, "accept")
	if accepted == nil || accepted.Reviewer == nil {
		t.Fatalf("reviewer=accept did not wire the deterministic reviewer: %q", acceptedLine)
	}
	for _, path := range []string{base, repo, manifestPath} {
		if strings.Contains(line, path) || strings.Contains(acceptedLine, path) {
			t.Fatalf("M3 log line leaked an absolute path: %q", line+acceptedLine)
		}
	}
}

// fakeGroupExecBackend is the minimal exec layer the group host needs in the
// non-database host-config tests. It reports the capability the host checks and
// refuses every operation the same way the SQLite bootstrap backend does.
type fakeGroupExecBackend struct {
	execLayer bool
}

func (b fakeGroupExecBackend) Capabilities() store.Capabilities {
	return store.Capabilities{ExecLayer: b.execLayer}
}

func (b fakeGroupExecBackend) CreatePlan(context.Context, execstore.CreatePlanParams) (execstore.Plan, error) {
	return execstore.Plan{}, execstore.ErrUnsupported
}

func (b fakeGroupExecBackend) UpdatePlanStatus(context.Context, string, execstore.PlanStatus) (execstore.Plan, error) {
	return execstore.Plan{}, execstore.ErrUnsupported
}

func (b fakeGroupExecBackend) AppendStep(context.Context, execstore.AppendStepParams) (execstore.Step, error) {
	return execstore.Step{}, execstore.ErrUnsupported
}

func (b fakeGroupExecBackend) ListSteps(context.Context, string) ([]execstore.Step, error) {
	return nil, execstore.ErrUnsupported
}

// TestSelectM3Tiers pins the startup tier declaration: empty flags keep the
// task-contract baseline, and a single declared axis never silently resets
// another axis to the generic default. It also pins the enforcement statement
// shape: the file axis is partial only when the exposed shell mount can
// actually execute under the resulting grant (never for a read-only
// declaration, which refuses every shell call; allowlist is rejected at
// startup).
func TestSelectM3Tiers(t *testing.T) {
	baseline := execpolicy.TaskContractTiers()
	cases := []struct {
		name         string
		file         string
		network      string
		shellExposed bool
		want         execpolicy.Tiers
		wantDerived  bool
		wantFile     string
	}{
		{name: "all empty keeps the contract baseline", want: baseline, wantDerived: true, wantFile: "file=full"},
		{name: "all empty + shell mount is live", shellExposed: true, want: baseline, wantDerived: true, wantFile: "file=partial"},
		{name: "only file downgrade", file: "read-only",
			want: execpolicy.Tiers{File: execpolicy.FileReadOnly, Network: execpolicy.NetworkNone, Process: execpolicy.ProcessSharedHost}, wantFile: "file=full"},
		{name: "explicit none keeps workspace-write", network: "none", want: baseline, wantFile: "file=full"},
		{name: "read-only + shell cannot execute", file: "read-only", shellExposed: true,
			want: execpolicy.Tiers{File: execpolicy.FileReadOnly, Network: execpolicy.NetworkNone, Process: execpolicy.ProcessSharedHost}, wantFile: "file=full"},
		{name: "both declared", file: "workspace-write", network: "none", want: baseline, wantFile: "file=full"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tiers, line, err := selectM3Tiers(tc.file, tc.network, tc.shellExposed)
			if err != nil {
				t.Fatalf("selectM3Tiers = %v", err)
			}
			if tiers == nil || *tiers != tc.want {
				t.Fatalf("tiers = %+v; want %+v", tiers, tc.want)
			}
			if !strings.Contains(line, tiers.String()) {
				t.Fatalf("line = %q; want the declared tiers %q", line, tiers.String())
			}
			if gotDerived := strings.Contains(line, "derived"); gotDerived != tc.wantDerived {
				t.Fatalf("line = %q; derived = %v; want %v", line, gotDerived, tc.wantDerived)
			}
			if !strings.Contains(line, tc.wantFile) || !strings.Contains(line, "process=partial") {
				t.Fatalf("line = %q; want the enforcement statement with %s and process=partial", line, tc.wantFile)
			}
		})
	}
	for name, values := range map[string][2]string{
		"unknown file tier":             {"read-write", ""},
		"danger full access":            {"danger-full-access", ""},
		"unknown network":               {"", "egress"},
		"network allowlist":             {"", "allowlist"},
		"read-only + network allowlist": {"read-only", "allowlist"},
		"network full":                  {"", "full"},
	} {
		_, _, err := selectM3Tiers(values[0], values[1], false)
		if err == nil {
			t.Errorf("%s: selectM3Tiers accepted an unenforceable declaration", name)
			continue
		}
		if name == "network allowlist" || name == "read-only + network allowlist" {
			if !errors.Is(err, execpolicy.ErrTierNotSupported) {
				t.Errorf("%s: selectM3Tiers = %v; want ErrTierNotSupported", name, err)
			}
		}
	}
}

// stubGroupSignalSink is a no-I/O signal sink for the host-config tests.
type stubGroupSignalSink struct{}

func (stubGroupSignalSink) Emit(context.Context, runflow.SignalDraft) (runflow.SignalID, error) {
	return "signal-1", nil
}

// stubGroupModel is a no-I/O model for the host-config tests.
type stubGroupModel struct{}

func (stubGroupModel) Generate(context.Context, runflow.GenerateRequest, func(string) error) (runflow.GenerateResult, error) {
	return runflow.GenerateResult{Text: "stub"}, nil
}

// groupWorkspaceFixture writes a two-file group workspace for the host tests.
func groupWorkspaceFixture(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	for _, name := range []string{"alpha.txt", "beta.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name+" body\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// TestSelectGroupHostStaysNotConfigured proves the group surface is fail-closed:
// missing host flags, no PostgreSQL signal writer and a backend without an exec
// layer all leave the route explicitly not configured.
func TestSelectGroupHostStaysNotConfigured(t *testing.T) {
	scope := sessioninput.Scope("dev:local")
	model := stubGroupModel{}

	config, line, writeLine := selectGroupHost("", "", "", fakeGroupExecBackend{execLayer: true}, stubGroupSignalSink{}, model, scope, cmdFixtureAuthorizerInstance, cmdFixtureCaller)
	if config != nil {
		t.Fatalf("selectGroupHost with no flags = %T; want nil", config)
	}
	if writeLine != "" {
		t.Fatalf("not-configured surface reported a write-timeout line: %q", writeLine)
	}
	for _, want := range []string{"not configured", "--group-workspace-root", "--group-file-a", "--group-file-b"} {
		if !strings.Contains(line, want) {
			t.Fatalf("missing-flags line = %q; want it to name %q", line, want)
		}
	}

	dir := groupWorkspaceFixture(t)
	config, line, writeLine = selectGroupHost(dir, "alpha.txt", "beta.txt", fakeGroupExecBackend{execLayer: true}, nil, model, scope, cmdFixtureAuthorizerInstance, cmdFixtureCaller)
	if config != nil || !strings.Contains(line, "signal_log") {
		t.Fatalf("nil sink config = %T, line = %q; want not configured naming the signal writer", config, line)
	}
	if writeLine != "" {
		t.Fatalf("not-configured surface reported a write-timeout line: %q", writeLine)
	}

	backend, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}
	defer func() { _ = backend.Close() }()
	config, line, writeLine = selectGroupHost(dir, "alpha.txt", "beta.txt", backend, stubGroupSignalSink{}, model, scope, cmdFixtureAuthorizerInstance, cmdFixtureCaller)
	if config != nil || !strings.Contains(line, "exec layer requires PostgreSQL") {
		t.Fatalf("SQLite config = %T, line = %q; want not configured naming the exec layer", config, line)
	}
	if writeLine != "" {
		t.Fatalf("not-configured surface reported a write-timeout line: %q", writeLine)
	}
}

// TestSelectGroupHostBuildsSurface proves the complete host configuration
// assembles an enabled group surface and reports the bounded startup line S3
// asserts on.
func TestSelectGroupHostBuildsSurface(t *testing.T) {
	dir := groupWorkspaceFixture(t)
	config, line, writeLine := selectGroupHost(dir, "alpha.txt", "beta.txt",
		fakeGroupExecBackend{execLayer: true}, stubGroupSignalSink{}, stubGroupModel{},
		sessioninput.Scope("dev:local"), cmdFixtureAuthorizerInstance, cmdFixtureCaller)
	if config == nil {
		t.Fatalf("selectGroupHost returned nil; line = %q", line)
	}
	if config.Runner == nil || config.Signals == nil {
		t.Fatalf("group host config = %+v; want a runner and a signal sink", config)
	}
	for _, want := range []string{"group run: enabled", "workers=2", "worker_timeout="} {
		if !strings.Contains(line, want) {
			t.Fatalf("startup line = %q; want it to contain %q", line, want)
		}
	}
	if strings.Contains(line, "write_timeout") {
		t.Fatalf("the S3 acceptance startup line changed: %q", line)
	}
	if !strings.Contains(writeLine, "group write timeout: "+devWriteTimeout.String()) ||
		!strings.Contains(writeLine, "worker_timeout="+groupWorkerTimeout.String()) {
		t.Fatalf("write-timeout line = %q; want the derived deadline and its worker-timeout source", writeLine)
	}
	if strings.Contains(line, dir) {
		t.Fatalf("startup line echoes the absolute workspace path: %q", line)
	}
}

// TestDevServerWriteTimeoutOutlivesGroupWorker pins #398's timeout relation on
// the assembled server, not just on a comment: /group/runs runs one whole group
// run synchronously, so the HTTP write deadline must be derived from the group
// worker window and cover its worst-case post-join finalize writes.
func TestDevServerWriteTimeoutOutlivesGroupWorker(t *testing.T) {
	srv := newDevHTTPServer(http.NotFoundHandler())
	if srv.WriteTimeout <= groupWorkerTimeout {
		t.Fatalf("server WriteTimeout = %s; want more than the group worker timeout %s",
			srv.WriteTimeout, groupWorkerTimeout)
	}
	// Worker Stop (5s) + step append (15s) + settle/validate/finalize (15s each)
	// is ~65s; the margin must cover it, so the deadline cannot merely be "a
	// little" above the worker window.
	if groupWriteTimeoutMargin < 65*time.Second {
		t.Fatalf("write-timeout margin = %s; want at least the ~65s post-join finalize budget",
			groupWriteTimeoutMargin)
	}
	if want := groupWorkerTimeout + groupWriteTimeoutMargin; srv.WriteTimeout != want {
		t.Fatalf("server WriteTimeout = %s; want the derived %s", srv.WriteTimeout, want)
	}

	dir := groupWorkspaceFixture(t)
	cfg, line, writeLine := selectGroupHost(dir, "alpha.txt", "beta.txt",
		fakeGroupExecBackend{execLayer: true}, stubGroupSignalSink{}, stubGroupModel{},
		sessioninput.Scope("dev:local"), cmdFixtureAuthorizerInstance, cmdFixtureCaller)
	if cfg == nil {
		t.Fatalf("selectGroupHost returned nil; line = %q", line)
	}
	// The long-standing S3 acceptance line stays byte-identical; the derived
	// deadline travels on its own bounded startup line.
	wantLine := "group run: enabled (development-only, synchronous; workers=2, worker_timeout=" +
		groupWorkerTimeout.String() + "; PostgreSQL exec layer and signal audit)"
	if line != wantLine {
		t.Fatalf("group startup line = %q; want the unchanged S3 acceptance line %q", line, wantLine)
	}
	for _, want := range []string{
		"group write timeout: " + devWriteTimeout.String(),
		"derived from worker_timeout=" + groupWorkerTimeout.String(),
	} {
		if !strings.Contains(writeLine, want) {
			t.Fatalf("write-timeout line = %q; want it to contain %q", writeLine, want)
		}
	}
	t.Logf("startup line: %s", line)
	t.Logf("write-timeout line: %s", writeLine)
}
