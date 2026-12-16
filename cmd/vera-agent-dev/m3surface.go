// SPDX-License-Identifier: Apache-2.0

package main

// Optional /m3 surface assembly and the bounded shell grant of the development
// host (#473). The shell tool stays off by default: only the two explicit
// host-only flags --m3-shell-write-domain and --m3-shell-backend put it into the
// task-bound run's model tool table and permit, and an unusable grant fails
// startup instead of being silently disabled. The grant is host configuration: a
// request or a model can never supply, replace or widen it. A read-only file
// tier is not a startup error: the shell stays exposed and every shell call is
// refused at the policy face with the documented closed code, keeping the tier
// semantics and the refusal-readings surface honest. A network allowlist tier
// is refused at startup because this phase has no egress enforcement; it is
// never started and never silently mapped onto none.
//
// Everything here is startup-time selection. The per-task shelltool.Tool is
// assembled by devhttp from the selected grant, bound to that task's detached
// worktree; a task whose worktree cannot resolve the selected write domain fails
// its open closed. The startup write-domain check below uses the M3 target
// repository (the source of every task worktree) only so an obvious
// misconfiguration is refused before a run spends a model call.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// Bounded shell backend names accepted by --m3-shell-backend. "none" is the
// default and means the shell tool is not exposed; podman is the only implemented
// backend, and any other value fails startup explicitly.
const (
	m3ShellBackendNone   = "none"
	m3ShellBackendPodman = "podman"
)

// Startup failure classes of the bounded shell grant. Both fail startup
// explicitly with a distinguishable class instead of starting the host with the
// shell tool silently disabled: the first is a host configuration error (exit
// 2), the second an environment/backend availability error (exit 1).
var (
	errM3ShellConfig  = errors.New("M3 shell: the host configuration is not usable")
	errM3ShellBackend = errors.New("M3 shell: the sandbox backend is unavailable")
	errM3TierConfig   = errors.New("M3 execution tier declaration is not usable")
)

// m3ShellBackendFactory builds the selected sandbox backend. The command wires
// newM3ShellBackend (the real podman backend); a test injects a scripted backend,
// or a podman backend built with a scripted sandbox.CLI, instead of depending on a
// running podman. It never probes: availability is checked explicitly when the
// grant is selected.
type m3ShellBackendFactory func() (sandbox.Backend, error)

// newM3ShellBackend builds the compiled podman backend without touching the
// host. Availability is probed when the grant is selected, so a missing podman
// machine fails startup explicitly instead of producing a dead shell tool.
func newM3ShellBackend() (sandbox.Backend, error) {
	return sandbox.NewPodmanBackend(sandbox.PodmanConfig{})
}

// m3SurfaceOptions is the host-only configuration of the optional /m3 surface.
// Every value comes from a host flag or from the composition root; none is
// reachable from a request.
type m3SurfaceOptions struct {
	ctx context.Context

	worktreeBase    string
	targetRepo      string
	manifestPath    string
	reviewerVerdict string
	fileTier        string
	networkTier     string

	shellWriteDomain string
	shellBackend     string

	model    runflow.Model
	counters runflow.Counters
	signalDB signallog.DB
	journal  *devhttp.M3JournalConfig

	newShellBackend m3ShellBackendFactory
}

// selectM3Surface assembles the optional /m3 controlled-change surface and its
// task-bound run seams: the host configuration, the model and counters, the
// declared execution tiers, the policy audit sink and the optional bounded shell
// grant. An incomplete M3 flag set keeps the whole surface not configured exactly
// as before. A shell flag that is present but unusable is an explicit startup
// error (classified by the sentinels above), never a silently disabled shell; the
// same applies when the shell was requested but the /m3 surface itself is not
// configured.
func selectM3Surface(opts m3SurfaceOptions) (*devhttp.M3HostConfig, string, error) {
	config, line := selectM3Host(opts.worktreeBase, opts.targetRepo, opts.manifestPath, opts.reviewerVerdict)
	if config == nil && m3ShellRequested(opts.shellWriteDomain, opts.shellBackend) {
		// Keep the specific selectM3Host reason (missing flag, unusable target
		// repository, invalid manifest, ...) instead of replacing it with a
		// generic "missing flags" sentence: the operator must see what actually
		// made the /m3 surface not configured.
		return nil, "", fmt.Errorf("%w: the shell flags require a usable M3 host surface (%s)",
			errM3ShellConfig, line)
	}
	grant, backendName, err := selectM3Shell(opts.ctx, opts.shellWriteDomain, opts.shellBackend,
		opts.targetRepo, opts.newShellBackend)
	if err != nil {
		return nil, "", err
	}
	if config == nil {
		// Even without an enabled /m3 host surface, an explicitly declared
		// unusable tier must fail startup closed: a CLI flag such as
		// --m3-network-tier allowlist may never be ignored or mapped to none.
		if _, _, tiersErr := selectM3Tiers(opts.fileTier, opts.networkTier, false); tiersErr != nil {
			return nil, "", fmt.Errorf("%w: %w", errM3TierConfig, tiersErr)
		}
		return nil, line, nil
	}
	tiers, tiersLine, tiersErr := selectM3Tiers(opts.fileTier, opts.networkTier, grant != nil)
	if tiersErr != nil {
		// An unusable tier declaration fails startup explicitly. With a shell
		// grant requested it keeps the shell-configuration class; without one it
		// keeps the tier-configuration class. A read-only declaration is still
		// valid and starts with the shell exposed; every shell call is refused at
		// the policy face (FORBIDDEN_TOOL). Allowlist, full network, isolated
		// process and danger-full-access are refused here.
		if grant != nil {
			return nil, "", fmt.Errorf("%w: %w", errM3ShellConfig, tiersErr)
		}
		return nil, "", fmt.Errorf("%w: %w", errM3TierConfig, tiersErr)
	}
	config.RunModel = opts.model
	config.RunCounters = opts.counters
	config.Tiers = tiers
	config.Shell = grant
	auditLine := ""
	if opts.journal != nil {
		// PostgreSQL journal-backed M3 (EJ-3): policy decisions and both tier
		// declarations are ExecutionJournal facts projected through the outbox;
		// the independent signalPolicyAudit writer is not assembled.
		config.Journal = opts.journal
		auditLine = "execution policy audit: durable (ExecutionJournal policy.decision and policy.tier_declared facts; outbox -> signal.signal_log)"
	} else {
		config.Audit = devhttp.NewSignalPolicyAudit(opts.signalDB)
		auditLine = devhttp.PolicyAuditLine(config.Audit)
	}
	line += "; " + tiersLine + "; " + auditLine + "; " +
		m3ShellStatusLine(grant, backendName, *tiers)
	return config, line, nil
}

// m3SurfaceFlags is the raw /m3 host flag set, grouped so run() keeps a single
// small assembly call site instead of growing a second inline block (the
// function-length standard; #55 review). The keys are the flag values; no value
// is reachable from a request.
type m3SurfaceFlags struct {
	worktreeBase     string
	targetRepo       string
	manifestPath     string
	reviewerVerdict  string
	fileTier         string
	networkTier      string
	shellWriteDomain string
	shellBackend     string
}

// selectM3SurfaceForHost is the command's /m3 assembly seam: it binds the parsed
// flags to the process model, the shared counters, the PostgreSQL signal seam and
// the real podman backend factory, then delegates to selectM3Surface. Keeping the
// bind here means the command and the tests assemble through one function.
func selectM3SurfaceForHost(ctx context.Context, flags m3SurfaceFlags, model runflow.Model,
	counters runflow.Counters, signalDB signallog.DB, journals ...*devhttp.M3JournalConfig) (*devhttp.M3HostConfig, string, error) {
	var journal *devhttp.M3JournalConfig
	if len(journals) > 0 {
		journal = journals[0]
	}
	return selectM3Surface(m3SurfaceOptions{
		ctx:              ctx,
		worktreeBase:     flags.worktreeBase,
		targetRepo:       flags.targetRepo,
		manifestPath:     flags.manifestPath,
		reviewerVerdict:  flags.reviewerVerdict,
		fileTier:         flags.fileTier,
		networkTier:      flags.networkTier,
		shellWriteDomain: flags.shellWriteDomain,
		shellBackend:     flags.shellBackend,
		model:            model,
		counters:         counters,
		signalDB:         signalDB,
		journal:          journal,
		newShellBackend:  newM3ShellBackend,
	})
}

// m3ShellRequested reports whether the operator asked for the bounded shell tool
// at all. The empty default of --m3-shell-backend and the explicit "none" both
// mean off; any other value or a write domain means the tool was requested, and
// then a failure to enable it must fail startup.
func m3ShellRequested(writeDomain, backendValue string) bool {
	if strings.TrimSpace(writeDomain) != "" {
		return true
	}
	backend := strings.TrimSpace(backendValue)
	return backend != "" && backend != m3ShellBackendNone
}

// selectM3Shell resolves the optional bounded shell grant from the two host
// flags. Both empty (the --m3-shell-backend default is none) is the default-off
// state: no grant, no backend probe, no shell in the model tool table or permit.
// When the tool is requested, the backend value, the write domain and the
// backend availability are all validated and an unusable grant is an explicit
// classified error. The write domain is task-worktree-relative; "/" and "\"
// spellings are normalized by shelltool, and an absolute, ".." or symlink-escaping
// domain is refused. The returned grant carries the canonical domain.
func selectM3Shell(ctx context.Context, writeDomain, backendValue, targetRepo string,
	newBackend m3ShellBackendFactory) (*shelltool.Grant, string, error) {
	backendName := strings.TrimSpace(backendValue)
	if backendName == "" {
		backendName = m3ShellBackendNone
	}
	domain := strings.TrimSpace(writeDomain)
	switch backendName {
	case m3ShellBackendNone:
		if domain != "" {
			return nil, "", fmt.Errorf("%w: --m3-shell-write-domain requires "+
				"--m3-shell-backend podman (the default backend is none)", errM3ShellConfig)
		}
		return nil, backendName, nil
	case m3ShellBackendPodman:
	default:
		return nil, "", fmt.Errorf("%w: --m3-shell-backend %q is not supported; "+
			"the only implemented backend is podman", errM3ShellConfig, backendName)
	}
	if domain == "" {
		return nil, "", fmt.Errorf("%w: --m3-shell-backend podman requires "+
			"--m3-shell-write-domain <task-worktree-relative dir>", errM3ShellConfig)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	backend, err := newBackend()
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errM3ShellBackend, err)
	}
	grant := &shelltool.Grant{WriteDomain: domain, Backend: backend}
	tool, err := shelltool.NewTool(ctx, targetRepo, *grant)
	if err != nil {
		return nil, "", m3ShellDomainFailure(err)
	}
	// Reuse the tool's canonical, slash-normalized domain so every consumer of
	// the grant (the model description, the policy face, the startup line) sees
	// the same path spelling.
	grant.WriteDomain = tool.WriteDomain()
	if available, reason := tool.Available(ctx); !available {
		return nil, "", fmt.Errorf("%w: %s; start the podman machine and pre-pull the "+
			"digest-pinned image", errM3ShellBackend, reason)
	}
	return grant, backendName, nil
}

// m3ShellDomainFailure maps a shelltool write-domain failure onto the explicit
// startup message class without echoing an absolute host path. The classification
// uses the exported shelltool ErrWriteDomain* sentinels with errors.Is, never the
// error text (go-subrepository-standards §9, #55 review); an error outside those
// classes falls back to one generic message.
func m3ShellDomainFailure(err error) error {
	switch {
	case errors.Is(err, shelltool.ErrWriteDomainMissing):
		return fmt.Errorf("%w: the shell write domain does not exist in the M3 target repository", errM3ShellConfig)
	case errors.Is(err, shelltool.ErrWriteDomainNotDir):
		return fmt.Errorf("%w: the shell write domain is not a directory", errM3ShellConfig)
	case errors.Is(err, shelltool.ErrWriteDomainOutside):
		return fmt.Errorf("%w: the shell write domain resolves outside the M3 target repository", errM3ShellConfig)
	case errors.Is(err, shelltool.ErrWriteDomainEscape):
		return fmt.Errorf("%w: the shell write domain must stay inside the M3 target repository", errM3ShellConfig)
	case errors.Is(err, shelltool.ErrWriteDomainNotRelative):
		return fmt.Errorf("%w: the shell write domain must be relative to the M3 target repository", errM3ShellConfig)
	case errors.Is(err, shelltool.ErrWriteDomainInvalid):
		return fmt.Errorf("%w: the shell write domain contains a forbidden character", errM3ShellConfig)
	case errors.Is(err, shelltool.ErrWriteDomainRequired):
		return fmt.Errorf("%w: the shell write domain is required", errM3ShellConfig)
	default:
		return fmt.Errorf("%w: the shell write domain is not usable", errM3ShellConfig)
	}
}

// m3ShellStatusLine is the startup declaration of the bounded shell tool. It is
// always part of the enabled /m3 startup line, so an operator can tell the
// default-off state from a silently missing grant. The enabled form reports the
// backend, the canonical write domain and the per-axis enforcement statement; the
// file axis is partial exactly when the mounted write domain can actually execute
// (workspace-write + network none), never merely because the grant exists.
func m3ShellStatusLine(grant *shelltool.Grant, backendName string, tiers execpolicy.Tiers) string {
	if grant == nil {
		return "M3 shell tool: disabled (empty --m3-shell-write-domain; the model tool table and permit carry no shell)"
	}
	statement := execpolicy.EnforcementStatement(tiers, execpolicy.FileMountPartial(tiers, true))
	return "M3 shell tool: enabled (backend=" + backendName + "; write_domain=" + grant.WriteDomain +
		"; " + statement + ")"
}

// m3ShellExitCode maps a shell selection failure onto the command exit code: an
// unusable host configuration is the usage/configuration class (2) and an
// unavailable sandbox backend the environment class (1). Both are explicit
// startup failures, never a silently disabled shell.
func m3ShellExitCode(err error) int {
	if errors.Is(err, errM3ShellBackend) {
		return 1
	}
	return 2
}
