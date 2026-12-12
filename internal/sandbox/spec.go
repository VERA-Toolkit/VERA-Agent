// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Compiled bounds and defaults of the one-shot container backend. They are host
// configuration values of this seam, not frozen wire values: a spec beyond a
// bound is refused, never clamped into a half-shaped execution.
const (
	// ContainerWorkspace is the fixed container mount point of the workspace.
	// The write domain is mounted below it at the same relative path, so the
	// container path of a validated workspace-relative path needs no rewrite.
	ContainerWorkspace = "/work"
	// DefaultOutputCap is the default per-stream byte cap. The spike measured
	// the Windows podman client at roughly 50-60 KB/s for line-oriented output,
	// so the cap stays small and large artifacts belong in the workspace.
	DefaultOutputCap int64 = 64 << 10
	// MaxOutputCap bounds a host-configured per-stream cap.
	MaxOutputCap int64 = 256 << 10
	// DefaultTimeout is the default wall-clock bound of one command.
	DefaultTimeout = 60 * time.Second
	// MaxTimeout bounds a host-configured command timeout.
	MaxTimeout = 10 * time.Minute
	// MaxArgvTokens bounds one command's argv length.
	MaxArgvTokens = 64
	// MaxArgTokenBytes bounds one argv token.
	MaxArgTokenBytes = 4096
	// killGraceSeconds is the extra podman `--timeout` headroom over the host
	// watchdog. The host watchdog is the classification authority; the built-in
	// timeout is only a backstop and its client exit code is not trustworthy.
	killGraceSeconds = 10

	// managedLabel marks every container this seam creates so a sweep can find
	// only its own residue and never an unrelated container.
	managedLabel      = "vera.sl1b.managed"
	managedLabelValue = "true"
	// reservedLabelPrefix is refused in a spec label set: those keys are
	// assembled by this backend alone.
	reservedLabelPrefix = "vera.sl1b."
)

// NetMode is the network axis of one run. Only NetworkNone is implemented in
// SL1-b; an unsupported mode is a specification error, never a silent downgrade
// (ADR-068 §一).
type NetMode string

const (
	// NetworkNone runs with no interface other than loopback, no route and no
	// DNS (spike §2.3).
	NetworkNone NetMode = "none"
	// NetworkAllowlist is declared for the closed vocabulary but not implemented
	// by this backend; RunSpec.Validate refuses it (fail-closed).
	NetworkAllowlist NetMode = "allowlist"
)

// Level is the enforcement fact of one axis: full or partial. A partial axis is
// reported, never consumed as full (ADR-068 §二).
type Level string

const (
	// LevelFull means the declared axis is enforced at the mechanism level for
	// the granted surface.
	LevelFull Level = "full"
	// LevelPartial means only part of the declared axis is covered.
	LevelPartial Level = "partial"
)

// KillReason is the host-observed reason a run did not end on its own. It is
// produced by the backend watchdog, not derived from the client exit code
// (spike §0 pitfall 3).
type KillReason string

const (
	// KillNormal means the command ended on its own.
	KillNormal KillReason = "normal"
	// KillTimeout means the host watchdog deadline fired.
	KillTimeout KillReason = "timeout"
	// KillCancelled means the caller context was cancelled.
	KillCancelled KillReason = "cancelled"
	// KillOutputCap means a stream reached the byte cap and the container was
	// killed to stop unbounded output.
	KillOutputCap KillReason = "output_cap"
	// KillBackendError means the backend could not start or drive the container.
	KillBackendError KillReason = "backend_error"
)

// Classification codes returned by a run. They are the tool-visible failure
// vocabulary of this seam (S4 maps the policy refusals separately).
const (
	// CodeOK means the command ran and exited zero.
	CodeOK = "ok"
	// CodeNonzeroExit means the command ran and exited non-zero.
	CodeNonzeroExit = "nonzero_exit"
	// CodeTimeout means the host watchdog killed the command.
	CodeTimeout = "timeout"
	// CodeCancelled means the caller cancelled the command.
	CodeCancelled = "cancelled"
	// CodeOutputTruncated means a stream reached the output cap.
	CodeOutputTruncated = "output_truncated"
	// CodeSandboxUnavailable means the sandbox backend could not run the
	// command; this is a fail-closed refusal, never a bare-host fallback.
	CodeSandboxUnavailable = "sandbox_unavailable"
)

// Errors of the seam. Callers branch on Classification and on these sentinels,
// never on error text.
var (
	// ErrSpecInvalid means the RunSpec is not a well-formed execution request.
	ErrSpecInvalid = errors.New("sandbox: invalid run spec")
	// ErrSandboxUnavailable means the backend cannot execute a container.
	ErrSandboxUnavailable = errors.New("sandbox: backend unavailable")
)

// Mount is one bind mount assembled by the backend from the decided write
// domain. ContainerPath is a POSIX path inside the container.
type Mount struct {
	HostPath      string
	ContainerPath string
	ReadOnly      bool
}

// Limits are the cgroup limits of one container.
type Limits struct {
	CPUMilli    int
	MemoryBytes int64
	Pids        int
}

// DefaultLimits returns the compiled container limits. The podman machine of
// the S2 spike has 4 CPUs and 2 GiB of RAM shared with other work, so the
// defaults stay well below that (spike §2.6).
func DefaultLimits() Limits {
	return Limits{CPUMilli: 500, MemoryBytes: 256 << 20, Pids: 64}
}

// RunSpec is one decided command execution: the tool face assembles it from a
// validated argv and the host grant, the backend executes it as-is. It is not
// model input and it has no field a tool call can widen.
type RunSpec struct {
	// RunID names the container; the backend prefixes it.
	RunID string
	// ImageRef is a digest-pinned image reference.
	ImageRef string
	// Argv is the already-validated command line executed directly, with no
	// shell in between.
	Argv []string
	// Cwd is the absolute container working directory, below
	// ContainerWorkspace.
	Cwd string
	// Mounts are the bind mounts assembled by the backend.
	Mounts []Mount
	// ReadOnlyRoot mounts the container root filesystem read-only.
	ReadOnlyRoot bool
	// Network is the network axis; only NetworkNone is implemented.
	Network NetMode
	// EnvDeclared is the list of host env names forwarded by name. Values are
	// read from the governance process by podman and never enter the argv.
	EnvDeclared []string
	// Limits are the container resource limits.
	Limits Limits
	// Timeout is the host watchdog deadline.
	Timeout time.Duration
	// OutputCap is the per-stream byte cap.
	OutputCap int64
	// Labels are host-bound container labels used by a sweep.
	Labels map[string]string
}

// Stream is the bounded capture of one output stream. Text holds at most
// OutputCap bytes; BytesSeen counts everything the client produced, so a
// truncated capture is distinguishable from a short one.
type Stream struct {
	Text      []byte
	Bytes     int64
	BytesSeen int64
	Truncated bool
}

// EnforcementFacts is the honest per-axis report of one run. Process is always
// partial in Phase 2: the container namespaces are a limit, not a security
// boundary (ADR-068 §二).
type EnforcementFacts struct {
	File    Level
	Network Level
	Process Level
	Cleanup Level
	Notes   []string
}

// CleanupReport is the observed cleanup fact of one run. The sweep fact is not
// part of a run: sweeps are host-startup/periodic operations and never a
// per-run result.
type CleanupReport struct {
	ContainerRemoved bool
	Notes            []string
}

// RunResult is the complete honest outcome of one finished attempt. It is
// returned for a normal, killed, non-zero-exit or truncated run; a backend that
// cannot even start is reported through the error return.
type RunResult struct {
	ExitCode       int
	Stdout         Stream
	Stderr         Stream
	KillReason     KillReason
	Duration       time.Duration
	Classification string
	Enforcement    EnforcementFacts
	Cleanup        CleanupReport
}

// Backend is the injectable sandbox execution seam. Probe reports backend
// availability, Run executes exactly one spec to completion (or kills it), and
// Sweep removes label-owned residual containers. Cancellation is carried by the
// context: a cancelled Run kills the container and removes it before it
// returns.
//
// Sweep is a host-startup/periodic residue operation, never a per-run or
// per-task step: it must not be called while another task's run is live. The
// podman backend additionally skips containers of its own in-flight runs, but
// that guard only covers one backend instance on one host.
type Backend interface {
	Probe(ctx context.Context) (BackendInfo, error)
	Run(ctx context.Context, spec RunSpec) (RunResult, error)
	Sweep(ctx context.Context) (SweepReport, error)
}

// BackendInfo is one successful availability probe.
type BackendInfo struct {
	Version string
}

// SweepReport is the outcome of one residue sweep.
type SweepReport struct {
	Removed int
	// SkippedActive is the number of label-owned containers left alone because
	// they belong to a run this backend is still executing.
	SkippedActive int
	Notes         []string
}

var (
	runIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	envNamePattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	imageRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/@:+-]{0,255}$`)
	labelKeyPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._/-]{0,127}$`)
)

// ContainerName returns the container name derived from the run id.
func (s RunSpec) ContainerName() string { return "vera-sl1b-" + s.RunID }

// Validate refuses a malformed spec. It is a host configuration error: the
// backend never repairs a spec and never executes one it did not validate.
func (s RunSpec) Validate() error {
	if !runIDPattern.MatchString(s.RunID) {
		return fmt.Errorf("%w: run id is not a lowercase safe token", ErrSpecInvalid)
	}
	if err := ValidateImageRef(s.ImageRef); err != nil {
		return err
	}
	if err := validateArgv(s.Argv); err != nil {
		return err
	}
	if err := validateCwd(s.Cwd); err != nil {
		return err
	}
	if err := validateMounts(s.Mounts); err != nil {
		return err
	}
	if s.Network != NetworkNone {
		return fmt.Errorf("%w: network mode %q is not implemented", ErrSpecInvalid, s.Network)
	}
	if err := ValidateEnvDeclared(s.EnvDeclared); err != nil {
		return err
	}
	if err := ValidateLimits(s.Limits); err != nil {
		return err
	}
	if err := ValidateTimeout(s.Timeout); err != nil {
		return err
	}
	if err := ValidateOutputCap(s.OutputCap); err != nil {
		return err
	}
	return ValidateLabels(s.Labels)
}

// ValidateImageRef refuses an empty, malformed or tag-only image reference. The
// digest pin is mandatory: podman `--pull=never` plus a mutable tag would make
// the executed image depend on whatever the host happens to have.
func ValidateImageRef(ref string) error {
	if !imageRefPattern.MatchString(ref) {
		return fmt.Errorf("%w: image reference is empty or malformed", ErrSpecInvalid)
	}
	if !strings.Contains(ref, "@sha256:") {
		return fmt.Errorf("%w: image reference is not digest-pinned", ErrSpecInvalid)
	}
	return nil
}

// ValidateLimits refuses container limits outside the compiled bounds.
func ValidateLimits(limits Limits) error {
	if limits.CPUMilli < 1 || limits.CPUMilli > 8000 {
		return fmt.Errorf("%w: cpu limit is outside the compiled bound", ErrSpecInvalid)
	}
	if limits.MemoryBytes < 16<<20 || limits.MemoryBytes > 2<<30 {
		return fmt.Errorf("%w: memory limit is outside the compiled bound", ErrSpecInvalid)
	}
	if limits.Pids < 8 || limits.Pids > 1024 {
		return fmt.Errorf("%w: pid limit is outside the compiled bound", ErrSpecInvalid)
	}
	return nil
}

// ValidateTimeout refuses a command timeout outside the compiled bounds.
func ValidateTimeout(timeout time.Duration) error {
	if timeout <= 0 || timeout > MaxTimeout {
		return fmt.Errorf("%w: timeout is outside the compiled bound", ErrSpecInvalid)
	}
	return nil
}

// ValidateOutputCap refuses a per-stream byte cap outside the compiled bounds.
func ValidateOutputCap(capBytes int64) error {
	if capBytes <= 0 || capBytes > MaxOutputCap {
		return fmt.Errorf("%w: output cap is outside the compiled bound", ErrSpecInvalid)
	}
	return nil
}

func validateArgv(argv []string) error {
	if len(argv) == 0 || len(argv) > MaxArgvTokens {
		return fmt.Errorf("%w: argv length is outside the compiled bound", ErrSpecInvalid)
	}
	for _, token := range argv {
		if token == "" || len(token) > MaxArgTokenBytes {
			return fmt.Errorf("%w: an argv token is empty or too long", ErrSpecInvalid)
		}
		if strings.ContainsRune(token, 0) {
			return fmt.Errorf("%w: an argv token contains NUL", ErrSpecInvalid)
		}
	}
	return nil
}

func validateCwd(cwd string) error {
	slashed := strings.ReplaceAll(cwd, "\\", "/")
	if !path.IsAbs(slashed) {
		return fmt.Errorf("%w: container working directory is not absolute", ErrSpecInvalid)
	}
	clean := path.Clean(slashed)
	if clean != ContainerWorkspace && !strings.HasPrefix(clean, ContainerWorkspace+"/") {
		return fmt.Errorf("%w: container working directory is outside the workspace mount", ErrSpecInvalid)
	}
	return nil
}

func validateMounts(mounts []Mount) error {
	if len(mounts) == 0 {
		return fmt.Errorf("%w: at least one mount is required", ErrSpecInvalid)
	}
	seen := make(map[string]bool, len(mounts))
	for _, mount := range mounts {
		if !filepath.IsAbs(mount.HostPath) {
			return fmt.Errorf("%w: a mount host path is not absolute", ErrSpecInvalid)
		}
		container := path.Clean(strings.ReplaceAll(mount.ContainerPath, "\\", "/"))
		if !path.IsAbs(container) || (container != ContainerWorkspace && !strings.HasPrefix(container, ContainerWorkspace+"/")) {
			return fmt.Errorf("%w: a mount container path is outside the workspace mount", ErrSpecInvalid)
		}
		if seen[container] {
			return fmt.Errorf("%w: duplicate mount container path", ErrSpecInvalid)
		}
		seen[container] = true
	}
	return nil
}

// ValidateLabels refuses an unsafe or reserved label set. Labels are
// host-bound metadata and never carry a credential.
func ValidateLabels(labels map[string]string) error {
	for key, value := range labels {
		if !labelKeyPattern.MatchString(key) {
			return fmt.Errorf("%w: label key is malformed", ErrSpecInvalid)
		}
		if strings.HasPrefix(key, reservedLabelPrefix) {
			return fmt.Errorf("%w: label key %q is reserved by the backend", ErrSpecInvalid, key)
		}
		if len(value) > 256 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%w: label %q value is malformed", ErrSpecInvalid, key)
		}
	}
	return nil
}
