// SPDX-License-Identifier: Apache-2.0

package shelltool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
)

// Compiled declaration of the one shell tool. The tool is not part of the M2
// read-only table; a task-bound host exposes it by injecting a Grant, and this
// file is the single source of its name, version, description and closed
// parameter schema.
const (
	// ToolName is the model-facing tool name.
	ToolName = "shell"
	// ToolVersion is the compiled version carried on every result.
	ToolVersion = 1
	// defaultImageRef is the S2 spike's digest-pinned alpine image. A host that
	// needs another image must supply a digest-pinned reference in its grant;
	// the backend refuses an unpinned image rather than resolving a mutable tag.
	defaultImageRef = "docker.io/library/alpine:latest@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6"
)

// toolDescription is the model-visible description. It states the argv-only
// contract, the granted write domain, the sandbox enforcement and the reporting
// fields, so a model is not surprised by a structural refusal.
const toolDescription = "Run one command inside a one-shot sandbox container. argv is executed directly with no " +
	"shell: shell syntax in any token (pipes, redirections, command substitution, control flow, heredocs, " +
	"newlines) is refused, and shell interpreters are denied. cwd is a directory relative to the granted write " +
	"domain and must stay inside it. The container has no network, a read-only root filesystem and a read-only " +
	"workspace outside the write domain. The result reports the exit code, bounded stdout/stderr with a truncation " +
	"marker, duration and the enforcement facts; a timeout or cancellation kills and removes the container."

// toolParameters is the closed JSON Schema of the shell tool parameters, written
// next to commandParams as one specification.
var toolParameters = json.RawMessage(`{
  "type": "object",
  "properties": {
    "argv": {
      "type": "array",
      "items": {"type": "string", "minLength": 1, "maxLength": 4096},
      "minItems": 1,
      "maxItems": 64
    },
    "cwd": {"type": "string", "maxLength": 4096}
  },
  "required": ["argv"],
  "additionalProperties": false
}`)

// Declaration is the read-only declaration projection of the one compiled
// shell tool. It is the same declaration the tool exposes at runtime
// (Name/Version/Description/Parameters) plus the declared error-code set, so
// the static capability adapter can describe the tool without duplicating the
// unexported description or schema. It is a value snapshot, not a registration
// or execution path.
type Declaration struct {
	Name        string
	Version     int
	Description string
	Parameters  json.RawMessage
	Errors      []string
}

// CompiledSpec returns the compiled declaration of the shell tool. Every
// returned slice is a copy.
func CompiledSpec() Declaration {
	return Declaration{
		Name:        ToolName,
		Version:     ToolVersion,
		Description: toolDescription,
		Parameters:  append(json.RawMessage(nil), toolParameters...),
		Errors:      []string{CodeInvalidCommand, CodeForbiddenCommand, CodeSandboxUnavailable, CodeInternal},
	}
}

// Grant is the host-injected authorization of the shell tool for one task. It
// is host configuration: a request or a model can never supply, replace or
// widen it. A nil/absent grant means the tool is not exposed at all.
type Grant struct {
	// WriteDomain is the task-worktree-relative directory the tool may write.
	// "." grants the whole workspace root. It is required: there is no implicit
	// whole-workspace grant.
	WriteDomain string
	// Backend is the sandbox backend. It is required: without it every call is
	// refused as sandbox_unavailable, never run on the bare host.
	Backend sandbox.Backend
	// ImageRef overrides the digest-pinned container image. Empty means the
	// compiled default.
	ImageRef string
	// EnvDeclared is the host-declared env name list forwarded into the
	// container. Empty means no env at all; SL1-b refuses credential-shaped
	// names (ADR-064).
	EnvDeclared []string
	// Limits, Timeout and OutputCap override the compiled sandbox defaults.
	Limits    sandbox.Limits
	Timeout   time.Duration
	OutputCap int64
	// Labels are host-bound container labels (for example the task reference).
	Labels map[string]string
}

// Clone returns a detached grant so one task cannot mutate the host config of
// another.
func (g Grant) Clone() Grant {
	out := g
	out.EnvDeclared = append([]string(nil), g.EnvDeclared...)
	out.Labels = make(map[string]string, len(g.Labels))
	for key, value := range g.Labels {
		out.Labels[key] = value
	}
	return out
}

func (g Grant) effectiveImageRef() string {
	if strings.TrimSpace(g.ImageRef) == "" {
		return defaultImageRef
	}
	return strings.TrimSpace(g.ImageRef)
}

func (g Grant) effectiveLimits() sandbox.Limits {
	if g.Limits == (sandbox.Limits{}) {
		return sandbox.DefaultLimits()
	}
	return g.Limits
}

func (g Grant) effectiveTimeout() time.Duration {
	if g.Timeout <= 0 {
		return sandbox.DefaultTimeout
	}
	return g.Timeout
}

func (g Grant) effectiveOutputCap() int64 {
	if g.OutputCap <= 0 {
		return sandbox.DefaultOutputCap
	}
	return g.OutputCap
}

// ValidateGrant checks the host grant without touching a task worktree. The
// per-task write-domain resolution happens in NewTool.
func ValidateGrant(grant Grant) error {
	if grant.Backend == nil {
		return errors.New("shelltool: a sandbox backend is required")
	}
	if _, err := normalizeWriteDomain(grant.WriteDomain); err != nil {
		return err
	}
	if err := sandbox.ValidateImageRef(grant.effectiveImageRef()); err != nil {
		return fmt.Errorf("shelltool: image reference: %w", err)
	}
	if err := sandbox.ValidateEnvDeclared(grant.EnvDeclared); err != nil {
		return fmt.Errorf("shelltool: declared env: %w", err)
	}
	if err := sandbox.ValidateLimits(grant.effectiveLimits()); err != nil {
		return fmt.Errorf("shelltool: limits: %w", err)
	}
	if err := sandbox.ValidateTimeout(grant.effectiveTimeout()); err != nil {
		return fmt.Errorf("shelltool: timeout: %w", err)
	}
	if err := sandbox.ValidateOutputCap(grant.effectiveOutputCap()); err != nil {
		return fmt.Errorf("shelltool: output cap: %w", err)
	}
	if err := sandbox.ValidateLabels(grant.Labels); err != nil {
		return fmt.Errorf("shelltool: labels: %w", err)
	}
	return nil
}

// Tool is the compiled shell tool bound to one task workspace and one host
// grant. It is safe for concurrent use: the availability fact is guarded.
type Tool struct {
	rootReal       string
	writeDomainRel string
	writeDomainAbs string
	backend        sandbox.Backend
	imageRef       string
	envDeclared    []string
	limits         sandbox.Limits
	timeout        time.Duration
	outputCap      int64
	labels         map[string]string

	mu sync.Mutex
	// probeFailed records that the last sandbox availability probe failed. It
	// is not a permanent disable: the next call re-probes, so a transient
	// podman error does not brick the tool for the rest of the task.
	probeFailed bool
}

// probeFailedReason is the fail-closed cause reported while the last probe
// failed.
const probeFailedReason = "the sandbox backend probe failed"

// NewTool resolves the host workspace and write domain, checks the declared env
// names against the governance process env, and probes the sandbox backend. A
// probe failure does not fail the task open: the tool stays exposed and every
// call is refused as sandbox_unavailable until a re-probe succeeds, which is
// the honest fail-closed fact. A configuration error does fail the task open.
//
// NewTool never sweeps: the spike's sweep is a host-startup/periodic residue
// operation, and running it per task would remove another task's live
// container. The host performs the one startup sweep in devhttp.NewHandler.
func NewTool(ctx context.Context, workspaceRoot string, grant Grant) (*Tool, error) {
	if err := ValidateGrant(grant); err != nil {
		return nil, err
	}
	rootReal, err := resolveWorkspaceRoot(workspaceRoot)
	if err != nil {
		return nil, err
	}
	domainRel, domainAbs, err := resolveWriteDomain(rootReal, grant.WriteDomain)
	if err != nil {
		return nil, err
	}
	declared, err := sandbox.ResolveEnvDeclared(grant.EnvDeclared, os.LookupEnv)
	if err != nil {
		return nil, fmt.Errorf("shelltool: declared env: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tool := &Tool{
		rootReal:       rootReal,
		writeDomainRel: domainRel,
		writeDomainAbs: domainAbs,
		backend:        grant.Backend,
		imageRef:       grant.effectiveImageRef(),
		envDeclared:    declared,
		limits:         grant.effectiveLimits(),
		timeout:        grant.effectiveTimeout(),
		outputCap:      grant.effectiveOutputCap(),
		labels:         grant.Clone().Labels,
	}
	tool.probe(ctx)
	return tool, nil
}

// probe records the sandbox availability fact. A failed probe leaves the tool
// exposed but refuses every call until a later re-probe succeeds.
func (t *Tool) probe(ctx context.Context) {
	_, err := t.backend.Probe(ctx)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.probeFailed = err != nil
}

// invalidateProbe forgets a successful probe after a runtime backend failure,
// so the next call re-probes instead of treating one failure as permanent.
func (t *Tool) invalidateProbe() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.probeFailed = true
}

// Name is the model-facing tool name.
func (t *Tool) Name() string { return ToolName }

// Version is the compiled tool version.
func (t *Tool) Version() int { return ToolVersion }

// Description is the model-visible tool description.
func (t *Tool) Description() string { return toolDescription }

// Parameters is a copy of the closed JSON Schema of the tool parameters.
func (t *Tool) Parameters() json.RawMessage {
	return append(json.RawMessage(nil), toolParameters...)
}

// Valid reports whether the raw arguments have the closed shape of the shell
// tool. It is the validate-only entrance the runflow precheck uses; the
// structural command check and the policy/availability decision happen in Run
// so they keep their structured code and hint.
func (t *Tool) Valid(arguments json.RawMessage) bool {
	_, refusal := decodeCommand(arguments)
	return refusal == nil
}

// Check is the validate-only decision entrance: it runs the same closed-shape,
// structural command and cwd decision as Run, and returns the same Refusal,
// without touching the backend or mutating the proposal. The execution-policy
// face (#468) uses it to refuse a structurally invalid command at precheck time
// instead of only at the execution boundary; Run repeats the check, so an
// admitted command can never be decided differently than it is executed.
func (t *Tool) Check(arguments json.RawMessage) *Refusal {
	_, refusal := t.prepare(arguments)
	return refusal
}

// Available reports the current sandbox availability fact. It re-probes a
// previously failed backend once, exactly like Run, so a transient failure does
// not permanently disable the tool.
func (t *Tool) Available(ctx context.Context) (bool, string) {
	if reason := t.availabilityReason(ctx); reason != "" {
		return false, reason
	}
	return true, ""
}

// WriteDomain is the resolved, workspace-relative slash write domain of the
// grant ("." is the whole workspace). The policy face compares it against the
// task write contract before a command is admitted.
func (t *Tool) WriteDomain() string { return t.writeDomainRel }

// CommandTarget returns a bounded, non-secret summary of one shell proposal for
// a refusal/audit target: the direct command name when the argument object has
// the closed shape, otherwise "". It never returns the full command line.
func CommandTarget(arguments json.RawMessage) string {
	proposal, refusal := decodeCommand(arguments)
	if refusal != nil || len(proposal.Argv) == 0 {
		return ""
	}
	return proposal.Argv[0]
}

// Run is the decision face and execution entry of one shell call. It validates
// the command structure, resolves cwd inside the granted write domain, checks
// the sandbox availability fact and only then assembles the frozen sandbox spec
// and executes it. A validation or availability refusal never reaches the
// backend and never mutates the proposal.
func (t *Tool) Run(ctx context.Context, arguments json.RawMessage) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	prepared, refusal := t.prepare(arguments)
	if refusal != nil {
		return refusedResult(*refusal)
	}
	if reason := t.availabilityReason(ctx); reason != "" {
		return refusedResult(Refusal{Code: CodeSandboxUnavailable, Hint: HintSandbox, Message: reason})
	}
	spec, refusal := t.runSpec(prepared)
	if refusal != nil {
		return refusedResult(*refusal)
	}
	outcome, err := t.backend.Run(ctx, spec)
	if err != nil {
		return refusedResult(Refusal{Code: CodeInternal, Hint: HintInternal, Message: "the sandbox could not build the execution request"})
	}
	return t.resultOf(outcome)
}

// prepared is one validated command plus its derived container working
// directory. The proposal argv is copied, never rewritten.
type prepared struct {
	argv         []string
	cwdContainer string
}

// prepare runs the structure and path decision steps. It performs no backend
// work.
func (t *Tool) prepare(arguments json.RawMessage) (prepared, *Refusal) {
	proposal, refusal := decodeCommand(arguments)
	if refusal != nil {
		return prepared{}, refusal
	}
	if refusal := validateStructure(proposal.Argv); refusal != nil {
		return prepared{}, refusal
	}
	cwdRel, refusal := t.resolveCwd(proposal.Cwd)
	if refusal != nil {
		return prepared{}, refusal
	}
	return prepared{
		argv:         append([]string(nil), proposal.Argv...),
		cwdContainer: containerCwd(t.writeDomainRel, cwdRel),
	}, nil
}

// resolveCwd validates a proposal-supplied cwd and resolves it inside the
// granted write domain. Empty means the write-domain root. The check is the
// ADR-059 Q8 double check: lexical containment, real-path containment after
// symlink resolution, and existence.
func (t *Tool) resolveCwd(cwd string) (string, *Refusal) {
	if cwd == "" {
		return "", nil
	}
	slashed := strings.ReplaceAll(cwd, "\\", "/")
	if path.IsAbs(slashed) || isWindowsDrivePath(slashed) {
		return "", &Refusal{Code: CodeInvalidCommand, Hint: HintRelativeCwd, Message: "cwd must be relative to the granted write domain"}
	}
	cleaned := path.Clean(slashed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", &Refusal{Code: CodeInvalidCommand, Hint: HintWriteDomain, Message: "cwd must stay inside the granted write domain"}
	}
	if cleaned == "." {
		return "", nil
	}
	candidate := filepath.Join(t.writeDomainAbs, filepath.FromSlash(cleaned))
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", &Refusal{Code: CodeInvalidCommand, Hint: HintCwdMissing, Message: "cwd does not exist inside the granted write domain"}
	}
	if !withinRoot(t.writeDomainAbs, resolved) {
		return "", &Refusal{Code: CodeInvalidCommand, Hint: HintWriteDomain, Message: "cwd resolves outside the granted write domain"}
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", &Refusal{Code: CodeInvalidCommand, Hint: HintCwdMissing, Message: "cwd is not a directory"}
	}
	return cleaned, nil
}

// containerCwd derives the fixed container working directory from the validated
// write domain and cwd. Mounts use the same path layout, so this is a pure
// mapping, not a post-decision rewrite (ADR-059 Q6).
func containerCwd(writeDomainRel, cwdRel string) string {
	base := sandbox.ContainerWorkspace
	if writeDomainRel != "." {
		base = path.Join(base, writeDomainRel)
	}
	if cwdRel != "" {
		base = path.Join(base, cwdRel)
	}
	return base
}

// runSpec assembles the frozen sandbox request for one validated command.
func (t *Tool) runSpec(command prepared) (sandbox.RunSpec, *Refusal) {
	runID, err := randomRunID()
	if err != nil {
		return sandbox.RunSpec{}, &Refusal{Code: CodeInternal, Hint: HintInternal, Message: "the host could not allocate a sandbox run id"}
	}
	return sandbox.RunSpec{
		RunID:        runID,
		ImageRef:     t.imageRef,
		Argv:         command.argv,
		Cwd:          command.cwdContainer,
		Mounts:       t.mounts(),
		ReadOnlyRoot: true,
		Network:      sandbox.NetworkNone,
		EnvDeclared:  append([]string(nil), t.envDeclared...),
		Limits:       t.limits,
		Timeout:      t.timeout,
		OutputCap:    t.outputCap,
		Labels:       cloneLabels(t.labels),
	}, nil
}

// mounts assembles the read-only workspace plus the read-write write domain.
// Both mounts share the same path layout, so no path is rewritten.
func (t *Tool) mounts() []sandbox.Mount {
	if t.writeDomainRel == "." {
		return []sandbox.Mount{{HostPath: t.rootReal, ContainerPath: sandbox.ContainerWorkspace, ReadOnly: false}}
	}
	return []sandbox.Mount{
		{HostPath: t.rootReal, ContainerPath: sandbox.ContainerWorkspace, ReadOnly: true},
		{HostPath: t.writeDomainAbs, ContainerPath: path.Join(sandbox.ContainerWorkspace, t.writeDomainRel), ReadOnly: false},
	}
}

// availabilityReason reports the current sandbox availability fact.
// availabilityReason reports the current sandbox availability fact. A failed
// probe is not sticky: the call re-probes the backend once, so a transient
// podman error, a usage error classified as 125 or a machine that came back
// does not permanently disable the tool for the task.
func (t *Tool) availabilityReason(ctx context.Context) string {
	t.mu.Lock()
	failed := t.probeFailed
	t.mu.Unlock()
	if !failed {
		return ""
	}
	t.probe(ctx)
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.probeFailed {
		return ""
	}
	return probeFailedReason
}

func cloneLabels(labels map[string]string) map[string]string {
	out := make(map[string]string, len(labels))
	for key, value := range labels {
		out[key] = value
	}
	return out
}

func randomRunID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// Write-domain failure classes of a host grant. They are exported so a host can
// classify a startup or task-open configuration failure with errors.Is instead
// of matching error text (go-subrepository-standards §9, #55 review). Every
// normalize/resolve failure wraps exactly one class; a caller must not rely on
// the message wording.
var (
	// ErrWriteDomainRequired means the grant carries no write domain at all.
	ErrWriteDomainRequired = errors.New("shelltool: write domain is required")
	// ErrWriteDomainNotRelative means an absolute, drive-letter or otherwise
	// non-workspace-relative domain was supplied.
	ErrWriteDomainNotRelative = errors.New("shelltool: write domain must be relative to the workspace root")
	// ErrWriteDomainEscape means the lexical domain ("..") leaves the workspace.
	ErrWriteDomainEscape = errors.New("shelltool: write domain must stay inside the workspace root")
	// ErrWriteDomainInvalid means the domain contains a forbidden character (NUL
	// or ':').
	ErrWriteDomainInvalid = errors.New("shelltool: write domain contains a forbidden character")
	// ErrWriteDomainMissing means the resolved domain path does not exist.
	ErrWriteDomainMissing = errors.New("shelltool: write domain does not exist")
	// ErrWriteDomainNotDir means the resolved domain path is not a directory.
	ErrWriteDomainNotDir = errors.New("shelltool: write domain is not a directory")
	// ErrWriteDomainOutside means real-path resolution moved the domain outside
	// the workspace root (a symlink/junction escape).
	ErrWriteDomainOutside = errors.New("shelltool: write domain resolves outside the workspace root")
)

func resolveWorkspaceRoot(directory string) (string, error) {
	if strings.TrimSpace(directory) == "" {
		return "", errors.New("shelltool: workspace root is required")
	}
	if !filepath.IsAbs(directory) {
		return "", errors.New("shelltool: workspace root must be an absolute path")
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return "", fmt.Errorf("shelltool: workspace root cannot be resolved: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", errors.New("shelltool: workspace root is not a directory")
	}
	return filepath.Clean(resolved), nil
}

// resolveWriteDomain validates the host grant's write domain and resolves it
// under the workspace root. Every failure wraps one of the exported
// ErrWriteDomain* classes; a symlink that resolves outside the root is refused
// (ADR-059 Q8 double check).
func resolveWriteDomain(rootReal, value string) (string, string, error) {
	rel, err := normalizeWriteDomain(value)
	if err != nil {
		return "", "", err
	}
	if rel == "." {
		return ".", rootReal, nil
	}
	candidate := filepath.Join(rootReal, filepath.FromSlash(rel))
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrWriteDomainMissing, err)
	}
	if !withinRoot(rootReal, resolved) {
		return "", "", ErrWriteDomainOutside
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", "", ErrWriteDomainNotDir
	}
	return rel, resolved, nil
}

// normalizeWriteDomain validates the lexical shape of a workspace-relative write
// domain. "." is the whole workspace root; an absolute path, a drive path or a
// ".." escape is refused. Every failure wraps one of the exported
// ErrWriteDomain* classes.
func normalizeWriteDomain(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", ErrWriteDomainRequired
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", ErrWriteDomainInvalid
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	if path.IsAbs(slashed) || isWindowsDrivePath(slashed) {
		return "", ErrWriteDomainNotRelative
	}
	cleaned := path.Clean(slashed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", ErrWriteDomainEscape
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", ErrWriteDomainInvalid
	}
	return cleaned, nil
}

// withinRoot reports whether candidate is root itself or below it.
func withinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// isWindowsDrivePath catches a drive-letter path on every host so a
// Windows-style absolute cwd is refused consistently.
func isWindowsDrivePath(slashed string) bool {
	if len(slashed) < 2 || slashed[1] != ':' {
		return false
	}
	letter := slashed[0]
	return (letter >= 'a' && letter <= 'z') || (letter >= 'A' && letter <= 'Z')
}
