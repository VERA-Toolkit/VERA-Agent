// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// schemaVersion is the compiled verification result schema version.
const schemaVersion = 1

// Verification request and host defaults.
var (
	// ErrRequestInvalid reports an incomplete host verification request.
	ErrRequestInvalid = errors.New("m3verify: request is invalid")
)

const (
	// defaultCleanupDeadline is the owner deadline recorded on an unresolved
	// responsibility object.
	defaultCleanupDeadline = 10 * time.Minute
	// maxCleanupDeadline bounds the recorded owner deadline.
	maxCleanupDeadline = 24 * time.Hour
)

// EntryStatus is the recorded outcome of one verification entry.
type EntryStatus string

const (
	EntryPassed    EntryStatus = "passed"
	EntryFailed    EntryStatus = "failed"
	EntryTimedOut  EntryStatus = "timed_out"
	EntryCancelled EntryStatus = "cancelled"
	EntryNotRun    EntryStatus = "not_run"
	EntryUnknown   EntryStatus = "unknown"
)

// Outcome is the bounded verification outcome.
type Outcome string

const (
	OutcomePassed    Outcome = "passed"
	OutcomeFailed    Outcome = "failed"
	OutcomeTimedOut  Outcome = "timed_out"
	OutcomeCancelled Outcome = "cancelled"
	OutcomeNotRun    Outcome = "not_run"
	OutcomeUnknown   Outcome = "unknown"
)

// Termination is the audit record of how the owned process tree was ended and
// released (D6). A result never reports a passed entry while the zero-live-process
// observation is missing: closing the ownership container is the documented final
// containment step, and that case is recorded unknown with this evidence.
type Termination struct {
	Kind                string `json:"kind"`
	JobCreated          bool   `json:"job_created"`
	KillOnClose         bool   `json:"kill_on_close"`
	Terminated          bool   `json:"terminated"`
	OrphanedChildren    bool   `json:"orphaned_children,omitempty"`
	ActiveBefore        int    `json:"active_before"`
	ActiveAfter         int    `json:"active_after"`
	ZeroObserved        bool   `json:"zero_observed"`
	ObservedAfterMillis int64  `json:"observed_after_millis"`
	ReleaseAttempted    bool   `json:"release_attempted"`
	Released            bool   `json:"released"`
}

// EntryResult is the recorded fact of one manifest entry. The output text is a
// bounded prefix; the full stream length and digest are always present.
type EntryResult struct {
	Name            string       `json:"name"`
	Kind            string       `json:"kind"`
	Status          EntryStatus  `json:"status"`
	Reason          string       `json:"reason,omitempty"`
	ExitCode        *int         `json:"exit_code,omitempty"`
	StartedAt       string       `json:"started_at"`
	FinishedAt      string       `json:"finished_at"`
	DurationMillis  int64        `json:"duration_millis"`
	Stdout          string       `json:"stdout,omitempty"`
	Stderr          string       `json:"stderr,omitempty"`
	StdoutBytes     int64        `json:"stdout_bytes"`
	StderrBytes     int64        `json:"stderr_bytes"`
	StdoutSHA256    string       `json:"stdout_sha256"`
	StderrSHA256    string       `json:"stderr_sha256"`
	OutputTruncated bool         `json:"output_truncated,omitempty"`
	EnvKeys         []string     `json:"env_keys"`
	EnvDigest       string       `json:"env_digest"`
	Termination     *Termination `json:"termination,omitempty"`
}

// Result is the durable fixed-verification document bound to one candidate and
// one attempt. A consumer must refuse it when the live candidate key changed.
//
// One host-recorded exception exists: NewNotRunResult builds the attempt fact of
// a request the host cancelled before it could read a candidate. Its Candidate
// key is zero (Candidate.Zero()) and such a document is an attempt record, not a
// result bound to a candidate; a Verify-produced result always carries the
// candidate the caller published.
type Result struct {
	SchemaVersion         int                      `json:"schema_version"`
	TaskID                string                   `json:"task_id"`
	Candidate             m3workspace.CandidateKey `json:"candidate"`
	AttemptID             string                   `json:"attempt_id"`
	ManifestSHA256        string                   `json:"manifest_sha256"`
	Entries               []EntryResult            `json:"entries"`
	Outcome               Outcome                  `json:"outcome"`
	Reasons               []string                 `json:"reasons,omitempty"`
	Unresolved            []string                 `json:"unresolved"`
	CandidateStillCurrent bool                     `json:"candidate_still_current"`
	StartedAt             string                   `json:"started_at"`
	FinishedAt            string                   `json:"finished_at"`
	ResultSHA256          string                   `json:"result_sha256"`
}

// Passed reports whether every entry passed and nothing is unresolved.
func (r *Result) Passed() bool {
	return r != nil && r.Outcome == OutcomePassed && len(r.Unresolved) == 0 && r.CandidateStillCurrent
}

// BindsCandidate reports whether the result still describes candidate.
func (r *Result) BindsCandidate(candidate *m3workspace.Candidate) bool {
	if r == nil || candidate == nil || r.Candidate.Zero() {
		return false
	}
	return r.Candidate == candidate.Key()
}

// Binds reports whether the result binds the given candidate key.
func (r *Result) Binds(key m3workspace.CandidateKey) bool {
	return r != nil && !key.Zero() && r.Candidate == key
}

// Stale reports whether the result must be shown as invalid for candidate.
func (r *Result) Stale(candidate *m3workspace.Candidate) bool {
	return !r.BindsCandidate(candidate)
}

// JSON encodes the result with its canonical digest.
func (r *Result) JSON() ([]byte, error) {
	document := *r
	document.ResultSHA256 = r.digest()
	return json.MarshalIndent(document, "", "  ")
}

// digest returns the lowercase hex SHA-256 of the result without its digest.
func (r *Result) digest() string {
	document := *r
	document.ResultSHA256 = ""
	body, err := json.Marshal(document)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NewNotRunResult builds the verification fact of an attempt the Verifier never
// ran because the host itself cancelled the request (the client disconnected
// while the candidate was being read, #418). It is deliberately not produced by
// Verify: Verify's own success, failure, timeout and cancellation semantics and
// its termination evidence are unchanged. The document carries no candidate
// binding — a candidate key is never fabricated — so a consumer must treat it as
// an attempt record, not as a result bound to the live candidate; the zero
// Candidate key is the reverse-inference convention consumers use to tell the
// two apart (see Result). at is the observation time of the cancellation.
func NewNotRunResult(taskID, attemptID, reason string, at time.Time) *Result {
	observed := at.UTC().Format(time.RFC3339Nano)
	result := &Result{
		SchemaVersion:         schemaVersion,
		TaskID:                taskID,
		AttemptID:             attemptID,
		Entries:               make([]EntryResult, 0),
		Outcome:               OutcomeNotRun,
		Reasons:               []string{reason},
		Unresolved:            make([]string, 0),
		CandidateStillCurrent: false,
		StartedAt:             observed,
		FinishedAt:            observed,
	}
	result.ResultSHA256 = result.digest()
	return result
}

// Request is one host fixed-verification request.
type Request struct {
	Task      *m3workspace.Task
	Candidate *m3workspace.Candidate
	Manifest  Manifest
	AttemptID string
	// Owner is the responsible owner recorded on any unresolved responsibility.
	Owner string
	// CleanupDeadline is the owner deadline for unresolved cleanup; zero means
	// defaultCleanupDeadline.
	CleanupDeadline time.Duration
}

// Verifier runs fixed verification entries with owned process trees.
type Verifier struct {
	registry       *Registry
	now            func() time.Time
	cleanupWait    time.Duration
	releaseProcess func(ownedProcess) error
}

// New returns a verifier. A nil registry creates a fresh in-memory registry; use
// Registry to query unresolved responsibilities.
func New(registry *Registry) *Verifier {
	if registry == nil {
		registry = NewRegistry()
	}
	verifier := &Verifier{registry: registry, now: time.Now, cleanupWait: 5 * time.Second}
	verifier.releaseProcess = func(process ownedProcess) error { return process.release() }
	return verifier
}

// Registry returns the unresolved responsibility registry.
func (v *Verifier) Registry() *Registry { return v.registry }

// Verify runs the manifest entries inside the candidate worktree and returns the
// structured verification fact. A host configuration error is returned as an
// error; a missing entry or a changed candidate is a recorded not_run result.
func (v *Verifier) Verify(ctx context.Context, req Request) (*Result, error) {
	if req.Task == nil || req.Candidate == nil {
		return nil, ErrRequestInvalid
	}
	if !validToken(req.AttemptID) || strings.TrimSpace(req.Owner) == "" {
		return nil, ErrRequestInvalid
	}
	if err := req.Manifest.Validate(); err != nil {
		return nil, err
	}
	deadline := req.CleanupDeadline
	if deadline == 0 {
		deadline = defaultCleanupDeadline
	}
	if deadline < 0 || deadline > maxCleanupDeadline {
		return nil, ErrRequestInvalid
	}
	started := v.now().UTC()
	result := &Result{
		SchemaVersion:  schemaVersion,
		TaskID:         req.Task.ID(),
		Candidate:      req.Candidate.Key(),
		AttemptID:      req.AttemptID,
		ManifestSHA256: req.Manifest.Digest(),
		Entries:        make([]EntryResult, 0, len(req.Manifest.Entries)),
		Unresolved:     make([]string, 0, 2),
	}
	if _, ok := req.Manifest.CheckEntry(); !ok {
		result.Outcome = OutcomeNotRun
		result.Reasons = append(result.Reasons, "check_entry_missing")
		result.CandidateStillCurrent = true
		return v.finish(result, started), nil
	}
	// Protection: verification only runs against the live candidate the caller
	// published. A stale candidate or an unreadable worktree starts nothing.
	live, liveErr := req.Task.Candidate(ctx)
	if liveErr != nil {
		result.Outcome = OutcomeNotRun
		result.Reasons = append(result.Reasons, "candidate_unavailable")
		result.CandidateStillCurrent = false
		return v.finish(result, started), nil
	}
	if live.Key() != req.Candidate.Key() {
		result.Outcome = OutcomeNotRun
		result.Reasons = append(result.Reasons, "candidate_changed")
		result.CandidateStillCurrent = false
		return v.finish(result, started), nil
	}

	for index, entry := range req.Manifest.OrderedEntries() {
		if err := ctx.Err(); err != nil {
			for _, remaining := range req.Manifest.OrderedEntries()[index:] {
				result.Entries = append(result.Entries, EntryResult{
					Name:   remaining.Name,
					Kind:   remaining.Kind,
					Status: EntryNotRun,
					Reason: "host_cancelled",
				})
			}
			break
		}
		entryResult := v.runEntry(ctx, req, deadline, entry, result)
		result.Entries = append(result.Entries, entryResult)
		if entryResult.Status == EntryUnknown {
			for _, remaining := range req.Manifest.OrderedEntries()[index+1:] {
				result.Entries = append(result.Entries, EntryResult{
					Name:   remaining.Name,
					Kind:   remaining.Kind,
					Status: EntryNotRun,
					Reason: "blocked_by_unknown",
				})
			}
			break
		}
	}

	// The verification itself must not change the candidate: generated files or a
	// moved HEAD invalidate the result and create a cleanup responsibility.
	current, currentErr := req.Task.Candidate(context.WithoutCancel(ctx))
	if currentErr != nil || current.Key() != req.Candidate.Key() {
		result.CandidateStillCurrent = false
		result.Outcome = OutcomeUnknown
		result.Reasons = append(result.Reasons, "candidate_changed_after_verification")
		v.registerUnresolved(result, req, deadline, "", "candidate_changed_after_verification",
			[]string{"verification left the candidate worktree in a different state"})
		return v.finish(result, started), nil
	}
	result.CandidateStillCurrent = true
	result.Outcome = aggregateOutcome(result.Entries)
	for _, entry := range result.Entries {
		if entry.Status != EntryPassed {
			result.Reasons = append(result.Reasons, entry.Name+":"+string(entry.Status))
		}
	}
	return v.finish(result, started), nil
}

// runEntry runs one manifest entry with one owned process tree.
func (v *Verifier) runEntry(ctx context.Context, req Request, deadline time.Duration, entry Entry, parent *Result) EntryResult {
	result := EntryResult{Name: entry.Name, Kind: entry.Kind}
	directory, notRunReason := resolveEntryDirectory(req.Task.Worktree(), entry)
	if notRunReason != "" {
		result.Status, result.Reason = EntryNotRun, notRunReason
		return result
	}
	env, envKeys, envDigest := pinnedEnvironment(entry.Env)
	result.EnvKeys = envKeys
	result.EnvDigest = envDigest
	spec := processSpec{Program: entry.Program, Args: entry.Args, Dir: directory, Env: env}

	started := v.now()
	process, err := startOwnedProcess(spec)
	if err != nil {
		result.Status, result.Reason = EntryNotRun, "process_start_failed"
		result.StartedAt = started.UTC().Format(time.RFC3339Nano)
		result.FinishedAt = v.now().UTC().Format(time.RFC3339Nano)
		return result
	}
	outcome := v.awaitEntryProcess(ctx, process, entry.Timeout)
	finished := v.now()
	result.StartedAt = started.UTC().Format(time.RFC3339Nano)
	result.FinishedAt = finished.UTC().Format(time.RFC3339Nano)
	result.DurationMillis = finished.Sub(started).Milliseconds()
	stdoutText := captureEntryOutput(&result, process)
	evidence, unknownReason := v.settleProcess(process, outcome.reason, outcome.reason == "exited" && outcome.waitErr == nil, outcome.observedBefore, outcome.observedMeasured)
	result.Termination = &evidence
	result.Status, result.Reason = classifyEntryOutcome(outcome, unknownReason, stdoutText, entry.RequireStdout)
	if outcome.exitCode != nil && outcome.reason == "exited" && outcome.waitErr == nil {
		result.ExitCode = outcome.exitCode
	}
	if result.Status == EntryUnknown {
		result.ExitCode = nil
		v.registerUnresolved(parent, req, deadline, entry.Name, result.Reason, terminationNotes(evidence))
	}
	return result
}

// resolveEntryDirectory checks that the entry's working directory, optional
// required file and program are available before any process is started.
func resolveEntryDirectory(worktree string, entry Entry) (string, string) {
	directory, err := resolveInsideWorktree(worktree, entry.Cwd)
	if err != nil {
		return "", "cwd_invalid"
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return "", "cwd_missing"
	}
	if entry.RequireFile != "" {
		required, requireErr := resolveInsideWorktree(worktree, entry.RequireFile)
		if requireErr != nil {
			return "", "entry_missing"
		}
		if info, statErr := os.Stat(required); statErr != nil || !info.Mode().IsRegular() {
			return "", "entry_missing"
		}
	}
	if info, statErr := os.Stat(entry.Program); statErr != nil || info.IsDir() {
		return "", "program_missing"
	}
	return directory, ""
}

// entryProcessOutcome is the observed exit/timeout/cancellation of one entry
// process together with the ownership samples taken before forced termination.
type entryProcessOutcome struct {
	reason           string
	exitCode         *int
	waitErr          error
	waited           bool
	observedBefore   int
	observedMeasured bool
}

// awaitEntryProcess waits for the entry to exit, time out or be cancelled. A
// timeout or cancellation terminates the owned process tree and then waits a
// bounded cleanup interval for the exit to be confirmed.
func (v *Verifier) awaitEntryProcess(ctx context.Context, process ownedProcess, timeout time.Duration) entryProcessOutcome {
	waitCh := make(chan waitResult, 1)
	go func() {
		exitCode, waitErr := process.wait()
		waitCh <- waitResult{exitCode: exitCode, err: waitErr}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	outcome := entryProcessOutcome{reason: "exited", observedBefore: -1}
	select {
	case completed := <-waitCh:
		outcome.waited = true
		outcome.waitErr = completed.err
		if completed.err == nil {
			code := completed.exitCode
			outcome.exitCode = &code
		}
	case <-timer.C:
		outcome.reason = "timeout"
		if active, ok := observeActive(process); ok {
			outcome.observedBefore, outcome.observedMeasured = active, true
		}
		_ = process.terminate()
		if completed, ok := awaitWait(waitCh, v.cleanupWait); ok {
			outcome.waited = true
			outcome.waitErr = completed.err
		}
	case <-ctx.Done():
		outcome.reason = "cancel"
		if active, ok := observeActive(process); ok {
			outcome.observedBefore, outcome.observedMeasured = active, true
		}
		_ = process.terminate()
		if completed, ok := awaitWait(waitCh, v.cleanupWait); ok {
			outcome.waited = true
			outcome.waitErr = completed.err
		}
	}
	return outcome
}

// captureEntryOutput copies the bounded process output into the entry result
// and returns the stdout text used for the required-stdout check.
func captureEntryOutput(result *EntryResult, process ownedProcess) string {
	stdout := process.stdout()
	stderr := process.stderr()
	result.Stdout = stdout.Text
	result.Stderr = stderr.Text
	result.StdoutBytes = stdout.Bytes
	result.StderrBytes = stderr.Bytes
	result.StdoutSHA256 = stdout.SHA256
	result.StderrSHA256 = stderr.SHA256
	result.OutputTruncated = stdout.Truncated || stderr.Truncated
	return stdout.Text
}

// classifyEntryOutcome maps one finished process outcome onto the entry status
// vocabulary. Ownership/cleanup uncertainty takes precedence over the exit code.
func classifyEntryOutcome(outcome entryProcessOutcome, unknownReason, stdoutText string, requireStdout []string) (EntryStatus, string) {
	switch {
	case !outcome.waited:
		return EntryUnknown, "process_wait_unconfirmed"
	case unknownReason != "":
		return EntryUnknown, unknownReason
	case outcome.waitErr != nil:
		return EntryUnknown, "process_wait_failed"
	case outcome.reason == "timeout":
		return EntryTimedOut, "entry_timeout"
	case outcome.reason == "cancel":
		return EntryCancelled, "host_cancelled"
	case outcome.exitCode != nil && *outcome.exitCode == 0:
		if !stdoutSatisfies(stdoutText, requireStdout) {
			return EntryFailed, "required_stdout_missing"
		}
		return EntryPassed, ""
	default:
		return EntryFailed, "exit_nonzero"
	}
}

// waitResult is one completed wait of the root process.
type waitResult struct {
	exitCode int
	err      error
}

// awaitWait receives one wait result with a bounded wait.
func awaitWait(waitCh <-chan waitResult, timeout time.Duration) (waitResult, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case completed := <-waitCh:
		return completed, true
	case <-timer.C:
		return waitResult{}, false
	}
}

// settleProcess terminates any remaining owned process, records the termination
// evidence and then releases the ownership container. Release is attempted even
// when the zero-live-process observation failed or still shows live processes:
// closing the container is the documented final kill (KILL_ON_JOB_CLOSE on
// Windows; the POSIX group is killed before release). A non-empty unknown reason
// means cleanup is not proven and the caller records the entry unknown.
func (v *Verifier) settleProcess(process ownedProcess, reason string, naturalExit bool, observedBefore int, observedMeasured bool) (Termination, string) {
	facts := process.ownership()
	evidence := Termination{
		Kind:        facts.Kind,
		JobCreated:  facts.Created,
		KillOnClose: facts.KillOnClose,
	}
	observedStart := v.now()
	activeBefore := observedBefore
	beforeMeasured := observedMeasured
	if !beforeMeasured {
		active, beforeErr := process.activeProcesses()
		if beforeErr == nil {
			activeBefore = active
			beforeMeasured = true
		}
	}
	evidence.ActiveBefore = activeBefore
	if reason == "timeout" || reason == "cancel" || (naturalExit && beforeMeasured && activeBefore > 0) {
		evidence.Terminated = true
		evidence.OrphanedChildren = naturalExit && beforeMeasured && activeBefore > 0
		_ = process.terminate()
	}
	activeAfter, pollErr := waitForZeroActive(process, v.now().Add(v.cleanupWait))
	if pollErr == nil {
		evidence.ActiveAfter = activeAfter
		evidence.ZeroObserved = activeAfter == 0
	} else {
		evidence.ActiveAfter = -1
		evidence.ZeroObserved = false
	}
	evidence.ObservedAfterMillis = v.now().Sub(observedStart).Milliseconds()
	evidence.ReleaseAttempted = true
	releaseErr := v.releaseProcess(process)
	evidence.Released = releaseErr == nil
	switch {
	case !evidence.ZeroObserved && pollErr != nil:
		return evidence, "process_tree_query_failed"
	case !evidence.ZeroObserved:
		return evidence, "live_processes_after_termination"
	case releaseErr != nil:
		return evidence, "job_release_failed"
	}
	return evidence, ""
}

// registerUnresolved records one unresolved responsibility object and appends its
// id to the result.
func (v *Verifier) registerUnresolved(result *Result, req Request, deadline time.Duration, entryName, reason string, evidence []string) {
	if v.registry == nil {
		result.Reasons = append(result.Reasons, "unresolved_registry_missing")
		return
	}
	object, err := v.registry.Open(OpenRequest{
		TaskID:    req.Task.ID(),
		Candidate: req.Candidate.Key(),
		AttemptID: req.AttemptID,
		Entry:     entryName,
		Reason:    reason,
		Owner:     req.Owner,
		Deadline:  v.now().Add(deadline),
		Evidence:  evidence,
	})
	if err != nil {
		result.Reasons = append(result.Reasons, "unresolved_registration_failed")
		return
	}
	result.Unresolved = append(result.Unresolved, object.ID)
}

// finish stamps the result timestamps and digest.
func (v *Verifier) finish(result *Result, started time.Time) *Result {
	result.FinishedAt = v.now().UTC().Format(time.RFC3339Nano)
	result.StartedAt = started.Format(time.RFC3339Nano)
	result.ResultSHA256 = result.digest()
	return result
}

// aggregateOutcome maps entry outcomes onto the most severe verification outcome.
func aggregateOutcome(entries []EntryResult) Outcome {
	if len(entries) == 0 {
		return OutcomeNotRun
	}
	severity := map[EntryStatus]int{
		EntryPassed:    0,
		EntryNotRun:    1,
		EntryFailed:    2,
		EntryTimedOut:  3,
		EntryCancelled: 4,
		EntryUnknown:   5,
	}
	outcome := map[EntryStatus]Outcome{
		EntryPassed:    OutcomePassed,
		EntryNotRun:    OutcomeNotRun,
		EntryFailed:    OutcomeFailed,
		EntryTimedOut:  OutcomeTimedOut,
		EntryCancelled: OutcomeCancelled,
		EntryUnknown:   OutcomeUnknown,
	}
	worst := EntryPassed
	for _, entry := range entries {
		if severity[entry.Status] > severity[worst] {
			worst = entry.Status
		}
	}
	return outcome[worst]
}

// stdoutSatisfies reports whether every host-pinned literal marker occurs in the
// captured stdout prefix. A missing marker (including one beyond a truncated
// prefix) fails closed; no language or test-framework output syntax is assumed.
func stdoutSatisfies(stdout string, required []string) bool {
	for _, marker := range required {
		if !strings.Contains(stdout, marker) {
			return false
		}
	}
	return true
}

// terminationNotes renders the complete bounded termination evidence carried by
// an unresolved responsibility object. It is split over two notes so every fact
// stays inside the per-note bound; no recorded termination fact is dropped, which
// keeps an unknown outcome auditable.
func terminationNotes(evidence Termination) []string {
	return []string{
		fmt.Sprintf("kind=%s job_created=%t kill_on_close=%t terminated=%t orphaned_children=%t active_before=%d active_after=%d zero_observed=%t",
			evidence.Kind, evidence.JobCreated, evidence.KillOnClose, evidence.Terminated, evidence.OrphanedChildren,
			evidence.ActiveBefore, evidence.ActiveAfter, evidence.ZeroObserved),
		fmt.Sprintf("observed_after_millis=%d release_attempted=%t released=%t",
			evidence.ObservedAfterMillis, evidence.ReleaseAttempted, evidence.Released),
	}
}

// resolveInsideWorktree resolves one worktree-relative path and refutes symlink
// escapes. The returned path is real and inside the detached worktree.
func resolveInsideWorktree(worktree, relative string) (string, error) {
	cleaned, err := cleanRelativePath(relative)
	if err != nil {
		return "", err
	}
	root, err := filepath.EvalSymlinks(worktree)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(cleaned)))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes the worktree")
	}
	if filepath.ToSlash(rel) != cleaned {
		return "", fmt.Errorf("path resolves through a symlink")
	}
	return resolved, nil
}

// compiledOfflineEnv is the compiled offline/host environment baseline that is
// added to every entry. A manifest cannot override these keys.
var compiledOfflineEnv = []string{
	"GOPROXY=off",
	"GOSUMDB=off",
	"GOTOOLCHAIN=local",
	"HTTP_PROXY=http://127.0.0.1:9",
	"HTTPS_PROXY=http://127.0.0.1:9",
	"ALL_PROXY=http://127.0.0.1:9",
	"NO_PROXY=",
	"GIT_TERMINAL_PROMPT=0",
}

// pinnedEnvironment builds the exact child environment: the manifest values plus
// the compiled baseline, with no inheritance from the Agent process. It returns
// the environment, its sorted key list and its digest. Values are not copied into
// the result document.
func pinnedEnvironment(manifestEnv []string) ([]string, []string, string) {
	values := make(map[string]string, len(manifestEnv)+len(compiledOfflineEnv)+2)
	for _, kv := range manifestEnv {
		key, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	for _, kv := range compiledOfflineEnv {
		key, value, _ := strings.Cut(kv, "=")
		values[key] = value
	}
	if runtime.GOOS == "windows" {
		systemRoot := os.Getenv("SystemRoot")
		if systemRoot == "" {
			systemRoot = os.Getenv("windir")
		}
		values["SYSTEMROOT"] = systemRoot
		values["WINDIR"] = systemRoot
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	sum := sha256.Sum256([]byte(strings.Join(env, "\x00")))
	return env, keys, "sha256:" + hex.EncodeToString(sum[:])
}
