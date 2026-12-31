// SPDX-License-Identifier: Apache-2.0

// Package releaseauthority is a local, non-authoritative test-fixture
// authority for the isolated release slot state machine. It is not a
// production trusted source and not a formal authorization entry: the product
// CLI has no authority configured by default and only reaches this package
// behind an explicit, default-off local test-fixture opt-in. It reads three
// fixture-owned durable sources for one exact candidate and never accepts
// caller-authored review records, booleans or scope claims:
//
//   - the newest durable review decision from the m3review store and its
//     same-commit ControlledChange module binding from PostgreSQL;
//   - an independent build record written by buildartifact into an explicitly
//     configured record file or directory;
//   - the latest persisted fixed-verification evidence record of the task's
//     newest ControlledChange generation from PostgreSQL.
//
// The release state machine still re-applies every existing predicate:
// accepted human review + module-bound evidence packet, independent build
// record match, artifact digest/version probe, and m3verify Passed/Binds. This
// package adds no signing, producer identity or approval of its own. Its trust
// root is the fixture-provided database connection, fixture access scope and
// fixture build-record locations; missing or unreadable sources fail closed.
package releaseauthority

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

var (
	// ErrConfigInvalid reports a missing or unsafe durable-authority input.
	ErrConfigInvalid = errors.New("releaseauthority: durable authority configuration is invalid")
	// ErrReviewMissing reports that no durable decision exists for the exact
	// candidate under the trusted scope.
	ErrReviewMissing = errors.New("releaseauthority: no durable review decision binds this candidate")
	// ErrBindingMissing reports a durable decision without a same-commit
	// ControlledChange module binding.
	ErrBindingMissing = errors.New("releaseauthority: durable review decision has no module binding")
	// ErrBuildRecordMissing reports that no configured record binds the
	// candidate manifest digest.
	ErrBuildRecordMissing = errors.New("releaseauthority: no configured build record binds this candidate")
	// ErrBuildRecordAmbiguous reports distinct configured records for the same
	// candidate; the authority refuses to choose between them.
	ErrBuildRecordAmbiguous = errors.New("releaseauthority: multiple configured build records bind this candidate")
	// ErrBuildRecordSource reports a configured build-record location that is
	// missing, unsafe or malformed. The authority refuses rather than skipping it.
	ErrBuildRecordSource = errors.New("releaseauthority: configured build record source is unreadable or invalid")
)

// Config is the local test-fixture authority setup. Pool must already be
// connected by the caller (whose lifecycle owns Close). Every build-record
// entry is an absolute path to either a persisted build-record.json file or a
// directory containing that fixed file name. It is a non-authoritative test
// fixture configuration, not a production authorization entry.
type Config struct {
	Scope        sessioninput.Scope
	Pool         *pgstore.Pool
	BuildRecords []string
}

// backend is the narrow read surface the fixture authority needs. The
// concrete *pgstore.Store implements all three methods over existing committed
// fixture tables.
type backend interface {
	LatestDecisionByCandidate(ctx context.Context, scope sessioninput.Scope, taskID, manifestSHA256 string) (m3review.Record, bool, error)
	TestFixtureReviewBindingForDecision(ctx context.Context, scope sessioninput.Scope, decisionID string) (controlledchange.ReviewBinding, bool, error)
	TestFixtureLatestFixedVerification(ctx context.Context, scope sessioninput.Scope, taskID string) (m3verify.Result, bool, error)
}

// Authority implements releaseartifact.TrustedAuthority over durable stores.
type Authority struct {
	scope         sessioninput.Scope
	backend       backend
	recordSources []string
}

var _ releaseartifact.TrustedAuthority = (*Authority)(nil)

// New validates the configuration and returns a durable authority. It performs
// no database I/O and reads no files; each release operation reads the current
// durable state afresh.
func New(cfg Config) (*Authority, error) {
	if cfg.Pool == nil {
		return nil, fmt.Errorf("%w: PostgreSQL pool is required", ErrConfigInvalid)
	}
	if strings.TrimSpace(string(cfg.Scope)) == "" {
		return nil, fmt.Errorf("%w: trusted access scope is required", ErrConfigInvalid)
	}
	if len(cfg.BuildRecords) == 0 {
		return nil, fmt.Errorf("%w: at least one build record location is required", ErrConfigInvalid)
	}
	sources := make([]string, 0, len(cfg.BuildRecords))
	for _, source := range cfg.BuildRecords {
		if strings.TrimSpace(source) == "" || !filepath.IsAbs(source) {
			return nil, fmt.Errorf("%w: every build record location must be an absolute path", ErrConfigInvalid)
		}
		sources = append(sources, filepath.Clean(source))
	}
	return &Authority{
		scope:         cfg.Scope,
		backend:       cfg.Pool.NewStore(),
		recordSources: sources,
	}, nil
}

// ReviewDecision returns the newest durable decision for the exact candidate
// under the trusted scope together with its durable ControlledChange binding.
// The decision store applies the same newest-first candidate lookup as the
// existing review read surface; an older accept never hides a newer reject.
func (a *Authority) ReviewDecision(ctx context.Context, key m3workspace.CandidateKey) (releaseartifact.ReviewSource, error) {
	if key.Zero() {
		return releaseartifact.ReviewSource{}, fmt.Errorf("%w: candidate key is zero", ErrReviewMissing)
	}
	record, found, err := a.backend.LatestDecisionByCandidate(ctx, a.scope, key.TaskID, key.ManifestSHA256)
	if err != nil {
		return releaseartifact.ReviewSource{}, fmt.Errorf("read durable review decision: %w", err)
	}
	if !found {
		return releaseartifact.ReviewSource{}, fmt.Errorf("%w: task=%s manifest_sha256=%s", ErrReviewMissing, key.TaskID, key.ManifestSHA256)
	}
	binding, found, err := a.backend.TestFixtureReviewBindingForDecision(ctx, a.scope, record.DecisionID)
	if err != nil {
		return releaseartifact.ReviewSource{}, fmt.Errorf("read durable review binding: %w", err)
	}
	if !found {
		return releaseartifact.ReviewSource{}, fmt.Errorf("%w: decision=%s", ErrBindingMissing, record.DecisionID)
	}
	return releaseartifact.ReviewSource{Scope: a.scope, Record: record, Binding: binding}, nil
}

// BuildRecord returns the independent persisted build record bound to key's
// candidate manifest digest. Every configured source is read on every call. A
// missing, unsafe or malformed configured source, or two distinct matching
// records, refuses the read.
func (a *Authority) BuildRecord(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.BuildRecord, error) {
	if key.Zero() {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: candidate key is zero", ErrBuildRecordMissing)
	}
	var matched *releaseartifact.BuildRecord
	for _, source := range a.recordSources {
		record, err := readConfiguredRecord(source)
		if err != nil {
			return releaseartifact.BuildRecord{}, err
		}
		if record.CandidateManifestSHA256 != key.ManifestSHA256 {
			continue
		}
		if matched == nil {
			copy := record
			matched = &copy
			continue
		}
		if *matched != record {
			return releaseartifact.BuildRecord{}, fmt.Errorf("%w: candidate manifest_sha256=%s", ErrBuildRecordAmbiguous, key.ManifestSHA256)
		}
	}
	if matched == nil {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: candidate manifest_sha256=%s", ErrBuildRecordMissing, key.ManifestSHA256)
	}
	return *matched, nil
}

// FixedVerification returns the newest persisted fixed-verification result for
// key's task from the task's newest ControlledChange generation. No older pass
// is substituted for a newer failure or for verification evidence bound to a
// different candidate. Missing evidence returns the zero result and no error,
// which the release state machine maps to its existing missing-evidence
// refusal.
func (a *Authority) FixedVerification(ctx context.Context, key m3workspace.CandidateKey) (m3verify.Result, error) {
	if key.Zero() {
		return m3verify.Result{}, nil
	}
	result, found, err := a.backend.TestFixtureLatestFixedVerification(ctx, a.scope, key.TaskID)
	if err != nil {
		return m3verify.Result{}, fmt.Errorf("read latest durable fixed verification: %w", err)
	}
	if !found {
		return m3verify.Result{}, nil
	}
	return result, nil
}

// readConfiguredRecord resolves one configured source (a record file or a
// directory holding buildartifact.RecordFileName) and strictly loads it. A
// symlink or non-regular entry at the configured location is refused.
func readConfiguredRecord(source string) (releaseartifact.BuildRecord, error) {
	path := source
	info, err := os.Lstat(path)
	if err != nil {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: %s", ErrBuildRecordSource, describeSourceError(err))
	}
	if info.IsDir() {
		path = filepath.Join(path, buildartifact.RecordFileName)
		info, err = os.Lstat(path)
		if err != nil {
			return releaseartifact.BuildRecord{}, fmt.Errorf("%w: %s", ErrBuildRecordSource, describeSourceError(err))
		}
	}
	if !info.Mode().IsRegular() {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: configured build record is not a regular file", ErrBuildRecordSource)
	}
	record, err := buildartifact.LoadRecord(path)
	if err != nil {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: %v", ErrBuildRecordSource, err)
	}
	return record, nil
}

// describeSourceError keeps the failing path in diagnostics without following
// or reading anything beyond the configured location.
func describeSourceError(err error) string {
	if os.IsNotExist(err) {
		return "configured build record location does not exist"
	}
	return "configured build record location cannot be inspected"
}
