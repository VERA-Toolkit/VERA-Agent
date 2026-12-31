// SPDX-License-Identifier: Apache-2.0

// Package buildartifact is an offline, non-authoritative build-side candidate.
// It materializes one candidate from a clean pinned Git baseline plus the real
// candidate diff, checks the candidate manifest against the resulting source
// tree, runs the fixed local Go build, measures the produced artifact, and
// writes a releaseartifact.BuildRecord into a separate, non-overwriting record
// directory. A read-only verifier checks the persisted record and artifact in
// a fresh process. No task, review, producer identity or persistent authority
// is created or claimed here.
package buildartifact

import (
	"errors"
	"regexp"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

const (
	// SchemaVersion is the BuildRecord schema version written by this package.
	SchemaVersion = 1
	// RecordFileName is the fixed non-overwritten record file name in RecordDir.
	RecordFileName = "build-record.json"
	// fixedBuildPackage is the single package this controlled local build may compile.
	fixedBuildPackage = "./cmd/vera-agent-dev"
	// fixedBuildPath is the Go main package path embedded in the produced binary.
	fixedBuildPath = "github.com/VERA-Toolkit/VERA-Agent/cmd/vera-agent-dev"
	maxToolOutput  = 8192
)

var (
	// ErrInvalidInput reports an invalid producer/verifier configuration.
	ErrInvalidInput = errors.New("buildartifact: invalid input")
	// ErrUnsafeLayout reports overlapping or in-repository work/record directories.
	ErrUnsafeLayout = errors.New("buildartifact: work and record directories are not independent")
	// ErrWorkRootNotEmpty reports a work root that is not a fresh empty directory.
	ErrWorkRootNotEmpty = errors.New("buildartifact: work root is not empty")
	// ErrRecordDirNotEmpty reports a record directory that already contains files.
	ErrRecordDirNotEmpty = errors.New("buildartifact: record directory is not empty")
	// ErrManifestInvalid reports a malformed or unsupported candidate manifest.
	ErrManifestInvalid = errors.New("buildartifact: candidate manifest is invalid")
	// ErrManifestMismatch reports a manifest that disagrees with baseline, diff or result tree.
	ErrManifestMismatch = errors.New("buildartifact: candidate manifest does not match the baseline, diff or result tree")
	// ErrBaselineInvalid reports a baseline repository not clean at the manifest commit.
	ErrBaselineInvalid = errors.New("buildartifact: baseline repository is not clean at the manifest baseline")
	// ErrDiffMismatch reports an actual diff that does not match the manifest digest/length.
	ErrDiffMismatch = errors.New("buildartifact: actual diff does not match the candidate manifest")
	// ErrApplyFailed reports that the actual diff cannot be applied to the clean baseline tree.
	ErrApplyFailed = errors.New("buildartifact: actual diff cannot be applied to the baseline tree")
	// ErrBuildFailed reports that the controlled local Go build failed.
	ErrBuildFailed = errors.New("buildartifact: controlled local build failed")
	// ErrArtifactInvalid reports an artifact that cannot be measured as the fixed command output.
	ErrArtifactInvalid = errors.New("buildartifact: produced artifact is invalid")
	// ErrArtifactPathLeak reports a produced artifact that embeds a local absolute path.
	ErrArtifactPathLeak = errors.New("buildartifact: artifact embeds a local absolute path")
	// ErrRecordExists reports that the record path already exists; it is never overwritten.
	ErrRecordExists = errors.New("buildartifact: build record already exists")
	// ErrRecordWriteFailed reports that the new record cannot be written completely.
	ErrRecordWriteFailed = errors.New("buildartifact: build record cannot be written")
	// ErrRecordMissing reports that no record file exists at the read-only verification path.
	ErrRecordMissing = errors.New("buildartifact: build record is missing")
	// ErrRecordInvalid reports a malformed persisted build record.
	ErrRecordInvalid = errors.New("buildartifact: build record is invalid")
	// ErrArtifactMismatch reports an artifact whose bytes or build metadata disagree with the record.
	ErrArtifactMismatch = errors.New("buildartifact: artifact does not match the build record")
	// ErrTreeMismatch reports a source tree that disagrees with the record or manifest.
	ErrTreeMismatch = errors.New("buildartifact: source tree does not match the build record or manifest")
	// ErrUnsafeTree reports a non-regular tree entry that this candidate will not follow.
	ErrUnsafeTree = errors.New("buildartifact: source tree contains an unsupported entry")
)

var (
	lowerHexSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sourceRevisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)
	goVersionPattern      = regexp.MustCompile(`^go[0-9][0-9A-Za-z._+-]*$`)
)

// Config is the explicit, caller-owned local setup for one offline build.
// All directories are absolute and disjoint; the record directory is outside
// the materialized candidate source tree and the baseline repository.
type Config struct {
	BaselineRepo string
	WorkRoot     string
	RecordDir    string
	ManifestPath string
	DiffPath     string
	GoBinary     string
	GOROOT       string
	GOCACHE      string
	GOPATH       string
	GOMODCACHE   string
}

// Result reports the measured, non-authoritative build facts from Produce.
type Result struct {
	Record           releaseartifact.BuildRecord
	RecordPath       string
	ArtifactPath     string
	SourceTreeDir    string
	CandidateKey     m3workspace.CandidateKey
	SourceTreeSHA256 string
	ArtifactBytes    int64
}

// VerifyOptions configures the pure read-only verification of one produced
// record against its manifest, source tree and artifact.
type VerifyOptions struct {
	RecordPath    string
	ManifestPath  string
	ArtifactPath  string
	SourceTreeDir string
}
