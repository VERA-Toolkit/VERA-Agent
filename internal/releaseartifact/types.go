// SPDX-License-Identifier: Apache-2.0

// Package releaseartifact owns the minimal explicit-root release slot state
// machine for the isolated release-slot candidate. It never discovers an install,
// stops or restarts a process, downloads artifacts or accepts caller-authored
// review records. A trusted authority must be injected by the caller; the
// production command injects none unless the host explicitly configures the
// durable authority (internal/releaseauthority), and otherwise refuses.
package releaseartifact

import (
	"context"
	"errors"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// BuildRecord is the independent build identity returned by the trusted
// authority. It contains no filesystem path: paths and version output are
// never authoritative.
type BuildRecord struct {
	SchemaVersion           int    `json:"schema_version"`
	CandidateManifestSHA256 string `json:"candidate_manifest_sha256"`
	SourceRevision          string `json:"source_revision"`
	SourceTreeSHA256        string `json:"source_tree_sha256"`
	GoVersion               string `json:"go_version"`
	BinarySHA256            string `json:"binary_sha256"`
	BinaryBytes             int64  `json:"binary_bytes"`
}

// ReviewSource is the durable review evidence returned by a trusted authority
// for one candidate: the access scope the read was made under, the immutable
// review record, and the controlled-change module binding committed for that
// record. A review Record alone carries no provenance; a legacy free-standing
// decision has no module binding.
type ReviewSource struct {
	Scope   sessioninput.Scope
	Record  m3review.Record
	Binding controlledchange.ReviewBinding
}

// TrustedAuthority supplies existing trusted human review sources,
// independent build records and the latest fixed-verification result for one
// exact candidate key. It is a seam for the host's existing durable
// authorities; internal/releaseauthority is the concrete durable reader over
// PostgreSQL and configured build records. Tests may instead inject an
// explicitly non-human fixture. Stage and Activate read all three sources; no
// caller boolean or cached pass substitutes for a fresh read.
type TrustedAuthority interface {
	ReviewDecision(ctx context.Context, key m3workspace.CandidateKey) (ReviewSource, error)
	BuildRecord(ctx context.Context, key m3workspace.CandidateKey) (BuildRecord, error)
	FixedVerification(ctx context.Context, key m3workspace.CandidateKey) (m3verify.Result, error)
}

// SlotRef is the immutable identity recorded in the active pointer for one slot.
type SlotRef struct {
	SlotID                  string `json:"slot_id"`
	BinarySHA256            string `json:"binary_sha256"`
	CandidateManifestSHA256 string `json:"candidate_manifest_sha256"`
	SourceRevision          string `json:"source_revision"`
	SourceTreeSHA256        string `json:"source_tree_sha256"`
	GoVersion               string `json:"go_version"`
}

// State is the persisted active/previous pointer. Previous is the single
// retained rollback target of the last activation.
type State struct {
	SchemaVersion int      `json:"schema_version"`
	Active        *SlotRef `json:"active,omitempty"`
	Previous      *SlotRef `json:"previous,omitempty"`
}

// Identity is the verified identity of one artifact candidate.
type Identity struct {
	SlotID                  string `json:"slot_id"`
	BinarySHA256            string `json:"binary_sha256"`
	BinaryBytes             int64  `json:"binary_bytes"`
	CandidateManifestSHA256 string `json:"candidate_manifest_sha256"`
	SourceRevision          string `json:"source_revision"`
	SourceTreeSHA256        string `json:"source_tree_sha256"`
	GoVersion               string `json:"go_version"`
}

// VerifyResult is the read-only verification result.
type VerifyResult struct {
	Identity   Identity `json:"identity"`
	ActiveSlot string   `json:"active_slot,omitempty"`
}

// StageResult reports the immutable slot created or already present.
type StageResult struct {
	Identity Identity `json:"identity"`
	Created  bool     `json:"created"`
}

// ActivateResult reports the active pointer after activate or rollback.
type ActivateResult struct {
	Active   SlotRef  `json:"active"`
	Previous *SlotRef `json:"previous,omitempty"`
	Changed  bool     `json:"changed"`
}

var (
	ErrNoTrustedAuthority      = errors.New("releaseartifact: no trusted review authority configured")
	ErrTrustedScopeRequired    = errors.New("releaseartifact: trusted review scope is required")
	ErrReviewScopeMismatch     = errors.New("releaseartifact: review source scope does not match the trusted scope")
	ErrReviewBindingInvalid    = errors.New("releaseartifact: review module binding is missing or inconsistent with the record")
	ErrNotImplemented          = errors.New("releaseartifact: not implemented")
	ErrReleaseRootInvalid      = errors.New("releaseartifact: release root is invalid")
	ErrRootNotIsolated         = errors.New("releaseartifact: release root is not an isolated release root")
	ErrUnsafePath              = errors.New("releaseartifact: path is a reparse point or escapes the release root")
	ErrCandidateInvalid        = errors.New("releaseartifact: candidate manifest is invalid")
	ErrDecisionNotAccepted     = errors.New("releaseartifact: trusted review decision is not an accepted binding for this candidate")
	ErrDecisionDrift           = errors.New("releaseartifact: trusted review decision does not bind the supplied candidate")
	ErrBuildRecordInvalid      = errors.New("releaseartifact: trusted build record is invalid or does not bind this candidate")
	ErrVerificationUnavailable = errors.New("releaseartifact: trusted fixed verification evidence could not be read")
	ErrVerificationMissing     = errors.New("releaseartifact: trusted fixed verification evidence is missing")
	ErrVerificationDrift       = errors.New("releaseartifact: trusted fixed verification evidence does not bind the supplied candidate")
	ErrVerificationNotPassed   = errors.New("releaseartifact: trusted fixed verification has not passed for this candidate")
	ErrArtifactHash            = errors.New("releaseartifact: artifact bytes do not match the trusted build record")
	ErrProbeFailed             = errors.New("releaseartifact: artifact version probe failed")
	ErrSlotConflict            = errors.New("releaseartifact: immutable slot already exists with different content")
	ErrSlotMissing             = errors.New("releaseartifact: required slot is missing")
	ErrNothingToRollback       = errors.New("releaseartifact: no previous slot to roll back to")
	ErrStateInvalid            = errors.New("releaseartifact: active state is invalid")
)
