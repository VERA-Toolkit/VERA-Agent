// SPDX-License-Identifier: Apache-2.0

// Package releaseconsume is a non-authoritative, read-only consumer candidate
// for one isolated release root. It reads the persisted active/previous pointer
// through releaseartifact.ReadState, resolves only the active slot, and binds
// that slot to independent build-side evidence through
// buildartifact.ReadOnlyVerify. It never starts a service, executes a slot,
// writes the root, falls back to the previous slot, or grants any authority.
package releaseconsume

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

var (
	// ErrInvalidInput reports a missing or non-absolute consumer configuration.
	ErrInvalidInput = errors.New("releaseconsume: invalid input")
	// ErrNoActiveSlot reports an isolated root whose active pointer is absent.
	ErrNoActiveSlot = errors.New("releaseconsume: release root has no active slot")
	// ErrEvidenceMissing reports that no complete build-side evidence was
	// supplied for the active candidate manifest.
	ErrEvidenceMissing = errors.New("releaseconsume: no verification evidence for the active candidate manifest")
	// ErrSlotUnavailable reports a missing, non-directory or non-regular active
	// slot path inside the release root.
	ErrSlotUnavailable = errors.New("releaseconsume: active slot artifact is unavailable or not a regular file")
	// ErrActiveMismatch reports an active pointer that disagrees with the
	// independently verified build record.
	ErrActiveMismatch = errors.New("releaseconsume: active slot identity does not match the verified build record")
)

// Evidence is the independent build-side material for one candidate, produced
// by the build-side producer in a directory separate from the release root. It is verification
// input only and carries no authority, approval or producer identity.
type Evidence struct {
	ManifestPath  string
	RecordPath    string
	SourceTreeDir string
}

// Options configures one read-only resolution. EvidenceByManifest is keyed by
// the candidate manifest digest the caller expects to verify; a lookup key can
// only select verification material, never approve anything. Every identity
// field is re-derived and checked against the persisted active pointer.
type Options struct {
	ReleaseRoot        string
	EvidenceByManifest map[string]Evidence
}

// Result is the verified active slot. It deliberately carries no "fallback",
// "started" or "authorized" field: this package has no such behavior.
type Result struct {
	Active       releaseartifact.SlotRef     `json:"active"`
	ArtifactPath string                      `json:"artifact_path"`
	Record       releaseartifact.BuildRecord `json:"record"`
}

// Resolve reads only the persisted active pointer of one isolated release
// root, verifies the active slot's artifact against its independent record,
// manifest and already-materialized source tree, and checks that every active
// slot identity field equals the verified build record. A refusal never
// consults the previous slot and never modifies the root.
func Resolve(opts Options) (Result, error) {
	if strings.TrimSpace(opts.ReleaseRoot) == "" || !filepath.IsAbs(opts.ReleaseRoot) {
		return Result{}, fmt.Errorf("%w: release root must be an absolute path", ErrInvalidInput)
	}
	if len(opts.EvidenceByManifest) == 0 {
		return Result{}, fmt.Errorf("%w: verification evidence is required", ErrInvalidInput)
	}
	root := filepath.Clean(opts.ReleaseRoot)
	state, err := releaseartifact.ReadState(root)
	if err != nil {
		return Result{}, err
	}
	if state.Active == nil {
		return Result{}, ErrNoActiveSlot
	}
	active := *state.Active
	if !releaseartifact.ValidSlotID(active.SlotID) || active.SlotID != releaseartifact.SlotIDFor(active.BinarySHA256) {
		return Result{}, fmt.Errorf("%w: active slot id is malformed or does not match its binary digest", ErrActiveMismatch)
	}
	evidence, ok := opts.EvidenceByManifest[active.CandidateManifestSHA256]
	if !ok || strings.TrimSpace(evidence.ManifestPath) == "" ||
		strings.TrimSpace(evidence.RecordPath) == "" || strings.TrimSpace(evidence.SourceTreeDir) == "" {
		return Result{}, ErrEvidenceMissing
	}
	artifactPath, err := activeArtifactPath(root, active.SlotID)
	if err != nil {
		return Result{}, err
	}
	record, err := buildartifact.ReadOnlyVerify(buildartifact.VerifyOptions{
		RecordPath: evidence.RecordPath, ManifestPath: evidence.ManifestPath,
		ArtifactPath: artifactPath, SourceTreeDir: evidence.SourceTreeDir,
	})
	if err != nil {
		return Result{}, fmt.Errorf("releaseconsume: active slot verification failed: %w", err)
	}
	if err := matchActiveSlot(active, record); err != nil {
		return Result{}, err
	}
	return Result{Active: active, ArtifactPath: artifactPath, Record: record}, nil
}

func activeArtifactPath(root, slotID string) (string, error) {
	slotsPath := filepath.Join(root, releaseartifact.SlotsDirName)
	if err := requirePlainDir(slotsPath, "slots"); err != nil {
		return "", err
	}
	slotPath := filepath.Join(slotsPath, slotID)
	if err := requirePlainDir(slotPath, "active slot directory"); err != nil {
		return "", err
	}
	artifactPath := releaseartifact.SlotArtifactPath(root, slotID)
	info, err := os.Lstat(artifactPath)
	if err != nil {
		return "", fmt.Errorf("%w: active slot artifact cannot be inspected", ErrSlotUnavailable)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: active slot artifact is not a regular file", ErrSlotUnavailable)
	}
	return artifactPath, nil
}

func requirePlainDir(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: %s cannot be inspected", ErrSlotUnavailable, label)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: %s is not a plain directory", ErrSlotUnavailable, label)
	}
	return nil
}

func matchActiveSlot(active releaseartifact.SlotRef, record releaseartifact.BuildRecord) error {
	if record.SchemaVersion != buildartifact.SchemaVersion ||
		active.SlotID != releaseartifact.SlotIDFor(record.BinarySHA256) ||
		active.BinarySHA256 != record.BinarySHA256 ||
		active.CandidateManifestSHA256 != record.CandidateManifestSHA256 ||
		active.SourceRevision != record.SourceRevision ||
		active.SourceTreeSHA256 != record.SourceTreeSHA256 ||
		active.GoVersion != record.GoVersion {
		return fmt.Errorf("%w: record %s/%s does not bind active slot %s",
			ErrActiveMismatch, record.CandidateManifestSHA256, record.BinarySHA256, active.SlotID)
	}
	return nil
}
