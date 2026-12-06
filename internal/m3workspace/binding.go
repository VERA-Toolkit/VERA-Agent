// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"encoding/json"
	"errors"
	"fmt"
)

// CandidateKey is the content-addressed identity of one published candidate. A
// precheck result, a fixed-verification result or a review decision records this
// key and compares it with the live candidate: when any bound fact changes (a new
// diff, a new write set, a new manifest), the old result no longer binds and must
// not be shown as valid for the new candidate (grill decisions D4/D5/D8/D9).
//
// The key is derived only from the candidate manifest, which is itself a
// deterministic document. It is a value, not a handle: it can be persisted and
// compared across restarts.
type CandidateKey struct {
	TaskID         string `json:"task_id"`
	BaselineCommit string `json:"baseline_commit"`
	RepoRef        string `json:"repo_ref"`
	WriteSetDigest string `json:"write_set_digest"`
	DiffSHA256     string `json:"diff_sha256"`
	// ManifestSHA256 is the lowercase hex SHA-256 of the canonical manifest
	// bytes (Candidate.ManifestJSON), so every manifest field is covered.
	ManifestSHA256 string `json:"manifest_sha256"`
}

// Zero reports whether the key names no candidate. A zero key never binds.
func (k CandidateKey) Zero() bool {
	return k == CandidateKey{}
}

// Key returns the content-addressed identity of this candidate.
func (c *Candidate) Key() CandidateKey {
	if c == nil {
		return CandidateKey{}
	}
	return CandidateKey{
		TaskID:         c.TaskID,
		BaselineCommit: c.BaselineCommit,
		RepoRef:        c.RepoRef,
		WriteSetDigest: manifestWriteSetDigest(c.ManifestJSON),
		DiffSHA256:     c.DiffSHA256,
		ManifestSHA256: sha256Hex(c.ManifestJSON),
	}
}

// manifestWriteSetDigest reads the write-set digest from the canonical manifest
// bytes. The complete manifest bytes are already covered by ManifestSHA256; this
// field is repeated in the key so a consumer can compare the write-set contract
// without decoding the whole document.
func manifestWriteSetDigest(manifestJSON []byte) string {
	if len(manifestJSON) == 0 {
		return ""
	}
	var manifest CandidateManifest
	if err := json.Unmarshal(manifestJSON, &manifest); err != nil {
		return ""
	}
	return manifest.WriteSetDigest
}

// Binds reports whether the given key is exactly this candidate's identity. A nil
// candidate or a zero key never binds.
func (c *Candidate) Binds(key CandidateKey) bool {
	if c == nil || key.Zero() {
		return false
	}
	return c.Key() == key
}

// Manifest decodes the candidate manifest document. It is a read-only view for
// precheck, verification and review consumers; it refuses an unknown schema
// version rather than guessing the meaning of a newer document.
func (c *Candidate) Manifest() (CandidateManifest, error) {
	if c == nil || len(c.ManifestJSON) == 0 {
		return CandidateManifest{}, fmt.Errorf("%w: candidate manifest is empty", ErrCandidateInvalid)
	}
	var manifest CandidateManifest
	if err := json.Unmarshal(c.ManifestJSON, &manifest); err != nil {
		return CandidateManifest{}, fmt.Errorf("%w: candidate manifest cannot be decoded", ErrCandidateInvalid)
	}
	if manifest.SchemaVersion != candidateManifestSchemaVersion {
		return CandidateManifest{}, fmt.Errorf("%w: unsupported candidate manifest schema version %d", ErrCandidateInvalid, manifest.SchemaVersion)
	}
	if manifest.TaskID == "" || manifest.BaselineCommit == "" {
		return CandidateManifest{}, fmt.Errorf("%w: candidate manifest is missing its task or baseline", ErrCandidateInvalid)
	}
	return manifest, nil
}

// ErrCandidateKeyMismatch reports an operation whose candidate binding no longer
// matches the live candidate.
var ErrCandidateKeyMismatch = errors.New("m3workspace: candidate key does not match the live candidate")
