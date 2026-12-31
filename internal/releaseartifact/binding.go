// SPDX-License-Identifier: Apache-2.0

package releaseartifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

var (
	sha256Pattern         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	revisionPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	goVersionPattern      = regexp.MustCompile(`^go[0-9][0-9A-Za-z._+-]*$`)
	evidenceSHA256Pattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	slotIDPattern         = regexp.MustCompile(`^slot-[0-9a-f]{16}$`)
	candidateLimit        = m3review.MaxCandidateManifestBytes
)

func slotIDFor(binarySHA256 string) string {
	if len(binarySHA256) < 16 {
		return ""
	}
	return "slot-" + binarySHA256[:16]
}

// SlotIDFor is the single source of the slot identity rule: the first 16 hex
// characters of the binary digest. Read-only consumers must use this instead of
// restating the format.
func SlotIDFor(binarySHA256 string) string { return slotIDFor(binarySHA256) }

// ValidSlotID reports whether value has the canonical slot-id form.
func ValidSlotID(value string) bool { return slotIDPattern.MatchString(value) }

// SlotArtifactPath is the single source of the active-slot artifact location
// inside an isolated release root. Callers remain responsible for their own
// plain-directory and regular-file checks.
func SlotArtifactPath(root, slotID string) string {
	return filepath.Join(root, SlotsDirName, slotID, SlotBinaryName)
}

func isLowerHexSHA256(value string) bool {
	return sha256Pattern.MatchString(value)
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// loadCandidateManifest strictly decodes and canonicalises one candidate
// manifest, returning the existing m3workspace CandidateKey. It accepts exactly
// the same single-repository, no-gitlink candidate shape as m3review.
func loadCandidateManifest(path string) (m3workspace.CandidateKey, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: manifest cannot be read: %w", ErrCandidateInvalid, err)
	}
	if len(raw) == 0 || len(raw) > candidateLimit {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: manifest is empty or exceeds %d bytes", ErrCandidateInvalid, candidateLimit)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var manifest m3workspace.CandidateManifest
	if err := dec.Decode(&manifest); err != nil {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: manifest cannot be decoded", ErrCandidateInvalid)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: manifest must be exactly one JSON object", ErrCandidateInvalid)
	}
	canonical, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: manifest cannot be canonicalised", ErrCandidateInvalid)
	}
	candidate := m3workspace.Candidate{
		TaskID:         manifest.TaskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   canonical,
	}
	if _, err := candidate.Manifest(); err != nil {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: %w", ErrCandidateInvalid, err)
	}
	if !manifest.SingleRepo || manifest.GitlinkBumpIncluded || manifest.RepoRef == "" || manifest.WriteSetDigest == "" || !isLowerHexSHA256(manifest.DiffSHA256) {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: candidate must be single-repo, without gitlink bump, and carry repo/write-set/diff bindings", ErrCandidateInvalid)
	}
	key := candidate.Key()
	if key.Zero() || key.ManifestSHA256 == "" {
		return m3workspace.CandidateKey{}, nil, fmt.Errorf("%w: candidate key is empty", ErrCandidateInvalid)
	}
	return key, canonical, nil
}

func validateBuildRecord(record BuildRecord, key m3workspace.CandidateKey) error {
	if record.SchemaVersion != schemaVersion {
		return fmt.Errorf("%w: unsupported build record schema version %d", ErrBuildRecordInvalid, record.SchemaVersion)
	}
	if record.CandidateManifestSHA256 != key.ManifestSHA256 || !isLowerHexSHA256(record.CandidateManifestSHA256) {
		return fmt.Errorf("%w: build record is not bound to this candidate manifest", ErrBuildRecordInvalid)
	}
	if !revisionPattern.MatchString(record.SourceRevision) {
		return fmt.Errorf("%w: source revision is missing or outside the safe identifier alphabet", ErrBuildRecordInvalid)
	}
	if !isLowerHexSHA256(record.SourceTreeSHA256) {
		return fmt.Errorf("%w: source tree digest must be 64 lowercase hex characters", ErrBuildRecordInvalid)
	}
	if !goVersionPattern.MatchString(record.GoVersion) {
		return fmt.Errorf("%w: Go version is missing or malformed", ErrBuildRecordInvalid)
	}
	if !isLowerHexSHA256(record.BinarySHA256) || record.BinaryBytes <= 0 {
		return fmt.Errorf("%w: binary digest or byte length is invalid", ErrBuildRecordInvalid)
	}
	return nil
}

// trustedBinding asks only the injected authority for the existing human
// review source and independent build record. No accept document, path or
// version string from the caller is consulted as authority. The source must
// have been read under the separately injected trusted scope and must carry a
// controlled-change module binding consistent with the record; a legacy
// free-standing caller accept is refused.
func (s *Store) trustedBinding(ctx context.Context, key m3workspace.CandidateKey) (BuildRecord, error) {
	if s.authority == nil {
		return BuildRecord{}, ErrNoTrustedAuthority
	}
	source, err := s.authority.ReviewDecision(ctx, key)
	if err != nil {
		return BuildRecord{}, fmt.Errorf("%w: %w", ErrDecisionNotAccepted, err)
	}
	if err := validateReviewSource(source, key, s.trustedScope); err != nil {
		return BuildRecord{}, err
	}
	build, err := s.authority.BuildRecord(ctx, key)
	if err != nil {
		return BuildRecord{}, fmt.Errorf("%w: %w", ErrBuildRecordInvalid, err)
	}
	if err := validateBuildRecord(build, key); err != nil {
		return BuildRecord{}, err
	}
	return build, nil
}

// trustedFixedVerification asks the injected authority for the latest
// fixed-verification result of one exact candidate. A fixed-verification pass
// is a necessary release condition in addition to the review and build
// predicates, never a replacement for either. The freshness rules are the
// existing m3verify rules: the result must bind the exact candidate key
// (Binds) and Passed() must hold (OutcomePassed, no unresolved entries and
// CandidateStillCurrent). No wall-clock age limit, caller boolean or cached
// pass is introduced here; a failed, cancelled, timed-out, not-run or unknown
// outcome is refused by Passed().
func (s *Store) trustedFixedVerification(ctx context.Context, key m3workspace.CandidateKey) error {
	if s.authority == nil {
		return ErrNoTrustedAuthority
	}
	result, err := s.authority.FixedVerification(ctx, key)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerificationUnavailable, err)
	}
	if result.ResultSHA256 == "" {
		return ErrVerificationMissing
	}
	if !result.Passed() {
		return fmt.Errorf("%w: outcome=%q unresolved=%d candidate_still_current=%t",
			ErrVerificationNotPassed, result.Outcome, len(result.Unresolved), result.CandidateStillCurrent)
	}
	if !result.Binds(key) || result.TaskID != key.TaskID {
		return fmt.Errorf("%w: verification candidate key differs from the supplied candidate", ErrVerificationDrift)
	}
	return nil
}

// validateReviewSource enforces the review-source predicate: the source
// was read under the independently injected trusted scope, carries a valid
// accepted record bound to exactly key, and has a module binding whose record
// and evidence digests match the record.
func validateReviewSource(source ReviewSource, key m3workspace.CandidateKey, trustedScope sessioninput.Scope) error {
	if trustedScope == "" || source.Scope != trustedScope {
		return ErrReviewScopeMismatch
	}
	record := source.Record
	if err := record.Validate(); err != nil {
		return fmt.Errorf("%w: stored decision is invalid: %w", ErrDecisionNotAccepted, err)
	}
	if record.Decision != m3review.DecisionAccept {
		return fmt.Errorf("%w: decision is %q, not accept", ErrDecisionNotAccepted, record.Decision)
	}
	if !record.Binds(key) {
		return ErrDecisionDrift
	}
	if record.Candidate.ManifestSHA256 != key.ManifestSHA256 || sha256HexBytes(record.CandidateManifest) != key.ManifestSHA256 {
		return ErrDecisionDrift
	}
	return validateModuleBinding(source.Binding, record, key)
}

// validateModuleBinding checks the durable controlled-change binding returned
// with the record. Record.Validate proves only the record's internal
// consistency; this check proves it is the same module-bound review decision
// whose five-class evidence packet was recorded in agent.cc_review_bindings.
func validateModuleBinding(binding controlledchange.ReviewBinding, record m3review.Record, key m3workspace.CandidateKey) error {
	if binding.SchemaVersion != controlledchange.SchemaVersion || !binding.Bound {
		return fmt.Errorf("%w: module binding is absent, unbound or has an unsupported schema", ErrReviewBindingInvalid)
	}
	if binding.TaskID != record.Candidate.TaskID || binding.OperationID != record.OperationID || binding.DecisionID != record.DecisionID {
		return fmt.Errorf("%w: module binding identifiers differ from the review record", ErrReviewBindingInvalid)
	}
	if binding.Candidate != record.Candidate || binding.Candidate != key {
		return fmt.Errorf("%w: module binding candidate differs from the review record", ErrReviewBindingInvalid)
	}
	if binding.Decision != record.Decision || binding.Decision != m3review.DecisionAccept {
		return fmt.Errorf("%w: module binding decision differs from the accepted review record", ErrReviewBindingInvalid)
	}
	if binding.RecordSHA256 == "" || binding.RecordSHA256 != record.RecordSHA256 {
		return fmt.Errorf("%w: module binding record digest differs from the review record", ErrReviewBindingInvalid)
	}
	if !evidenceSHA256Pattern.MatchString(binding.EvidenceSHA256) {
		return fmt.Errorf("%w: module binding evidence digest is missing or malformed", ErrReviewBindingInvalid)
	}
	return validateBoundEvidence(binding, record, key)
}

// boundReviewPacket mirrors the canonical five-class summary the
// controlled-change module writes as the content of each accepted EvidenceRef.
// The snapshot digest embedded in every class must equal the binding's
// EvidenceSHA256.
type boundReviewPacket struct {
	Class          string                   `json:"class"`
	Status         string                   `json:"status"`
	Digest         string                   `json:"digest,omitempty"`
	Candidate      m3workspace.CandidateKey `json:"candidate"`
	EvidenceSHA256 string                   `json:"evidence_sha256"`
}

// validateBoundEvidence proves the binding's five evidence references are the
// same class refs and content digests as the review record's Evidence, and that
// the evidence snapshot digest recorded in the binding is the one each class
// packet names.
func validateBoundEvidence(binding controlledchange.ReviewBinding, record m3review.Record, key m3workspace.CandidateKey) error {
	expectedKinds := m3review.EvidenceKinds()
	if len(record.Evidence) != len(expectedKinds) || len(binding.EvidenceRefs) != len(expectedKinds) {
		return fmt.Errorf("%w: module-bound accept must carry exactly the five evidence classes", ErrReviewBindingInvalid)
	}
	allowed := make(map[m3review.EvidenceKind]bool, len(expectedKinds))
	for _, kind := range expectedKinds {
		allowed[kind] = true
	}
	recordRefs := make(map[m3review.EvidenceKind]m3review.EvidenceRef, len(record.Evidence))
	for _, ref := range record.Evidence {
		if !allowed[ref.Kind] {
			return fmt.Errorf("%w: review record carries an unknown evidence class", ErrReviewBindingInvalid)
		}
		if _, duplicate := recordRefs[ref.Kind]; duplicate {
			return fmt.Errorf("%w: review record carries a duplicate evidence class", ErrReviewBindingInvalid)
		}
		recordRefs[ref.Kind] = ref
	}
	seen := make(map[m3review.EvidenceKind]bool, len(expectedKinds))
	for _, bound := range binding.EvidenceRefs {
		kind := m3review.EvidenceKind(string(bound.Kind))
		if !allowed[kind] || seen[kind] {
			return fmt.Errorf("%w: module binding evidence classes are incomplete or duplicated", ErrReviewBindingInvalid)
		}
		seen[kind] = true
		recordRef, ok := recordRefs[kind]
		if !ok || bound.Ref == "" || bound.Ref != recordRef.Ref {
			return fmt.Errorf("%w: module binding evidence reference differs from the review record", ErrReviewBindingInvalid)
		}
		if bound.SHA256 != sha256HexBytes([]byte(recordRef.Content)) {
			return fmt.Errorf("%w: module binding evidence content digest differs from the review record", ErrReviewBindingInvalid)
		}
		packet, err := decodeBoundReviewPacket(recordRef.Content)
		if err != nil {
			return fmt.Errorf("%w: review record evidence class is not a canonical module packet", ErrReviewBindingInvalid)
		}
		if packet.Class != string(kind) || packet.Status != controlledchange.EvidenceStatusPresent ||
			packet.Candidate != key || packet.Digest == "" || packet.EvidenceSHA256 != binding.EvidenceSHA256 {
			return fmt.Errorf("%w: review record evidence packet disagrees with the module binding", ErrReviewBindingInvalid)
		}
	}
	return nil
}

func decodeBoundReviewPacket(content string) (boundReviewPacket, error) {
	var packet boundReviewPacket
	dec := json.NewDecoder(strings.NewReader(content))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&packet); err != nil {
		return boundReviewPacket{}, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return boundReviewPacket{}, fmt.Errorf("review evidence packet must be exactly one JSON object")
	}
	return packet, nil
}

func buildRecordFromRef(ref SlotRef, binaryBytes int64) BuildRecord {
	return BuildRecord{
		SchemaVersion:           schemaVersion,
		CandidateManifestSHA256: ref.CandidateManifestSHA256,
		SourceRevision:          ref.SourceRevision,
		SourceTreeSHA256:        ref.SourceTreeSHA256,
		GoVersion:               ref.GoVersion,
		BinarySHA256:            ref.BinarySHA256,
		BinaryBytes:             binaryBytes,
	}
}

func identityFor(br BuildRecord) Identity {
	return Identity{
		SlotID:                  slotIDFor(br.BinarySHA256),
		BinarySHA256:            br.BinarySHA256,
		BinaryBytes:             br.BinaryBytes,
		CandidateManifestSHA256: br.CandidateManifestSHA256,
		SourceRevision:          br.SourceRevision,
		SourceTreeSHA256:        br.SourceTreeSHA256,
		GoVersion:               br.GoVersion,
	}
}

func (id Identity) slotRef() SlotRef {
	return SlotRef{
		SlotID:                  id.SlotID,
		BinarySHA256:            id.BinarySHA256,
		CandidateManifestSHA256: id.CandidateManifestSHA256,
		SourceRevision:          id.SourceRevision,
		SourceTreeSHA256:        id.SourceTreeSHA256,
		GoVersion:               id.GoVersion,
	}
}

func validateSlotRef(ref *SlotRef) error {
	if ref == nil {
		return fmt.Errorf("%w: nil slot reference", ErrStateInvalid)
	}
	if !slotIDPattern.MatchString(ref.SlotID) || ref.SlotID != slotIDFor(ref.BinarySHA256) {
		return fmt.Errorf("%w: slot id is malformed or does not match the binary digest", ErrStateInvalid)
	}
	if !isLowerHexSHA256(ref.BinarySHA256) || !isLowerHexSHA256(ref.CandidateManifestSHA256) || !isLowerHexSHA256(ref.SourceTreeSHA256) ||
		!revisionPattern.MatchString(ref.SourceRevision) || !goVersionPattern.MatchString(ref.GoVersion) {
		return fmt.Errorf("%w: slot reference carries an invalid identity field", ErrStateInvalid)
	}
	return nil
}

// hashFileDescriptor hashes exactly the bytes read from one already-opened
// regular file, returning the digest and byte count.
func hashRegularFile(file *os.File, limit int64) (string, int64, error) {
	info, err := file.Stat()
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("not a regular file")
	}
	hasher := sha256.New()
	written, err := io.Copy(hasher, file)
	if err != nil {
		return "", 0, err
	}
	if limit > 0 && written != limit {
		return hex.EncodeToString(hasher.Sum(nil)), written, fmt.Errorf("byte length %d does not match expected %d", written, limit)
	}
	return hex.EncodeToString(hasher.Sum(nil)), written, nil
}

func probeTimeout(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 5*time.Second)
}
