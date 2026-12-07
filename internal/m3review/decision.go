// SPDX-License-Identifier: Apache-2.0

package m3review

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// SchemaVersion is the compiled review decision schema version. A consumer or
// store that does not recognise the version refuses the record.
const SchemaVersion = 1

// Bounds on caller-supplied record fields. They are storage and audit bounds,
// not a security boundary.
const (
	maxOperationIDBytes = 256
	maxEvidenceRefBytes = 512
	maxReasonBytes      = 2000
	maxActorBytes       = 256
	// MaxCandidateManifestBytes bounds the candidate manifest document. The
	// review HTTP body bound is derived from this plus the evidence bounds.
	MaxCandidateManifestBytes = 1 << 20
	// MaxEvidenceContentBytes bounds the evidence content of one mandatory class
	// (the review packet text shown for that class).
	MaxEvidenceContentBytes = 64 << 10
	// MaxEvidenceContentTotalBytes bounds the evidence content of the whole
	// decision. Five classes at their per-class bound would exceed it.
	MaxEvidenceContentTotalBytes = 256 << 10
)

// ErrInvalid reports an incomplete or inconsistent review decision. Callers
// classify it with errors.Is, never by matching error text.
var ErrInvalid = errors.New("m3review: review decision is invalid")

// EvidenceKind is the closed vocabulary of the five mandatory human-review
// evidence classes (grill decision D8).
type EvidenceKind string

const (
	// EvidenceCandidateBaselineDiff is the candidate, baseline and diff class.
	EvidenceCandidateBaselineDiff EvidenceKind = "candidate_baseline_diff"
	// EvidencePrecheck is the deterministic and semantic precheck class.
	EvidencePrecheck EvidenceKind = "precheck"
	// EvidenceVerification is the step-by-step fixed-verification class.
	EvidenceVerification EvidenceKind = "verification"
	// EvidenceUnknownCleanupCost is the unknown/cleanup/cost class.
	EvidenceUnknownCleanupCost EvidenceKind = "unknown_cleanup_cost"
	// EvidenceLimitsUncovered is the limits and uncovered-items class.
	EvidenceLimitsUncovered EvidenceKind = "limits_uncovered"
)

// evidenceKinds is the compiled order of the five mandatory classes.
var evidenceKinds = []EvidenceKind{
	EvidenceCandidateBaselineDiff,
	EvidencePrecheck,
	EvidenceVerification,
	EvidenceUnknownCleanupCost,
	EvidenceLimitsUncovered,
}

// Valid reports whether k is one of the five mandatory evidence classes.
func (k EvidenceKind) Valid() bool {
	for _, known := range evidenceKinds {
		if k == known {
			return true
		}
	}
	return false
}

// EvidenceKinds returns a copy of the five mandatory evidence classes.
func EvidenceKinds() []EvidenceKind {
	return append([]EvidenceKind(nil), evidenceKinds...)
}

// Decision is the human verdict on the candidate.
type Decision string

const (
	// DecisionAccept accepts the candidate. It is not a commit, push, deploy or
	// publication: it records the human verdict only.
	DecisionAccept Decision = "accept"
	// DecisionReject rejects the candidate.
	DecisionReject Decision = "reject"
)

// Valid reports whether d is a known verdict.
func (d Decision) Valid() bool { return d == DecisionAccept || d == DecisionReject }

// EvidenceRef is one opaque reference to an evidence document the human saw,
// plus the optional bounded content of that evidence class. The reference is
// always required and stays an identifier or digest; the content is the review
// packet text the human reviewed, which the Agent stores and returns so the
// review face can show it. Content is transparent packet text: the Agent never
// resolves a reference, fetches a body, labels a source or invents content.
type EvidenceRef struct {
	Kind    EvidenceKind `json:"kind"`
	Ref     string       `json:"ref"`
	Content string       `json:"content,omitempty"`
}

// Record is the durable human review decision. It binds the candidate by its
// content-addressed key and by the exact canonical candidate manifest document,
// so a changed candidate can never be read as the decided one.
type Record struct {
	SchemaVersion int                      `json:"schema_version"`
	DecisionID    string                   `json:"decision_id"`
	OperationID   string                   `json:"operation_id"`
	RequestSHA256 string                   `json:"request_sha256"`
	Candidate     m3workspace.CandidateKey `json:"candidate"`
	// CandidateManifest is the canonical candidate manifest document, byte for
	// byte the document Candidate.ManifestSHA256 covers.
	CandidateManifest json.RawMessage `json:"candidate_manifest"`
	Evidence          []EvidenceRef   `json:"evidence"`
	Decision          Decision        `json:"decision"`
	Reason            string          `json:"reason,omitempty"`
	Actor             string          `json:"actor"`
	DecidedAt         string          `json:"decided_at"`
	RecordSHA256      string          `json:"record_sha256"`
}

// CreateRequest is one human decision as supplied to the domain. Actor and the
// decision time are supplied by the trusted host, never by the caller's body.
type CreateRequest struct {
	OperationID       string
	CandidateManifest []byte
	Evidence          []EvidenceRef
	Decision          Decision
	Reason            string
	Actor             string
}

// NewRecord validates one humane decision request and materialises the durable
// record. The candidate manifest is canonicalised before it is hashed, so two
// equivalent encodings name the same candidate. The decision time is normalised
// to UTC microsecond precision (the precision of PostgreSQL timestamptz) so the
// stored record and its read-back are reproducible.
//
// Accept requires at least one reference and its content in each of the five
// mandatory evidence classes (D8: a candidate must not be shown as acceptable
// while one class is missing or its content is not available). Reject requires
// a non-empty reason and may carry no evidence because a human may reject
// before every class is available. Neither decision has a commit, push, deploy
// or publication side effect.
func NewRecord(req CreateRequest, now time.Time) (Record, error) {
	canonical, key, err := canonicalCandidate(req.CandidateManifest)
	if err != nil {
		return Record{}, err
	}
	operationID := strings.TrimSpace(req.OperationID)
	if operationID == "" || len(operationID) > maxOperationIDBytes {
		return Record{}, fmt.Errorf("%w: operation id must be 1-%d non-space characters", ErrInvalid, maxOperationIDBytes)
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" || len(actor) > maxActorBytes {
		return Record{}, fmt.Errorf("%w: actor must be 1-%d non-space characters", ErrInvalid, maxActorBytes)
	}
	if !req.Decision.Valid() {
		return Record{}, fmt.Errorf("%w: decision must be accept or reject", ErrInvalid)
	}
	evidence, err := canonicalEvidence(req.Evidence, req.Decision)
	if err != nil {
		return Record{}, err
	}
	if len(evidence) == 0 {
		// Keep an empty evidence set as nil so the stored document, its digest
		// and its JSON round-trip are identical across backends.
		evidence = nil
	}
	reason := req.Reason
	if len(reason) > maxReasonBytes {
		return Record{}, fmt.Errorf("%w: reason exceeds %d bytes", ErrInvalid, maxReasonBytes)
	}
	if req.Decision == DecisionReject && strings.TrimSpace(reason) == "" {
		return Record{}, fmt.Errorf("%w: a rejection requires a reason", ErrInvalid)
	}

	decisionID, err := newDecisionID()
	if err != nil {
		return Record{}, fmt.Errorf("m3review: generate decision id: %w", err)
	}
	record := Record{
		SchemaVersion:     SchemaVersion,
		DecisionID:        decisionID,
		OperationID:       operationID,
		RequestSHA256:     requestDigest(key, evidence, req.Decision, reason, actor),
		Candidate:         key,
		CandidateManifest: json.RawMessage(canonical),
		Evidence:          evidence,
		Decision:          req.Decision,
		Reason:            reason,
		Actor:             actor,
		DecidedAt:         now.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
	}
	record.RecordSHA256 = record.digest()
	if err := record.Validate(); err != nil {
		return Record{}, err
	}
	return record, nil
}

// Validate re-checks a materialised record. Stores call it before writing so a
// malformed record cannot become a durable fact.
func (r *Record) Validate() error {
	if r == nil {
		return fmt.Errorf("%w: record is nil", ErrInvalid)
	}
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema version %d", ErrInvalid, r.SchemaVersion)
	}
	if r.DecisionID == "" || r.OperationID == "" || r.Actor == "" || r.DecidedAt == "" {
		return fmt.Errorf("%w: identifying fields are missing", ErrInvalid)
	}
	if r.Candidate.Zero() || r.Candidate.ManifestSHA256 == "" {
		return fmt.Errorf("%w: candidate key is missing", ErrInvalid)
	}
	canonical, key, err := canonicalCandidate(r.CandidateManifest)
	if err != nil {
		return err
	}
	if len(canonical) != len(r.CandidateManifest) || sha256Hex(canonical) != r.Candidate.ManifestSHA256 {
		return fmt.Errorf("%w: candidate manifest does not match its digest", ErrInvalid)
	}
	if key != r.Candidate {
		return fmt.Errorf("%w: candidate key does not match the manifest", ErrInvalid)
	}
	if !r.Decision.Valid() {
		return fmt.Errorf("%w: decision must be accept or reject", ErrInvalid)
	}
	if _, err := canonicalEvidence(r.Evidence, r.Decision); err != nil {
		return err
	}
	if r.Decision == DecisionReject && strings.TrimSpace(r.Reason) == "" {
		return fmt.Errorf("%w: a rejection requires a reason", ErrInvalid)
	}
	if r.RequestSHA256 == "" || r.RecordSHA256 == "" {
		return fmt.Errorf("%w: digests are missing", ErrInvalid)
	}
	if r.digest() != r.RecordSHA256 {
		return fmt.Errorf("%w: record digest does not match the record", ErrInvalid)
	}
	return nil
}

// Binds reports whether the record is bound to exactly key. A zero key never
// binds.
func (r *Record) Binds(key m3workspace.CandidateKey) bool {
	return r != nil && !key.Zero() && r.Candidate == key
}

// BindsCandidate reports whether the record still describes candidate.
func (r *Record) BindsCandidate(candidate *m3workspace.Candidate) bool {
	if r == nil || candidate == nil {
		return false
	}
	return r.Binds(candidate.Key())
}

// Stale reports whether the record must be shown as invalid for the current
// candidate key. A zero key is not a live candidate, so it cannot make a record
// stale; the caller must read by an actual candidate key instead.
func (r *Record) Stale(current m3workspace.CandidateKey) bool {
	if r == nil || current.Zero() {
		return false
	}
	return !r.Binds(current)
}

// canonicalCandidate decodes one candidate manifest document, re-encodes it in
// the canonical m3workspace form and returns the canonical bytes with the
// candidate key they bind. The manifest is not trusted: unknown fields, a
// non-single-repository manifest and a manifest that already includes a gitlink
// bump are refused.
func canonicalCandidate(raw []byte) ([]byte, m3workspace.CandidateKey, error) {
	var zero m3workspace.CandidateKey
	if len(raw) == 0 {
		return nil, zero, fmt.Errorf("%w: candidate manifest is empty", ErrInvalid)
	}
	if len(raw) > MaxCandidateManifestBytes {
		return nil, zero, fmt.Errorf("%w: candidate manifest exceeds %d bytes", ErrInvalid, MaxCandidateManifestBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var manifest m3workspace.CandidateManifest
	if err := dec.Decode(&manifest); err != nil {
		return nil, zero, fmt.Errorf("%w: candidate manifest cannot be decoded", ErrInvalid)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, zero, fmt.Errorf("%w: candidate manifest must be exactly one JSON object", ErrInvalid)
	}
	canonical, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, zero, fmt.Errorf("%w: candidate manifest cannot be encoded", ErrInvalid)
	}
	candidate := m3workspace.Candidate{
		TaskID:         manifest.TaskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   canonical,
	}
	if _, err := candidate.Manifest(); err != nil {
		return nil, zero, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !manifest.SingleRepo || manifest.GitlinkBumpIncluded {
		return nil, zero, fmt.Errorf("%w: candidate must be a single-repository candidate without a gitlink bump", ErrInvalid)
	}
	if manifest.RepoRef == "" || manifest.WriteSetDigest == "" {
		return nil, zero, fmt.Errorf("%w: candidate manifest is missing the repository or write-set binding", ErrInvalid)
	}
	if !isSHA256Hex(manifest.DiffSHA256) {
		return nil, zero, fmt.Errorf("%w: candidate diff digest is not a sha256 hex digest", ErrInvalid)
	}
	key := candidate.Key()
	if key.Zero() {
		return nil, zero, fmt.Errorf("%w: candidate key is empty", ErrInvalid)
	}
	return canonical, key, nil
}

// canonicalEvidence validates, sorts and de-duplicates evidence references. The
// accept decision requires the five mandatory classes with both a reference and
// its content; reject requires no evidence because a human may reject before
// every class is available. Content bounds are enforced on every decision, so
// an oversized packet is refused rather than silently stored.
func canonicalEvidence(refs []EvidenceRef, decision Decision) ([]EvidenceRef, error) {
	evidence := make([]EvidenceRef, 0, len(refs))
	// Duplicate detection is by (kind, ref): the reference names the document,
	// so the same class and reference may not appear twice even with different
	// content.
	seen := make(map[evidenceKey]bool, len(refs))
	classContent := make(map[EvidenceKind]int, len(evidenceKinds))
	totalContent := 0
	for _, ref := range refs {
		if !ref.Kind.Valid() {
			return nil, fmt.Errorf("%w: evidence kind %q is not one of the five mandatory classes", ErrInvalid, string(ref.Kind))
		}
		trimmed := strings.TrimSpace(ref.Ref)
		if trimmed == "" || len(trimmed) > maxEvidenceRefBytes {
			return nil, fmt.Errorf("%w: evidence reference must be 1-%d non-space characters", ErrInvalid, maxEvidenceRefBytes)
		}
		ref.Ref = trimmed
		if len(ref.Content) > MaxEvidenceContentBytes {
			return nil, fmt.Errorf("%w: evidence content for class %q exceeds %d bytes", ErrInvalid, string(ref.Kind), MaxEvidenceContentBytes)
		}
		classContent[ref.Kind] += len(ref.Content)
		if classContent[ref.Kind] > MaxEvidenceContentBytes {
			return nil, fmt.Errorf("%w: evidence content for class %q exceeds the %d-byte class bound", ErrInvalid, string(ref.Kind), MaxEvidenceContentBytes)
		}
		totalContent += len(ref.Content)
		if totalContent > MaxEvidenceContentTotalBytes {
			return nil, fmt.Errorf("%w: evidence content exceeds the %d-byte total bound", ErrInvalid, MaxEvidenceContentTotalBytes)
		}
		key := evidenceKey{kind: ref.Kind, ref: ref.Ref}
		if seen[key] {
			return nil, fmt.Errorf("%w: duplicate evidence reference", ErrInvalid)
		}
		seen[key] = true
		evidence = append(evidence, ref)
	}
	sort.Slice(evidence, func(i, j int) bool {
		if evidence[i].Kind != evidence[j].Kind {
			return evidence[i].Kind < evidence[j].Kind
		}
		return evidence[i].Ref < evidence[j].Ref
	})
	if decision == DecisionAccept {
		for _, kind := range evidenceKinds {
			if !hasEvidenceKind(evidence, kind) {
				return nil, fmt.Errorf("%w: an accept decision requires evidence in every mandatory class; %q is missing", ErrInvalid, string(kind))
			}
			if !hasEvidenceContent(evidence, kind) {
				return nil, fmt.Errorf("%w: an accept decision requires the content of every mandatory evidence class; %q is missing its content", ErrInvalid, string(kind))
			}
		}
	}
	if decision == DecisionAccept && len(evidence) < len(evidenceKinds) {
		// The per-class loop above already refuses this; keep the guard explicit
		// so a future change to the class list cannot weaken the minimum.
		return nil, fmt.Errorf("%w: an accept decision requires all five evidence classes", ErrInvalid)
	}
	return evidence, nil
}

// evidenceKey is the identity of one supplied evidence reference: the class and
// the opaque reference. Content is packet text, not part of the identity.
type evidenceKey struct {
	kind EvidenceKind
	ref  string
}

// hasEvidenceKind reports whether at least one reference has kind.
func hasEvidenceKind(evidence []EvidenceRef, kind EvidenceKind) bool {
	for _, ref := range evidence {
		if ref.Kind == kind {
			return true
		}
	}
	return false
}

// hasEvidenceContent reports whether at least one reference of kind carries
// non-blank content. An accept needs both an identifier and readable content per
// mandatory class, so a ref-only packet cannot gate an acceptance.
func hasEvidenceContent(evidence []EvidenceRef, kind EvidenceKind) bool {
	for _, ref := range evidence {
		if ref.Kind == kind && strings.TrimSpace(ref.Content) != "" {
			return true
		}
	}
	return false
}

// requestDigest is the idempotency fingerprint of the supplied decision facts.
// The same operation id with the same fingerprint is a replay; a different
// fingerprint is a conflict.
func requestDigest(key m3workspace.CandidateKey, evidence []EvidenceRef, decision Decision, reason, actor string) string {
	facts := struct {
		CandidateManifestSHA256 string        `json:"candidate_manifest_sha256"`
		Evidence                []EvidenceRef `json:"evidence"`
		Decision                Decision      `json:"decision"`
		Reason                  string        `json:"reason"`
		Actor                   string        `json:"actor"`
	}{key.ManifestSHA256, evidence, decision, reason, actor}
	body, err := json.Marshal(facts)
	if err != nil {
		return ""
	}
	return "sha256:" + hex.EncodeToString(sha256Sum(body))
}

// digest is the canonical digest of the record without its own digest field.
func (r *Record) digest() string {
	doc := *r
	doc.RecordSHA256 = ""
	body, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	return "sha256:" + hex.EncodeToString(sha256Sum(body))
}

// sha256Hex returns the lowercase hex SHA-256 of body.
func sha256Hex(body []byte) string {
	return hex.EncodeToString(sha256Sum(body))
}

func sha256Sum(body []byte) []byte {
	sum := sha256.Sum256(body)
	return sum[:]
}

// isSHA256Hex reports whether s is a lowercase 64-hex-digit SHA-256 digest.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// newDecisionID returns a random version-4 UUID in canonical text form.
func newDecisionID() (string, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", err
	}
	return storeid.FormatUUID(raw), nil
}
