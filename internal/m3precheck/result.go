// SPDX-License-Identifier: Apache-2.0

package m3precheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// schemaVersion is the compiled precheck result schema version.
const schemaVersion = 1

// ErrRequestInvalid reports an incomplete host precheck request.
var ErrRequestInvalid = errors.New("m3precheck: request is invalid")

// ErrReviewerMissing reports a missing semantic review seam. D4 requires the
// read-only semantic half; a precheck cannot silently skip it.
var ErrReviewerMissing = errors.New("m3precheck: semantic reviewer is missing")

// ItemStatus is the deterministic status of one checklist item.
type ItemStatus string

const (
	// ItemPass means the mechanical check passed.
	ItemPass ItemStatus = "pass"
	// ItemFail means the mechanical check failed.
	ItemFail ItemStatus = "fail"
	// ItemSkip means a prerequisite item failed, so this item was not evaluated.
	ItemSkip ItemStatus = "skip"
)

// CheckItem is one deterministic checklist result. ID is stable compiled
// vocabulary; Detail is bounded host text that never carries an absolute host
// path.
type CheckItem struct {
	ID     string     `json:"id"`
	Status ItemStatus `json:"status"`
	Detail string     `json:"detail,omitempty"`
}

// Verdict is the semantic review verdict vocabulary.
type Verdict string

const (
	// VerdictAccept means the reviewer found no semantic problem.
	VerdictAccept Verdict = "accept"
	// VerdictReject means the reviewer found a blocking semantic problem.
	VerdictReject Verdict = "reject"
	// VerdictNeedsHuman means the reviewer flagged a semantic exception that a
	// human must sign (D4).
	VerdictNeedsHuman Verdict = "needs_human"
)

// Finding is one bounded semantic finding. It is model-produced text, so it is
// sanitized and bounded before it enters a result document.
type Finding struct {
	Code     string `json:"code"`
	Path     string `json:"path,omitempty"`
	Message  string `json:"message"`
	Blocking bool   `json:"blocking"`
}

// SemanticStatus is the state of the semantic half of the precheck.
type SemanticStatus string

const (
	// SemanticReviewed means the model call returned a usable review.
	SemanticReviewed SemanticStatus = "reviewed"
	// SemanticNotRun means the semantic review was deliberately not started
	// because the deterministic checklist already failed.
	SemanticNotRun SemanticStatus = "not_run"
	// SemanticUnknown means the model call failed or returned an unconfirmed
	// outcome; the candidate was not reviewed.
	SemanticUnknown SemanticStatus = "unknown"
)

// SemanticFact is the structured result of the semantic half.
type SemanticFact struct {
	Status        SemanticStatus `json:"status"`
	Model         string         `json:"model,omitempty"`
	Verdict       Verdict        `json:"verdict,omitempty"`
	Findings      []Finding      `json:"findings,omitempty"`
	RequestSHA256 string         `json:"request_sha256,omitempty"`
	Detail        string         `json:"detail,omitempty"`
}

// Outcome is the bounded precheck outcome.
type Outcome string

const (
	// OutcomePassed means every mechanical item passed and the semantic review
	// accepted the candidate.
	OutcomePassed Outcome = "passed"
	// OutcomeFailed means a mechanical item failed or the semantic review
	// rejected the candidate.
	OutcomeFailed Outcome = "failed"
	// OutcomeNeedsHuman means the candidate passed mechanics but the semantic
	// review flagged an exception a human must sign.
	OutcomeNeedsHuman Outcome = "needs_human"
	// OutcomeUnknown means the semantic outcome could not be confirmed. Unknown
	// is never the same as passed or as "did not happen".
	OutcomeUnknown Outcome = "unknown"
)

// Result is the durable precheck document. It binds the candidate by its
// content-addressed key; a consumer must refuse the result when the live
// candidate key no longer matches.
type Result struct {
	SchemaVersion int                      `json:"schema_version"`
	TaskID        string                   `json:"task_id"`
	Candidate     m3workspace.CandidateKey `json:"candidate"`
	Checklist     []CheckItem              `json:"checklist"`
	Semantic      SemanticFact             `json:"semantic"`
	Outcome       Outcome                  `json:"outcome"`
	Reasons       []string                 `json:"reasons,omitempty"`
	EvaluatedAt   string                   `json:"evaluated_at"`
	ResultSHA256  string                   `json:"result_sha256"`
}

// Passed reports whether the precheck accepted the candidate.
func (r *Result) Passed() bool { return r != nil && r.Outcome == OutcomePassed }

// BindsCandidate reports whether the result still describes candidate. A nil
// candidate or a different key never binds.
func (r *Result) BindsCandidate(candidate *m3workspace.Candidate) bool {
	if r == nil || candidate == nil || r.Candidate.Zero() {
		return false
	}
	return r.Candidate == candidate.Key()
}

// Binds reports whether the result still binds the given candidate key.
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

// digest returns the lowercase hex SHA-256 of the result document without its
// own digest field.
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

// finalize stamps the evaluated-at time and the canonical digest.
func (r *Result) finalize(now time.Time) {
	r.SchemaVersion = schemaVersion
	r.EvaluatedAt = now.UTC().Format(time.RFC3339Nano)
	r.ResultSHA256 = r.digest()
}

// findItem returns the checklist item with the given ID.
func (r *Result) findItem(id string) *CheckItem {
	for index := range r.Checklist {
		if r.Checklist[index].ID == id {
			return &r.Checklist[index]
		}
	}
	return nil
}
