// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
)

// TestReviewReadRouteNegativeArms covers every refusal branch of the GET
// /review-decisions route that the original slice left untested.
func TestReviewReadRouteNegativeArms(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	const manifestSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Missing task_id.
	assertRefused(t, do(t, handler, "GET", "/review-decisions", ""), 400, "invalid", "missing_field")

	// Limit is not an integer or is out of the bounded page.
	for _, limit := range []string{"abc", "0", "101", "-1"} {
		assertRefused(t, do(t, handler, "GET", "/review-decisions?task_id=task-1&limit="+limit, ""), 400, "invalid", "invalid_limit")
	}

	// Store read failures: a request-invalid error is a 400, any other failure
	// is a 503 unknown/storage (never a silent gap).
	reviews.latestErr = m3review.ErrStoreInvalid
	assertRefused(t, do(t, handler, "GET", "/review-decisions?task_id=task-1&manifest_sha256="+manifestSHA, ""), 400, "invalid", "invalid_review_decision")
	reviews.latestErr = errors.New("driver exploded")
	assertUnknown(t, do(t, handler, "GET", "/review-decisions?task_id=task-1&manifest_sha256="+manifestSHA, ""), 503, "storage")

	reviews.listErr = m3review.ErrStoreInvalid
	assertRefused(t, do(t, handler, "GET", "/review-decisions?task_id=task-1", ""), 400, "invalid", "invalid_review_decision")
	reviews.listErr = errors.New("driver exploded")
	assertUnknown(t, do(t, handler, "GET", "/review-decisions?task_id=task-1", ""), 503, "storage")
}

// TestReviewRouteWithoutStoreRefusesBothDirections pins the fail-closed answer
// when the review seam is not wired: both the write and every read flavour are
// 503 unknown/storage, never an empty result.
func TestReviewRouteWithoutStoreRefusesBothDirections(t *testing.T) {
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	const manifestSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	assertUnknown(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, acceptPayload(t, "op-1", "task-1", "diff-one"))), 503, "storage")
	assertUnknown(t, do(t, handler, "GET", "/review-decisions?task_id=task-1", ""), 503, "storage")
	assertUnknown(t, do(t, handler, "GET", "/review-decisions?task_id=task-1&manifest_sha256="+manifestSHA, ""), 503, "storage")
}

// TestReviewCreateStoreErrorArms covers the create branch's non-conflict store
// failures: request-invalid is a 400, any other failure is 503 storage.
func TestReviewCreateStoreErrorArms(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	payload := acceptPayload(t, "op-1", "task-1", "diff-one")

	reviews.createErr = m3review.ErrStoreInvalid
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, payload)), 400, "invalid", "invalid_review_decision")
	reviews.createErr = m3review.ErrInvalid
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, payload)), 400, "invalid", "invalid_review_decision")
	reviews.createErr = errors.New("driver exploded")
	assertUnknown(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, payload)), 503, "storage")
	if len(reviews.entries) != 0 {
		t.Fatalf("store entries = %d; a failed create must write nothing", len(reviews.entries))
	}
}

// TestReviewCreateEvidenceContentGate pins the fail-closed content rule: an
// accept needs both a reference and the content of every class, and neither the
// per-class nor the total content bound may be exceeded.
func TestReviewCreateEvidenceContentGate(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)

	// References only, no content.
	refOnly := acceptPayload(t, "op-1", "task-1", "diff-one")
	refOnly["evidence"] = []map[string]string{
		{"kind": string(m3review.EvidenceCandidateBaselineDiff), "ref": "candidate:manifest"},
		{"kind": string(m3review.EvidencePrecheck), "ref": "precheck:result"},
		{"kind": string(m3review.EvidenceVerification), "ref": "verification:run"},
		{"kind": string(m3review.EvidenceUnknownCleanupCost), "ref": "unresolved:registry"},
		{"kind": string(m3review.EvidenceLimitsUncovered), "ref": "limits:uncovered"},
	}
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, refOnly)), 400, "invalid", "invalid_review_decision")

	// One class with blank content.
	blank := acceptPayload(t, "op-1", "task-1", "diff-one")
	evidence := fiveEvidenceJSON()
	for i := range evidence {
		if evidence[i]["kind"] == string(m3review.EvidenceVerification) {
			evidence[i]["content"] = "   "
		}
	}
	blank["evidence"] = evidence
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, blank)), 400, "invalid", "invalid_review_decision")

	// One class one byte over its content bound.
	overClass := acceptPayload(t, "op-1", "task-1", "diff-one")
	evidence = fiveEvidenceJSON()
	for i := range evidence {
		if evidence[i]["kind"] == string(m3review.EvidencePrecheck) {
			evidence[i]["content"] = strings.Repeat("x", m3review.MaxEvidenceContentBytes+1)
		}
	}
	overClass["evidence"] = evidence
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, overClass)), 400, "invalid", "invalid_review_decision")

	// Whole packet one byte over the total content bound.
	overTotal := acceptPayload(t, "op-2", "task-1", "diff-one")
	evidence = fiveEvidenceJSON()
	remaining := m3review.MaxEvidenceContentTotalBytes - 4*m3review.MaxEvidenceContentBytes + 1
	for i := range evidence {
		switch evidence[i]["kind"] {
		case string(m3review.EvidenceCandidateBaselineDiff), string(m3review.EvidencePrecheck),
			string(m3review.EvidenceVerification), string(m3review.EvidenceUnknownCleanupCost):
			evidence[i]["content"] = strings.Repeat("x", m3review.MaxEvidenceContentBytes)
		case string(m3review.EvidenceLimitsUncovered):
			evidence[i]["content"] = strings.Repeat("x", remaining)
		}
	}
	overTotal["evidence"] = evidence
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, overTotal)), 400, "invalid", "invalid_review_decision")

	if reviews.creates != 0 {
		t.Fatalf("store creates = %d; every refused packet must write nothing", reviews.creates)
	}
}

// TestReviewCreateBodyAndManifestBounds pins the request bounds: the body bound
// accommodates a manifest at the 1 MiB domain bound plus the bounded content,
// while an over-bound body and an over-bound manifest fail closed without
// reaching the store.
func TestReviewCreateBodyAndManifestBounds(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)

	// A manifest over the 1 MiB domain bound is refused even though the whole
	// body is still under the route body bound. The padding lives in the raw
	// request text, which is exactly what the domain measures.
	raw := reviewManifest(t, "task-1", "diff-one")
	padded := append([]byte("{"+strings.Repeat(" ", m3review.MaxCandidateManifestBytes)), raw[1:]...)
	if len(padded) <= m3review.MaxCandidateManifestBytes {
		t.Fatalf("padded manifest = %d bytes; want over the %d-byte bound", len(padded), m3review.MaxCandidateManifestBytes)
	}
	evidenceJSON, err := json.Marshal(fiveEvidenceJSON())
	if err != nil {
		t.Fatalf("marshal evidence: %v", err)
	}
	body := "{\"operation_id\":\"op-1\",\"candidate_manifest\":" + string(padded) + ",\"evidence\":" + string(evidenceJSON) + ",\"decision\":\"accept\",\"reason\":\"reviewed\"}"
	assertRefused(t, do(t, handler, "POST", "/review-decisions", body), 400, "invalid", "invalid_review_decision")

	// A body over the route body bound is refused during decode.
	huge := acceptPayload(t, "op-2", "task-1", "diff-one")
	evidence := fiveEvidenceJSON()
	for i := range evidence {
		evidence[i]["content"] = strings.Repeat("x", len(evidence[i]["content"])+maxReviewCreateBodyBytes/2)
	}
	huge["evidence"] = evidence
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, huge)), 400, "invalid", "invalid_json")

	if reviews.creates != 0 {
		t.Fatalf("store creates = %d; out-of-bound packets must not reach the store", reviews.creates)
	}
}
