// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// maxReviewCreateBodyBytes bounds one POST /review-decisions body. The Client
// library uses the same bound (client.MaxReviewRequestBytes): the body carries
// the 1 MiB candidate manifest plus the 256 KiB evidence-content bound and the
// JSON envelope. Content is bounded before escaping, and a control character
// escapes to six bytes (\uXXXX), so the worst case is the manifest plus six
// bytes per content byte: 4 MiB covers it, and a packet whose classes are all
// within their own bounds is never refused only because of escaping.
const maxReviewCreateBodyBytes = 4 << 20

// registerReviewRoutes installs the M3 human review decision routes. They are
// the Agent-side seam ticket #287 owns: record one decision bound to the
// candidate, and read decisions back by candidate (task + manifest digest) or
// by the task/run history. Reads call no model, tool or execution.
//
// The canonical L1 paths follow the host's existing convention (no /api
// prefix); the same handlers are also registered under /api for symmetry with
// the turn/run routes.
func (h *handler) registerReviewRoutes(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("POST "+prefix+"/review-decisions", h.createReviewDecision)
	mux.HandleFunc("GET "+prefix+"/review-decisions", h.readReviewDecisions)
}

// createReviewDecisionRequest is the local development wire shape. Actor and
// decision time are deliberately absent: the actor is the trusted access-file
// subject and the time is the host clock, so the caller cannot name either.
type createReviewDecisionRequest struct {
	OperationID       string                  `json:"operation_id"`
	CandidateManifest json.RawMessage         `json:"candidate_manifest"`
	Evidence          []reviewEvidenceRequest `json:"evidence"`
	Decision          string                  `json:"decision"`
	Reason            string                  `json:"reason"`
}

type reviewEvidenceRequest struct {
	Kind    string `json:"kind"`
	Ref     string `json:"ref"`
	Content string `json:"content,omitempty"`
}

// createReviewDecision records one human review decision. It writes exactly one
// durable review-decision fact; it never commits, pushes, deploys or publishes.
func (h *handler) createReviewDecision(w http.ResponseWriter, r *http.Request) {
	var req createReviewDecisionRequest
	if err := decodeJSONWithLimit(w, r, &req, maxReviewCreateBodyBytes); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	if h.cfg.Reviews == nil {
		h.writeReviewStorageUnavailable(w)
		return
	}
	evidence := make([]m3review.EvidenceRef, 0, len(req.Evidence))
	for _, ref := range req.Evidence {
		evidence = append(evidence, m3review.EvidenceRef{
			Kind:    m3review.EvidenceKind(ref.Kind),
			Ref:     ref.Ref,
			Content: ref.Content,
		})
	}
	grant := h.accessGrant(r)
	if h.cc != nil {
		h.createBoundReviewDecision(w, r, req, evidence, grant)
		return
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID:       req.OperationID,
		CandidateManifest: req.CandidateManifest,
		Evidence:          evidence,
		Decision:          m3review.Decision(req.Decision),
		Reason:            req.Reason,
		Actor:             grant.Subject,
	}, h.now())
	if err != nil {
		if errors.Is(err, m3review.ErrInvalid) {
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_review_decision")
			return
		}
		writeUnknown(w, http.StatusInternalServerError, "storage", "review-decision", formatTime(h.now()), nil)
		return
	}

	stored, replayed, err := h.cfg.Reviews.CreateDecision(r.Context(), grant.Scope, record)
	if err != nil {
		switch {
		case errors.Is(err, m3review.ErrConflict):
			writeRefused(w, http.StatusConflict, "conflict", "operation_mismatch")
		case errors.Is(err, m3review.ErrStoreInvalid), errors.Is(err, m3review.ErrInvalid):
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_review_decision")
		default:
			h.writeReviewStorageUnavailable(w)
		}
		return
	}
	status := http.StatusCreated
	outcome := "created"
	if replayed {
		status = http.StatusOK
		outcome = "replayed"
	}
	writeJSON(w, status, reviewDecisionResponse{Outcome: outcome, Decision: stored, EvidenceSource: "caller"})
}

// createBoundReviewDecision records a decision through the ControlledChange
// module when the /m3 surface is enabled. For an open controlled-change task
// the module derives the evidence packet from its own recorded evidence for the
// exact candidate key; a legacy task that is not open keeps the previous
// free-standing review behaviour.
func (h *handler) createBoundReviewDecision(w http.ResponseWriter, r *http.Request, req createReviewDecisionRequest,
	evidence []m3review.EvidenceRef, grant AccessGrant) {
	result, err := h.cc.Decide(r.Context(), controlledchange.DecideRequest{
		Scope:             grant.Scope,
		OperationID:       req.OperationID,
		CandidateManifest: []byte(req.CandidateManifest),
		Evidence:          evidence,
		Decision:          m3review.Decision(req.Decision),
		Reason:            req.Reason,
		Actor:             grant.Subject,
	})
	if err != nil {
		switch {
		case errors.Is(err, controlledchange.ErrScopeMismatch):
			writeRefused(w, http.StatusForbidden, "denied", "scope_mismatch")
		case errors.Is(err, controlledchange.ErrEvidenceNotCurrent):
			writeRefused(w, http.StatusConflict, "conflict", "evidence_not_current")
		case errors.Is(err, controlledchange.ErrReviewOriginUnproven):
			writeRefused(w, http.StatusConflict, "conflict", "review_origin_unproven")
		case errors.Is(err, m3review.ErrConflict):
			writeRefused(w, http.StatusConflict, "conflict", "operation_mismatch")
		case errors.Is(err, m3review.ErrStoreInvalid), errors.Is(err, m3review.ErrInvalid),
			errors.Is(err, controlledchange.ErrInvalid):
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_review_decision")
		default:
			h.writeReviewStorageUnavailable(w)
		}
		return
	}
	status := http.StatusCreated
	outcome := "created"
	if result.Replayed {
		status = http.StatusOK
		outcome = "replayed"
	}
	writeJSON(w, status, reviewDecisionResponse{
		Outcome: outcome, Decision: result.Record, Bound: result.Bound, EvidenceSource: result.EvidenceSource,
	})
}

// readReviewDecisions reads durable review decisions. With manifest_sha256 it
// returns the newest decision bound to exactly that candidate; without it, the
// bounded decision history of the task/run as summaries. A missing decision is
// a normal gap, never a 404, and a changed candidate therefore reads as a gap
// instead of an older acceptance.
//
// The history page carries summaries (no candidate manifest, no evidence
// content) so one page can never exceed the Client read bound or be silently
// truncated; the single by-candidate read is the only route that returns the
// full record.
func (h *handler) readReviewDecisions(w http.ResponseWriter, r *http.Request) {
	if h.cfg.Reviews == nil {
		h.writeReviewStorageUnavailable(w)
		return
	}
	query := r.URL.Query()
	taskID := query.Get("task_id")
	if taskID == "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "missing_field")
		return
	}
	limit, err := parseReviewDecisionLimit(query.Get("limit"))
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_limit")
		return
	}
	decisions := h.cfg.Reviews
	scope := h.accessGrant(r).Scope
	if manifestSHA256 := query.Get("manifest_sha256"); manifestSHA256 != "" {
		record, found, err := decisions.LatestDecisionByCandidate(r.Context(), scope, taskID, manifestSHA256)
		if err != nil {
			h.writeReviewReadError(w, err)
			return
		}
		if !found {
			writeReviewGap(w)
			return
		}
		bound, source := h.reviewDecisionProvenance(record)
		writeJSON(w, http.StatusOK, reviewDecisionResponse{Outcome: "found", Decision: record, Bound: bound, EvidenceSource: source})
		return
	}
	records, err := decisions.ListDecisionsByTask(r.Context(), scope, taskID, limit)
	if err != nil {
		h.writeReviewReadError(w, err)
		return
	}
	summaries := make([]reviewDecisionSummary, 0, len(records))
	for i := range records {
		summary := reviewDecisionSummaryOf(records[i])
		summary.Bound, summary.EvidenceSource = h.reviewDecisionProvenance(records[i])
		summaries = append(summaries, summary)
	}
	writeJSON(w, http.StatusOK, reviewDecisionListResponse{
		Outcome:   "listed",
		TaskID:    taskID,
		Decisions: summaries,
	})
}

// reviewDecisionSummaryOf projects one durable decision onto the history page
// shape. The candidate manifest and the evidence content stay out of a list
// row: a page of full records could exceed the Client read bound, and a
// truncated answer would turn a successful read into an unreadable one.
func reviewDecisionSummaryOf(record m3review.Record) reviewDecisionSummary {
	return reviewDecisionSummary{
		SchemaVersion: record.SchemaVersion,
		DecisionID:    record.DecisionID,
		OperationID:   record.OperationID,
		Candidate:     record.Candidate,
		EvidenceCount: len(record.Evidence),
		Decision:      record.Decision,
		Reason:        record.Reason,
		Actor:         record.Actor,
		DecidedAt:     record.DecidedAt,
		RecordSHA256:  record.RecordSHA256,
	}
}

// reviewDecisionProvenance reports the true binding provenance of a stored
// decision: a durable module binding whose record digest and candidate match
// means bound=true with source "module" (evidence packet) or "none" (task-bound
// rejection without packet); anything else is the legacy free-standing caller
// evidence seam.
func (h *handler) reviewDecisionProvenance(record m3review.Record) (bool, string) {
	if h.cc != nil {
		if binding, ok := h.cc.ReviewBindingFor(record.DecisionID); ok &&
			binding.RecordSHA256 == record.RecordSHA256 && binding.Candidate == record.Candidate {
			if binding.EvidenceSHA256 != "" {
				return true, "module"
			}
			return true, "none"
		}
	}
	return false, "caller"
}

// writeReviewReadError maps a store read failure without leaking driver text.
func (h *handler) writeReviewReadError(w http.ResponseWriter, err error) {
	if errors.Is(err, m3review.ErrStoreInvalid) || errors.Is(err, m3review.ErrInvalid) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_review_decision")
		return
	}
	h.writeReviewStorageUnavailable(w)
}

func (h *handler) writeReviewStorageUnavailable(w http.ResponseWriter) {
	writeUnknown(w, http.StatusServiceUnavailable, "storage", "review-decision", formatTime(h.now()), nil)
}

// writeReviewGap reports a missing decision for the exact candidate as a normal
// gap. It never carries an older decision.
func writeReviewGap(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, reviewGapResponse{
		Outcome: "gap",
		Gap:     reviewGapJSON{Reason: "unknown", Scope: "candidate"},
	})
}

// parseReviewDecisionLimit bounds the task-history page.
func parseReviewDecisionLimit(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, errors.New("limit must be an integer")
	}
	if n < 1 || n > m3review.MaxDecisionListLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", m3review.MaxDecisionListLimit)
	}
	return n, nil
}

// Wire shapes for the review decision seam. They are local to this development
// host and not a frozen public wire.
type reviewDecisionResponse struct {
	Outcome  string          `json:"outcome"`
	Decision m3review.Record `json:"decision"`
	// Bound reports whether the decision was bound to an open controlled-change
	// task's module-produced evidence rather than the legacy free-standing seam.
	Bound bool `json:"bound"`
	// EvidenceSource is "module", "none" (task-bound rejection without a
	// packet), or "caller" (legacy free-standing decision).
	EvidenceSource string `json:"evidence_source"`
}

// reviewDecisionSummary is one history-page row: the decision facts and the
// candidate key, without the candidate manifest or the evidence content.
type reviewDecisionSummary struct {
	SchemaVersion  int                      `json:"schema_version"`
	DecisionID     string                   `json:"decision_id"`
	OperationID    string                   `json:"operation_id"`
	Candidate      m3workspace.CandidateKey `json:"candidate"`
	EvidenceCount  int                      `json:"evidence_count"`
	Decision       m3review.Decision        `json:"decision"`
	Reason         string                   `json:"reason,omitempty"`
	Actor          string                   `json:"actor"`
	DecidedAt      string                   `json:"decided_at"`
	RecordSHA256   string                   `json:"record_sha256"`
	Bound          bool                     `json:"bound"`
	EvidenceSource string                   `json:"evidence_source"`
}

type reviewDecisionListResponse struct {
	Outcome   string                  `json:"outcome"`
	TaskID    string                  `json:"task_id"`
	Decisions []reviewDecisionSummary `json:"decisions"`
}

type reviewGapResponse struct {
	Outcome string        `json:"outcome"`
	Gap     reviewGapJSON `json:"gap"`
}

type reviewGapJSON struct {
	Reason string `json:"reason"`
	Scope  string `json:"scope"`
}
