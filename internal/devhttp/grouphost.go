// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/group"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// This file is the development-only group-run entry surface of stage 3
// (ADR-053): POST /group/runs runs one deterministic group run synchronously
// (one supervisor + the fixed two-worker roster), writes the external request
// signal the group subtree hangs under, and returns the bounded run facts.
//
// The surface follows the M3 host precedent: it is assembled only from
// host-injected configuration, a request can never name the workspace, the roster
// or the trace owner, and a nil configuration answers an explicit 503
// not_configured instead of a 404 or a silent success.

// maxGroupRequestBodyBytes bounds the group-run request body. The body carries
// only the caller trace id and the goal; the workspace, roster, permit scope and
// model are host configuration.
const maxGroupRequestBodyBytes = 16 << 10

// GroupRunner is the group-entry seam the development host consumes.
// *group.Runner (the production assembly) implements it; a hand-built test host
// may inject a scripted runner.
type GroupRunner interface {
	Run(ctx context.Context, req group.RunRequest) (group.RunResult, error)
}

var _ GroupRunner = (*group.Runner)(nil)

// GroupHostConfig is the optional development-only group-run surface. nil
// disables it: every /group route answers 503 not_configured. The surface is
// wired only from host configuration that is complete at startup.
type GroupHostConfig struct {
	// Runner is the group entry (supervisor + transport + workers + exec store).
	Runner GroupRunner
	// Signals is the append-only audit seam used to write the external request
	// signal. Required: the group never opens a trace or writes the external
	// request signal on its own (ADR-053 §五).
	Signals runflow.SignalSink
}

// validate rejects an incomplete group host configuration. A nil config is the
// disabled surface, never an error.
func (c *GroupHostConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.Runner == nil {
		return errors.New("devhttp: group runner is required")
	}
	if c.Signals == nil {
		return errors.New("devhttp: group signal sink is required")
	}
	return nil
}

// registerGroupRoutes installs the group-run surface. The canonical path carries
// no prefix; the same handler is mirrored under /api, exactly like the review,
// turn/run and M3 routes. The route is registered even when the surface is
// disabled, so the refusal is an explicit 503 instead of a 404.
func (h *handler) registerGroupRoutes(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("POST "+prefix+"/group/runs", h.startGroupRun)
}

// groupConfigured writes the disabled-surface refusal and reports false when the
// group host was not assembled.
func (h *handler) groupConfigured(w http.ResponseWriter) bool {
	if h.cfg.Group != nil {
		return true
	}
	writeRefused(w, http.StatusServiceUnavailable, "not_configured", "group_not_configured")
	return false
}

// groupRunStartRequest is the bounded body of POST /group/runs. It carries only
// the caller-owned trace id and the group goal; the workspace root, the roster
// files and the worker permit scope are host configuration and can never be
// widened from here.
type groupRunStartRequest struct {
	TraceID string `json:"trace_id"`
	Goal    string `json:"goal"`
}

// groupRunResponse is the synchronous outcome of one group run. A completed and
// a failed group run are both a 200 result: the difference is the outcome word
// and the populated facts, not the HTTP layer.
type groupRunResponse struct {
	Outcome         string             `json:"outcome"`
	TraceID         string             `json:"trace_id"`
	RequestSignalID string             `json:"request_signal_id"`
	PlanID          string             `json:"plan_id"`
	StepIDs         []string           `json:"step_ids"`
	WorkerRunIDs    []string           `json:"worker_run_ids"`
	Aggregate       string             `json:"aggregate"`
	Outcomes        []groupOutcomeView `json:"outcomes"`
	Reason          string             `json:"reason,omitempty"`
}

// groupOutcomeView is one roster member's bounded outcome.
type groupOutcomeView struct {
	TaskID        string `json:"task_id"`
	Status        string `json:"status"`
	RunID         string `json:"run_id,omitempty"`
	ContentLength int    `json:"content_length,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
}

// startGroupRun executes one group run synchronously. The handler writes the
// external request signal under the caller-supplied trace id, then hands the
// trace id and the assigned signal id to the group entry. The group itself opens
// no trace and writes no external request signal (grill D4; the deviation from
// the S3 ticket's literal wording is recorded in README §Group run).
func (h *handler) startGroupRun(w http.ResponseWriter, r *http.Request) {
	if !h.groupConfigured(w) {
		return
	}
	var req groupRunStartRequest
	if err := decodeJSONWithLimit(w, r, &req, maxGroupRequestBodyBytes); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	traceID, ok := canonicalGroupTraceID(req.TraceID)
	if !ok {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_trace_id")
		return
	}
	if strings.TrimSpace(req.Goal) == "" || len(req.Goal) > group.MaxGoalBytes {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_goal")
		return
	}
	requestSignalID, err := h.emitGroupRequestSignal(r.Context(), traceID, req.Goal)
	if err != nil {
		log.Print("devhttp: group external request signal write failed (class=audit)")
		writeRefused(w, http.StatusServiceUnavailable, "unavailable", "group_request_signal_failed")
		return
	}
	result, runErr := h.cfg.Group.Runner.Run(r.Context(), group.RunRequest{
		TraceID:        traceID,
		ParentSignalID: requestSignalID,
		Goal:           req.Goal,
	})
	h.writeGroupRunResult(w, result, runErr)
}

// emitGroupRequestSignal writes the external request signal of one group run: the
// stage-2 same-shape client-input envelope (client -> agent, topic input,
// client_input_accepted/accepted) under the caller-supplied trace id. The
// assigned signal id is the parent every group dispatch hangs under. A failed
// write refuses the run: the group must never run without its audit root.
func (h *handler) emitGroupRequestSignal(ctx context.Context, traceID, goal string) (string, error) {
	signalID, err := h.cfg.Group.Signals.Emit(ctx, runflow.SignalDraft{
		TraceID:     runflow.TraceID(traceID),
		ChannelType: runflow.SignalChannelAgent,
		Source:      runflow.SignalSourceClient,
		Destination: runflow.SignalDestinationAgent,
		Topic:       runflow.SignalTopicInput,
		Priority:    runflow.SignalPriorityP1,
		At:          h.now(),
		Payload: map[string]any{
			"event":          runflow.SignalEventClientInputAccepted,
			"status":         runflow.SignalStatusAccepted,
			"kind":           "body",
			"content_length": len(goal),
		},
	})
	if err != nil {
		return "", fmt.Errorf("devhttp: append the group request signal: %w", err)
	}
	return string(signalID), nil
}

// writeGroupRunResult maps one group run outcome onto the wire. A worker failure
// or timeout is a 200 failed result (the run really happened and its plan/steps
// are durable); an invalid request is a 400; anything else is an explicit
// unavailable refusal, never a fake success.
func (h *handler) writeGroupRunResult(w http.ResponseWriter, result group.RunResult, runErr error) {
	view := groupRunViewOf(result)
	if runErr == nil {
		view.Outcome = "completed"
		writeJSON(w, http.StatusOK, view)
		return
	}
	switch {
	case errors.Is(runErr, group.ErrWorkerTimeout):
		view.Outcome, view.Reason = "failed", "worker_timed_out"
		writeJSON(w, http.StatusOK, view)
	case errors.Is(runErr, group.ErrWorkerFailed):
		view.Outcome, view.Reason = "failed", "worker_failed"
		writeJSON(w, http.StatusOK, view)
	case errors.Is(runErr, group.ErrInvalid):
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_group_request")
	default:
		log.Print("devhttp: group run technical failure (class=storage)")
		writeRefused(w, http.StatusServiceUnavailable, "unavailable", "group_run_failed")
	}
}

// groupRunViewOf copies one run result onto the wire shape. It never adds body
// text: the aggregate is already bounded by the group entry.
func groupRunViewOf(result group.RunResult) groupRunResponse {
	view := groupRunResponse{
		TraceID:         result.TraceID,
		RequestSignalID: result.RequestSignalID,
		PlanID:          result.PlanID,
		StepIDs:         append([]string(nil), result.StepIDs...),
		Aggregate:       result.Aggregate,
		Outcomes:        make([]groupOutcomeView, 0, len(result.Outcomes)),
	}
	if view.StepIDs == nil {
		view.StepIDs = []string{}
	}
	for _, outcome := range result.Outcomes {
		view.Outcomes = append(view.Outcomes, groupOutcomeView{
			TaskID:        string(outcome.TaskID),
			Status:        outcome.Status,
			RunID:         outcome.RunID,
			ContentLength: outcome.ContentLength,
			ContentSHA256: outcome.ContentSHA256,
		})
		if outcome.RunID != "" {
			view.WorkerRunIDs = append(view.WorkerRunIDs, outcome.RunID)
		}
	}
	if view.WorkerRunIDs == nil {
		view.WorkerRunIDs = []string{}
	}
	return view
}

// canonicalGroupTraceID validates a caller trace id and returns its canonical
// lowercase hyphenated spelling. The group rejects anything else; the handler
// refuses it earlier so the caller gets a clear 400 instead of a group error.
func canonicalGroupTraceID(value string) (string, bool) {
	if !validUUID(value) {
		return "", false
	}
	raw, err := storeid.ParseUUID(value)
	if err != nil {
		return "", false
	}
	return storeid.FormatUUID(raw), true
}
