// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// RunFlow is the minimal turn/run seam the development host consumes.
// *runflow.Service implements it; tests may use a fake.
type RunFlow interface {
	StartTurn(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID string, input runflow.AdmittedInput) (runflow.StartResult, error)
	GetRun(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID) (runflow.TurnView, error)
	ListTurns(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, after *runflow.Cursor, limit int) ([]runflow.TurnView, bool, error)
	Stop(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID, operationID string) (runflow.StopReceipt, error)
	OpenStream(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID, afterSeq int64, resume bool) (runflow.Stream, error)
	// NoteAdmittedInput tells the run seam that a fresh input was admitted for
	// the session. Every live run of that session whose turn references another
	// input is fenced: tool proposals already prechecked against the old input
	// epoch can no longer reach their action admission point and are closed as
	// expired. It returns how many live runs were fenced. A replayed admission
	// is not a new input and must never be noted; reads never call it.
	NoteAdmittedInput(scope sessioninput.Scope, session sessioninput.SessionRef, operationID string) int
}

var _ RunFlow = (*runflow.Service)(nil)

// sseHeartbeatInterval is the comment-heartbeat cadence. A heartbeat is an SSE
// comment, not an event: it never occupies a seq and never pretends progress.
const sseHeartbeatInterval = 15 * time.Second

// registerRunFlowRoutes installs the M1 turn/run routes. The canonical L1 paths
// follow P00-01 (no /api prefix); the same handlers are also registered under
// /api so the M1 seam document's path notation works directly against this host.
func (h *handler) registerRunFlowRoutes(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("POST "+prefix+"/sessions/{id}/turns", h.startTurn)
	mux.HandleFunc("GET "+prefix+"/sessions/{id}/turns", h.listTurns)
	mux.HandleFunc("GET "+prefix+"/runs/{id}", h.getRun)
	mux.HandleFunc("GET "+prefix+"/runs/{id}/events", h.streamRunEvents)
	mux.HandleFunc("POST "+prefix+"/runs/{id}/stop", h.stopRun)
}

// startTurn starts a turn that references an already-admitted input. The input
// is verified through the session-input gate; its body is never re-admitted or
// returned here.
func (h *handler) startTurn(w http.ResponseWriter, r *http.Request) {
	session := r.PathValue("id")
	if !validUUID(session) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_session_id")
		return
	}
	var req startTurnRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	if req.OperationID == "" || req.InputOperationID == "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "missing_field")
		return
	}
	if h.cfg.Runs == nil {
		h.writeRunStorageUnavailable(w)
		return
	}

	identity := h.identity(r, string(sessioninput.SupportedContractVersion), string(sessioninput.OperationKindSessionInput), req.InputOperationID)
	result, err := h.cfg.Gate.Lookup(r.Context(), h.access(r), sessioninput.Query{Identity: identity})
	if err != nil {
		h.writeTechnicalError(w, identity, string(sessioninput.OperationKindSessionInput), err)
		return
	}
	var admittedContent sessioninput.Content
	switch v := result.(type) {
	case sessioninput.Found:
		if string(v.Receipt.Session) != session {
			// The input exists but belongs to another session: the same refusal
			// as an unadmitted input, so no cross-session fact is leaked.
			writeRefused(w, http.StatusConflict, "conflict", "input_not_admitted")
			return
		}
		admittedContent = v.Receipt.Binding.Content
	case sessioninput.Gap:
		writeRefused(w, http.StatusConflict, "conflict", "input_not_admitted")
		return
	case sessioninput.Refused:
		writeRefusedResult(w, v)
		return
	default:
		h.writeRunStorageUnavailable(w)
		return
	}

	// The admitted input value is carried verbatim from the admission receipt:
	// the turn-start seam never re-admits, re-parses or re-encodes the content.
	input := runflow.AdmittedInput{
		OperationID: req.InputOperationID,
		Scope:       h.access(r).GrantedScope,
		Session:     sessioninput.SessionRef(session),
		Content:     admittedContent,
	}
	started, err := h.cfg.Runs.StartTurn(r.Context(), h.access(r).GrantedScope, sessioninput.SessionRef(session), req.OperationID, input)
	if err != nil {
		h.writeRunFlowError(w, err)
		return
	}
	status := http.StatusCreated
	outcome := "started"
	if started.Replayed {
		status = http.StatusOK
		outcome = "replayed"
	}
	writeJSON(w, status, startTurnResponse{Outcome: outcome, Turn: turnDocFrom(started.Turn)})
}

// getRun reads one run's durable facts. It never triggers execution.
func (h *handler) getRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if !validUUID(runID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
		return
	}
	if h.cfg.Runs == nil {
		h.writeRunStorageUnavailable(w)
		return
	}
	view, err := h.cfg.Runs.GetRun(r.Context(), h.access(r).GrantedScope, runflow.RunID(runID))
	if err != nil {
		if errors.Is(err, runflow.ErrNotFound) {
			writeRunGap(w)
			return
		}
		if errors.Is(err, runflow.ErrInvalid) {
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
			return
		}
		h.writeRunFlowError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, getRunResponse{
		Outcome:  "found",
		Turn:     turnDocFrom(view.Turn),
		Messages: messagesFrom(view.Messages),
	})
}

// listTurns reads one bounded page of durable turn history. It never generates
// or completes anything and calls no model, Router or tool.
func (h *handler) listTurns(w http.ResponseWriter, r *http.Request) {
	session := r.PathValue("id")
	if !validUUID(session) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_session_id")
		return
	}
	if unknown := forbiddenQueryField(r.URL.Query()); unknown != "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
		return
	}
	limit, err := h.parseLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_limit")
		return
	}
	after, err := decodeTurnCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_cursor")
		return
	}
	if h.cfg.Runs == nil {
		h.writeRunStorageUnavailable(w)
		return
	}
	views, hasMore, err := h.cfg.Runs.ListTurns(r.Context(), h.access(r).GrantedScope, sessioninput.SessionRef(session), after, limit)
	if err != nil {
		if errors.Is(err, runflow.ErrInvalid) {
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_limit")
			return
		}
		h.writeRunFlowError(w, err)
		return
	}
	items := make([]turnItemJSON, 0, len(views))
	for _, view := range views {
		items = append(items, turnItemJSON{Turn: turnDocFrom(view.Turn), Messages: messagesFrom(view.Messages)})
	}
	resp := listTurnsResponse{Outcome: "listed", Turns: items, HasMore: hasMore}
	if hasMore && len(views) > 0 {
		cursor := encodeTurnCursor(runflow.Cursor{CreatedAt: views[len(views)-1].Turn.CreatedAt, TurnID: views[len(views)-1].Turn.TurnID})
		resp.NextCursor = &cursor
	}
	writeJSON(w, http.StatusOK, resp)
}

// decodeStopRequest decodes one idempotent Stop body for the M2 /runs/{id}/stop
// route and the task-bound M3 run stop route. The missing operation id is the
// shared P00-01 refusal (400 invalid/missing_field); bound is the route-specific
// operation-id bound, and a non-empty id it refuses is the shared 400
// invalid/invalid_operation_id. A nil bound accepts every non-empty id. The two
// routes therefore cannot drift into different vocabularies for the same
// malformed request (#354).
func decodeStopRequest(w http.ResponseWriter, r *http.Request, bound func(string) bool) (string, bool) {
	var req stopRunRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return "", false
	}
	if req.OperationID == "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "missing_field")
		return "", false
	}
	if bound != nil && !bound(req.OperationID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_operation_id")
		return "", false
	}
	return req.OperationID, true
}

// writeStopError maps a Stop failure onto the one shared Stop error vocabulary.
// An unknown run is the normal gap, a malformed stop is 400 invalid/invalid_stop,
// a replay conflict is 409 operation_mismatch, and everything else is host
// storage unavailability. The M2 route and the task-bound M3 route share it, so
// their reason codes cannot drift apart (#354).
func (h *handler) writeStopError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, runflow.ErrNotFound):
		writeRunGap(w)
	case errors.Is(err, runflow.ErrInvalid):
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_stop")
	case errors.Is(err, runflow.ErrConflict):
		writeRefused(w, http.StatusConflict, "conflict", "operation_mismatch")
	default:
		h.writeRunStorageUnavailable(w)
	}
}

// writeStopReceipt renders the one shared idempotent Stop receipt for the M2 and
// the task-bound M3 route. The run state is read back from the same service; a
// failed read never turns the receipt into a failure, because the receipt only
// reports what the accepted Stop call established. stop-requested and unknown
// are 202 accepted; a terminal run keeps 200 and its durable state.
func writeStopReceipt(w http.ResponseWriter, r *http.Request, runs RunFlow, scope sessioninput.Scope, runID runflow.RunID, receipt runflow.StopReceipt) {
	state := ""
	if view, err := runs.GetRun(r.Context(), scope, runID); err == nil {
		state = string(view.Turn.State)
	}
	status := http.StatusOK
	switch receipt.Outcome {
	case runflow.StopRequested, runflow.StopUnknown:
		status = http.StatusAccepted
	}
	writeJSON(w, status, stopRunResponse{
		Outcome: string(receipt.Outcome),
		Run:     stopRunJSON{RunID: string(receipt.RunID), State: state},
	})
}

// stopRun records one idempotent Stop. The response never claims more than is
// known: stop-requested is not stopped, and a terminal run is not rewritten.
func (h *handler) stopRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if !validUUID(runID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
		return
	}
	operationID, ok := decodeStopRequest(w, r, nil)
	if !ok {
		return
	}
	if h.cfg.Runs == nil {
		h.writeRunStorageUnavailable(w)
		return
	}
	scope := h.access(r).GrantedScope
	receipt, err := h.cfg.Runs.Stop(r.Context(), scope, runflow.RunID(runID), operationID)
	if err != nil {
		h.writeStopError(w, err)
		return
	}
	writeStopReceipt(w, r, h.cfg.Runs, scope, runflow.RunID(runID), receipt)
}

// streamRunEvents serves the per-run SSE event stream. Replay is bounded; a
// resume point beyond the window is refused with resume_unavailable and
// snapshot_required, never patched with a synthesized terminal event.
func (h *handler) streamRunEvents(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if !validUUID(runID) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_run_id")
		return
	}
	if unknown := forbiddenQueryField(r.URL.Query()); unknown != "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
		return
	}
	afterSeq, resume, ok := resumePoint(w, r)
	if !ok {
		return
	}
	if h.cfg.Runs == nil {
		h.writeRunStorageUnavailable(w)
		return
	}
	stream, err := h.cfg.Runs.OpenStream(r.Context(), h.access(r).GrantedScope, runflow.RunID(runID), afterSeq, resume)
	if err != nil {
		switch {
		case errors.Is(err, runflow.ErrResumeUnavailable):
			writeJSON(w, http.StatusConflict, resumeUnavailableResponse{Outcome: "resume_unavailable", SnapshotRequired: true, AfterSeq: afterSeq})
		case errors.Is(err, runflow.ErrNotFound):
			writeRunGap(w)
		case errors.Is(err, runflow.ErrInvalid):
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_resume_point")
		default:
			h.writeRunFlowError(w, err)
		}
		return
	}
	defer stream.Cancel()
	h.serveRunEventStream(w, r, stream)
}

// serveRunEventStream writes one already-opened run event stream: the replay
// window first, then the live events with a periodic comment heartbeat. The
// caller owns Cancel. It is shared by the M1 /runs route and the task-bound M3
// /m3 run route so both keep the same SSE framing and resume rules.
func (h *handler) serveRunEventStream(w http.ResponseWriter, r *http.Request, stream runflow.Stream) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	// SSE is a long-lived response; clear the server's ordinary write deadline.
	_ = rc.SetWriteDeadline(time.Time{})

	for _, ev := range stream.Events {
		if err := writeSSEEvent(w, ev); err != nil {
			return
		}
		_ = rc.Flush()
	}
	if stream.C == nil {
		return
	}
	ticker := time.NewTicker(sseHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case ev, ok := <-stream.C:
			if !ok {
				return
			}
			if err := writeSSEEvent(w, ev); err != nil {
				return
			}
			_ = rc.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// resumePoint parses the explicit resume point from Last-Event-ID or after_seq.
// It writes the refusal and reports false when the point is malformed or the two
// sources disagree.
func resumePoint(w http.ResponseWriter, r *http.Request) (afterSeq int64, resume bool, ok bool) {
	query := r.URL.Query()
	_, hasQuery := query["after_seq"]
	header := r.Header.Get("Last-Event-ID")
	if header != "" {
		parsed, err := strconv.ParseInt(header, 10, 64)
		if err != nil || parsed < 0 {
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_resume_point")
			return 0, false, false
		}
		afterSeq = parsed
		resume = true
	}
	if hasQuery {
		parsed, err := strconv.ParseInt(query.Get("after_seq"), 10, 64)
		if err != nil || parsed < 0 {
			writeRefused(w, http.StatusBadRequest, "invalid", "invalid_resume_point")
			return 0, false, false
		}
		if resume && parsed != afterSeq {
			writeRefused(w, http.StatusBadRequest, "invalid", "conflicting_resume_point")
			return 0, false, false
		}
		afterSeq = parsed
		resume = true
	}
	return afterSeq, resume, true
}

// writeSSEEvent writes one event frame. The id is the seq; the event name is the
// type; the data is the full envelope.
func writeSSEEvent(w http.ResponseWriter, ev runflow.Event) error {
	data, err := json.Marshal(eventEnvelopeJSON{
		EventID: ev.EventID,
		RunID:   string(ev.RunID),
		TurnID:  string(ev.TurnID),
		Seq:     ev.Seq,
		Type:    string(ev.Type),
		At:      formatTime(ev.At),
		Payload: ev.Payload,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, data)
	return err
}

func (h *handler) writeRunFlowError(w http.ResponseWriter, err error) {
	if errors.Is(err, runflow.ErrInvalid) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_request")
		return
	}
	if errors.Is(err, runflow.ErrConflict) {
		writeRefused(w, http.StatusConflict, "conflict", "operation_mismatch")
		return
	}
	h.writeRunStorageUnavailable(w)
}

func (h *handler) writeRunStorageUnavailable(w http.ResponseWriter) {
	writeUnknown(w, http.StatusServiceUnavailable, "storage", "", formatTime(h.now()), nil)
}

// writeRunGap reports a missing run or turn as a normal gap, matching the
// session read shape: existence is not leaked and it is not an error.
func writeRunGap(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, runGapResponse{
		Outcome: "gap",
		Gap:     runGapJSON{Reason: "unknown", Scope: "run"},
	})
}

func encodeTurnCursor(c runflow.Cursor) string {
	return base64URL.EncodeToString([]byte(formatTime(c.CreatedAt) + "|" + string(c.TurnID)))
}

func decodeTurnCursor(s string) (*runflow.Cursor, error) {
	if s == "" {
		return nil, nil
	}
	decoded, err := base64URL.DecodeString(s)
	if err != nil {
		return nil, errors.New("cursor is not valid base64url")
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] != '|' {
			continue
		}
		createdAt, err := time.Parse(time.RFC3339Nano, string(decoded[:i]))
		if err != nil {
			return nil, errors.New("cursor timestamp is malformed")
		}
		turnID := string(decoded[i+1:])
		if !validUUID(turnID) {
			return nil, errors.New("cursor turn id is malformed")
		}
		return &runflow.Cursor{CreatedAt: createdAt, TurnID: runflow.TurnID(turnID)}, nil
	}
	return nil, errors.New("cursor is malformed")
}

func turnDocFrom(turn runflow.Turn) turnDocJSON {
	doc := turnDocJSON{
		TurnID:           string(turn.TurnID),
		RunID:            string(turn.RunID),
		SessionID:        string(turn.SessionID),
		InputOperationID: turn.InputOperationID,
		State:            string(turn.State),
		CreatedAt:        formatTime(turn.CreatedAt),
		StartedAt:        formatTime(turn.StartedAt),
		Summary:          turn.Summary,
	}
	if !turn.EndedAt.IsZero() {
		endedAt := formatTime(turn.EndedAt)
		doc.EndedAt = &endedAt
	}
	return doc
}

func messagesFrom(messages []runflow.Message) []messageDocJSON {
	out := make([]messageDocJSON, 0, len(messages))
	for _, msg := range messages {
		doc := messageDocJSON{
			MessageID: string(msg.MessageID),
			RunID:     string(msg.RunID),
			Role:      msg.Role,
			State:     msg.State,
			Text:      msg.Text,
			Digest:    msg.Digest,
			Length:    msg.Length,
			CreatedAt: formatTime(msg.CreatedAt),
		}
		if !msg.CompletedAt.IsZero() {
			completedAt := formatTime(msg.CompletedAt)
			doc.CompletedAt = &completedAt
		}
		out = append(out, doc)
	}
	return out
}

// Wire shapes for the M1 turn/run seam. They are local to this development host
// and not a frozen public wire.
type startTurnRequest struct {
	OperationID      string `json:"operation_id"`
	InputOperationID string `json:"input_operation_id"`
}

type stopRunRequest struct {
	OperationID string `json:"operation_id"`
}

type startTurnResponse struct {
	Outcome string      `json:"outcome"`
	Turn    turnDocJSON `json:"turn"`
}

type getRunResponse struct {
	Outcome  string           `json:"outcome"`
	Turn     turnDocJSON      `json:"turn"`
	Messages []messageDocJSON `json:"messages"`
}

type turnItemJSON struct {
	Turn     turnDocJSON      `json:"turn"`
	Messages []messageDocJSON `json:"messages"`
}

type listTurnsResponse struct {
	Outcome    string         `json:"outcome"`
	Turns      []turnItemJSON `json:"turns"`
	HasMore    bool           `json:"has_more"`
	NextCursor *string        `json:"next_cursor"`
}

type stopRunResponse struct {
	Outcome string      `json:"outcome"`
	Run     stopRunJSON `json:"run"`
}

type stopRunJSON struct {
	RunID string `json:"run_id"`
	State string `json:"state"`
}

type resumeUnavailableResponse struct {
	Outcome          string `json:"outcome"`
	SnapshotRequired bool   `json:"snapshot_required"`
	AfterSeq         int64  `json:"after_seq"`
}

type runGapResponse struct {
	Outcome string     `json:"outcome"`
	Gap     runGapJSON `json:"gap"`
}

type runGapJSON struct {
	Reason string `json:"reason"`
	Scope  string `json:"scope"`
}

type turnDocJSON struct {
	TurnID           string  `json:"turn_id"`
	RunID            string  `json:"run_id"`
	SessionID        string  `json:"session_id"`
	InputOperationID string  `json:"input_operation_id"`
	State            string  `json:"state"`
	CreatedAt        string  `json:"created_at"`
	StartedAt        string  `json:"started_at"`
	EndedAt          *string `json:"ended_at"`
	Summary          string  `json:"summary"`
}

type messageDocJSON struct {
	MessageID   string  `json:"message_id"`
	RunID       string  `json:"run_id"`
	Role        string  `json:"role"`
	State       string  `json:"state"`
	Text        string  `json:"text"`
	Digest      string  `json:"digest"`
	Length      int     `json:"length"`
	CreatedAt   string  `json:"created_at"`
	CompletedAt *string `json:"completed_at"`
}

type eventEnvelopeJSON struct {
	EventID string          `json:"event_id"`
	RunID   string          `json:"run_id"`
	TurnID  string          `json:"turn_id"`
	Seq     int64           `json:"seq"`
	Type    string          `json:"type"`
	At      string          `json:"at"`
	Payload json.RawMessage `json:"payload"`
}
