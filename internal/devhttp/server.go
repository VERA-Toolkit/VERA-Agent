// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// ErrDevModeRequired is returned when the development host is constructed
// without an explicit opt-in. There is no default-enabled path.
var ErrDevModeRequired = errors.New("devhttp: development-only host is disabled; an explicit development opt-in is required")

// Gate is the minimal local seam the HTTP host consumes. *sessioninput.Gate
// implements it; tests use a small fake instead of a full Store.
type Gate interface {
	CreateSession(ctx context.Context, access sessioninput.Access, id sessioninput.Identity) (sessioninput.CreateResult, error)
	ListSessions(ctx context.Context, access sessioninput.Access, q sessioninput.SessionListQuery) (sessioninput.SessionListResult, error)
	GetSession(ctx context.Context, access sessioninput.Access, ref sessioninput.SessionRef) (sessioninput.SessionReadResult, error)
	Admit(ctx context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error)
	Lookup(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error)
	LookupSessionCreation(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.SessionReadResult, error)
}

var _ Gate = (*sessioninput.Gate)(nil)

// Config is the development host configuration. Enabled must be set by an
// explicit development opt-in; Scope and Subject must be the fixed DevScope and
// DevSubject values.
type Config struct {
	Enabled      bool
	Scope        sessioninput.Scope
	Subject      string
	Gate         Gate
	MaxListLimit int
}

// Validate rejects a disabled host and any configuration that is not the fixed
// development configuration.
func (c Config) Validate() error {
	if !c.Enabled {
		return ErrDevModeRequired
	}
	if c.Scope != DevScope {
		return fmt.Errorf("devhttp: development scope must be %q", DevScope)
	}
	if c.Subject != DevSubject {
		return fmt.Errorf("devhttp: development subject must be %q", DevSubject)
	}
	if c.Gate == nil {
		return errors.New("devhttp: gate is required")
	}
	if c.MaxListLimit != 0 && (c.MaxListLimit < 1 || c.MaxListLimit > sessioninput.MaxSessionListLimit) {
		return fmt.Errorf("devhttp: max list limit must be in [1,%d]", sessioninput.MaxSessionListLimit)
	}
	return nil
}

// NewHandler builds the five-route development handler. It rejects a disabled
// or non-development configuration; it never falls back to an enabled default.
func NewHandler(c Config) (http.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	maxListLimit := c.MaxListLimit
	if maxListLimit == 0 {
		maxListLimit = sessioninput.MaxSessionListLimit
	}
	h := &handler{cfg: c, maxListLimit: maxListLimit}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /sessions", h.createSession)
	mux.HandleFunc("GET /sessions", h.listSessions)
	mux.HandleFunc("GET /sessions/{id}", h.getSession)
	mux.HandleFunc("POST /sessions/{id}/inputs", h.admitInput)
	mux.HandleFunc("GET /lookup", h.lookup)
	return h.wrap(mux), nil
}

// ValidateListenAddr rejects anything that is not an explicit loopback listen
// address. An empty host (for example ":8080") is not loopback.
func ValidateListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("devhttp: invalid listen address: %w", err)
	}
	if host != "127.0.0.1" && host != "::1" {
		return fmt.Errorf("devhttp: listen address must be loopback (127.0.0.1 or ::1), got %q", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("devhttp: invalid listen port %q", port)
	}
	return nil
}

type handler struct {
	cfg          Config
	maxListLimit int
}

func (h *handler) access() sessioninput.Access {
	return sessioninput.Access{GrantedScope: h.cfg.Scope}
}

func (h *handler) identity(version, kind, id string) sessioninput.Identity {
	return sessioninput.Identity{
		Version: sessioninput.ContractVersion(version),
		Scope:   h.cfg.Scope,
		Kind:    sessioninput.OperationKind(kind),
		ID:      sessioninput.OperationID(id),
	}
}

// wrap marks every response, including errors, as development-only,
// unauthenticated and unisolated. It also turns a panic into a JSON 500 instead
// of dropping the connection.
func (h *handler) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-VERA-Warning", "development-only, unauthenticated, unisolated")
		w.Header().Set("X-VERA-Dev-Subject", h.cfg.Subject)
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("devhttp: panic serving %s %s: %v", r.Method, r.URL.Path, rec)
				writeError(w, http.StatusInternalServerError, "internal", "", "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (h *handler) createSession(w http.ResponseWriter, r *http.Request) {
	var req createSessionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_json", err.Error())
		return
	}
	if req.ContractVersion == "" || req.OperationID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "missing_identity", "contract_version and operation_id are required")
		return
	}
	if req.ContractVersion != string(sessioninput.SupportedContractVersion) {
		writeError(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_version", "unsupported contract version")
		return
	}

	id := h.identity(req.ContractVersion, string(sessioninput.OperationKindSessionCreate), req.OperationID)
	result, err := h.cfg.Gate.CreateSession(r.Context(), h.access(), id)
	if err != nil {
		h.writeTechnicalError(w, id, err)
		return
	}
	switch v := result.(type) {
	case sessioninput.SessionCreated:
		status := http.StatusCreated
		if v.Replayed {
			status = http.StatusOK
		}
		writeJSON(w, status, sessionResponse{
			SessionID: string(v.Session),
			CreatedAt: formatTime(v.CreatedAt),
			Replayed:  v.Replayed,
		})
	case sessioninput.Refused:
		writeRefused(w, v.Reason)
	default:
		writeError(w, http.StatusInternalServerError, "internal", "", "unexpected create result")
	}
}

func (h *handler) listSessions(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("scope") != "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "scope_is_fixed", "scope is fixed by the development host")
		return
	}
	limit, err := h.parseLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_limit", err.Error())
		return
	}
	after, err := decodeCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_cursor", err.Error())
		return
	}

	result, err := h.cfg.Gate.ListSessions(r.Context(), h.access(), sessioninput.SessionListQuery{Limit: limit, After: after})
	if err != nil {
		h.writeTechnicalError(w, sessioninput.Identity{}, err)
		return
	}
	switch v := result.(type) {
	case sessioninput.SessionList:
		resp := listSessionsResponse{Sessions: make([]sessionResponse, 0, len(v.Entries))}
		for _, entry := range v.Entries {
			resp.Sessions = append(resp.Sessions, sessionResponse{
				SessionID: string(entry.Session),
				CreatedAt: formatTime(entry.CreatedAt),
			})
		}
		if v.Next != nil {
			resp.NextCursor = encodeCursor(*v.Next)
			resp.HasMore = true
		}
		writeJSON(w, http.StatusOK, resp)
	case sessioninput.Refused:
		writeRefused(w, v.Reason)
	default:
		writeError(w, http.StatusInternalServerError, "internal", "", "unexpected list result")
	}
}

func (h *handler) getSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validUUID(id) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_session_id", "session id must be a UUID")
		return
	}
	result, err := h.cfg.Gate.GetSession(r.Context(), h.access(), sessioninput.SessionRef(id))
	if err != nil {
		h.writeTechnicalError(w, sessioninput.Identity{}, err)
		return
	}
	switch v := result.(type) {
	case sessioninput.SessionFound:
		writeJSON(w, http.StatusOK, sessionResponse{
			SessionID: string(v.Entry.Session),
			CreatedAt: formatTime(v.Entry.CreatedAt),
		})
	case sessioninput.Gap:
		writeGap(w, "", v)
	case sessioninput.Refused:
		writeRefused(w, v.Reason)
	default:
		writeError(w, http.StatusInternalServerError, "internal", "", "unexpected session result")
	}
}

func (h *handler) admitInput(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("id")
	if !validUUID(ref) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_session_id", "session id must be a UUID")
		return
	}
	var req admitInputRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_json", err.Error())
		return
	}
	if req.Scope != "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "scope_is_fixed", "scope is fixed by the development host")
		return
	}
	if req.Kind != "" && req.Kind != string(sessioninput.OperationKindSessionInput) {
		writeError(w, http.StatusUnprocessableEntity, "unsupported", "kind_is_fixed", "session input kind is fixed by the route")
		return
	}
	if req.ContentRef != "" {
		writeError(w, http.StatusUnprocessableEntity, "unsupported", "content_ref_unsupported", "content references are not supported by the development host")
		return
	}
	if req.PremiseShape != nil && *req.PremiseShape != int(sessioninput.PremiseShapeFrozenBasis) {
		writeError(w, http.StatusUnprocessableEntity, "unsupported", "premise_shape_unsupported", "only the frozen-basis premise shape is supported")
		return
	}
	if req.ContractVersion == "" || req.OperationID == "" || req.PremiseBasis == "" || req.ContentText == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "missing_field", "contract_version, operation_id, premise_basis and content_text are required")
		return
	}
	if req.ContractVersion != string(sessioninput.SupportedContractVersion) {
		writeError(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_version", "unsupported contract version")
		return
	}

	target, err := sessioninput.ExistingSessionTarget(sessioninput.SessionRef(ref))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_target", err.Error())
		return
	}
	premise, err := sessioninput.FrozenBasisPremise(sessioninput.BasisRef(req.PremiseBasis))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_premise", err.Error())
		return
	}
	content, err := sessioninput.BodyContent(req.ContentText)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid_content", err.Error())
		return
	}

	id := h.identity(req.ContractVersion, string(sessioninput.OperationKindSessionInput), req.OperationID)
	result, err := h.cfg.Gate.Admit(r.Context(), h.access(), sessioninput.Request{
		Identity: id,
		Binding: sessioninput.ContentBinding{
			Target:  target,
			Premise: premise,
			Content: content,
		},
	})
	if err != nil {
		h.writeTechnicalError(w, id, err)
		return
	}
	switch v := result.(type) {
	case sessioninput.Accepted:
		writeJSON(w, http.StatusOK, admitInputResponse{
			Accepted: true,
			Receipt:  receiptToJSON(v.Receipt),
		})
	case sessioninput.Refused:
		writeRefused(w, v.Reason)
	default:
		writeError(w, http.StatusInternalServerError, "internal", "", "unexpected admission result")
	}
}

func (h *handler) lookup(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if query.Get("scope") != "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "scope_is_fixed", "scope is fixed by the development host")
		return
	}
	version, kind, id := query.Get("version"), query.Get("kind"), query.Get("id")
	if version == "" || kind == "" || id == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "missing_identity", "version, kind and id are required")
		return
	}
	if version != string(sessioninput.SupportedContractVersion) {
		writeError(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_version", "unsupported contract version")
		return
	}
	identity := h.identity(version, kind, id)

	switch sessioninput.OperationKind(kind) {
	case sessioninput.OperationKindSessionInput:
		result, err := h.cfg.Gate.Lookup(r.Context(), h.access(), sessioninput.Query{Identity: identity})
		if err != nil {
			h.writeTechnicalError(w, identity, err)
			return
		}
		switch v := result.(type) {
		case sessioninput.Found:
			receipt := receiptToJSON(v.Receipt)
			writeJSON(w, http.StatusOK, lookupResponse{Kind: kind, Found: true, Receipt: &receipt})
		case sessioninput.Gap:
			writeGap(w, kind, v)
		case sessioninput.Refused:
			writeRefused(w, v.Reason)
		default:
			writeError(w, http.StatusInternalServerError, "internal", "", "unexpected lookup result")
		}
	case sessioninput.OperationKindSessionCreate:
		result, err := h.cfg.Gate.LookupSessionCreation(r.Context(), h.access(), sessioninput.Query{Identity: identity})
		if err != nil {
			h.writeTechnicalError(w, identity, err)
			return
		}
		switch v := result.(type) {
		case sessioninput.SessionFound:
			session := sessionResponse{
				SessionID: string(v.Entry.Session),
				CreatedAt: formatTime(v.Entry.CreatedAt),
			}
			writeJSON(w, http.StatusOK, lookupResponse{Kind: kind, Found: true, Session: &session})
		case sessioninput.Gap:
			writeGap(w, kind, v)
		case sessioninput.Refused:
			writeRefused(w, v.Reason)
		default:
			writeError(w, http.StatusInternalServerError, "internal", "", "unexpected session lookup result")
		}
	default:
		writeError(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_kind", "unsupported operation kind")
	}
}

func (h *handler) parseLimit(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, errors.New("limit must be an integer")
	}
	if n < 1 || n > h.maxListLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", h.maxListLimit)
	}
	return n, nil
}

// writeTechnicalError maps only the indeterminate domain outcome separately;
// every other non-domain failure is a persistence/technical failure. The raw
// error is logged, never returned, so a DSN or other internal detail is not
// reflected to the caller.
func (h *handler) writeTechnicalError(w http.ResponseWriter, id sessioninput.Identity, err error) {
	var indeterminate *sessioninput.IndeterminateError
	if errors.As(err, &indeterminate) || errors.Is(err, sessioninput.ErrIndeterminate) {
		resp := errorResponse{
			Error:   "indeterminate",
			Outcome: "indeterminate",
			Stage:   sessioninput.StageCommit.String(),
		}
		switch {
		case indeterminate != nil:
			resp.Stage = indeterminate.Stage.String()
			identity := identityToJSON(indeterminate.Identity)
			resp.Identity = &identity
		case id.ID != "":
			identity := identityToJSON(id)
			resp.Identity = &identity
		}
		writeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}
	log.Printf("devhttp: technical error: %v", err)
	writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "", "persistence is unavailable")
}

func writeRefused(w http.ResponseWriter, reason sessioninput.RefusalReason) {
	switch reason {
	case sessioninput.RefusalInvalid:
		writeError(w, http.StatusBadRequest, "invalid_request", reason.String(), "")
	case sessioninput.RefusalUnsupported:
		writeError(w, http.StatusUnprocessableEntity, "unsupported", reason.String(), "")
	case sessioninput.RefusalDenied:
		writeError(w, http.StatusForbidden, "denied", reason.String(), "")
	case sessioninput.RefusalUnavailable:
		writeError(w, http.StatusServiceUnavailable, "unavailable", reason.String(), "")
	case sessioninput.RefusalConflict:
		writeError(w, http.StatusConflict, "conflict", reason.String(), "")
	default:
		writeError(w, http.StatusInternalServerError, "internal", "", "unknown refusal")
	}
}

func writeGap(w http.ResponseWriter, kind string, gap sessioninput.Gap) {
	resp := lookupResponse{
		Kind:  kind,
		Found: false,
		Gap:   &gapJSON{Reason: gap.Reason.String(), Scope: gap.Scope.String()},
	}
	switch gap.Reason {
	case sessioninput.GapReasonUnknown:
		writeJSON(w, http.StatusNotFound, resp)
	case sessioninput.GapReasonUnavailable:
		writeJSON(w, http.StatusServiceUnavailable, resp)
	default:
		writeError(w, http.StatusInternalServerError, "internal", "", "unknown gap")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain exactly one JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, reason, message string) {
	writeJSON(w, status, errorResponse{Error: code, Reason: reason, Message: message})
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func encodeCursor(c sessioninput.SessionCursor) string {
	raw := formatTime(c.CreatedAt) + "|" + string(c.Session)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeCursor(s string) (*sessioninput.SessionCursor, error) {
	if s == "" {
		return nil, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("cursor is not valid base64url")
	}
	parts := strings.SplitN(string(decoded), "|", 2)
	if len(parts) != 2 {
		return nil, errors.New("cursor is malformed")
	}
	createdAt, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return nil, errors.New("cursor timestamp is malformed")
	}
	if !validUUID(parts[1]) {
		return nil, errors.New("cursor session id is malformed")
	}
	return &sessioninput.SessionCursor{CreatedAt: createdAt, Session: sessioninput.SessionRef(parts[1])}, nil
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}

func identityToJSON(id sessioninput.Identity) identityJSON {
	return identityJSON{
		Version: string(id.Version),
		Scope:   string(id.Scope),
		Kind:    string(id.Kind),
		ID:      string(id.ID),
	}
}

func receiptToJSON(r sessioninput.Receipt) receiptJSON {
	target := targetJSON{Kind: "existing", Session: string(r.Binding.Target.Session)}
	if r.Binding.Target.New {
		target = targetJSON{Kind: "new_session"}
	}
	return receiptJSON{
		Identity:   identityToJSON(r.Identity),
		SessionID:  string(r.Session),
		AcceptedAt: formatTime(r.AcceptedAt),
		Target:     target,
		Premise: premiseJSON{
			Shape: premiseShapeLabel(r.Binding.Premise.Shape),
			Basis: string(r.Binding.Premise.Basis),
		},
		Content: contentJSON{
			Kind: contentKindLabel(r.Binding.Content.Kind),
			Text: r.Binding.Content.Text,
			Ref:  string(r.Binding.Content.Ref),
		},
	}
}

func premiseShapeLabel(shape sessioninput.PremiseShape) string {
	if shape == sessioninput.PremiseShapeFrozenBasis {
		return "frozen_basis"
	}
	return "unknown"
}

func contentKindLabel(kind sessioninput.ContentKind) string {
	switch kind {
	case sessioninput.ContentKindBody:
		return "body"
	case sessioninput.ContentKindReference:
		return "reference"
	default:
		return "unknown"
	}
}

// Wire shapes are local to this development host. They are not a frozen A02
// wire and not a replacement for the managed Router wire.
type createSessionRequest struct {
	ContractVersion string `json:"contract_version"`
	OperationID     string `json:"operation_id"`
}

type admitInputRequest struct {
	ContractVersion string `json:"contract_version"`
	OperationID     string `json:"operation_id"`
	Kind            string `json:"kind,omitempty"`
	Scope           string `json:"scope,omitempty"`
	PremiseBasis    string `json:"premise_basis"`
	PremiseShape    *int   `json:"premise_shape,omitempty"`
	ContentText     string `json:"content_text"`
	ContentRef      string `json:"content_ref,omitempty"`
}

type sessionResponse struct {
	SessionID string `json:"session_id"`
	CreatedAt string `json:"created_at"`
	Replayed  bool   `json:"replayed,omitempty"`
}

type listSessionsResponse struct {
	Sessions   []sessionResponse `json:"sessions"`
	NextCursor string            `json:"next_cursor,omitempty"`
	HasMore    bool              `json:"has_more"`
}

type admitInputResponse struct {
	Accepted bool        `json:"accepted"`
	Receipt  receiptJSON `json:"receipt"`
}

type lookupResponse struct {
	Kind    string           `json:"kind,omitempty"`
	Found   bool             `json:"found"`
	Receipt *receiptJSON     `json:"receipt,omitempty"`
	Session *sessionResponse `json:"session,omitempty"`
	Gap     *gapJSON         `json:"gap,omitempty"`
}

type gapJSON struct {
	Reason string `json:"reason"`
	Scope  string `json:"scope"`
}

type errorResponse struct {
	Error    string        `json:"error"`
	Reason   string        `json:"reason,omitempty"`
	Message  string        `json:"message,omitempty"`
	Outcome  string        `json:"outcome,omitempty"`
	Stage    string        `json:"stage,omitempty"`
	Identity *identityJSON `json:"identity,omitempty"`
}

type identityJSON struct {
	Version string `json:"version"`
	Scope   string `json:"scope"`
	Kind    string `json:"kind"`
	ID      string `json:"id"`
}

type targetJSON struct {
	Kind    string `json:"kind"`
	Session string `json:"session,omitempty"`
}

type premiseJSON struct {
	Shape string `json:"shape"`
	Basis string `json:"basis"`
}

type contentJSON struct {
	Kind string `json:"kind"`
	Text string `json:"text,omitempty"`
	Ref  string `json:"ref,omitempty"`
}

type receiptJSON struct {
	Identity   identityJSON `json:"identity"`
	SessionID  string       `json:"session_id"`
	AcceptedAt string       `json:"accepted_at"`
	Target     targetJSON   `json:"target"`
	Premise    premiseJSON  `json:"premise"`
	Content    contentJSON  `json:"content"`
}
