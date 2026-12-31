// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// ErrDevModeRequired is returned when the development host is constructed
// without an explicit opt-in. There is no default-enabled path.
var ErrDevModeRequired = errors.New("devhttp: development-only host is disabled; an explicit development opt-in is required")

// InstanceHeader is the request header that binds a request to the running
// Agent instance. Every request except GET /health must carry it; a missing or
// different value is refused before any store access.
const InstanceHeader = "X-VERA-Agent-Instance"

// warningHeaderValue is the honest self-description of this host: the access
// basis comes from an owner-injected local file and the listener is loopback
// only. It is still a development host with no isolation or transport security.
const warningHeaderValue = "local-development, access-file-scoped, loopback-only"

// Gate is the minimal local seam the HTTP host consumes. *sessioninput.Gate
// implements it; tests use a small fake instead of a full Store. Independent
// empty-session creation is deliberately absent: the only way to create a
// session over this transport is a first input, so a session never exists
// without at least one input.
type Gate interface {
	ListSessions(ctx context.Context, access sessioninput.Access, q sessioninput.SessionListQuery) (sessioninput.SessionListResult, error)
	GetSession(ctx context.Context, access sessioninput.Access, ref sessioninput.SessionRef) (sessioninput.SessionReadResult, error)
	RenameSession(ctx context.Context, access sessioninput.Access, ref sessioninput.SessionRef, q sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error)
	ListInputs(ctx context.Context, access sessioninput.Access, q sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error)
	Admit(ctx context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error)
	Lookup(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error)
	LookupSessionCreation(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.SessionReadResult, error)
}

var _ Gate = (*sessioninput.Gate)(nil)

// TitleScheduler is the optional LLM session-title seam. The host calls it
// after a first input has created a session, so the title can be generated
// asynchronously. ScheduleTitle must return promptly and must never perform the
// model call inline: acceptance and the HTTP response never wait for a title.
//
// A nil TitleScheduler disables the seam; the host then makes no title model
// call and model_calls stays exactly as before. The production implementation is
// titlegen.Service, wired only from the host's explicit --title-llm opt-in.
type TitleScheduler interface {
	ScheduleTitle(scope sessioninput.Scope, session sessioninput.SessionRef, text string)
}

// Counters is the injectable zero-call counter set exposed by GET /health. A nil
// counter reads as zero. The development command injects shared counters; the
// optional title seam adds one to ModelCalls when --title-llm is on, so the
// default (seam off) keeps the zero-call evidence unchanged.
type Counters struct {
	ModelCalls *atomic.Int64
	ToolCalls  *atomic.Int64
}

func (c Counters) snapshot() (modelCalls, toolCalls int64) {
	if c.ModelCalls != nil {
		modelCalls = c.ModelCalls.Load()
	}
	if c.ToolCalls != nil {
		toolCalls = c.ToolCalls.Load()
	}
	if modelCalls < 0 {
		modelCalls = 0
	}
	if toolCalls < 0 {
		toolCalls = 0
	}
	return modelCalls, toolCalls
}

// Config is the development host configuration.
type Config struct {
	// Enabled must be set by an explicit development opt-in.
	Enabled bool
	Gate    Gate
	// Titles is the optional asynchronous LLM session-title seam. nil disables
	// it, which is the default: a first input keeps the deterministic title and
	// no model call is made. It is wired only from the host's explicit
	// --title-llm opt-in and never blocks acceptance or the response.
	Titles TitleScheduler
	// Skills is the optional skill discovery surface (catalog and description
	// routes only). nil (the default) registers no skill routes: the host
	// behaves exactly as before.
	Skills *SkillHostConfig
	// Runs is the optional M1 turn/run seam. When nil the turn/run routes answer
	// with a storage unknown instead of pretending to run. The development
	// command always injects it; session-input-only tests leave it nil.
	Runs RunFlow
	// Reviews is the M3 human review decision seam. The development host always
	// injects the selected backend; a hand-built test config may leave it nil, in
	// which case the review routes answer with a storage unknown instead of
	// pretending to record a decision. PostgreSQL is the authority; the SQLite
	// bootstrap backend implements the same seam.
	Reviews m3review.Store
	// M3 is the optional M3 controlled-change host surface. nil disables
	// the whole /m3 namespace: every /m3 route answers 503 not_configured. The
	// surface is process-local (a restart loses tasks and results) and is wired
	// only from owner-injected host configuration.
	M3 *M3HostConfig
	// Group is the optional development-only group-run surface (POST
	// /group/runs, ADR-053 stage 3). nil disables it: the route answers 503
	// not_configured. It is wired only when the host flags, the PostgreSQL
	// signal audit writer and the PostgreSQL exec layer are all present, so the
	// SQLite bootstrap path can never expose a group run with no durable state.
	Group *GroupHostConfig
	// InstanceID is the running Agent process-instance identity (it changes when
	// the process restarts). The logical Agent instance is a separate, stable
	// name and is not represented by this field. GET /health returns exactly this
	// value and every other request must present it.
	InstanceID string
	// HostAllowlist is the exact set of accepted Host header values, built
	// from the actual listen address (see HostAllowlistFromAddr).
	HostAllowlist []string
	// Access is the re-read trusted access file.
	Access *AccessFile
	// Counters is exposed by GET /health.
	Counters Counters
	// SchemaVersion is the wire schema_version reported by GET /health and by
	// receipts/lookup findings. It is a frozen contract value, not the backend's
	// internal migration version: PostgreSQL reports 4 and the single-user SQLite
	// bootstrap backend reports 1 (P00-01 contract §5.1). A migration must never
	// change either value.
	SchemaVersion int
	// Source is the persistence backend reported as the origin of receipts and
	// lookup evidence. It is required and never defaulted: a wiring that has not
	// decided which backend it is talking to must fail instead of labelling its
	// facts with another backend's origin. The PostgreSQL path passes
	// pgstore.SourceLabel; the single-user bootstrap path passes
	// sqlitestore.SourceLabel so its facts can never be read as PostgreSQL
	// acceptance.
	Source string
	// MaxListLimit bounds one session page; zero means the domain maximum.
	MaxListLimit int
	// Now is the clock used for lookup observed_at. Nil means time.Now.
	Now func() time.Time
}

// Validate rejects a disabled host and any incomplete or unsafe configuration.
func (c Config) Validate() error {
	if !c.Enabled {
		return ErrDevModeRequired
	}
	if c.Gate == nil {
		return errors.New("devhttp: gate is required")
	}
	if c.InstanceID == "" {
		return errors.New("devhttp: agent instance id is required")
	}
	if len(c.HostAllowlist) == 0 {
		return errors.New("devhttp: at least one allowed Host value is required")
	}
	if c.Access == nil {
		return errors.New("devhttp: trusted access file is required")
	}
	if c.SchemaVersion < 1 {
		return errors.New("devhttp: schema version is required")
	}
	if c.Source == "" {
		return errors.New("devhttp: persistence source label is required")
	}
	if c.MaxListLimit != 0 && (c.MaxListLimit < 1 || c.MaxListLimit > sessioninput.MaxSessionListLimit) {
		return fmt.Errorf("devhttp: max list limit must be in [1,%d]", sessioninput.MaxSessionListLimit)
	}
	if err := c.M3.validate(); err != nil {
		return err
	}
	if err := c.Group.validate(); err != nil {
		return err
	}
	if err := c.Skills.validate(); err != nil {
		return err
	}
	return nil
}

// NewHandler builds the development handler. It rejects a disabled or
// incomplete configuration; it never falls back to an enabled default.
func NewHandler(c Config) (http.Handler, error) {
	_, handler, err := newHandlerRuntime(c)
	return handler, err
}

// newHandlerRuntime builds the handler and returns both its concrete
// implementation and the wrapped HTTP handler. NewHandler is the public
// constructor; same-package tests use the concrete handler to reach the
// task-bound run service after the recovery pass.
func newHandlerRuntime(c Config) (*handler, http.Handler, error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	// The bounded shell sandbox sweeps its crash residue exactly once, here at
	// host startup, never per task open: a per-task sweep would remove another
	// open task's live container.
	sweepShellResidue(c.M3)
	maxListLimit := c.MaxListLimit
	if maxListLimit == 0 {
		maxListLimit = sessioninput.MaxSessionListLimit
	}
	h := &handler{cfg: c, maxListLimit: maxListLimit}
	if c.M3 != nil {
		if err := h.setupM3(); err != nil {
			return nil, nil, err
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("POST /sessions", h.createSessionWithdrawn)
	mux.HandleFunc("GET /sessions", h.listSessions)
	mux.HandleFunc("GET /sessions/{id}", h.getSession)
	mux.HandleFunc("PATCH /sessions/{id}", h.renameSession)
	mux.HandleFunc("GET /sessions/{id}/inputs", h.listInputs)
	mux.HandleFunc("POST /sessions/{id}/inputs", h.admitInput)
	mux.HandleFunc("POST /sessions/inputs", h.admitFirstInput)
	mux.HandleFunc("GET /lookup", h.lookup)
	h.registerSkillRoutes(mux, "")
	h.registerSkillRoutes(mux, "/api")
	h.registerRunFlowRoutes(mux, "")
	h.registerRunFlowRoutes(mux, "/api")
	h.registerReviewRoutes(mux, "")
	h.registerReviewRoutes(mux, "/api")
	h.registerM3Routes(mux, "")
	h.registerM3Routes(mux, "/api")
	h.registerGroupRoutes(mux, "")
	h.registerGroupRoutes(mux, "/api")
	return h, &wrappedHandler{Handler: h.wrap(mux), closer: h}, nil
}

// setupM3 assembles the M3 controlled-change module for the enabled surface.
// The journal-backed PostgreSQL path (M3HostConfig.Journal) commits the host
// startup tier declaration and every task fact through ExecutionJournal and
// never constructs the legacy m3audit writer or the MemoryStore/FileStore
// journal. The non-PG path keeps the legacy audit sink and store adapters.
func (h *handler) setupM3() error {
	c := h.cfg
	var store controlledchange.Store
	if jcfg := c.M3.Journal; jcfg != nil {
		if h.m3TraceSalt == "" {
			salt, err := newM3JournalToken()
			if err != nil {
				return fmt.Errorf("devhttp: generate the M3 trace salt: %w", err)
			}
			h.m3TraceSalt = salt
		}
		if err := h.declareHostTierDeclarationJournal(context.Background(), h.m3Tiers(), h.now()); err != nil {
			return fmt.Errorf("devhttp: declare the M3 execution tiers at startup: %w", err)
		}
		store = jcfg.Store
	} else {
		h.m3Audit = m3PolicyAuditOrFallback(c.M3.Audit)
		if err := h.recordHostTierDeclaration(context.Background(), h.m3Tiers(), h.now()); err != nil {
			return fmt.Errorf("devhttp: declare the M3 execution tiers at startup: %w", err)
		}
		if c.M3.JournalPath != "" {
			fileStore, err := controlledchange.OpenFileStore(c.M3.JournalPath)
			if err != nil {
				return fmt.Errorf("devhttp: open the M3 controlled-change journal: %w", err)
			}
			store = fileStore
			h.m3Journal = fileStore
		} else {
			store = controlledchange.NewMemoryStore()
		}
	}
	h.m3live = newM3Adapters(h)
	var prechecker controlledchange.Prechecker
	if c.M3.Reviewer != nil {
		prechecker = h.m3live
	}
	service, err := controlledchange.NewService(controlledchange.Config{
		Store: store, Workspace: h.m3live, Prechecker: prechecker, Verifier: h.m3live,
		Reviews: c.Reviews, VerifyManifest: c.M3.VerifyManifest, Now: h.now,
	})
	if err != nil {
		_ = h.Close()
		return fmt.Errorf("devhttp: assemble the M3 controlled-change module: %w", err)
	}
	h.cc = service
	if c.M3.Journal != nil {
		// Rebuild process-local worktree/run handles of still-open journal
		// tasks before the handler starts serving. Per-task failures are
		// marked recovery_unavailable; they never fail host startup and never
		// write task.closed.
		h.recoverM3Handles()
	}
	return nil
}

// wrappedHandler keeps the wrapped HTTP handler and exposes Close so a host
// that opened a durable M3 journal releases its writer lock deterministically.
type wrappedHandler struct {
	http.Handler
	closer interface{ Close() error }
}

func (w *wrappedHandler) Close() error {
	if w.closer == nil {
		return nil
	}
	return w.closer.Close()
}

// Close releases the M3 controlled-change journal (including its exclusive
// writer lock) when the handler owns a durable FileStore. It is safe on a
// handler without a journal.
func (h *handler) Close() error {
	if h.m3Journal != nil {
		return h.m3Journal.Close()
	}
	return nil
}

// NewInstanceID generates a random Agent instance identity. The command uses it
// when the owner does not pass --agent-instance.
func NewInstanceID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("devhttp: generate instance id: %w", err)
	}
	return "agent-" + hex.EncodeToString(b[:]), nil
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

// HostAllowlistFromAddr builds the Host allowlist from the actual listener
// address: both loopback textual forms for the bound port, plus "localhost" when
// the listener itself is bound to localhost. A zero or unknown port yields no
// allowlist, which Config.Validate rejects.
func HostAllowlistFromAddr(addr net.Addr) []string {
	if addr == nil {
		return nil
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil || port == "" || port == "0" {
		return nil
	}
	allow := []string{"127.0.0.1:" + port, "[::1]:" + port}
	if strings.EqualFold(host, "localhost") {
		allow = append(allow, "localhost:"+port)
	}
	return allow
}

type handler struct {
	cfg          Config
	maxListLimit int
	// cc is the ControlledChange deep module that owns M3 task lifecycle, gates,
	// evidence and review binding. It is nil when the /m3 surface is disabled.
	cc *controlledchange.Service
	// m3live is the injected adapter state of the module: the process-local
	// worktree and task-bound run handles.
	m3live *m3Adapters
	// m3Journal is the durable FileStore owned by this handler, if JournalPath
	// was configured; Close releases its exclusive writer lock.
	m3Journal interface{ Close() error }
	// m3Audit is the execution-policy audit sink of the task-bound runs: the
	// configured durable sink, or a bounded in-memory fallback when the M3 host
	// is enabled without one. The fallback is declared at startup as a
	// non-durable (partial) audit, never as a signal_log write.
	m3Audit execpolicy.AuditSink
	// m3TraceSalt is the per-handler startup salt of the deterministic M3 task
	// trace ids on the journal-backed path (ambiguous-task-open retry stability).
	m3TraceSalt string
}

type accessKey struct{}

// accessGrant returns the trusted access basis the wrapper re-read from the
// owner-injected file for this request. It is the only actor/scope source the
// review decision route uses.
func (h *handler) accessGrant(r *http.Request) AccessGrant {
	grant, _ := r.Context().Value(accessKey{}).(AccessGrant)
	return grant
}

func (h *handler) access(r *http.Request) sessioninput.Access {
	return sessioninput.Access{GrantedScope: h.accessGrant(r).Scope}
}

func (h *handler) identity(r *http.Request, version, kind, id string) sessioninput.Identity {
	grant, _ := r.Context().Value(accessKey{}).(AccessGrant)
	return sessioninput.Identity{
		Version: sessioninput.ContractVersion(version),
		Scope:   grant.Scope,
		Kind:    sessioninput.OperationKind(kind),
		ID:      sessioninput.OperationID(id),
	}
}

func (h *handler) now() time.Time {
	if h.cfg.Now != nil {
		return h.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// wrap marks every response with the honest development warning, enforces the
// Host allowlist and the instance/access binding before any route runs, and
// turns a panic into a JSON technical failure instead of dropping the
// connection.
func (h *handler) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-VERA-Warning", warningHeaderValue)
		defer func() {
			if rec := recover(); rec != nil {
				// Log the fact, never the panic value: it could carry driver
				// or DSN text.
				log.Print("devhttp: panic recovered while serving a request")
				writeUnknown(w, http.StatusInternalServerError, "storage", "", formatTime(h.now()), nil)
			}
		}()
		if !h.hostAllowed(r.Host) {
			writeRefused(w, http.StatusBadRequest, "invalid", "host_not_allowed")
			return
		}
		// GET /health is the only route that needs neither the instance header
		// nor a current access file: the owner and Client use it to discover the
		// instance even while access is revoked.
		if r.Method == http.MethodGet && r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get(InstanceHeader) != h.cfg.InstanceID {
			writeRefused(w, http.StatusForbidden, "denied", "instance_mismatch")
			return
		}
		grant, err := h.cfg.Access.Read()
		if err != nil {
			reason := "access_missing"
			if errors.Is(err, ErrAccessExpired) {
				reason = "access_expired"
			}
			writeRefused(w, http.StatusForbidden, "denied", reason)
			return
		}
		// A query string is not a trusted scope source either. Reject any
		// self-reported trusted field on every non-health route.
		if forbiddenQueryField(r.URL.Query()) != "" {
			writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
			return
		}
		ctx := context.WithValue(r.Context(), accessKey{}, grant)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *handler) hostAllowed(host string) bool {
	if host == "" {
		return false
	}
	for _, allowed := range h.cfg.HostAllowlist {
		if strings.EqualFold(allowed, host) {
			return true
		}
	}
	return false
}

func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	modelCalls, toolCalls := h.cfg.Counters.snapshot()
	writeJSON(w, http.StatusOK, healthResponse{
		InstanceID:      h.cfg.InstanceID,
		SchemaVersion:   h.cfg.SchemaVersion,
		ContractVersion: string(sessioninput.SupportedContractVersion),
		ModelCalls:      modelCalls,
		ToolCalls:       toolCalls,
		DevelopmentOnly: true,
	})
}

// createSessionWithdrawn answers the withdrawn independent empty-session
// creation path. The agent no longer accepts an empty session: a session is
// created only together with its first input (see admitFirstInput). The refusal
// is structural and happens before any store access, so this path can never
// write an agent.sessions or agent.inputs row.
func (h *handler) createSessionWithdrawn(w http.ResponseWriter, _ *http.Request) {
	writeRefused(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_kind")
}

func (h *handler) listSessions(w http.ResponseWriter, r *http.Request) {
	if unknown := forbiddenQueryField(r.URL.Query()); unknown != "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
		return
	}
	limit, err := h.parseLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_limit")
		return
	}
	after, err := decodeCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_cursor")
		return
	}

	result, err := h.cfg.Gate.ListSessions(r.Context(), h.access(r), sessioninput.SessionListQuery{Limit: limit, After: after})
	if err != nil {
		h.writeTechnicalError(w, sessioninput.Identity{}, "", err)
		return
	}
	switch v := result.(type) {
	case sessioninput.SessionList:
		resp := listSessionsResponse{
			Outcome:  "listed",
			Sessions: make([]sessionJSON, 0, len(v.Entries)),
			HasMore:  v.Next != nil,
		}
		for _, entry := range v.Entries {
			resp.Sessions = append(resp.Sessions, sessionJSONFrom(entry))
		}
		if v.Next != nil {
			resp.NextCursor = encodeCursor(*v.Next)
		}
		writeJSON(w, http.StatusOK, resp)
	case sessioninput.Refused:
		writeRefusedResult(w, v)
	default:
		log.Print("devhttp: unexpected list result type")
		writeUnknown(w, http.StatusInternalServerError, "storage", "", formatTime(h.now()), nil)
	}
}

func (h *handler) getSession(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("id")
	if !validUUID(ref) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_session_id")
		return
	}
	result, err := h.cfg.Gate.GetSession(r.Context(), h.access(r), sessioninput.SessionRef(ref))
	if err != nil {
		h.writeTechnicalError(w, sessioninput.Identity{}, "", err)
		return
	}
	switch v := result.(type) {
	case sessioninput.SessionFound:
		session := sessionJSONFrom(v.Entry)
		writeJSON(w, http.StatusOK, getSessionResponse{Outcome: "found", Session: &session})
	case sessioninput.Gap:
		writeGap(w, "", v, "", "")
	case sessioninput.Refused:
		writeRefusedResult(w, v)
	default:
		log.Print("devhttp: unexpected session result type")
		writeUnknown(w, http.StatusInternalServerError, "storage", "", formatTime(h.now()), nil)
	}
}

// renameSession replaces one session's title. The path names the session and
// the trusted access file fixes the scope, exactly like the session read: a
// caller can never name a scope, an unknown session and a session owned by
// another scope both yield the same unknown-record gap, and an invalid title is
// the existing invalid branch. The optional expected_version is an optimistic
// precondition; a stale value is the existing conflict branch with the
// title_version_mismatch detail.
func (h *handler) renameSession(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("id")
	if !validUUID(ref) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_session_id")
		return
	}
	if unknown := forbiddenQueryField(r.URL.Query()); unknown != "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
		return
	}
	var req renameSessionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	expectedVersion, ok := parseExpectedVersion(req.ExpectedVersion)
	if !ok {
		writeRefusedResult(w, sessioninput.Refused{
			Reason: sessioninput.RefusalInvalid,
			Detail: sessioninput.RefusalDetailInvalidExpectedVersion,
		})
		return
	}

	result, err := h.cfg.Gate.RenameSession(r.Context(), h.access(r), sessioninput.SessionRef(ref), sessioninput.RenameTitleQuery{
		Title:           req.Title,
		ExpectedVersion: expectedVersion,
	})
	if err != nil {
		h.writeTechnicalError(w, sessioninput.Identity{}, "", err)
		return
	}
	switch v := result.(type) {
	case sessioninput.SessionFound:
		session := renamedSessionJSONFrom(v.Entry)
		writeJSON(w, http.StatusOK, renameSessionResponse{Outcome: "renamed", Session: &session})
	case sessioninput.Gap:
		writeGap(w, "", v, "", "")
	case sessioninput.Refused:
		writeRefusedResult(w, v)
	default:
		log.Print("devhttp: unexpected session rename result type")
		writeUnknown(w, http.StatusInternalServerError, "storage", "", formatTime(h.now()), nil)
	}
}

// listInputs reads one bounded page of the session's live admitted input
// history. The session is validated before any store access and the access
// basis fixes the scope, so a caller can never name a scope or read another
// scope's session. A missing session and a session owned by another scope are
// both reported as the same unknown-record gap; the input page is never read in
// that case, so the response cannot disclose the other scope's content.
func (h *handler) listInputs(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("id")
	if !validUUID(ref) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_session_id")
		return
	}
	if unknown := forbiddenQueryField(r.URL.Query()); unknown != "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
		return
	}
	limit, err := parseBoundedLimit(r.URL.Query().Get("limit"), sessioninput.MaxSessionInputListLimit)
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_limit")
		return
	}

	result, err := h.cfg.Gate.ListInputs(r.Context(), h.access(r), sessioninput.SessionInputListQuery{
		Session: sessioninput.SessionRef(ref),
		Limit:   limit,
	})
	if err != nil {
		h.writeTechnicalError(w, sessioninput.Identity{}, "", err)
		return
	}
	switch v := result.(type) {
	case sessioninput.SessionInputList:
		resp := listInputsResponse{
			Outcome: "listed",
			Inputs:  make([]inputJSON, 0, len(v.Inputs)),
			HasMore: v.HasMore,
		}
		for _, entry := range v.Inputs {
			resp.Inputs = append(resp.Inputs, inputJSONFrom(entry))
		}
		writeJSON(w, http.StatusOK, resp)
	case sessioninput.Gap:
		writeGap(w, "", v, "", "")
	case sessioninput.Refused:
		writeRefusedResult(w, v)
	default:
		log.Print("devhttp: unexpected input list result type")
		writeUnknown(w, http.StatusInternalServerError, "storage", "", formatTime(h.now()), nil)
	}
}

// admitInput admits an input for the existing session named in the request
// path. The target mode is always "existing"; a request body that names a
// target is a structural error on this route, exactly as before.
func (h *handler) admitInput(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("id")
	if !validUUID(ref) {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_session_id")
		return
	}
	target, err := sessioninput.ExistingSessionTarget(sessioninput.SessionRef(ref))
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_target")
		return
	}
	var req admitInputRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	h.admit(w, r, target, req)
}

// admitFirstInput admits the first input of a new session. The request carries
// no session id: the Agent creates the session and admits the input in one
// transaction, so a failure leaves neither a session nor an input behind. The
// receipt reports target.mode="new" and the new session.
//
// The request must name the target branch explicitly, {"target":{"mode":"new"}}.
// A missing target, "target":null or an empty mode is a structural error
// (400 invalid/missing_field); the route never infers "new" from an absent
// target, because the target is a real part of the input binding. Any other mode
// is refused rather than silently ignored.
func (h *handler) admitFirstInput(w http.ResponseWriter, r *http.Request) {
	var req admitFirstInputRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", decodeErrorReason(err))
		return
	}
	target, ok := firstInputTarget(w, req.Target)
	if !ok {
		return
	}
	h.admit(w, r, target, admitInputRequest{
		ContractVersion: req.ContractVersion,
		OperationID:     req.OperationID,
		PremiseBasis:    req.PremiseBasis,
		ContentText:     req.ContentText,
	})
}

// firstInputTarget maps the explicitly required request target to the
// new-session branch. It reports false after writing the refusal when the target
// is absent, null, empty or not the allowed "new" mode. An absent target is
// never treated as "new": target is part of the input binding and must be stated.
func firstInputTarget(w http.ResponseWriter, target *admitTargetRequest) (sessioninput.Target, bool) {
	if target == nil || target.Mode == "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "missing_field")
		return sessioninput.Target{}, false
	}
	switch target.Mode {
	case "new":
		return sessioninput.NewSessionTarget(), true
	default:
		// "existing" belongs to POST /sessions/{id}/inputs, which names its
		// session in the path; an unknown mode is refused the same way.
		writeRefused(w, http.StatusBadRequest, "invalid", "target_mode_not_allowed")
	}
	return sessioninput.Target{}, false
}

// admit validates one decoded input request and admits it against target.
func (h *handler) admit(w http.ResponseWriter, r *http.Request, target sessioninput.Target, req admitInputRequest) {
	if req.ContractVersion == "" || req.OperationID == "" || req.PremiseBasis == "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "missing_field")
		return
	}
	if req.ContentText == "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_content")
		return
	}
	if req.ContractVersion != string(sessioninput.SupportedContractVersion) {
		writeRefused(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_version")
		return
	}

	premise, err := sessioninput.FrozenBasisPremise(sessioninput.BasisRef(req.PremiseBasis))
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "missing_field")
		return
	}
	content, err := sessioninput.BodyContent(req.ContentText)
	if err != nil {
		writeRefused(w, http.StatusBadRequest, "invalid", "invalid_content")
		return
	}

	id := h.identity(r, req.ContractVersion, string(sessioninput.OperationKindSessionInput), req.OperationID)
	result, err := h.cfg.Gate.Admit(r.Context(), h.access(r), sessioninput.Request{
		Identity: id,
		Binding: sessioninput.ContentBinding{
			Target:  target,
			Premise: premise,
			Content: content,
		},
	})
	if err != nil {
		h.writeTechnicalError(w, id, string(sessioninput.OperationKindSessionInput), err)
		return
	}
	switch v := result.(type) {
	case sessioninput.Accepted:
		outcome := "accepted"
		if v.Replayed {
			outcome = "replayed"
		} else {
			// A freshly accepted input is a new input epoch. Tell the run seam
			// after the admission is committed, so a live run's old tool
			// proposals can no longer reach their action admission point. A
			// replay is not a second input and never invalidates a proposal.
			h.noteAdmittedInput(r, v.Receipt.Session, req.OperationID)
			h.scheduleTitle(r, target, v.Receipt)
		}
		writeJSON(w, http.StatusOK, admitInputResponse{
			Outcome: outcome,
			Receipt: inputReceipt(v.Receipt, h.cfg.SchemaVersion, h.cfg.Source),
		})
	case sessioninput.Refused:
		writeRefusedResult(w, v)
	default:
		log.Print("devhttp: unexpected admission result type")
		writeUnknown(w, http.StatusInternalServerError, "storage", string(sessioninput.OperationKindSessionInput), formatTime(h.now()), nil)
	}
}

// noteAdmittedInput advances the run seam's input epoch after a freshly
// accepted input admission. The scope comes from the trusted access basis, never
// from the request; the session and operation id come from the committed
// admission, so a request cannot fence another session by naming it. A replayed
// admission is not a new input and is never noted.
func (h *handler) noteAdmittedInput(r *http.Request, session sessioninput.SessionRef, operationID string) {
	if h.cfg.Runs == nil || session == "" || operationID == "" {
		return
	}
	h.cfg.Runs.NoteAdmittedInput(h.access(r).GrantedScope, session, operationID)
}

// scheduleTitle asks the optional title seam to generate a title after a first
// input created a session. It is called only for a freshly accepted input whose
// target was the new-session branch: a replay is not a second creation and an
// existing-session input is not the first input. The scope comes from the
// trusted access basis and the text from the committed receipt, never from a
// caller-declared field. The scheduling call runs on its own goroutine so
// acceptance and the HTTP response never wait for a title, even if a scheduler
// implementation were slow.
func (h *handler) scheduleTitle(r *http.Request, target sessioninput.Target, receipt sessioninput.Receipt) {
	if h.cfg.Titles == nil || !target.New || receipt.Session == "" {
		return
	}
	if receipt.Binding.Content.Kind != sessioninput.ContentKindBody {
		return
	}
	scope := h.access(r).GrantedScope
	text := receipt.Binding.Content.Text
	go h.cfg.Titles.ScheduleTitle(scope, receipt.Session, text)
}

func (h *handler) lookup(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if unknown := forbiddenQueryField(query); unknown != "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "unknown_field")
		return
	}
	version, kind, id := query.Get("version"), query.Get("kind"), query.Get("id")
	if version == "" || kind == "" || id == "" {
		writeRefused(w, http.StatusBadRequest, "invalid", "missing_field")
		return
	}
	if version != string(sessioninput.SupportedContractVersion) {
		writeRefused(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_version")
		return
	}
	identity := h.identity(r, version, kind, id)

	switch sessioninput.OperationKind(kind) {
	case sessioninput.OperationKindSessionInput:
		result, err := h.cfg.Gate.Lookup(r.Context(), h.access(r), sessioninput.Query{Identity: identity})
		if err != nil {
			h.writeTechnicalError(w, identity, kind, err)
			return
		}
		switch v := result.(type) {
		case sessioninput.Found:
			receipt := inputReceipt(v.Receipt, h.cfg.SchemaVersion, h.cfg.Source)
			writeJSON(w, http.StatusOK, lookupFoundResponse{
				Outcome: "found",
				Kind:    kind,
				Finding: &findingJSON{
					Receipt:    &receipt,
					ObservedAt: formatTime(h.now()),
					Coverage:   coverageFor(v.Receipt),
					Source:     h.cfg.Source,
				},
			})
		case sessioninput.Gap:
			writeGap(w, kind, v, formatTime(h.now()), h.cfg.Source)
		case sessioninput.Refused:
			writeRefusedResult(w, v)
		default:
			log.Print("devhttp: unexpected lookup result type")
			writeUnknown(w, http.StatusInternalServerError, "storage", kind, formatTime(h.now()), nil)
		}
	case sessioninput.OperationKindSessionCreate:
		result, err := h.cfg.Gate.LookupSessionCreation(r.Context(), h.access(r), sessioninput.Query{Identity: identity})
		if err != nil {
			h.writeTechnicalError(w, identity, kind, err)
			return
		}
		switch v := result.(type) {
		case sessioninput.SessionFound:
			receipt := createReceipt(identity, v.Entry, h.cfg.SchemaVersion, h.cfg.Source)
			session := sessionJSONFrom(v.Entry)
			writeJSON(w, http.StatusOK, lookupFoundResponse{
				Outcome: "found",
				Kind:    kind,
				Finding: &findingJSON{
					Receipt:    &receipt,
					Session:    &session,
					ObservedAt: formatTime(h.now()),
					Coverage:   []string{"record"},
					Source:     h.cfg.Source,
				},
			})
		case sessioninput.Gap:
			writeGap(w, kind, v, formatTime(h.now()), h.cfg.Source)
		case sessioninput.Refused:
			writeRefusedResult(w, v)
		default:
			log.Print("devhttp: unexpected session lookup result type")
			writeUnknown(w, http.StatusInternalServerError, "storage", kind, formatTime(h.now()), nil)
		}
	default:
		writeRefused(w, http.StatusUnprocessableEntity, "unsupported", "unsupported_kind")
	}
}

func (h *handler) parseLimit(raw string) (int, error) {
	return parseBoundedLimit(raw, h.maxListLimit)
}

// parseBoundedLimit parses an optional limit in [1, max]. An empty value asks
// the callee for its default (zero). It never infers scope or another trusted
// value.
func parseBoundedLimit(raw string, max int) (int, error) {
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, errors.New("limit must be an integer")
	}
	if n < 1 || n > max {
		return 0, fmt.Errorf("limit must be between 1 and %d", max)
	}
	return n, nil
}

// writeTechnicalError maps the indeterminate domain outcome separately from a
// definite storage failure. Only the failure class is logged, never the driver
// error text, so a DSN or other internal detail cannot reach the log.
func (h *handler) writeTechnicalError(w http.ResponseWriter, id sessioninput.Identity, kind string, err error) {
	var indeterminate *sessioninput.IndeterminateError
	if errors.As(err, &indeterminate) || errors.Is(err, sessioninput.ErrIndeterminate) {
		known := id
		if indeterminate != nil {
			known = indeterminate.Identity
		}
		writeUnknown(w, http.StatusAccepted, sessioninput.StageCommit.String(), kind, formatTime(h.now()), operationPtr(known))
		return
	}
	log.Print("devhttp: technical failure (class=storage)")
	writeUnknown(w, http.StatusServiceUnavailable, "storage", kind, formatTime(h.now()), operationPtr(id))
}

func operationPtr(id sessioninput.Identity) *operationJSON {
	if id.ID == "" {
		return nil
	}
	op := operationFrom(id)
	return &op
}

func writeRefusedResult(w http.ResponseWriter, refusal sessioninput.Refused) {
	status := http.StatusInternalServerError
	switch refusal.Reason {
	case sessioninput.RefusalInvalid:
		status = http.StatusBadRequest
	case sessioninput.RefusalUnsupported:
		status = http.StatusUnprocessableEntity
	case sessioninput.RefusalDenied:
		status = http.StatusForbidden
	case sessioninput.RefusalUnavailable:
		status = http.StatusServiceUnavailable
	case sessioninput.RefusalConflict:
		status = http.StatusConflict
	}
	reason := refusal.Reason.String()
	if detail := refusal.Detail.String(); detail != "" {
		reason = detail
	}
	writeRefused(w, status, refusal.Reason.String(), reason)
}

// writeRefused writes the single refused branch: outcome, code and reason.
func writeRefused(w http.ResponseWriter, status int, code, reason string) {
	writeJSON(w, status, refusedResponse{
		Outcome: "refused",
		Refusal: refusalJSON{Code: code, Reason: reason},
	})
}

// writeUnknown writes the single unknown branch. It never carries a receipt.
// The lookup payload requires the kind and observation time alongside the
// failure stage.
func writeUnknown(w http.ResponseWriter, status int, stage, kind, observedAt string, operation *operationJSON) {
	writeJSON(w, status, unknownResponse{
		Outcome:    "unknown",
		Kind:       kind,
		Stage:      stage,
		ObservedAt: observedAt,
		Operation:  operation,
	})
}

// writeGap writes a gap branch. Every gap is a normal 200 result, including
// unavailable content and an expired record. Lookup gaps also carry the
// observation time and source, as required by the lookup payload; a session
// read gap carries only reason and scope.
func writeGap(w http.ResponseWriter, kind string, gap sessioninput.Gap, observedAt, source string) {
	writeJSON(w, http.StatusOK, gapResponse{
		Outcome: "gap",
		Kind:    kind,
		Gap: gapJSON{
			Reason:     gap.Reason.String(),
			Scope:      gap.Scope.String(),
			ObservedAt: observedAt,
			Source:     source,
		},
	})
}

// forbiddenQueryField reports the first caller-supplied field that would claim
// a trusted value. Scope, role, access and approved can only come from the
// service side; their presence is a structural error even when empty.
func forbiddenQueryField(query map[string][]string) string {
	for _, name := range []string{"scope", "role", "access", "approved"} {
		if _, ok := query[name]; ok {
			return name
		}
	}
	return ""
}

// maxDefaultRequestBodyBytes bounds every JSON request body except the routes
// that declare a larger bound (the review packet).
const maxDefaultRequestBodyBytes = 1 << 20

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeJSONWithLimit(w, r, dst, maxDefaultRequestBodyBytes)
}

// decodeJSONWithLimit is decodeJSON with a route-specific body bound.
func decodeJSONWithLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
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

// decodeErrorReason maps a decode failure to a wire reason without reflecting
// the decoder text (which can quote caller input).
func decodeErrorReason(err error) string {
	if strings.Contains(err.Error(), "unknown field") {
		return "unknown_field"
	}
	return "invalid_json"
}

// parseExpectedVersion parses the optional compare-and-swap precondition and
// bounds it to the non-negative int32 range of the persisted title_version
// column. ok=false means the value is not a canonical base-10 integer, is
// negative, or exceeds sessioninput.MaxTitleVersion; the caller then answers
// with the invalid_expected_version structural refusal before any backend is
// reached, so PostgreSQL and SQLite cannot diverge. An absent field and an
// explicit null both mean "unconditional".
func parseExpectedVersion(raw json.RawMessage) (*int, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || n < 0 || n > sessioninput.MaxTitleVersion {
		return nil, false
	}
	version := int(n)
	return &version, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

var base64URL = base64.RawURLEncoding

func encodeCursor(c sessioninput.SessionCursor) string {
	raw := formatTime(c.CreatedAt) + "|" + string(c.Session)
	return base64URL.EncodeToString([]byte(raw))
}

func decodeCursor(s string) (*sessioninput.SessionCursor, error) {
	if s == "" {
		return nil, nil
	}
	decoded, err := base64URL.DecodeString(s)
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

// Wire shapes below are the session-input HTTP contract shapes. They are local
// to this development host and are not a frozen public wire.
// admitInputRequest is the body of POST /sessions/{id}/inputs. It has no target
// field: the session is named in the path, so target is never a request field
// on this route.
type admitInputRequest struct {
	ContractVersion string `json:"contract_version"`
	OperationID     string `json:"operation_id"`
	PremiseBasis    string `json:"premise_basis"`
	ContentText     string `json:"content_text"`
}

// admitFirstInputRequest is the body of POST /sessions/inputs. target is a
// required explicit branch selector; only mode "new" is meaningful because the
// route itself carries no session id. A target naming a session id is an
// unknown field and is refused.
type admitFirstInputRequest struct {
	ContractVersion string              `json:"contract_version"`
	OperationID     string              `json:"operation_id"`
	Target          *admitTargetRequest `json:"target"`
	PremiseBasis    string              `json:"premise_basis"`
	ContentText     string              `json:"content_text"`
}

// admitTargetRequest is the target branch of a first-input request.
type admitTargetRequest struct {
	Mode string `json:"mode"`
}

type healthResponse struct {
	InstanceID      string `json:"instance_id"`
	SchemaVersion   int    `json:"schema_version"`
	ContractVersion string `json:"contract_version"`
	ModelCalls      int64  `json:"model_calls"`
	ToolCalls       int64  `json:"tool_calls"`
	DevelopmentOnly bool   `json:"development_only"`
}

type listSessionsResponse struct {
	Outcome    string        `json:"outcome"`
	Sessions   []sessionJSON `json:"sessions"`
	HasMore    bool          `json:"has_more"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

type getSessionResponse struct {
	Outcome string       `json:"outcome"`
	Session *sessionJSON `json:"session"`
}

// renameSessionRequest is the body of PATCH /sessions/{id}. The title is the
// only required field; expected_version is optional. There is deliberately no
// scope field: the scope comes only from the trusted access file.
//
// expected_version is kept raw so the parse layer can bound it to the int32
// range of the persisted title_version column. Decoding it into an int would
// let an out-of-range JSON number reach PostgreSQL (a type error) or SQLite (a
// mere mismatch) and make the two backends answer differently.
type renameSessionRequest struct {
	Title           string          `json:"title"`
	ExpectedVersion json.RawMessage `json:"expected_version"`
}

// renameSessionResponse returns the updated session. Its session object carries
// the title metadata (source, version, update time) so a caller can see the
// rename result and drive the next compare-and-swap; the existing read surfaces
// keep their established shape.
type renameSessionResponse struct {
	Outcome string              `json:"outcome"`
	Session *renamedSessionJSON `json:"session"`
}

type listInputsResponse struct {
	Outcome string      `json:"outcome"`
	Inputs  []inputJSON `json:"inputs"`
	HasMore bool        `json:"has_more"`
}

// inputJSON is one admitted input of a session-history page. state is the
// acceptance state of a live admission fact ("accepted", the same acceptance
// fact the receipt carries); expired tombstones are not listed. content.kind is
// "body" for an inline body (with its full byte length and, beyond
// MaxInputContentBytes, truncated=true and a valid-UTF-8 prefix) or
// "reference" (the ref only, never resolved). The receipt content vocabulary is
// separate: a receipt reports an admitted inline body as kind "text" with a
// digest, while this read surface reports the content itself as "body".
type inputJSON struct {
	OperationID string           `json:"operation_id"`
	State       string           `json:"state"`
	CreatedAt   string           `json:"created_at"`
	Content     inputContentJSON `json:"content"`
}

type inputContentJSON struct {
	Kind      string `json:"kind"`
	Text      string `json:"text,omitempty"`
	Ref       string `json:"ref,omitempty"`
	Length    int    `json:"length,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type admitInputResponse struct {
	Outcome string      `json:"outcome"`
	Receipt receiptJSON `json:"receipt"`
}

type lookupFoundResponse struct {
	Outcome string       `json:"outcome"`
	Kind    string       `json:"kind"`
	Finding *findingJSON `json:"finding"`
}

type gapResponse struct {
	Outcome string  `json:"outcome"`
	Kind    string  `json:"kind,omitempty"`
	Gap     gapJSON `json:"gap"`
}

type refusedResponse struct {
	Outcome string      `json:"outcome"`
	Refusal refusalJSON `json:"refusal"`
}

type unknownResponse struct {
	Outcome    string         `json:"outcome"`
	Kind       string         `json:"kind,omitempty"`
	Stage      string         `json:"stage"`
	ObservedAt string         `json:"observed_at"`
	Operation  *operationJSON `json:"operation,omitempty"`
}

type sessionJSON struct {
	SessionID string `json:"session_id"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
}

// renamedSessionJSON is the session object of a rename response: the established
// session fields plus the mutable-title metadata.
type renamedSessionJSON struct {
	SessionID      string `json:"session_id"`
	Title          string `json:"title"`
	TitleSource    string `json:"title_source"`
	TitleVersion   int    `json:"title_version"`
	TitleUpdatedAt string `json:"title_updated_at"`
	CreatedAt      string `json:"created_at"`
}

type receiptJSON struct {
	Operation  operationJSON  `json:"operation"`
	Acceptance acceptanceJSON `json:"acceptance"`
	Target     targetJSON     `json:"target"`
	Content    contentJSON    `json:"content"`
	Session    sessionJSON    `json:"session"`
	Processing processingJSON `json:"processing"`
}

type operationJSON struct {
	Version string `json:"version"`
	Scope   string `json:"scope"`
	Kind    string `json:"kind"`
	ID      string `json:"id"`
}

type acceptanceJSON struct {
	Fact          string `json:"fact"`
	StoredIn      string `json:"stored_in"`
	SchemaVersion int    `json:"schema_version"`
	AcceptedAt    string `json:"accepted_at"`
}

type targetJSON struct {
	Mode      string `json:"mode"`
	SessionID string `json:"session_id,omitempty"`
}

type contentJSON struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest,omitempty"`
	Length int    `json:"length,omitempty"`
}

type processingJSON struct {
	State string `json:"state"`
}

type refusalJSON struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

type gapJSON struct {
	Reason     string `json:"reason"`
	Scope      string `json:"scope"`
	ObservedAt string `json:"observed_at,omitempty"`
	Source     string `json:"source,omitempty"`
}

type findingJSON struct {
	Receipt    *receiptJSON `json:"receipt,omitempty"`
	Session    *sessionJSON `json:"session,omitempty"`
	ObservedAt string       `json:"observed_at"`
	Coverage   []string     `json:"coverage"`
	Source     string       `json:"source"`
}

func sessionJSONFrom(entry sessioninput.SessionEntry) sessionJSON {
	return sessionJSON{
		SessionID: string(entry.Session),
		Title:     entry.Title,
		CreatedAt: formatTime(entry.CreatedAt),
	}
}

func renamedSessionJSONFrom(entry sessioninput.SessionEntry) renamedSessionJSON {
	return renamedSessionJSON{
		SessionID:      string(entry.Session),
		Title:          entry.Title,
		TitleSource:    string(entry.TitleSource),
		TitleVersion:   entry.TitleVersion,
		TitleUpdatedAt: formatTime(entry.TitleUpdatedAt),
		CreatedAt:      formatTime(entry.CreatedAt),
	}
}

// inputJSONFrom renders one bounded input-history entry. Only a body is
// rendered with text; a reference is rendered as its opaque ref and is never
// resolved or expanded.
func inputJSONFrom(entry sessioninput.InputEntry) inputJSON {
	content := inputContentJSON{
		Kind:      "body",
		Text:      entry.Content.Text,
		Length:    entry.BodyBytes,
		Truncated: entry.Truncated,
	}
	if entry.Content.Kind == sessioninput.ContentKindReference {
		content = inputContentJSON{Kind: "reference", Ref: string(entry.Content.Ref)}
	}
	return inputJSON{
		OperationID: string(entry.OperationID),
		State:       "accepted",
		CreatedAt:   formatTime(entry.AcceptedAt),
		Content:     content,
	}
}

func operationFrom(id sessioninput.Identity) operationJSON {
	return operationJSON{
		Version: string(id.Version),
		Scope:   string(id.Scope),
		Kind:    string(id.Kind),
		ID:      string(id.ID),
	}
}

// createReceipt synthesises the original session-creation receipt from a stored
// session entry. It is used both for the create response and for lookup, so a
// creation read-back returns the same receipt shape as the original response.
func createReceipt(id sessioninput.Identity, entry sessioninput.SessionEntry, schemaVersion int, source string) receiptJSON {
	return receiptJSON{
		Operation: operationFrom(id),
		Acceptance: acceptanceJSON{
			Fact:          "accepted",
			StoredIn:      source,
			SchemaVersion: schemaVersion,
			AcceptedAt:    formatTime(entry.CreatedAt),
		},
		Target:     targetJSON{Mode: "new"},
		Content:    contentJSON{Kind: "none"},
		Session:    sessionJSONFrom(entry),
		Processing: processingJSON{State: "accepted-not-executed"},
	}
}

func inputReceipt(receipt sessioninput.Receipt, schemaVersion int, source string) receiptJSON {
	target := targetJSON{Mode: "existing", SessionID: string(receipt.Session)}
	if receipt.Binding.Target.New {
		target = targetJSON{Mode: "new"}
	}
	return receiptJSON{
		Operation: operationFrom(receipt.Identity),
		Acceptance: acceptanceJSON{
			Fact:          "accepted",
			StoredIn:      source,
			SchemaVersion: schemaVersion,
			AcceptedAt:    formatTime(receipt.AcceptedAt),
		},
		Target:  target,
		Content: contentFromBinding(receipt.Binding.Content),
		Session: sessionJSON{
			SessionID: string(receipt.Session),
			Title:     receipt.SessionTitle,
			CreatedAt: formatTime(receipt.SessionCreatedAt),
		},
		Processing: processingJSON{State: "accepted-not-executed"},
	}
}

// contentFromBinding renders the receipt content. For inline body text the
// digest is the SHA-256 of the UTF-8 bytes and length is the UTF-8 byte count;
// the body itself is never reflected.
func contentFromBinding(content sessioninput.Content) contentJSON {
	if content.Kind != sessioninput.ContentKindBody {
		return contentJSON{Kind: "reference"}
	}
	sum := sha256.Sum256([]byte(content.Text))
	return contentJSON{
		Kind:   "text",
		Digest: "sha256:" + hex.EncodeToString(sum[:]),
		Length: len(content.Text),
	}
}

// coverageFor reports which parts of the original fact the finding carries. An
// inline body's digest and length are part of the record, so the content is
// covered; a reference's content is not returned.
func coverageFor(receipt sessioninput.Receipt) []string {
	if receipt.Binding.Content.Kind == sessioninput.ContentKindBody {
		return []string{"record", "content"}
	}
	return []string{"record"}
}
