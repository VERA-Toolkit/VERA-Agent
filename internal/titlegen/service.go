// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const (
	// DefaultMinRefreshInterval is the default debounce between two
	// compaction-driven refreshes of the same session. It keeps a burst of
	// compactions from triggering a burst of model calls.
	DefaultMinRefreshInterval = 30 * time.Second

	// DefaultTimeout bounds one title attempt, including the model call and the
	// store write. A hung attempt leaves the existing title in place.
	DefaultTimeout = 20 * time.Second

	// maxTrackedSessions bounds the per-session debounce memory so a long-lived
	// development host cannot grow it without limit. Only the newest entries are
	// kept; an evicted session simply loses its debounce history.
	maxTrackedSessions = 1024
)

// Config is the title service configuration. The zero value uses the defaults
// above, a real clock, log.Printf and a random canonical-UUID call id.
type Config struct {
	// MinRefreshInterval debounces compaction refreshes. Zero means
	// DefaultMinRefreshInterval; a negative value disables the debounce.
	MinRefreshInterval time.Duration
	// Timeout bounds one attempt. Zero means DefaultTimeout.
	Timeout time.Duration
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logf is the audit logger. Nil means log.Printf. Audit lines carry the
	// session id, source, model and usage counts, never the user's text.
	Logf func(format string, args ...any)
	// OnModelCall, when non-nil, is called once before each generator attempt.
	// The development host uses it to count a title call in model_calls.
	OnModelCall func()
	// NewCallID returns the managed-call UUID of one attempt. Nil means a random
	// canonical UUID v4.
	NewCallID func() (string, error)
}

// Service generates and refreshes LLM session titles. It is safe for concurrent
// use; one session has at most one attempt in flight.
type Service struct {
	store       Store
	gen         Generator
	minRefresh  time.Duration
	timeout     time.Duration
	now         func() time.Time
	logf        func(format string, args ...any)
	onModelCall func()
	newCallID   func() (string, error)

	baseCtx context.Context
	cancel  context.CancelFunc

	mu        sync.Mutex
	closed    bool
	inflight  map[string]struct{}
	lastAt    map[string]time.Time
	lastOrder []string
	wg        sync.WaitGroup
}

// NewService builds a title service. store and gen must be non-nil.
func NewService(store Store, gen Generator, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("titlegen: store is required")
	}
	if gen == nil {
		return nil, errors.New("titlegen: generator is required")
	}
	s := &Service{
		store:       store,
		gen:         gen,
		minRefresh:  cfg.MinRefreshInterval,
		timeout:     cfg.Timeout,
		now:         cfg.Now,
		logf:        cfg.Logf,
		onModelCall: cfg.OnModelCall,
		newCallID:   cfg.NewCallID,
		inflight:    make(map[string]struct{}),
		lastAt:      make(map[string]time.Time),
	}
	if s.minRefresh == 0 {
		s.minRefresh = DefaultMinRefreshInterval
	}
	if s.timeout <= 0 {
		s.timeout = DefaultTimeout
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.logf == nil {
		s.logf = log.Printf
	}
	if s.newCallID == nil {
		s.newCallID = defaultCallID
	}
	s.baseCtx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

// ScheduleTitle schedules one asynchronous title generation after a session is
// created together with its first input. It returns immediately and never
// performs the model call inline; a text that is empty or pure whitespace is
// ignored. A second schedule for the same session while one attempt is in flight
// is dropped.
func (s *Service) ScheduleTitle(scope sessioninput.Scope, session sessioninput.SessionRef, text string) {
	s.schedule(attempt{scope: scope, session: session, text: text, trigger: triggerFirstInput})
}

// OnSessionCompacted schedules a title refresh after a compaction. It applies
// the minimum interval and the per-session single-flight; the summary is the only
// text the model sees. It returns immediately. No compaction implementation
// exists in this repository yet, so nothing calls it in production today. The
// attempt deliberately does not inherit the caller's context: it is detached so
// a short-lived compaction request cannot cancel it, and Close cancels it.
func (s *Service) OnSessionCompacted(_ context.Context, ev SessionCompacted) {
	if strings.TrimSpace(ev.Summary) == "" {
		s.logf("title llm: session=%s skipped empty_compaction_summary", ev.Session)
		return
	}
	s.schedule(attempt{scope: ev.Scope, session: ev.Session, text: ev.Summary, trigger: triggerCompaction})
}

// Wait blocks until every in-flight attempt has finished. It must not be called
// concurrently with a new schedule; it is a test/shutdown helper.
func (s *Service) Wait() { s.wg.Wait() }

// Close stops accepting new attempts, cancels the in-flight ones and waits for
// them to return.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

// trigger names why an attempt was scheduled. Only compaction is debounced.
type trigger uint8

const (
	triggerFirstInput trigger = iota
	triggerCompaction
)

// attempt is one scheduled generation.
type attempt struct {
	scope   sessioninput.Scope
	session sessioninput.SessionRef
	text    string
	trigger trigger
}

// schedule starts one attempt when the session is not already busy and, for a
// compaction refresh, the minimum interval has passed.
func (s *Service) schedule(a attempt) {
	if a.scope == "" || a.session == "" || strings.TrimSpace(a.text) == "" {
		return
	}
	key := sessionKey(a.scope, a.session)
	if !s.begin(key, a.trigger) {
		return
	}
	go s.runAttempt(key, a)
}

// begin reserves the single-flight slot and records the attempt time. It is the
// one place the in-flight and debounce state are mutated before a goroutine runs.
func (s *Service) begin(key string, t trigger) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if _, busy := s.inflight[key]; busy {
		return false
	}
	now := s.now()
	if t == triggerCompaction && s.minRefresh >= 0 {
		if last, ok := s.lastAt[key]; ok && now.Sub(last) < s.minRefresh {
			return false
		}
	}
	s.inflight[key] = struct{}{}
	s.remember(key, now)
	s.wg.Add(1)
	return true
}

// remember records the last attempt time under the bounded per-session memory.
func (s *Service) remember(key string, now time.Time) {
	if _, ok := s.lastAt[key]; !ok {
		s.lastOrder = append(s.lastOrder, key)
	}
	s.lastAt[key] = now
	for len(s.lastOrder) > maxTrackedSessions {
		oldest := s.lastOrder[0]
		s.lastOrder = s.lastOrder[1:]
		delete(s.lastAt, oldest)
	}
}

// finish releases the single-flight slot.
func (s *Service) finish(key string) {
	s.mu.Lock()
	delete(s.inflight, key)
	s.mu.Unlock()
}

// runAttempt runs one attempt with its own bounded context. A panic in the
// generator or store is contained and logged without the panic value (which could
// carry caller text); the process keeps serving.
func (s *Service) runAttempt(key string, a attempt) {
	defer s.wg.Done()
	defer s.finish(key)
	defer func() {
		if recover() != nil {
			s.logf("title llm: session=%s failed panic", a.session)
		}
	}()
	ctx, cancel := context.WithTimeout(s.baseCtx, s.timeout)
	defer cancel()
	s.generate(ctx, a)
}

// generate is the one attempt: read the session, skip a user title, call the
// generator, clean the result and write it with a compare-and-swap precondition.
// Every failure keeps the existing title and is logged without content.
func (s *Service) generate(ctx context.Context, a attempt) {
	found, entry, err := s.store.GetSession(ctx, a.session, a.scope)
	if err != nil {
		s.logf("title llm: session=%s failed read", a.session)
		return
	}
	if !found {
		s.logf("title llm: session=%s skipped unknown_session", a.session)
		return
	}
	if entry.TitleSource == sessioninput.TitleSourceUser {
		s.logf("title llm: session=%s skipped user_title", a.session)
		return
	}
	callID, err := s.newCallID()
	if err != nil {
		s.logf("title llm: session=%s failed call_id", a.session)
		return
	}
	if s.onModelCall != nil {
		s.onModelCall()
	}
	candidate, err := s.gen.GenerateTitle(ctx, GeneratorRequest{Scope: a.scope, Session: a.session, CallID: callID, Text: a.text})
	if err != nil {
		s.logf("title llm: session=%s failed generate reason=%s", a.session, titleFailureReason(ctx, err))
		return
	}
	title, ok := CleanTitle(candidate.Title)
	if !ok {
		s.logf("title llm: session=%s failed empty_title", a.session)
		return
	}
	version := entry.TitleVersion
	update, err := s.store.SetSessionTitle(ctx, a.session, a.scope, title, sessioninput.TitleSourceLLM, &version)
	if err != nil {
		s.logf("title llm: session=%s failed store", a.session)
		return
	}
	if update.VersionMismatch {
		s.logf("title llm: session=%s skipped title_version_mismatch", a.session)
		return
	}
	if !update.Found {
		s.logf("title llm: session=%s skipped unknown_session", a.session)
		return
	}
	s.logf("title llm: session=%s title_source=llm model=%s prompt_tokens=%d completion_tokens=%d total_tokens=%d",
		a.session, candidate.Model, candidate.Usage.PromptTokens, candidate.Usage.CompletionTokens, candidate.Usage.TotalTokens)
}

// titleFailureReason returns a bounded failure class for the audit line. It never
// returns provider text or caller content.
func titleFailureReason(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return "canceled"
	}
	return runflow.ModelErrorReason(err)
}

// sessionKey is the single-flight/debounce key of one session.
func sessionKey(scope sessioninput.Scope, session sessioninput.SessionRef) string {
	return string(scope) + "|" + string(session)
}

// defaultCallID returns a random canonical UUID v4 for one title attempt.
func defaultCallID() (string, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", err
	}
	return storeid.FormatUUID(raw), nil
}
