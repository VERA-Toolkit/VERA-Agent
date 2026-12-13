// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	testScope   = sessioninput.Scope("dev:local")
	testSession = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
	testOther   = sessioninput.SessionRef("22222222-2222-4222-8222-222222222222")
	testAuto    = "session auto title"
)

// fakeTitleStore is the narrow in-memory store the service contract needs. It
// records every title write so a test can assert the source/version rules.
type fakeTitleStore struct {
	mu      sync.Mutex
	entries map[sessioninput.SessionRef]fakeTitleEntry
	writes  []fakeTitleWrite
}

type fakeTitleEntry struct {
	entry sessioninput.SessionEntry
	scope sessioninput.Scope
}

type fakeTitleWrite struct {
	session sessioninput.SessionRef
	scope   sessioninput.Scope
	title   string
	source  sessioninput.TitleSource
	version *int
}

func newFakeTitleStore() *fakeTitleStore {
	return &fakeTitleStore{entries: make(map[sessioninput.SessionRef]fakeTitleEntry)}
}

// add seeds one session with an auto title at version 0.
func (s *fakeTitleStore) add(session sessioninput.SessionRef, source sessioninput.TitleSource, title string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[session] = fakeTitleEntry{
		scope: testScope,
		entry: sessioninput.SessionEntry{
			Session:        session,
			Title:          title,
			TitleSource:    source,
			TitleVersion:   0,
			TitleUpdatedAt: time.Date(2026, 12, 14, 7, 0, 0, 0, time.UTC),
		},
	}
}

// renameUser simulates a concurrent user rename between the service read and
// its compare-and-swap write.
func (s *fakeTitleStore) renameUser(t *testing.T, session sessioninput.SessionRef, title string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[session]
	if !ok {
		t.Fatalf("fake store has no session %q", session)
	}
	entry.entry.Title = title
	entry.entry.TitleSource = sessioninput.TitleSourceUser
	entry.entry.TitleVersion++
	s.entries[session] = entry
}

func (s *fakeTitleStore) GetSession(_ context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope) (bool, sessioninput.SessionEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[ref]
	if !ok || entry.scope != scope {
		return false, sessioninput.SessionEntry{}, nil
	}
	return true, entry.entry, nil
}

func (s *fakeTitleStore) SetSessionTitle(_ context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope, title string, source sessioninput.TitleSource, expectedVersion *int) (sessioninput.TitleUpdateResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[ref]
	if !ok || entry.scope != scope {
		return sessioninput.TitleUpdateResult{}, nil
	}
	write := fakeTitleWrite{session: ref, scope: scope, title: title, source: source, version: expectedVersion}
	s.writes = append(s.writes, write)
	if expectedVersion != nil && *expectedVersion != entry.entry.TitleVersion {
		return sessioninput.TitleUpdateResult{Found: true, VersionMismatch: true}, nil
	}
	entry.entry.Title = title
	entry.entry.TitleSource = source
	entry.entry.TitleVersion++
	s.entries[ref] = entry
	return sessioninput.TitleUpdateResult{Found: true, Entry: entry.entry}, nil
}

func (s *fakeTitleStore) current(t *testing.T, session sessioninput.SessionRef) sessioninput.SessionEntry {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[session]
	if !ok {
		t.Fatalf("fake store has no session %q", session)
	}
	return entry.entry
}

// fakeGenerator is the injected model seam. It never contacts a provider and can
// block, fail or panic so the service's scheduling and failure rules are
// observable.
type fakeGenerator struct {
	mu       sync.Mutex
	calls    int
	requests []GeneratorRequest
	title    string
	model    string
	usage    TokenUsage
	err      error
	panic    bool
	started  chan struct{}
	release  chan struct{}
}

func (g *fakeGenerator) GenerateTitle(ctx context.Context, req GeneratorRequest) (TitleCandidate, error) {
	g.mu.Lock()
	g.calls++
	g.requests = append(g.requests, req)
	started, release, shouldPanic := g.started, g.release, g.panic
	title, model, usage, err := g.title, g.model, g.usage, g.err
	g.mu.Unlock()

	if started != nil {
		started <- struct{}{}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return TitleCandidate{}, ctx.Err()
		}
	}
	if shouldPanic {
		panic("fake generator panic")
	}
	return TitleCandidate{Title: title, Model: model, Usage: usage}, err
}

func (g *fakeGenerator) Calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func (g *fakeGenerator) Requests() []GeneratorRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]GeneratorRequest(nil), g.requests...)
}

// fakeClock lets a test advance the compaction debounce deterministically.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// testLogger captures the audit lines. It is safe for the service goroutine.
type testLogger struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *testLogger) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, format+"\n", args...)
}

func (l *testLogger) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// newTestService builds a service over the fake seams and closes it with the
// test.
func newTestService(t *testing.T, store Store, gen Generator, cfg Config) *Service {
	t.Helper()
	svc, err := NewService(store, gen, cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// TestServiceWritesLLMTitle pins the success path: a cleaned title, source=llm,
// one version increment, a content-free audit line with model and usage, and the
// bounded input passed to the generator.
func TestServiceWritesLLMTitle(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{
		title: `  "Title: Fix the parser bug"  `,
		model: "fake-model",
		usage: TokenUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8},
	}
	var logger testLogger
	var modelCalls int
	cfg := Config{
		Logf:        logger.logf,
		OnModelCall: func() { modelCalls++ },
		NewCallID:   func() (string, error) { return "call-1", nil },
	}
	svc := newTestService(t, store, gen, cfg)

	input := "please fix the parser bug in server.go and then add a regression test"
	svc.ScheduleTitle(testScope, testSession, input)
	svc.Wait()

	entry := store.current(t, testSession)
	if entry.Title != "Fix the parser bug" || entry.TitleSource != sessioninput.TitleSourceLLM || entry.TitleVersion != 1 {
		t.Fatalf("stored title = (%q,%q,%d); want (Fix the parser bug,llm,1)", entry.Title, entry.TitleSource, entry.TitleVersion)
	}
	requests := gen.Requests()
	if len(requests) != 1 || requests[0].CallID != "call-1" || requests[0].Text != input || requests[0].Scope != testScope {
		t.Fatalf("generator requests = %+v; want the bounded input and the injected call id", requests)
	}
	if modelCalls != 1 {
		t.Fatalf("model call count = %d; want 1", modelCalls)
	}
	logged := logger.String()
	for _, want := range []string{"title_source=llm", "model=fake-model", "prompt_tokens=3", "completion_tokens=5", "total_tokens=8"} {
		if !strings.Contains(logged, want) {
			t.Fatalf("audit log = %q; missing %q", logged, want)
		}
	}
	if strings.Contains(logged, input) {
		t.Fatalf("audit log contains the user's text: %q", logged)
	}
}

// TestServiceKeepsTitleOnFailure proves every failure shape leaves the existing
// title in place with no retry.
func TestServiceKeepsTitleOnFailure(t *testing.T) {
	cases := []struct {
		name string
		gen  *fakeGenerator
		logf string
	}{
		{name: "generator error", gen: &fakeGenerator{err: errors.New("provider down")}, logf: "failed generate"},
		{name: "empty title", gen: &fakeGenerator{title: "   "}, logf: "failed empty_title"},
		{name: "panic", gen: &fakeGenerator{panic: true}, logf: "failed panic"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeTitleStore()
			store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
			var logger testLogger
			svc := newTestService(t, store, tc.gen, Config{
				Logf:      logger.logf,
				NewCallID: func() (string, error) { return "call-1", nil },
			})
			svc.ScheduleTitle(testScope, testSession, "fix the parser bug")
			svc.Wait()

			entry := store.current(t, testSession)
			if entry.Title != testAuto || entry.TitleSource != sessioninput.TitleSourceAuto || entry.TitleVersion != 0 {
				t.Fatalf("stored title = (%q,%q,%d); want the unchanged auto title", entry.Title, entry.TitleSource, entry.TitleVersion)
			}
			if tc.gen.Calls() != 1 {
				t.Fatalf("generator calls = %d; want one attempt with no retry", tc.gen.Calls())
			}
			if !strings.Contains(logger.String(), tc.logf) {
				t.Fatalf("audit log = %q; want the %q failure line", logger.String(), tc.logf)
			}
			if strings.Contains(logger.String(), "fix the parser bug") {
				t.Fatalf("audit log contains the user's text: %q", logger.String())
			}
		})
	}
}

// TestServiceSkipsUserTitle pins the hard rule: a user title is never replaced.
func TestServiceSkipsUserTitle(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceUser, "My title")
	gen := &fakeGenerator{title: "Model title"}
	var logger testLogger
	svc := newTestService(t, store, gen, Config{Logf: logger.logf})

	svc.ScheduleTitle(testScope, testSession, "fix it")
	svc.Wait()

	if gen.Calls() != 0 {
		t.Fatalf("generator calls = %d; want none for a user title", gen.Calls())
	}
	if got := store.current(t, testSession).Title; got != "My title" {
		t.Fatalf("title = %q; want the user title", got)
	}
	if !strings.Contains(logger.String(), "skipped user_title") {
		t.Fatalf("audit log = %q; want the user_title skip", logger.String())
	}
}

// TestServiceTimeoutKeepsTitle proves a hung model call is bounded: the attempt
// gives up at the configured timeout, leaves the title untouched and is logged
// with a bounded reason.
func TestServiceTimeoutKeepsTitle(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{title: "Late title", started: make(chan struct{}, 1), release: make(chan struct{})}
	var logger testLogger
	svc := newTestService(t, store, gen, Config{
		Timeout:   20 * time.Millisecond,
		Logf:      logger.logf,
		NewCallID: func() (string, error) { return "call-1", nil },
	})

	svc.ScheduleTitle(testScope, testSession, "fix it")
	select {
	case <-gen.started:
	case <-time.After(2 * time.Second):
		t.Fatal("generator did not start")
	}
	svc.Wait()

	if entry := store.current(t, testSession); entry.Title != testAuto || entry.TitleSource != sessioninput.TitleSourceAuto {
		t.Fatalf("stored title = (%q,%q); want the unchanged auto title", entry.Title, entry.TitleSource)
	}
	if !strings.Contains(logger.String(), "reason=timeout") {
		t.Fatalf("audit log = %q; want the timeout failure line", logger.String())
	}
}

// TestServiceUserRenameWins proves the compare-and-swap write never overwrites a
// rename that lands while the model is running.
func TestServiceUserRenameWins(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{title: "Model title", started: make(chan struct{}, 1), release: make(chan struct{})}
	var logger testLogger
	svc := newTestService(t, store, gen, Config{
		Logf:      logger.logf,
		NewCallID: func() (string, error) { return "call-1", nil },
	})

	svc.ScheduleTitle(testScope, testSession, "fix it")
	select {
	case <-gen.started:
	case <-time.After(2 * time.Second):
		t.Fatal("generator did not start")
	}
	store.renameUser(t, testSession, "User title")
	close(gen.release)
	svc.Wait()

	entry := store.current(t, testSession)
	if entry.Title != "User title" || entry.TitleSource != sessioninput.TitleSourceUser || entry.TitleVersion != 1 {
		t.Fatalf("stored title = (%q,%q,%d); want the concurrent user rename preserved", entry.Title, entry.TitleSource, entry.TitleVersion)
	}
	if !strings.Contains(logger.String(), "title_version_mismatch") {
		t.Fatalf("audit log = %q; want the version-mismatch skip", logger.String())
	}
}

// TestServiceSingleFlight proves a second schedule while one attempt is in
// flight is dropped instead of queued.
func TestServiceSingleFlight(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{title: "Model title", started: make(chan struct{}, 1), release: make(chan struct{})}
	svc := newTestService(t, store, gen, Config{})

	svc.ScheduleTitle(testScope, testSession, "fix it")
	select {
	case <-gen.started:
	case <-time.After(2 * time.Second):
		t.Fatal("generator did not start")
	}
	svc.ScheduleTitle(testScope, testSession, "fix it again")
	close(gen.release)
	svc.Wait()

	if gen.Calls() != 1 {
		t.Fatalf("generator calls = %d; want one in-flight attempt", gen.Calls())
	}
}

// TestServiceScheduleDoesNotBlock proves scheduling returns before the model
// call finishes.
func TestServiceScheduleDoesNotBlock(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{title: "Model title", started: make(chan struct{}, 1), release: make(chan struct{})}
	svc := newTestService(t, store, gen, Config{})

	start := time.Now()
	svc.ScheduleTitle(testScope, testSession, "fix it")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("ScheduleTitle took %v; it must return before the model call", elapsed)
	}
	select {
	case <-gen.started:
	case <-time.After(2 * time.Second):
		t.Fatal("generator did not start")
	}
	close(gen.release)
	svc.Wait()
}

// TestServiceCompactionRefresh pins the compaction seam: the summary is the only
// text sent to the model and the title is refreshed with source=llm.
func TestServiceCompactionRefresh(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{title: "Parser bug fix", model: "fake-model", usage: TokenUsage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10}}
	svc := newTestService(t, store, gen, Config{})

	summary := "The session is fixing the parser bug and adding a regression test."
	svc.OnSessionCompacted(context.Background(), SessionCompacted{
		Scope:       testScope,
		Session:     testSession,
		Summary:     summary,
		CompactedAt: time.Date(2026, 12, 14, 7, 5, 0, 0, time.UTC),
	})
	svc.Wait()

	requests := gen.Requests()
	if len(requests) != 1 || requests[0].Text != summary {
		t.Fatalf("generator requests = %+v; want the compaction summary", requests)
	}
	entry := store.current(t, testSession)
	if entry.Title != "Parser bug fix" || entry.TitleSource != sessioninput.TitleSourceLLM || entry.TitleVersion != 1 {
		t.Fatalf("stored title = (%q,%q,%d); want the refreshed llm title", entry.Title, entry.TitleSource, entry.TitleVersion)
	}
}

// TestServiceCompactionDebounce proves the minimum interval suppresses a burst
// and permits a later refresh.
func TestServiceCompactionDebounce(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{title: "Parser bug fix", model: "fake-model"}
	clock := &fakeClock{now: time.Date(2026, 12, 14, 7, 0, 0, 0, time.UTC)}
	svc := newTestService(t, store, gen, Config{
		MinRefreshInterval: 30 * time.Second,
		Now:                clock.Now,
	})

	refresh := func() {
		svc.OnSessionCompacted(context.Background(), SessionCompacted{
			Scope: testScope, Session: testSession, Summary: "summarised intent",
			CompactedAt: clock.Now(),
		})
		svc.Wait()
	}

	refresh()
	if gen.Calls() != 1 {
		t.Fatalf("generator calls after first compaction = %d; want 1", gen.Calls())
	}
	clock.Advance(10 * time.Second)
	refresh()
	if gen.Calls() != 1 {
		t.Fatalf("generator calls within the interval = %d; want the debounce to suppress it", gen.Calls())
	}
	clock.Advance(25 * time.Second)
	refresh()
	if gen.Calls() != 2 {
		t.Fatalf("generator calls after the interval = %d; want a second refresh", gen.Calls())
	}
	if entry := store.current(t, testSession); entry.TitleVersion != 2 {
		t.Fatalf("title version = %d; want two writes", entry.TitleVersion)
	}
}

// TestServiceCompactionSkipsUserTitleAndEmptySummary pins the two compaction
// guards that do not need a model call.
func TestServiceCompactionSkipsUserTitleAndEmptySummary(t *testing.T) {
	store := newFakeTitleStore()
	store.add(testSession, sessioninput.TitleSourceUser, "My title")
	store.add(testOther, sessioninput.TitleSourceAuto, testAuto)
	gen := &fakeGenerator{title: "Model title"}
	var logger testLogger
	svc := newTestService(t, store, gen, Config{Logf: logger.logf})

	svc.OnSessionCompacted(context.Background(), SessionCompacted{Scope: testScope, Session: testSession, Summary: "summary"})
	svc.OnSessionCompacted(context.Background(), SessionCompacted{Scope: testScope, Session: testOther, Summary: "   "})
	svc.Wait()

	if gen.Calls() != 0 {
		t.Fatalf("generator calls = %d; want none", gen.Calls())
	}
	if !strings.Contains(logger.String(), "skipped user_title") || !strings.Contains(logger.String(), "skipped empty_compaction_summary") {
		t.Fatalf("audit log = %q; want both skip reasons", logger.String())
	}
}

// TestNewServiceRequiresSeams pins construction validation.
func TestNewServiceRequiresSeams(t *testing.T) {
	if _, err := NewService(nil, &fakeGenerator{}, Config{}); err == nil {
		t.Fatal("NewService(nil store) = nil error")
	}
	if _, err := NewService(newFakeTitleStore(), nil, Config{}); err == nil {
		t.Fatal("NewService(nil generator) = nil error")
	}
}
