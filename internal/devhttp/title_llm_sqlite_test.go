// SPDX-License-Identifier: Apache-2.0

package devhttp_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/titlegen"
)

// syncTitleLog is the title audit sink of the end-to-end tests. It is safe for
// the service goroutine and lets a test wait for a line instead of sleeping.
type syncTitleLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncTitleLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, format+"\n", args...)
}

func (l *syncTitleLog) contains(fragment string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.b.String(), fragment)
}

func (l *syncTitleLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// e2eTitleGen is the injected model seam of the end-to-end tests.
type e2eTitleGen struct {
	mu     sync.Mutex
	calls  int
	title  string
	model  string
	usage  titlegen.TokenUsage
	err    error
	inputs []string
}

func (g *e2eTitleGen) GenerateTitle(_ context.Context, req titlegen.GeneratorRequest) (titlegen.TitleCandidate, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	g.inputs = append(g.inputs, req.Text)
	return titlegen.TitleCandidate{Title: g.title, Model: g.model, Usage: g.usage}, g.err
}

func (g *e2eTitleGen) Calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func (g *e2eTitleGen) LastInput() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.inputs) == 0 {
		return ""
	}
	return g.inputs[len(g.inputs)-1]
}

// titleLLMServer is one real SQLite bootstrap store behind the real handler with
// the optional LLM title service wired.
type titleLLMServer struct {
	store  *sqlitestore.Store
	svc    *titlegen.Service
	gen    *e2eTitleGen
	log    *syncTitleLog
	srv    *httptest.Server
	client *http.Client
}

func newTitleLLMServer(t *testing.T, gen *e2eTitleGen) *titleLLMServer {
	t.Helper()
	store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	accessPath := filepath.Join(t.TempDir(), "access.json")
	writeReadAccess(t, accessPath, "dev:local")

	var modelCalls, toolCalls atomic.Int64
	log := &syncTitleLog{}
	svc, err := titlegen.NewService(store, gen, titlegen.Config{
		Logf:        log.logf,
		OnModelCall: func() { modelCalls.Add(1) },
	})
	if err != nil {
		t.Fatalf("titlegen.NewService: %v", err)
	}
	t.Cleanup(svc.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          sessioninput.NewGate(store, nil, devhttp.AccessBasisVerifier),
		Titles:        svc,
		InstanceID:    "agent-integration",
		HostAllowlist: devhttp.HostAllowlistFromAddr(listener.Addr()),
		Access:        devhttp.NewAccessFile(accessPath),
		Counters:      devhttp.Counters{ModelCalls: &modelCalls, ToolCalls: &toolCalls},
		SchemaVersion: 1,
		Source:        sqlitestore.SourceLabel,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("NewHandler: %v", err)
	}
	srv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	srv.Start()
	t.Cleanup(srv.Close)
	return &titleLLMServer{store: store, svc: svc, gen: gen, log: log, srv: srv, client: srv.Client()}
}

// firstInput creates one session through its first input and returns its id.
func (ts *titleLLMServer) firstInput(t *testing.T, operationID, text string) string {
	t.Helper()
	status, body := call(t, ts.client, http.MethodPost, ts.srv.URL+"/sessions/inputs", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     operationID,
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-title",
		"content_text":     text,
	}, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST first input = %d %v; want 200 accepted", status, body)
	}
	return mustObject(t, mustObject(t, body, "receipt"), "session")["session_id"].(string)
}

// waitTitleSource polls the store until the session reaches the wanted source.
func (ts *titleLLMServer) waitTitleSource(t *testing.T, sessionID string, want sessioninput.TitleSource) sessioninput.SessionEntry {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		found, entry, err := ts.store.GetSession(context.Background(), sessioninput.SessionRef(sessionID), "dev:local")
		if err != nil {
			t.Fatalf("GetSession: %v", err)
		}
		if found && entry.TitleSource == want {
			return entry
		}
		time.Sleep(5 * time.Millisecond)
	}
	found, entry, _ := ts.store.GetSession(context.Background(), sessioninput.SessionRef(sessionID), "dev:local")
	t.Fatalf("session %s source = %q (found=%v); want %q", sessionID, entry.TitleSource, found, want)
	return sessioninput.SessionEntry{}
}

func (ts *titleLLMServer) health(t *testing.T) map[string]any {
	t.Helper()
	_, body := call(t, ts.client, http.MethodGet, ts.srv.URL+"/health", nil, nil)
	return body
}

// TestFirstInputTitleLLMAgainstSQLiteStore is the end-to-end leg of the opt-in
// LLM title: a real SQLite store and handler, a fake generator, an asynchronous
// write with source=llm and version 1, one counted model call, and a replay that
// neither re-titles nor makes a second call.
func TestFirstInputTitleLLMAgainstSQLiteStore(t *testing.T) {
	gen := &e2eTitleGen{
		title: `  "Parser bug fix"  `,
		model: "fake-model",
		usage: titlegen.TokenUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8},
	}
	ts := newTitleLLMServer(t, gen)
	input := "please fix the parser bug. Then add a regression test."
	sessionID := ts.firstInput(t, "title-llm-first", input)

	entry := ts.waitTitleSource(t, sessionID, sessioninput.TitleSourceLLM)
	if entry.Title != "Parser bug fix" || entry.TitleVersion != 1 {
		t.Fatalf("stored title = (%q,%d); want (Parser bug fix,1)", entry.Title, entry.TitleVersion)
	}
	if gen.Calls() != 1 || gen.LastInput() != input {
		t.Fatalf("generator calls = %d, last input = %q; want one call with the admitted text", gen.Calls(), gen.LastInput())
	}

	status, body := call(t, ts.client, http.MethodGet, ts.srv.URL+"/sessions/"+sessionID, nil, nil)
	if status != http.StatusOK || mustObject(t, body, "session")["title"] != "Parser bug fix" {
		t.Fatalf("GET session = %d %v; want the LLM title", status, body)
	}
	if health := ts.health(t); health["model_calls"] != float64(1) || health["tool_calls"] != float64(0) {
		t.Fatalf("health = %v; want one title model call and no tool call", health)
	}
	if !ts.log.contains("title_source=llm") || !ts.log.contains("prompt_tokens=3") {
		t.Fatalf("audit log = %q; want the success line with usage", ts.log.String())
	}
	if strings.Contains(ts.log.String(), input) {
		t.Fatalf("audit log contains the user's text: %q", ts.log.String())
	}

	// A replay is not a second creation: it must not re-title or call again.
	status, body = call(t, ts.client, http.MethodPost, ts.srv.URL+"/sessions/inputs", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     "title-llm-first",
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-title",
		"content_text":     input,
	}, nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed first input = %d %v; want 200 replayed", status, body)
	}
	time.Sleep(50 * time.Millisecond)
	if got := gen.Calls(); got != 1 {
		t.Fatalf("generator calls after replay = %d; want 1", got)
	}
	if got := ts.health(t)["model_calls"]; got != float64(1) {
		t.Fatalf("model_calls after replay = %v; want 1", got)
	}
}

// TestTitleLLMFailureKeepsTheAutoTitle proves a failed model call leaves the
// deterministic first-input title in place and never retries.
func TestTitleLLMFailureKeepsTheAutoTitle(t *testing.T) {
	gen := &e2eTitleGen{err: errors.New("provider down")}
	ts := newTitleLLMServer(t, gen)
	sessionID := ts.firstInput(t, "title-llm-failure", "fix the parser bug. Then add a test.")

	deadline := time.Now().Add(2 * time.Second)
	for !ts.log.contains("failed generate") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !ts.log.contains("failed generate") {
		t.Fatalf("audit log = %q; want the bounded failure line", ts.log.String())
	}
	found, entry, err := ts.store.GetSession(context.Background(), sessioninput.SessionRef(sessionID), "dev:local")
	if err != nil || !found {
		t.Fatalf("GetSession = (%v,%v); want the session", found, err)
	}
	if entry.Title != "fix the parser bug." || entry.TitleSource != sessioninput.TitleSourceAuto || entry.TitleVersion != 0 {
		t.Fatalf("stored title = (%q,%q,%d); want the unchanged auto title", entry.Title, entry.TitleSource, entry.TitleVersion)
	}
	if gen.Calls() != 1 {
		t.Fatalf("generator calls = %d; want one attempt with no retry", gen.Calls())
	}
	if strings.Contains(ts.log.String(), "fix the parser bug") {
		t.Fatalf("audit log contains the user's text: %q", ts.log.String())
	}
}
