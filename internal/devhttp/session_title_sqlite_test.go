// SPDX-License-Identifier: Apache-2.0

package devhttp_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

// titleServer is one real SQLite bootstrap store behind the real development
// handler, with a writable access file so a test can switch the trusted scope.
type titleServer struct {
	store      *sqlitestore.Store
	srv        *httptest.Server
	client     *http.Client
	accessPath string
}

func newTitleServer(t *testing.T) *titleServer {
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

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var modelCalls, toolCalls atomic.Int64
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          sessioninput.NewGate(store, nil, devhttp.AccessBasisVerifier),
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
	return &titleServer{store: store, srv: srv, client: srv.Client(), accessPath: accessPath}
}

// firstInput creates one session through its first input and returns the
// receipt's session object.
func (ts *titleServer) firstInput(t *testing.T, operationID, text string) map[string]any {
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
	return mustObject(t, mustObject(t, body, "receipt"), "session")
}

func (ts *titleServer) patch(t *testing.T, sessionID string, body map[string]any) (int, map[string]any) {
	t.Helper()
	return call(t, ts.client, http.MethodPatch, ts.srv.URL+"/sessions/"+sessionID, body, nil)
}

func (ts *titleServer) title(t *testing.T, sessionID string) string {
	t.Helper()
	status, body := call(t, ts.client, http.MethodGet, ts.srv.URL+"/sessions/"+sessionID, nil, nil)
	if status != http.StatusOK || body["outcome"] != "found" {
		t.Fatalf("GET /sessions/%s = %d %v; want 200 found", sessionID, status, body)
	}
	title, _ := mustObject(t, body, "session")["title"].(string)
	return title
}

// TestSessionTitleAgainstSQLiteStore is the end-to-end leg of the mutable-title
// surface: deterministic first-input auto titles, explicit user renames with a
// monotonically increasing version, the optional compare-and-swap precondition,
// title validation, and the same trusted-scope boundary as the session read.
// It is behavior evidence for the store x HTTP combination, not an acceptance
// anchor.
func TestSessionTitleAgainstSQLiteStore(t *testing.T) {
	ts := newTitleServer(t)
	sessionID := ts.assertAutoTitleAndRename(t)
	ts.assertVersionCAS(t, sessionID)
	ts.assertInvalidTitles(t, sessionID)
	ts.assertScopeBoundary(t, sessionID)
	ts.assertAutoTitleShapes(t)
	ts.assertReplayAndCounters(t, sessionID)

	// A closed store fails closed with an explicit storage failure.
	if err := ts.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	status, body := ts.patch(t, sessionID, map[string]any{"title": "after close"})
	if status != http.StatusServiceUnavailable || body["outcome"] != "unknown" || body["stage"] != "storage" {
		t.Fatalf("PATCH after close = %d %v; want 503 unknown/storage", status, body)
	}
}

// assertAutoTitleAndRename creates the session used by the rest of the test and
// performs the first user rename.
func (ts *titleServer) assertAutoTitleAndRename(t *testing.T) string {
	t.Helper()
	firstName := ts.firstInput(t, "title-first", "  \n  fix the parser bug. Then more\n")
	if firstName["title"] != "fix the parser bug." {
		t.Fatalf("auto title = %v; want the first sentence of the first non-blank line", firstName["title"])
	}
	sessionID, _ := firstName["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("first-input receipt has no session id: %v", firstName)
	}
	if got := ts.title(t, sessionID); got != "fix the parser bug." {
		t.Fatalf("stored auto title = %q; want the auto title", got)
	}

	status, body := ts.patch(t, sessionID, map[string]any{"title": "  My renamed session  "})
	if status != http.StatusOK || body["outcome"] != "renamed" {
		t.Fatalf("PATCH = %d %v; want 200 renamed", status, body)
	}
	renamed := mustObject(t, body, "session")
	if renamed["title"] != "My renamed session" || renamed["title_source"] != "user" || renamed["title_version"] != float64(1) {
		t.Fatalf("renamed session = %v; want the trimmed user title at version 1", renamed)
	}
	if _, err := time.Parse(time.RFC3339Nano, renamed["title_updated_at"].(string)); err != nil {
		t.Fatalf("title_updated_at = %v: %v", renamed["title_updated_at"], err)
	}
	if got := ts.title(t, sessionID); got != "My renamed session" {
		t.Fatalf("read title after rename = %q; want the renamed title", got)
	}
	return sessionID
}

// assertVersionCAS pins the atomic version increment and the optional
// compare-and-swap precondition.
func (ts *titleServer) assertVersionCAS(t *testing.T, sessionID string) {
	t.Helper()
	status, body := ts.patch(t, sessionID, map[string]any{"title": "Renamed twice", "expected_version": 1})
	if status != http.StatusOK || mustObject(t, body, "session")["title_version"] != float64(2) {
		t.Fatalf("CAS rename = %d %v; want version 2", status, body)
	}
	status, body = ts.patch(t, sessionID, map[string]any{"title": "Stale", "expected_version": 1})
	if status != http.StatusConflict || body["outcome"] != "refused" ||
		mustObject(t, body, "refusal")["reason"] != "title_version_mismatch" {
		t.Fatalf("stale CAS rename = %d %v; want 409 title_version_mismatch", status, body)
	}
	if got := ts.title(t, sessionID); got != "Renamed twice" {
		t.Fatalf("read title after stale rename = %q; want the newer title", got)
	}

	// A precondition outside the non-negative int32 range is the parse-layer
	// structural refusal, identically on SQLite and PostgreSQL: never a 409
	// from one backend and a 503 from the other.
	for _, raw := range []string{"-1", "2147483648", "4294967296", "9223372036854775808"} {
		status, body = ts.patch(t, sessionID, map[string]any{
			"title":            "Out of range",
			"expected_version": json.RawMessage(raw),
		})
		if status != http.StatusBadRequest || body["outcome"] != "refused" ||
			mustObject(t, body, "refusal")["reason"] != "invalid_expected_version" {
			t.Fatalf("expected_version %s = %d %v; want 400 invalid_expected_version", raw, status, body)
		}
	}
	if got := ts.title(t, sessionID); got != "Renamed twice" {
		t.Fatalf("read title after out-of-range preconditions = %q; want the unchanged title", got)
	}
}

// assertInvalidTitles pins that every structurally invalid title is the
// existing invalid branch and writes nothing.
func (ts *titleServer) assertInvalidTitles(t *testing.T, sessionID string) {
	t.Helper()
	badTitles := []string{"", "  ", strings.Repeat("x", sessioninput.MaxTitleLength+1), "two\nlines", "tab\tinside"}
	for _, bad := range badTitles {
		status, body := ts.patch(t, sessionID, map[string]any{"title": bad})
		if status != http.StatusBadRequest || body["outcome"] != "refused" ||
			mustObject(t, body, "refusal")["code"] != "invalid" {
			t.Fatalf("PATCH invalid title %q = %d %v; want 400 invalid", bad, status, body)
		}
		if _, ok := body["session"]; ok {
			t.Fatalf("invalid-title refusal carries a session: %v", body)
		}
	}
	if got := ts.title(t, sessionID); got != "Renamed twice" {
		t.Fatalf("read title after invalid renames = %q; want the last valid title", got)
	}
}

// assertScopeBoundary pins that a malformed path id, an unknown session and
// another scope's session never disclose or change the session.
func (ts *titleServer) assertScopeBoundary(t *testing.T, sessionID string) {
	t.Helper()
	if status, _ := ts.patch(t, "not-a-uuid", map[string]any{"title": "nope"}); status != http.StatusBadRequest {
		t.Fatalf("PATCH malformed session id = %d; want 400", status)
	}
	status, body := ts.patch(t, "00000000-0000-0000-0000-000000000000", map[string]any{"title": "nope"})
	if status != http.StatusOK || body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("PATCH unknown session = %d %v; want 200 gap/unknown", status, body)
	}
	if _, ok := body["session"]; ok {
		t.Fatalf("unknown-session gap carries a session: %v", body)
	}
	writeReadAccess(t, ts.accessPath, "other:scope")
	if status, body = ts.patch(t, sessionID, map[string]any{"title": "cross scope"}); status != http.StatusOK ||
		body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("cross-scope PATCH = %d %v; want 200 gap/unknown", status, body)
	}
	writeReadAccess(t, ts.accessPath, "dev:local")
	if got := ts.title(t, sessionID); got != "Renamed twice" {
		t.Fatalf("read title after cross-scope rename attempt = %q; want the unchanged title", got)
	}
}

// assertAutoTitleShapes pins the deterministic derivation for long, multi-byte
// and whitespace-only bodies.
func (ts *titleServer) assertAutoTitleShapes(t *testing.T) {
	t.Helper()
	long := ts.firstInput(t, "title-long", strings.Repeat("y", 100))
	if want := strings.Repeat("y", sessioninput.AutoTitleLength); long["title"] != want {
		t.Fatalf("long auto title = %q; want %d code points", long["title"], sessioninput.AutoTitleLength)
	}
	cjk := ts.firstInput(t, "title-cjk", "你好世界。第二句")
	if cjk["title"] != "你好世界。" {
		t.Fatalf("CJK auto title = %q; want the first CJK sentence", cjk["title"])
	}
	blank := ts.firstInput(t, "title-blank", "   \n\t  ")
	blankTitle, _ := blank["title"].(string)
	if !regexp.MustCompile(`^Session [0-9a-f]{8}$`).MatchString(blankTitle) {
		t.Fatalf("blank-input auto title = %q; want the server fallback", blankTitle)
	}
}

// assertReplayAndCounters pins idempotency (a replay is not a re-title) and the
// zero model/tool call surface.
func (ts *titleServer) assertReplayAndCounters(t *testing.T, sessionID string) {
	t.Helper()
	status, body := call(t, ts.client, http.MethodPost, ts.srv.URL+"/sessions/inputs", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     "title-first",
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-title",
		"content_text":     "  \n  fix the parser bug. Then more\n",
	}, nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed first input = %d %v; want 200 replayed", status, body)
	}
	if got := ts.title(t, sessionID); got != "Renamed twice" {
		t.Fatalf("read title after replay = %q; want the renamed title (a replay is not a re-title)", got)
	}
	_, health := call(t, ts.client, http.MethodGet, ts.srv.URL+"/health", nil, nil)
	if health["model_calls"] != float64(0) || health["tool_calls"] != float64(0) {
		t.Fatalf("health after title writes = %v; want zero model/tool calls", health)
	}
}
