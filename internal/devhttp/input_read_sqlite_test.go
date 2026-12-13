// SPDX-License-Identifier: Apache-2.0

package devhttp_test

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

// writeReadAccess writes an access file for scope and returns its path.
func writeReadAccess(t *testing.T, path, scope string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"subject":    "dev:local",
		"scope":      scope,
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal access file: %v", err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}
}

// TestSessionInputReadAgainstSQLiteStore is the real end-to-end leg of the
// caller's own session-input read surface: a real SQLite bootstrap store behind
// the real development handler. It pins the contract shape (ascending order,
// operation id, state, timestamp, bounded body), the authorization boundary
// (another scope sees the same unknown-record gap and no content), one
// explicit page bound, and fail-closed reads (a closed store is a 503, never an
// empty list that looks like a successful read). It is behavior evidence for
// the store x HTTP combination; it is not an acceptance anchor.
func TestSessionInputReadAgainstSQLiteStore(t *testing.T) {
	store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	accessPath := filepath.Join(t.TempDir(), "access.json")
	writeReadAccess(t, accessPath, "dev:local")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var modelCalls, toolCalls atomic.Int64
	modelCalls.Store(4)
	toolCalls.Store(2)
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
	defer srv.Close()
	client := srv.Client()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	longBody := strings.Repeat("a", 9000)

	// The first input creates the session; the second is bound to it.
	firstID := "read-first-" + suffix
	status, body := call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     firstID,
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-" + suffix,
		"content_text":     "the first user message",
	}, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST first input = %d %v; want 200 accepted", status, body)
	}
	sessionID, _ := mustObject(t, mustObject(t, body, "receipt"), "session")["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("first input receipt has no session id: %v", body)
	}

	secondID := "read-second-" + suffix
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     secondID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     longBody,
	}, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST second input = %d %v; want 200 accepted", status, body)
	}

	// The read returns both inputs in ascending acceptance order, with the
	// caller's operation id, the acceptance state and the bounded body.
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID+"/inputs", nil, nil)
	if status != http.StatusOK || body["outcome"] != "listed" {
		t.Fatalf("GET inputs = %d %v; want 200 listed", status, body)
	}
	inputs, ok := body["inputs"].([]any)
	if !ok || len(inputs) != 2 {
		t.Fatalf("inputs = %v; want the two admitted inputs", body["inputs"])
	}
	if body["has_more"] != false {
		t.Fatalf("has_more = %v; want false", body["has_more"])
	}
	first := inputs[0].(map[string]any)
	if first["operation_id"] != firstID || first["state"] != "accepted" {
		t.Fatalf("first input = %v; want %s accepted", first, firstID)
	}
	if _, err := time.Parse(time.RFC3339Nano, first["created_at"].(string)); err != nil {
		t.Fatalf("first created_at = %v: %v", first["created_at"], err)
	}
	firstContent := mustObject(t, first, "content")
	if firstContent["kind"] != "text" || firstContent["text"] != "the first user message" {
		t.Fatalf("first content = %v; want the admitted body", firstContent)
	}
	second := inputs[1].(map[string]any)
	if second["operation_id"] != secondID {
		t.Fatalf("second input = %v; want %s", second, secondID)
	}
	secondContent := mustObject(t, second, "content")
	prefix, _ := secondContent["text"].(string)
	if secondContent["kind"] != "text" || secondContent["truncated"] != true ||
		secondContent["length"] != float64(len(longBody)) {
		t.Fatalf("second content = %v; want a truncated body with its full length", secondContent)
	}
	if len(prefix) > sessioninput.MaxInputContentBytes || !utf8.ValidString(prefix) || !strings.HasPrefix(longBody, prefix) {
		t.Fatalf("truncated prefix length = %d; want a valid UTF-8 prefix of at most %d bytes",
			len(prefix), sessioninput.MaxInputContentBytes)
	}

	// An explicit limit bounds the page and reports that more inputs exist.
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID+"/inputs?limit=1", nil, nil)
	if status != http.StatusOK || body["outcome"] != "listed" || body["has_more"] != true {
		t.Fatalf("GET inputs?limit=1 = %d %v; want 200 listed has_more", status, body)
	}
	if page := body["inputs"].([]any); len(page) != 1 || page[0].(map[string]any)["operation_id"] != firstID {
		t.Fatalf("page = %v; want the first input", body["inputs"])
	}
	if status, _ := call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID+"/inputs?limit=0", nil, nil); status != http.StatusBadRequest {
		t.Fatalf("GET inputs?limit=0 = %d; want 400", status)
	}

	// An unknown session is the existing unknown-record gap and carries no
	// input list.
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/00000000-0000-0000-0000-000000000000/inputs", nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("GET unknown session inputs = %d %v; want 200 gap/unknown", status, body)
	}
	if _, ok := body["inputs"]; ok {
		t.Fatalf("unknown-session gap carries inputs: %v", body)
	}

	// The same session read from another trusted scope is indistinguishable
	// from an unknown session: same gap, no content, no existence disclosure.
	writeReadAccess(t, accessPath, "other:scope")
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID+"/inputs", nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("cross-scope GET inputs = %d %v; want 200 gap/unknown", status, body)
	}
	if _, ok := body["inputs"]; ok {
		t.Fatalf("cross-scope gap carries inputs: %v", body)
	}
	writeReadAccess(t, accessPath, "dev:local")

	// A read never produces a model or tool call.
	_, health := call(t, client, http.MethodGet, srv.URL+"/health", nil, nil)
	if health["model_calls"] != float64(4) || health["tool_calls"] != float64(2) {
		t.Fatalf("health after reads = %v; want model_calls=4 tool_calls=2", health)
	}

	// A closed store must fail closed: an explicit storage failure, never an
	// empty list that a caller could read as "no inputs".
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID+"/inputs", nil, nil)
	if status != http.StatusServiceUnavailable || body["outcome"] != "unknown" || body["stage"] != "storage" {
		t.Fatalf("GET inputs after close = %d %v; want 503 unknown/storage", status, body)
	}
	if _, ok := body["inputs"]; ok {
		t.Fatalf("storage failure carries an input list: %v", body)
	}
}
