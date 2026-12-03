// SPDX-License-Identifier: Apache-2.0

package devhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	adminDSNEnv = "VERA_TEST_PG_DSN"
	appDSNEnv   = "VERA_TEST_PG_APP_DSN"
)

// These tests exercise the real HTTP handler against a real PostgreSQL Store.
// They are skipped with a prominent message unless both the migration/admin DSN
// and the restricted app DSN are set. A green run without them proves nothing
// about PostgreSQL behavior or the app privilege surface.
func TestDevHTTPAgainstPostgres(t *testing.T) {
	adminDSN := os.Getenv(adminDSNEnv)
	appDSN := os.Getenv(appDSNEnv)
	if adminDSN == "" || appDSN == "" {
		t.Skipf("SKIP (PostgreSQL devhttp integration): %s and %s must be set; real HTTP+PG behavior is NOT verified by this run", adminDSNEnv, appDSNEnv)
	}

	ctx := context.Background()
	adminPool, err := pgstore.NewPool(adminDSN)
	if err != nil {
		t.Fatalf("NewPool(admin): %v", err)
	}
	defer adminPool.Close()
	if err := adminPool.Connect(ctx); err != nil {
		t.Fatalf("Connect(admin): %v", err)
	}
	if err := adminPool.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if err := adminPool.Check(ctx); err != nil {
		t.Fatalf("Check(admin): %v", err)
	}

	appPool, err := pgstore.NewPool(appDSN)
	if err != nil {
		t.Fatalf("NewPool(app): %v", err)
	}
	defer appPool.Close()
	if err := appPool.Connect(ctx); err != nil {
		t.Fatalf("Connect(app): %v", err)
	}
	if err := appPool.Check(ctx); err != nil {
		t.Fatalf("Check(app): %v", err)
	}

	accessPath := filepath.Join(t.TempDir(), "access.json")
	accessJSON, err := json.Marshal(map[string]string{
		"subject":    "dev:local",
		"scope":      "dev:local",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal access file: %v", err)
	}
	if err := os.WriteFile(accessPath, accessJSON, 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	instanceID := "agent-integration"
	gate, err := pgstore.NewSessionInputGate(appPool, nil, devhttp.AccessBasisVerifier)
	if err != nil {
		t.Fatalf("NewSessionInputGate: %v", err)
	}
	// Seed a non-zero model counter so the health assertion proves the counter
	// is actually wired, not merely reading a nil zero.
	var modelCalls, toolCalls atomic.Int64
	modelCalls.Store(1)
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          gate,
		InstanceID:    instanceID,
		HostAllowlist: devhttp.HostAllowlistFromAddr(listener.Addr()),
		Access:        devhttp.NewAccessFile(accessPath),
		Counters:      devhttp.Counters{ModelCalls: &modelCalls, ToolCalls: &toolCalls},
		SchemaVersion: pgstore.SchemaVersion,
		Source:        pgstore.SourceLabel,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("NewHandler: %v", err)
	}
	srv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	srv.Start()
	defer srv.Close()
	client := srv.Client()

	// /health needs no instance header.
	status, body := call(t, client, http.MethodGet, srv.URL+"/health", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /health = %d %v; want 200", status, body)
	}
	if body["instance_id"] != instanceID || body["schema_version"] != float64(pgstore.SchemaVersion) ||
		body["model_calls"] != float64(1) || body["tool_calls"] != float64(0) {
		t.Fatalf("health body = %v; want model_calls=1 tool_calls=0", body)
	}
	modelCalls.Store(0)
	_, body = call(t, client, http.MethodGet, srv.URL+"/health", nil, nil)
	if body["model_calls"] != float64(0) || body["tool_calls"] != float64(0) {
		t.Fatalf("health after reset = %v; want both counters 0", body)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	createID := "create-" + suffix
	createBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     createID,
	}

	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions", createBody, nil)
	if status != http.StatusCreated || body["outcome"] != "created" {
		t.Fatalf("POST /sessions = %d %v; want 201 created", status, body)
	}
	receipt := mustObject(t, body, "receipt")
	session := mustObject(t, receipt, "session")
	sessionID, _ := session["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("POST /sessions body missing session_id: %v", body)
	}
	title, _ := session["title"].(string)
	if !regexp.MustCompile(`^Session [0-9a-f]{8}$`).MatchString(title) {
		t.Fatalf("session title = %q; want ^Session [0-9a-f]{8}$", title)
	}
	target := mustObject(t, receipt, "target")
	if target["mode"] != "new" {
		t.Fatalf("create target = %v", target)
	}
	if _, ok := target["session_id"]; ok {
		t.Fatalf("create target carries session_id: %v", target)
	}
	if content := mustObject(t, receipt, "content"); content["kind"] != "none" {
		t.Fatalf("create content = %v", content)
	}
	acceptedAt := mustObject(t, receipt, "acceptance")["accepted_at"]

	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions", createBody, nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed POST /sessions = %d %v; want 200 replayed", status, body)
	}
	replayed := mustObject(t, body, "receipt")
	if mustObject(t, replayed, "session")["session_id"] != sessionID ||
		mustObject(t, replayed, "acceptance")["accepted_at"] != acceptedAt {
		t.Fatalf("replayed receipt = %v; want original session/accepted_at", replayed)
	}

	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID, nil, nil)
	if status != http.StatusOK || body["outcome"] != "found" {
		t.Fatalf("GET /sessions/{id} = %d %v; want 200 found", status, body)
	}
	if mustObject(t, body, "session")["session_id"] != sessionID {
		t.Fatalf("GET /sessions/{id} body = %v", body)
	}

	inputID := "input-" + suffix
	inputBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     inputID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     "hello",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", inputBody, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST inputs = %d %v; want 200 accepted", status, body)
	}
	inputReceipt := mustObject(t, body, "receipt")
	if mustObject(t, inputReceipt, "session")["session_id"] != sessionID {
		t.Fatalf("receipt session = %v; want %s", inputReceipt["session"], sessionID)
	}
	if mustObject(t, inputReceipt, "target")["mode"] != "existing" {
		t.Fatalf("receipt target = %v", inputReceipt["target"])
	}
	if mustObject(t, inputReceipt, "content")["kind"] != "text" {
		t.Fatalf("receipt content = %v", inputReceipt["content"])
	}
	inputAcceptedAt := mustObject(t, inputReceipt, "acceptance")["accepted_at"]

	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", inputBody, nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed POST inputs = %d %v; want 200 replayed", status, body)
	}
	if mustObject(t, mustObject(t, body, "receipt"), "acceptance")["accepted_at"] != inputAcceptedAt {
		t.Fatalf("replayed accepted_at changed: %v", body)
	}

	changed := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     inputID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     "different",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", changed, nil)
	if status != http.StatusConflict {
		t.Fatalf("changed-content POST inputs = %d %v; want 409 conflict", status, body)
	}
	if reason := mustObject(t, body, "refusal")["reason"]; reason != "content_mismatch" {
		t.Fatalf("conflict reason = %v; want content_mismatch", reason)
	}

	lookupInput := srv.URL + "/lookup?" + url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionInput)},
		"id":      {inputID},
	}.Encode()
	status, body = call(t, client, http.MethodGet, lookupInput, nil, nil)
	if status != http.StatusOK || body["outcome"] != "found" {
		t.Fatalf("lookup input = %d %v; want 200 found", status, body)
	}
	finding := mustObject(t, body, "finding")
	if mustObject(t, finding, "receipt")["operation"] == nil {
		t.Fatalf("lookup finding = %v", finding)
	}
	if finding["source"] != "agent-postgres" {
		t.Fatalf("lookup source = %v", finding["source"])
	}

	lookupCreate := srv.URL + "/lookup?" + url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionCreate)},
		"id":      {createID},
	}.Encode()
	status, body = call(t, client, http.MethodGet, lookupCreate, nil, nil)
	if status != http.StatusOK || body["outcome"] != "found" {
		t.Fatalf("lookup creation = %d %v; want 200 found", status, body)
	}
	creationFinding := mustObject(t, body, "finding")
	if mustObject(t, creationFinding, "session")["session_id"] != sessionID {
		t.Fatalf("lookup creation body = %v", body)
	}
	// A creation read-back returns the original creation receipt, not just the
	// session projection.
	creationReceipt := mustObject(t, creationFinding, "receipt")
	if op := mustObject(t, creationReceipt, "operation"); op["kind"] != "session-create" || op["id"] != createID {
		t.Fatalf("creation receipt operation = %v", op)
	}
	if mustObject(t, creationReceipt, "acceptance")["accepted_at"] != acceptedAt {
		t.Fatalf("creation receipt accepted_at = %v; want %v", mustObject(t, creationReceipt, "acceptance"), acceptedAt)
	}
	if mustObject(t, creationReceipt, "target")["mode"] != "new" {
		t.Fatalf("creation receipt target = %v", creationReceipt["target"])
	}
	if mustObject(t, creationReceipt, "content")["kind"] != "none" {
		t.Fatalf("creation receipt content = %v", creationReceipt["content"])
	}
	if mustObject(t, creationReceipt, "session")["session_id"] != sessionID {
		t.Fatalf("creation receipt session = %v", creationReceipt["session"])
	}

	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/00000000-0000-0000-0000-000000000000", nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("GET missing session = %d %v; want 200 gap/unknown", status, body)
	}
	unknownLookup := srv.URL + "/lookup?" + url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionInput)},
		"id":      {"missing-" + suffix},
	}.Encode()
	status, body = call(t, client, http.MethodGet, unknownLookup, nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("lookup missing = %d %v; want 200 gap/unknown", status, body)
	}

	// A session in another scope must not be listed or readable through the
	// development scope.
	store := appPool.NewStore()
	other := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   sessioninput.Scope("scope-other-" + suffix),
		Kind:    sessioninput.OperationKindSessionCreate,
		ID:      sessioninput.OperationID("create-other-" + suffix),
	}
	otherEntry, _, err := store.CreateEmptySession(ctx, other)
	if err != nil {
		t.Fatalf("CreateEmptySession(other scope): %v", err)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+string(otherEntry.Session), nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" {
		t.Fatalf("GET other-scope session = %d %v; want 200 gap", status, body)
	}

	// Bounded pagination over three sessions in the development scope.
	for i := 0; i < 2; i++ {
		status, body = call(t, client, http.MethodPost, srv.URL+"/sessions", map[string]any{
			"contract_version": sessioninput.SupportedContractVersion,
			"operation_id":     fmt.Sprintf("page-%s-%d", suffix, i),
		}, nil)
		if status != http.StatusCreated {
			t.Fatalf("page create = %d %v; want 201", status, body)
		}
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions?limit=200", nil, nil)
	if status != http.StatusOK || body["outcome"] != "listed" {
		t.Fatalf("list all = %d %v; want 200 listed", status, body)
	}
	sessions, _ := body["sessions"].([]any)
	found := false
	for _, raw := range sessions {
		entry, _ := raw.(map[string]any)
		id, _ := entry["session_id"].(string)
		if id == sessionID {
			found = true
		}
		if id == string(otherEntry.Session) {
			t.Fatalf("other-scope session leaked into list: %s", id)
		}
	}
	if !found {
		t.Fatalf("list did not return the created session %s", sessionID)
	}

	// Two bounded pages must not repeat an entry.
	status, firstPage := call(t, client, http.MethodGet, srv.URL+"/sessions?limit=1", nil, nil)
	if status != http.StatusOK || firstPage["has_more"] != true {
		t.Fatalf("first page = %d %v; want 200 has_more", status, firstPage)
	}
	next, _ := firstPage["next_cursor"].(string)
	if next == "" {
		t.Fatalf("first page missing next_cursor: %v", firstPage)
	}
	status, secondPage := call(t, client, http.MethodGet, srv.URL+"/sessions?limit=1&cursor="+url.QueryEscape(next), nil, nil)
	if status != http.StatusOK {
		t.Fatalf("second page = %d %v; want 200", status, secondPage)
	}
	firstEntry := firstPage["sessions"].([]any)[0].(map[string]any)["session_id"]
	secondEntries, _ := secondPage["sessions"].([]any)
	if len(secondEntries) == 0 {
		t.Fatalf("second page empty: %v", secondPage)
	}
	if secondEntries[0].(map[string]any)["session_id"] == firstEntry {
		t.Fatalf("cursor page repeated session %v", firstEntry)
	}

	// Instance binding: a wrong instance is refused as denied/instance_mismatch.
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions", createBody, func(req *http.Request) {
		req.Header.Set(devhttp.InstanceHeader, "wrong-instance")
	})
	if status != http.StatusForbidden || mustObject(t, body, "refusal")["reason"] != "instance_mismatch" {
		t.Fatalf("wrong instance = %d %v; want 403 instance_mismatch", status, body)
	}

	// Host check: a foreign Host is refused as invalid/host_not_allowed.
	status, body = call(t, client, http.MethodGet, srv.URL+"/health", nil, func(req *http.Request) {
		req.Host = "evil.example"
	})
	if status != http.StatusBadRequest || mustObject(t, body, "refusal")["reason"] != "host_not_allowed" {
		t.Fatalf("foreign Host = %d %v; want 400 host_not_allowed", status, body)
	}
}

// call sends one request with the instance header and asserts the development
// warning on the response.
func call(t *testing.T, client *http.Client, method, target string, body any, mutate func(*http.Request)) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(devhttp.InstanceHeader, "agent-integration")
	if mutate != nil {
		mutate(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	var decoded map[string]any
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("decode body %q: %v", raw, err)
		}
	}
	if got := resp.Header.Get("X-VERA-Warning"); got != "local-development, access-file-scoped, loopback-only" {
		t.Fatalf("%s %s X-VERA-Warning = %q", method, target, got)
	}
	return resp.StatusCode, decoded
}

func mustObject(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := parent[key].(map[string]any)
	if !ok {
		t.Fatalf("body[%q] = %v; want object in %v", key, parent[key], parent)
	}
	return v
}
