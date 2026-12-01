// SPDX-License-Identifier: Apache-2.0

package devhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

	gate, err := pgstore.NewSessionInputGate(appPool, nil, devhttp.DevAccessVerifier(devhttp.DevScope))
	if err != nil {
		t.Fatalf("NewSessionInputGate: %v", err)
	}
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled: true,
		Scope:   devhttp.DevScope,
		Subject: devhttp.DevSubject,
		Gate:    gate,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client := srv.Client()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	createID := "create-" + suffix
	createBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     createID,
	}

	status, body := call(t, client, http.MethodPost, srv.URL+"/sessions", createBody)
	if status != http.StatusCreated {
		t.Fatalf("POST /sessions = %d %v; want 201", status, body)
	}
	sessionID, _ := body["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("POST /sessions body missing session_id: %v", body)
	}

	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions", createBody)
	if status != http.StatusOK || body["session_id"] != sessionID || body["replayed"] != true {
		t.Fatalf("replayed POST /sessions = %d %v; want 200 same session replayed", status, body)
	}

	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID, nil)
	if status != http.StatusOK || body["session_id"] != sessionID {
		t.Fatalf("GET /sessions/{id} = %d %v; want 200", status, body)
	}

	inputID := "input-" + suffix
	inputBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     inputID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     "hello",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", inputBody)
	if status != http.StatusOK || body["accepted"] != true {
		t.Fatalf("POST inputs = %d %v; want 200 accepted", status, body)
	}
	receipt, _ := body["receipt"].(map[string]any)
	if receipt["session_id"] != sessionID {
		t.Fatalf("receipt session_id = %v; want %s", receipt["session_id"], sessionID)
	}
	acceptedAt := receipt["accepted_at"]
	if acceptedAt == nil {
		t.Fatalf("receipt missing accepted_at: %v", receipt)
	}

	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", inputBody)
	if status != http.StatusOK {
		t.Fatalf("replayed POST inputs = %d %v; want 200", status, body)
	}
	replayedReceipt, _ := body["receipt"].(map[string]any)
	if replayedReceipt["accepted_at"] != acceptedAt {
		t.Fatalf("replayed accepted_at = %v; want %v", replayedReceipt["accepted_at"], acceptedAt)
	}

	changed := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     inputID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     "different",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", changed)
	if status != http.StatusConflict {
		t.Fatalf("changed-content POST inputs = %d %v; want 409 conflict", status, body)
	}

	lookupInput := srv.URL + "/lookup?" + url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionInput)},
		"id":      {inputID},
	}.Encode()
	status, body = call(t, client, http.MethodGet, lookupInput, nil)
	if status != http.StatusOK || body["found"] != true {
		t.Fatalf("lookup input = %d %v; want 200 found", status, body)
	}
	lookedUp, _ := body["receipt"].(map[string]any)
	if lookedUp["session_id"] != sessionID {
		t.Fatalf("lookup receipt = %v; want session %s", lookedUp, sessionID)
	}

	lookupCreate := srv.URL + "/lookup?" + url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionCreate)},
		"id":      {createID},
	}.Encode()
	status, body = call(t, client, http.MethodGet, lookupCreate, nil)
	if status != http.StatusOK || body["found"] != true {
		t.Fatalf("lookup creation = %d %v; want 200 found", status, body)
	}
	lookedUpSession, _ := body["session"].(map[string]any)
	if lookedUpSession["session_id"] != sessionID {
		t.Fatalf("lookup creation session = %v; want %s", lookedUpSession, sessionID)
	}

	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/00000000-0000-0000-0000-000000000000", nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET missing session = %d %v; want 404", status, body)
	}
	unknownLookup := srv.URL + "/lookup?" + url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionInput)},
		"id":      {"missing-" + suffix},
	}.Encode()
	status, body = call(t, client, http.MethodGet, unknownLookup, nil)
	if status != http.StatusNotFound {
		t.Fatalf("lookup missing = %d %v; want 404", status, body)
	}

	// A session in another scope must not be listed or readable through the
	// fixed development scope.
	store := appPool.NewStore()
	other := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   sessioninput.Scope("scope-other-" + suffix),
		Kind:    sessioninput.OperationKindSessionCreate,
		ID:      sessioninput.OperationID("create-other-" + suffix),
	}
	otherSession, _, _, err := store.CreateEmptySession(ctx, other)
	if err != nil {
		t.Fatalf("CreateEmptySession(other scope): %v", err)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+string(otherSession), nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET other-scope session = %d %v; want 404", status, body)
	}

	// Bounded pagination over three sessions in the development scope.
	for i := 0; i < 2; i++ {
		status, body = call(t, client, http.MethodPost, srv.URL+"/sessions", map[string]any{
			"contract_version": sessioninput.SupportedContractVersion,
			"operation_id":     fmt.Sprintf("page-%s-%d", suffix, i),
		})
		if status != http.StatusCreated {
			t.Fatalf("page create = %d %v; want 201", status, body)
		}
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions?limit=200", nil)
	if status != http.StatusOK {
		t.Fatalf("list all = %d %v; want 200", status, body)
	}
	sessions, _ := body["sessions"].([]any)
	found := false
	for _, raw := range sessions {
		entry, _ := raw.(map[string]any)
		id, _ := entry["session_id"].(string)
		if id == sessionID {
			found = true
		}
		if id == string(otherSession) {
			t.Fatalf("other-scope session leaked into list: %s", id)
		}
	}
	if !found {
		t.Fatalf("list did not return the created session %s", sessionID)
	}

	// Two bounded pages must not repeat an entry. The database is fresh for the
	// integration run, so at least the three sessions above exist in this scope.
	status, firstPage := call(t, client, http.MethodGet, srv.URL+"/sessions?limit=1", nil)
	if status != http.StatusOK || firstPage["has_more"] != true {
		t.Fatalf("first page = %d %v; want 200 has_more", status, firstPage)
	}
	next, _ := firstPage["next_cursor"].(string)
	if next == "" {
		t.Fatalf("first page missing next_cursor: %v", firstPage)
	}
	status, secondPage := call(t, client, http.MethodGet, srv.URL+"/sessions?limit=1&cursor="+url.QueryEscape(next), nil)
	if status != http.StatusOK {
		t.Fatalf("second page = %d %v; want 200", status, secondPage)
	}
	firstEntry := firstPage["sessions"].([]any)[0].(map[string]any)["session_id"]
	secondEntries, _ := secondPage["sessions"].([]any)
	if len(secondEntries) == 0 {
		t.Fatalf("second page empty: %v", secondPage)
	}
	secondEntry := secondEntries[0].(map[string]any)["session_id"]
	if firstEntry == secondEntry {
		t.Fatalf("cursor page repeated session %v", firstEntry)
	}
}

func call(t *testing.T, client *http.Client, method, target string, body any) (int, map[string]any) {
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
	if got := resp.Header.Get("X-VERA-Warning"); got != "development-only, unauthenticated, unisolated" {
		t.Fatalf("%s %s X-VERA-Warning = %q", method, target, got)
	}
	return resp.StatusCode, decoded
}
