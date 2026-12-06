// SPDX-License-Identifier: Apache-2.0

package devhttp_test

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

// TestReceiptSourceLabelWithSQLiteStore exercises the default no-DSN path end to
// end: a real SQLite bootstrap store behind the real development handler. It
// pins the label a consumer reads (acceptance.stored_in and lookup source) to
// the SQLite origin, so a wiring that silently labelled bootstrap facts as
// agent-postgres fails here. It also pins the first-input session formation:
// the withdrawn empty-session path writes nothing, and one input creates the
// session it is bound to. This is behavior evidence for the store x HTTP
// combination; it is not an acceptance anchor.
func TestReceiptSourceLabelWithSQLiteStore(t *testing.T) {
	ctx := t.Context()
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
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          sessioninput.NewGate(store, nil, devhttp.AccessBasisVerifier),
		InstanceID:    "agent-integration",
		HostAllowlist: devhttp.HostAllowlistFromAddr(listener.Addr()),
		Access:        devhttp.NewAccessFile(accessPath),
		// The bootstrap backend's internal version is not a wire value: the
		// handler reports the frozen P00-01 value pinned by the contract (1).
		SchemaVersion: sqlitestore.WireSchemaVersion,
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

	// /health must report the frozen P00-01 bootstrap value, not the internal
	// bootstrap version (internal is 2 since review_decisions was added).
	status, body := call(t, client, http.MethodGet, srv.URL+"/health", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /health = %d %v; want 200", status, body)
	}
	if got := body["schema_version"]; got != float64(1) {
		t.Fatalf("health schema_version = %v; want the frozen P00-01 value 1", got)
	}
	if got := body["instance_id"]; got != "agent-integration" {
		t.Fatalf("health instance_id = %v; want the configured instance", got)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	// The withdrawn empty-session creation path refuses without writing
	// anything: no session and no input.
	createID := "sqlite-create-" + suffix
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     createID,
	}, nil)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("POST /sessions = %d %v; want 422 unsupported", status, body)
	}
	if refusal := mustObject(t, body, "refusal"); refusal["code"] != "unsupported" || refusal["reason"] != "unsupported_kind" {
		t.Fatalf("POST /sessions refusal = %v; want unsupported/unsupported_kind", refusal)
	}
	createIdentity := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   "dev:local",
		Kind:    sessioninput.OperationKindSessionCreate,
		ID:      sessioninput.OperationID(createID),
	}
	if found, _, err := store.FindSessionByOperation(ctx, createIdentity); err != nil || found {
		t.Fatalf("FindSessionByOperation after refused create = (%v,%v); want a miss", found, err)
	}
	if entries, _, err := store.ListSessions(ctx, "dev:local", nil, 10); err != nil || len(entries) != 0 {
		t.Fatalf("ListSessions after refused create = (%d,%v); want an empty page", len(entries), err)
	}

	// One first input creates the session it is bound to.
	inputID := "sqlite-input-" + suffix
	inputBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     inputID,
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-" + suffix,
		"content_text":     "hello from the bootstrap store",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", inputBody, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST /sessions/inputs = %d %v; want 200 accepted", status, body)
	}
	admitReceipt := mustObject(t, body, "receipt")
	admitAcceptance := mustObject(t, admitReceipt, "acceptance")
	if storedIn := admitAcceptance["stored_in"]; storedIn != sqlitestore.SourceLabel {
		t.Fatalf("admit acceptance.stored_in = %v; want %q", storedIn, sqlitestore.SourceLabel)
	}
	if got := admitAcceptance["schema_version"]; got != float64(1) {
		t.Fatalf("admit acceptance.schema_version = %v; want the frozen P00-01 value 1", got)
	}
	if kind := mustObject(t, admitReceipt, "operation")["kind"]; kind != "session-input" {
		t.Fatalf("operation.kind = %v; want session-input", kind)
	}
	target := mustObject(t, admitReceipt, "target")
	if target["mode"] != "new" {
		t.Fatalf("target = %v; want mode new", target)
	}
	if _, ok := target["session_id"]; ok {
		t.Fatalf("new-session receipt carries target.session_id: %v", target)
	}
	sessionID, _ := mustObject(t, admitReceipt, "session")["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("first-input receipt has no session_id: %v", admitReceipt)
	}

	// The same operation id replays the same session and the same receipt.
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", inputBody, nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed POST /sessions/inputs = %d %v; want 200 replayed", status, body)
	}
	replayReceipt := mustObject(t, body, "receipt")
	if got := mustObject(t, replayReceipt, "session")["session_id"]; got != sessionID {
		t.Fatalf("replayed session = %v; want %s", got, sessionID)
	}
	if got := mustObject(t, replayReceipt, "acceptance")["accepted_at"]; got != admitAcceptance["accepted_at"] {
		t.Fatalf("replayed accepted_at = %v; want the original %v", got, admitAcceptance["accepted_at"])
	}

	// A later input targets the existing session.
	existingID := "sqlite-existing-" + suffix
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     existingID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     "second input",
	}, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST existing-session input = %d %v; want 200 accepted", status, body)
	}
	if mode := mustObject(t, mustObject(t, body, "receipt"), "target")["mode"]; mode != "existing" {
		t.Fatalf("existing-session input target = %v; want existing", mode)
	}

	lookupTarget := srv.URL + "/lookup?" + url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionInput)},
		"id":      {inputID},
	}.Encode()
	status, body = call(t, client, http.MethodGet, lookupTarget, nil, nil)
	if status != http.StatusOK || body["outcome"] != "found" {
		t.Fatalf("GET /lookup = %d %v; want 200 found", status, body)
	}
	finding := mustObject(t, body, "finding")
	if source := finding["source"]; source != sqlitestore.SourceLabel {
		t.Fatalf("lookup source = %v; want the configured %q", source, sqlitestore.SourceLabel)
	}
	lookupAcceptance := mustObject(t, mustObject(t, finding, "receipt"), "acceptance")
	if lookupAcceptance["stored_in"] != sqlitestore.SourceLabel {
		t.Fatalf("lookup stored_in = %v; want %q", lookupAcceptance["stored_in"], sqlitestore.SourceLabel)
	}
	if lookupAcceptance["accepted_at"] != admitAcceptance["accepted_at"] {
		t.Fatalf("lookup accepted_at = %v; want the admitted receipt %v",
			lookupAcceptance["accepted_at"], admitAcceptance["accepted_at"])
	}
	if got := lookupAcceptance["schema_version"]; got != float64(1) {
		t.Fatalf("lookup schema_version = %v; want the frozen P00-01 value 1", got)
	}
	if got := mustObject(t, finding, "receipt"); mustObject(t, got, "session")["session_id"] != sessionID {
		t.Fatalf("lookup session = %v; want %s", mustObject(t, got, "session")["session_id"], sessionID)
	}

	// The facts really are in the bootstrap store, not only in the response.
	found, receipt, err := store.Lookup(ctx, sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   "dev:local",
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      sessioninput.OperationID(inputID),
	})
	if err != nil || !found {
		t.Fatalf("store.Lookup = (%v,%v); want the admitted fact", found, err)
	}
	if receipt.Expired() {
		t.Fatalf("fresh bootstrap fact is expired at %v", receipt.ExpiredAt)
	}
	if receipt.Session != sessioninput.SessionRef(sessionID) {
		t.Fatalf("stored session = %q; want %q", receipt.Session, sessionID)
	}
}
