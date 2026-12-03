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
// agent-postgres fails here. This is behavior evidence for the store x HTTP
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
		SchemaVersion: store.SchemaVersion(),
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
	createID := "sqlite-create-" + suffix
	status, body := call(t, client, http.MethodPost, srv.URL+"/sessions", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     createID,
	}, nil)
	if status != http.StatusCreated || body["outcome"] != "created" {
		t.Fatalf("POST /sessions = %d %v; want 201 created", status, body)
	}
	createReceipt := mustObject(t, body, "receipt")
	if storedIn := mustObject(t, createReceipt, "acceptance")["stored_in"]; storedIn != sqlitestore.SourceLabel {
		t.Fatalf("create acceptance.stored_in = %v; want %q", storedIn, sqlitestore.SourceLabel)
	}
	sessionID, _ := mustObject(t, createReceipt, "session")["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("create receipt has no session_id: %v", createReceipt)
	}

	inputID := "sqlite-input-" + suffix
	inputBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     inputID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     "hello from the bootstrap store",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", inputBody, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST inputs = %d %v; want 200 accepted", status, body)
	}
	admitReceipt := mustObject(t, body, "receipt")
	admitAcceptance := mustObject(t, admitReceipt, "acceptance")
	if storedIn := admitAcceptance["stored_in"]; storedIn != sqlitestore.SourceLabel {
		t.Fatalf("admit acceptance.stored_in = %v; want %q", storedIn, sqlitestore.SourceLabel)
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
	if got := store.SchemaVersion(); lookupAcceptance["schema_version"] != float64(got) {
		t.Fatalf("lookup schema_version = %v; want the bootstrap version %d",
			lookupAcceptance["schema_version"], got)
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
}
