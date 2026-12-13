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
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	adminDSNEnv = "VERA_TEST_PG_DSN"
	appDSNEnv   = "VERA_TEST_PG_APP_DSN"

	devScope = "dev:local"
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

	// A direct admin connection is used only for read-only invariant queries.
	adminConn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("pgx.Connect(admin): %v", err)
	}
	defer func() { _ = adminConn.Close(ctx) }()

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
		"scope":      devScope,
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
		// The wire value is the frozen P00-01 contract value (agent-postgres -> 4).
		// The internal->wire mapping runs without a DSN in
		// TestReportedSchemaVersionKeepsInternalVersionOffWire (cmd/vera-agent-dev).
		SchemaVersion: 4,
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
	if body["instance_id"] != instanceID || body["schema_version"] != float64(4) ||
		body["model_calls"] != float64(1) || body["tool_calls"] != float64(0) {
		t.Fatalf("health body = %v; want model_calls=1 tool_calls=0", body)
	}
	modelCalls.Store(0)
	_, body = call(t, client, http.MethodGet, srv.URL+"/health", nil, nil)
	if body["model_calls"] != float64(0) || body["tool_calls"] != float64(0) {
		t.Fatalf("health after reset = %v; want both counters 0", body)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	// AC1: the withdrawn empty-session creation path refuses and writes nothing.
	createID := "create-" + suffix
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
	if _, ok := body["receipt"]; ok {
		t.Fatalf("refused create carries a receipt: %v", body)
	}
	if n := countRows(t, adminConn, `SELECT count(*) FROM agent.sessions WHERE original_operation_id LIKE '%' || $1 || '%'`, createID); n != 0 {
		t.Fatalf("agent.sessions rows for refused creation identity = %d; want 0", n)
	}
	if n := countRows(t, adminConn, `SELECT count(*) FROM agent.inputs WHERE original_operation_id LIKE '%' || $1 || '%'`, createID); n != 0 {
		t.Fatalf("agent.inputs rows for refused creation identity = %d; want 0", n)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/lookup?"+url.Values{
		"version": {string(sessioninput.SupportedContractVersion)},
		"kind":    {string(sessioninput.OperationKindSessionCreate)},
		"id":      {createID},
	}.Encode(), nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("lookup of the refused creation = %d %v; want 200 gap/unknown", status, body)
	}

	// AC2: a first input whose content cannot be stored leaves neither a session
	// nor an input behind. PostgreSQL refuses NUL in text, so the INSERT into
	// agent.inputs fails after the session INSERT, inside the same transaction.
	failID := "atomic-fail-" + suffix
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     failID,
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-" + suffix,
		"content_text":     "inadmissible\x00content",
	}, nil)
	if status != http.StatusServiceUnavailable || body["outcome"] != "unknown" || body["stage"] != "storage" {
		t.Fatalf("inadmissible first input = %d %v; want 503 unknown/storage", status, body)
	}
	if n := countRows(t, adminConn, `SELECT count(*) FROM agent.sessions WHERE original_operation_id LIKE '%' || $1 || '%'`, failID); n != 0 {
		t.Fatalf("agent.sessions rows after failed first input = %d; want 0 (no residual session)", n)
	}
	if n := countRows(t, adminConn, `SELECT count(*) FROM agent.inputs WHERE original_operation_id LIKE '%' || $1 || '%'`, failID); n != 0 {
		t.Fatalf("agent.inputs rows after failed first input = %d; want 0 (no residual input)", n)
	}

	// AC2/AC3: one first input creates its session in the same transaction, and
	// the same operation id replays the same session and receipt. The body is
	// the host-client shape, which states the target branch explicitly.
	firstID := "first-" + suffix
	firstBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     firstID,
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-" + suffix,
		"content_text":     "hello",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", firstBody, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST /sessions/inputs = %d %v; want 200 accepted", status, body)
	}
	receipt := mustObject(t, body, "receipt")
	if kind := mustObject(t, receipt, "operation")["kind"]; kind != "session-input" {
		t.Fatalf("first-input operation.kind = %v; want session-input", kind)
	}
	target := mustObject(t, receipt, "target")
	if target["mode"] != "new" {
		t.Fatalf("first-input target = %v; want mode new", target)
	}
	if _, ok := target["session_id"]; ok {
		t.Fatalf("first-input target carries session_id: %v", target)
	}
	session := mustObject(t, receipt, "session")
	sessionID, _ := session["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("first-input receipt missing session_id: %v", body)
	}
	title, _ := session["title"].(string)
	if title != "hello" {
		t.Fatalf("session title = %q; want the first-input auto title %q", title, "hello")
	}
	if got := mustObject(t, receipt, "acceptance")["schema_version"]; got != float64(4) {
		t.Fatalf("receipt acceptance.schema_version = %v; want the frozen P00-01 agent-postgres value 4", got)
	}
	acceptedAt := mustObject(t, receipt, "acceptance")["accepted_at"]

	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", firstBody, nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed POST /sessions/inputs = %d %v; want 200 replayed", status, body)
	}
	replayed := mustObject(t, body, "receipt")
	if got := mustObject(t, replayed, "session")["session_id"]; got != sessionID {
		t.Fatalf("replayed session = %v; want %s (one operation id, one session)", got, sessionID)
	}
	if got := mustObject(t, replayed, "acceptance")["schema_version"]; got != float64(4) {
		t.Fatalf("replayed receipt acceptance.schema_version = %v; want the frozen P00-01 agent-postgres value 4", got)
	}
	if got := mustObject(t, replayed, "acceptance")["accepted_at"]; got != acceptedAt {
		t.Fatalf("replayed accepted_at = %v; want the original %v", got, acceptedAt)
	}

	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID, nil, nil)
	if status != http.StatusOK || body["outcome"] != "found" {
		t.Fatalf("GET /sessions/{id} = %d %v; want 200 found", status, body)
	}
	if got := mustObject(t, body, "session")["title"]; got != "hello" {
		t.Fatalf("stored session title = %v; want hello", got)
	}

	// An explicit user rename is the same trusted scope boundary as the read:
	// the response carries the updated title and its metadata, and the read
	// surface returns the new title.
	status, body = call(t, client, http.MethodPatch, srv.URL+"/sessions/"+sessionID, map[string]any{
		"title": "Renamed by the user",
	}, nil)
	if status != http.StatusOK || body["outcome"] != "renamed" {
		t.Fatalf("PATCH /sessions/{id} = %d %v; want 200 renamed", status, body)
	}
	renamed := mustObject(t, body, "session")
	if renamed["title"] != "Renamed by the user" || renamed["title_source"] != "user" || renamed["title_version"] != float64(1) {
		t.Fatalf("renamed session = %v; want the user rename at version 1", renamed)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID, nil, nil)
	if status != http.StatusOK || mustObject(t, body, "session")["title"] != "Renamed by the user" {
		t.Fatalf("GET after rename = %d %v; want the renamed title", status, body)
	}

	// The int32 bound on expected_version is enforced at the parse layer, so it
	// answers identically on PostgreSQL and SQLite: 400 invalid_expected_version,
	// never a PostgreSQL type error surfacing as 503 or a SQLite mismatch as 409.
	for _, raw := range []string{"-1", "2147483648", "4294967296", "9223372036854775808"} {
		status, body = call(t, client, http.MethodPatch, srv.URL+"/sessions/"+sessionID, map[string]any{
			"title":            "Out of range",
			"expected_version": json.RawMessage(raw),
		}, nil)
		if status != http.StatusBadRequest || body["outcome"] != "refused" ||
			mustObject(t, body, "refusal")["reason"] != "invalid_expected_version" {
			t.Fatalf("PostgreSQL expected_version %s = %d %v; want 400 invalid_expected_version", raw, status, body)
		}
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID, nil, nil)
	if status != http.StatusOK || mustObject(t, body, "session")["title"] != "Renamed by the user" {
		t.Fatalf("GET after out-of-range preconditions = %d %v; want the unchanged title", status, body)
	}

	// A later input targets the existing session.
	inputID := "input-" + suffix
	inputBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     inputID,
		"premise_basis":    "basis-" + suffix,
		"content_text":     "second input",
	}
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", inputBody, nil)
	if status != http.StatusOK || body["outcome"] != "accepted" {
		t.Fatalf("POST existing-session input = %d %v; want 200 accepted", status, body)
	}
	inputReceipt := mustObject(t, body, "receipt")
	if mustObject(t, inputReceipt, "session")["session_id"] != sessionID {
		t.Fatalf("receipt session = %v; want %s", inputReceipt["session"], sessionID)
	}
	if mustObject(t, inputReceipt, "target")["mode"] != "existing" {
		t.Fatalf("existing-session receipt target = %v", inputReceipt["target"])
	}
	inputAcceptedAt := mustObject(t, inputReceipt, "acceptance")["accepted_at"]

	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/"+sessionID+"/inputs", inputBody, nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replayed existing-session input = %d %v; want 200 replayed", status, body)
	}
	if mustObject(t, mustObject(t, body, "receipt"), "acceptance")["accepted_at"] != inputAcceptedAt {
		t.Fatalf("replayed accepted_at changed: %v", body)
	}

	// The same session's admitted inputs are readable through the HTTP surface:
	// ascending acceptance order, the caller's operation ids, and the body.
	// The read must not change the model/tool counters.
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID+"/inputs", nil, nil)
	if status != http.StatusOK || body["outcome"] != "listed" {
		t.Fatalf("GET session inputs = %d %v; want 200 listed", status, body)
	}
	listed, ok := body["inputs"].([]any)
	if !ok || len(listed) != 2 {
		t.Fatalf("GET session inputs = %v; want the two admitted inputs", body["inputs"])
	}
	firstListed := listed[0].(map[string]any)
	secondListed := listed[1].(map[string]any)
	if firstListed["operation_id"] != firstID || secondListed["operation_id"] != inputID {
		t.Fatalf("listed operation ids = %v/%v; want %s/%s (ascending acceptance order)",
			firstListed["operation_id"], secondListed["operation_id"], firstID, inputID)
	}
	if firstListed["state"] != "accepted" {
		t.Fatalf("listed state = %v; want accepted", firstListed["state"])
	}
	if mustObject(t, firstListed, "content")["text"] != "hello" ||
		mustObject(t, secondListed, "content")["text"] != "second input" {
		t.Fatalf("listed contents = %v; want the admitted bodies", listed)
	}
	_, health := call(t, client, http.MethodGet, srv.URL+"/health", nil, nil)
	if health["model_calls"] != float64(0) || health["tool_calls"] != float64(0) {
		t.Fatalf("health after input reads = %v; want zero model/tool calls", health)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+sessionID+"/inputs?limit=1", nil, nil)
	if status != http.StatusOK || body["has_more"] != true {
		t.Fatalf("GET session inputs?limit=1 = %d %v; want 200 with has_more", status, body)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/00000000-0000-0000-0000-000000000000/inputs", nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" || mustObject(t, body, "gap")["reason"] != "unknown" {
		t.Fatalf("GET unknown session inputs = %d %v; want 200 gap/unknown", status, body)
	}
	if _, ok := body["inputs"]; ok {
		t.Fatalf("unknown-session gap carries inputs: %v", body)
	}

	// AC3: concurrent first inputs with the same operation id commit exactly one
	// session; the loser replays the winner's receipt. The unique constraint on
	// agent.sessions(original_operation_id) is the arbiter, not an application
	// pre-check.
	raceID := "race-" + suffix
	raceBody := map[string]any{
		"contract_version": sessioninput.SupportedContractVersion,
		"operation_id":     raceID,
		"target":           map[string]any{"mode": "new"},
		"premise_basis":    "basis-" + suffix,
		"content_text":     "concurrent first input",
	}
	results := make(chan firstInputOutcome, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			results <- postFirstInput(client, srv.URL, raceBody)
		}()
	}
	close(start)
	first, second := <-results, <-results
	for _, r := range []firstInputOutcome{first, second} {
		if r.err != nil {
			t.Fatalf("concurrent first input: %v", r.err)
		}
		if r.status != http.StatusOK {
			t.Fatalf("concurrent first input status = %d; want 200", r.status)
		}
		if r.sessionID == "" {
			t.Fatalf("concurrent first input carried no session id: %+v", r)
		}
	}
	if first.sessionID != second.sessionID {
		t.Fatalf("concurrent first inputs created different sessions: %s vs %s", first.sessionID, second.sessionID)
	}
	if outcomes := first.outcome + "," + second.outcome; outcomes != "accepted,replayed" && outcomes != "replayed,accepted" {
		t.Fatalf("concurrent outcomes = %q; want one accepted and one replayed", outcomes)
	}
	if n := countRows(t, adminConn, `SELECT count(*) FROM agent.sessions WHERE original_operation_id LIKE '%' || $1 || '%'`, raceID); n != 1 {
		t.Fatalf("sessions for the raced identity = %d; want exactly 1", n)
	}

	// AC3 second half: two different operation ids sending the same text are
	// independent operations, so they form two sessions and are not merged by
	// content. Both must be accepted once (never a replay of each other).
	diffA := "diff-a-" + suffix
	diffB := "diff-b-" + suffix
	sameText := "same text from independent operations"
	diffBodies := []map[string]any{
		{
			"contract_version": sessioninput.SupportedContractVersion,
			"operation_id":     diffA,
			"target":           map[string]any{"mode": "new"},
			"premise_basis":    "basis-" + suffix,
			"content_text":     sameText,
		},
		{
			"contract_version": sessioninput.SupportedContractVersion,
			"operation_id":     diffB,
			"target":           map[string]any{"mode": "new"},
			"premise_basis":    "basis-" + suffix,
			"content_text":     sameText,
		},
	}
	diffResults := make(chan namedOutcome, len(diffBodies))
	diffStart := make(chan struct{})
	for _, body := range diffBodies {
		go func(id string, body map[string]any) {
			<-diffStart
			diffResults <- namedOutcome{id: id, outcome: postFirstInput(client, srv.URL, body)}
		}(body["operation_id"].(string), body)
	}
	close(diffStart)
	independent := map[string]firstInputOutcome{}
	for range diffBodies {
		result := <-diffResults
		independent[result.id] = result.outcome
	}
	for id, r := range independent {
		if r.err != nil {
			t.Fatalf("independent first input %q: %v", id, r.err)
		}
		if r.status != http.StatusOK || r.outcome != "accepted" {
			t.Fatalf("independent first input %q = %d %q; want 200 accepted", id, r.status, r.outcome)
		}
		if r.sessionID == "" {
			t.Fatalf("independent first input %q carried no session id: %+v", id, r)
		}
	}
	if independent[diffA].sessionID == independent[diffB].sessionID {
		t.Fatalf("different operation ids with the same text shared session %s; want independent sessions", independent[diffA].sessionID)
	}
	for _, id := range []string{diffA, diffB} {
		if n := countRows(t, adminConn, `SELECT count(*) FROM agent.sessions WHERE original_operation_id LIKE '%' || $1 || '%'`, id); n != 1 {
			t.Fatalf("sessions for independent identity %q = %d; want exactly 1", id, n)
		}
	}
	// Each identity keeps its own receipt: a replay of the first returns its own
	// session, not the other one.
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", diffBodies[0], nil)
	if status != http.StatusOK || body["outcome"] != "replayed" {
		t.Fatalf("replay of the first independent identity = %d %v; want 200 replayed", status, body)
	}
	if got := mustObject(t, mustObject(t, body, "receipt"), "session")["session_id"]; got != independent[diffA].sessionID {
		t.Fatalf("replay of %q session = %v; want its own %s", diffA, got, independent[diffA].sessionID)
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
	if got := mustObject(t, mustObject(t, finding, "receipt"), "acceptance")["schema_version"]; got != float64(4) {
		t.Fatalf("lookup receipt acceptance.schema_version = %v; want the frozen P00-01 agent-postgres value 4", got)
	}
	if mustObject(t, finding, "receipt")["operation"] == nil {
		t.Fatalf("lookup finding = %v", finding)
	}
	if finding["source"] != pgstore.SourceLabel {
		t.Fatalf("lookup source = %v", finding["source"])
	}
	if mustObject(t, mustObject(t, finding, "receipt"), "session")["session_id"] != sessionID {
		t.Fatalf("lookup session = %v; want %s", mustObject(t, mustObject(t, finding, "receipt"), "session"), sessionID)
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
	// development scope. It is created through the same first-input transaction,
	// because empty-session creation no longer exists.
	store := appPool.NewStore()
	other := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   sessioninput.Scope("scope-other-" + suffix),
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      sessioninput.OperationID("other-" + suffix),
	}
	var otherEntry sessioninput.Receipt
	if err := store.Tx(ctx, func(tx sessioninput.Tx) error {
		premise, err := sessioninput.FrozenBasisPremise("basis-other")
		if err != nil {
			return err
		}
		content, err := sessioninput.BodyContent("other scope input")
		if err != nil {
			return err
		}
		otherEntry, err = tx.CreateSession(ctx, other, sessioninput.ContentBinding{
			Target:  sessioninput.NewSessionTarget(),
			Premise: premise,
			Content: content,
		}, time.Now().UTC())
		return err
	}); err != nil {
		t.Fatalf("CreateSession(other scope): %v", err)
	}
	status, body = call(t, client, http.MethodGet, srv.URL+"/sessions/"+string(otherEntry.Session), nil, nil)
	if status != http.StatusOK || body["outcome"] != "gap" {
		t.Fatalf("GET other-scope session = %d %v; want 200 gap", status, body)
	}

	// Bounded pagination over three first-input sessions in the development
	// scope.
	for i := 0; i < 2; i++ {
		status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", map[string]any{
			"contract_version": sessioninput.SupportedContractVersion,
			"operation_id":     fmt.Sprintf("page-%s-%d", suffix, i),
			"target":           map[string]any{"mode": "new"},
			"premise_basis":    "basis-" + suffix,
			"content_text":     fmt.Sprintf("page %d", i),
		}, nil)
		if status != http.StatusOK {
			t.Fatalf("page first input = %d %v; want 200", status, body)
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
		t.Fatalf("list did not return the first-input session %s", sessionID)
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

	// AC4: no session created through this host lacks an input. The query is
	// restricted to the sessions this run created (every operation id carries
	// the run's suffix), so external rows in the same scope cannot mask or fake
	// the result.
	if n := countRows(t, adminConn,
		`SELECT count(*) FROM agent.sessions s
		 LEFT JOIN agent.inputs i ON i.session_id = s.session_id
		 WHERE s.original_operation_id LIKE '%' || $1 || '%' AND i.session_id IS NULL`, suffix); n != 0 {
		t.Fatalf("sessions created by this run without an input = %d; want 0", n)
	}
	var wholeDatabase int
	if err := adminConn.QueryRow(ctx,
		`SELECT count(*) FROM agent.sessions s
		 LEFT JOIN agent.inputs i ON i.session_id = s.session_id
		 WHERE i.session_id IS NULL`).Scan(&wholeDatabase); err != nil {
		t.Fatalf("count sessions without input: %v", err)
	}
	t.Logf("sessions without an input elsewhere in the database: %d (store-contract fixtures such as CreateEmptySession write these; outside the AC4 scope)", wholeDatabase)

	// Instance binding: a wrong instance is refused as denied/instance_mismatch.
	status, body = call(t, client, http.MethodPost, srv.URL+"/sessions/inputs", firstBody, func(req *http.Request) {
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

// firstInputOutcome is one concurrent first-input response, reduced to the
// facts the race assertion needs. It never calls t.Fatalf: it runs on a
// non-test goroutine.
type firstInputOutcome struct {
	status    int
	outcome   string
	sessionID string
	err       error
}

// namedOutcome pairs a concurrent first-input response with the operation id
// that produced it.
type namedOutcome struct {
	id      string
	outcome firstInputOutcome
}

// postFirstInput sends one first-input request without touching *testing.T, so
// it can be called concurrently.
func postFirstInput(client *http.Client, baseURL string, body map[string]any) firstInputOutcome {
	raw, err := json.Marshal(body)
	if err != nil {
		return firstInputOutcome{err: err}
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/sessions/inputs", bytes.NewReader(raw))
	if err != nil {
		return firstInputOutcome{err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(devhttp.InstanceHeader, "agent-integration")
	resp, err := client.Do(req)
	if err != nil {
		return firstInputOutcome{err: err}
	}
	defer resp.Body.Close()
	decoded := map[string]any{}
	if rawResp, readErr := io.ReadAll(resp.Body); readErr == nil && len(rawResp) > 0 {
		if jsonErr := json.Unmarshal(rawResp, &decoded); jsonErr != nil {
			return firstInputOutcome{status: resp.StatusCode, err: jsonErr}
		}
	}
	out := firstInputOutcome{status: resp.StatusCode}
	out.outcome, _ = decoded["outcome"].(string)
	if receipt, ok := decoded["receipt"].(map[string]any); ok {
		if session, ok := receipt["session"].(map[string]any); ok {
			out.sessionID, _ = session["session_id"].(string)
		}
	}
	return out
}

// countRows runs one read-only scalar query with a single argument.
func countRows(t *testing.T, conn *pgx.Conn, query string, args ...any) int {
	t.Helper()
	var n int
	if err := conn.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count query: %v", err)
	}
	return n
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
