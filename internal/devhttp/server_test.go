// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	testSession  = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
	testInstance = "agent-test"
	testHost     = "127.0.0.1:7777"
	testScope    = sessioninput.Scope("dev:local")
	// testSchemaVersion is the handler input fixture (agent-postgres wire value);
	// wire assertions must use the literal 4, never this constant.
	testSchemaVersion = 4
)

var testTime = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// fakeGate records how often any store-backed method is called so tests can
// prove that a refused request never reaches the store.
type fakeGate struct {
	listFn           func(context.Context, sessioninput.Access, sessioninput.SessionListQuery) (sessioninput.SessionListResult, error)
	getFn            func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error)
	renameFn         func(context.Context, sessioninput.Access, sessioninput.SessionRef, sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error)
	listInputsFn     func(context.Context, sessioninput.Access, sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error)
	admitFn          func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error)
	lookupFn         func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error)
	lookupCreationFn func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.SessionReadResult, error)

	calls int
}

func (f *fakeGate) ListSessions(ctx context.Context, access sessioninput.Access, q sessioninput.SessionListQuery) (sessioninput.SessionListResult, error) {
	f.calls++
	if f.listFn == nil {
		return nil, errors.New("unexpected ListSessions")
	}
	return f.listFn(ctx, access, q)
}

func (f *fakeGate) GetSession(ctx context.Context, access sessioninput.Access, ref sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
	f.calls++
	if f.getFn == nil {
		return nil, errors.New("unexpected GetSession")
	}
	return f.getFn(ctx, access, ref)
}

func (f *fakeGate) RenameSession(ctx context.Context, access sessioninput.Access, ref sessioninput.SessionRef, q sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error) {
	f.calls++
	if f.renameFn == nil {
		return nil, errors.New("unexpected RenameSession")
	}
	return f.renameFn(ctx, access, ref, q)
}

func (f *fakeGate) ListInputs(ctx context.Context, access sessioninput.Access, q sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
	f.calls++
	if f.listInputsFn == nil {
		return nil, errors.New("unexpected ListInputs")
	}
	return f.listInputsFn(ctx, access, q)
}

func (f *fakeGate) Admit(ctx context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
	f.calls++
	if f.admitFn == nil {
		return nil, errors.New("unexpected Admit")
	}
	return f.admitFn(ctx, access, req)
}

func (f *fakeGate) Lookup(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
	f.calls++
	if f.lookupFn == nil {
		return nil, errors.New("unexpected Lookup")
	}
	return f.lookupFn(ctx, access, q)
}

func (f *fakeGate) LookupSessionCreation(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.SessionReadResult, error) {
	f.calls++
	if f.lookupCreationFn == nil {
		return nil, errors.New("unexpected LookupSessionCreation")
	}
	return f.lookupCreationFn(ctx, access, q)
}

func testInputIdentity() sessioninput.Identity {
	return sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   testScope,
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      "op-1",
	}
}

func testEntry() sessioninput.SessionEntry {
	return sessioninput.SessionEntry{Session: testSession, Title: "Session 11111111", CreatedAt: testTime}
}

func testReceipt(t *testing.T) sessioninput.Receipt {
	t.Helper()
	premise, err := sessioninput.FrozenBasisPremise("basis-1")
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	target, err := sessioninput.ExistingSessionTarget(testSession)
	if err != nil {
		t.Fatalf("ExistingSessionTarget: %v", err)
	}
	return sessioninput.Receipt{
		Identity:         testInputIdentity(),
		Binding:          sessioninput.ContentBinding{Target: target, Premise: premise, Content: content},
		Session:          testSession,
		SessionTitle:     "Session 11111111",
		SessionCreatedAt: testTime.Add(-time.Minute),
		AcceptedAt:       testTime,
	}
}

// testNewSessionReceipt is the receipt of a first input that created its
// session in the same transaction.
func testNewSessionReceipt(t *testing.T) sessioninput.Receipt {
	t.Helper()
	premise, err := sessioninput.FrozenBasisPremise("basis-1")
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	return sessioninput.Receipt{
		Identity:         testInputIdentity(),
		Binding:          sessioninput.ContentBinding{Target: sessioninput.NewSessionTarget(), Premise: premise, Content: content},
		Session:          testSession,
		SessionTitle:     "Session 11111111",
		SessionCreatedAt: testTime.Add(-time.Minute),
		AcceptedAt:       testTime,
	}
}

// writeAccessFile writes a valid access file and returns its path.
func writeAccessFile(t *testing.T, scope sessioninput.Scope, expiresAt time.Time) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"subject":    "dev:local",
		"scope":      string(scope),
		"expires_at": expiresAt.UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal access file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "access.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write access file: %v", err)
	}
	return path
}

func validConfig(t *testing.T, gate Gate, accessPath string) Config {
	t.Helper()
	return Config{
		Enabled:       true,
		Gate:          gate,
		InstanceID:    testInstance,
		HostAllowlist: []string{testHost},
		Access:        NewAccessFile(accessPath),
		SchemaVersion: testSchemaVersion,
		Source:        "agent-postgres",
	}
}

func newTestHandler(t *testing.T, gate Gate) http.Handler {
	t.Helper()
	return newHandlerWithAccess(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
}

func newHandlerWithAccess(t *testing.T, gate Gate, accessPath string) http.Handler {
	t.Helper()
	h, err := NewHandler(validConfig(t, gate, accessPath))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h
}

type requestOption func(*http.Request)

func withoutInstance(r *http.Request) { r.Header.Del(InstanceHeader) }
func withInstance(id string) requestOption {
	return func(r *http.Request) { r.Header.Set(InstanceHeader, id) }
}
func withHost(host string) requestOption { return func(r *http.Request) { r.Host = host } }

// do sends a request with the default Host and instance header and asserts the
// development warning on every response.
func do(t *testing.T, h http.Handler, method, target, body string, opts ...requestOption) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = testHost
	req.Header.Set(InstanceHeader, testInstance)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, opt := range opts {
		opt(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-VERA-Warning"); got != warningHeaderValue {
		t.Fatalf("%s %s X-VERA-Warning = %q; want %q", method, target, got, warningHeaderValue)
	}
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return body
}

func object(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := parent[key].(map[string]any)
	if !ok {
		t.Fatalf("body[%q] = %v; want object; body=%v", key, parent[key], parent)
	}
	return v
}

func assertStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d; want %d; body=%s", rec.Code, want, rec.Body.String())
	}
}

func assertRefused(t *testing.T, rec *httptest.ResponseRecorder, status int, code, reason string) {
	t.Helper()
	assertStatus(t, rec, status)
	body := decodeBody(t, rec)
	if body["outcome"] != "refused" {
		t.Fatalf("outcome = %v; want refused; body=%s", body["outcome"], rec.Body.String())
	}
	refusal := object(t, body, "refusal")
	if refusal["code"] != code || refusal["reason"] != reason {
		t.Fatalf("refusal = %v; want {%s %s}; body=%s", refusal, code, reason, rec.Body.String())
	}
	if _, ok := body["receipt"]; ok {
		t.Fatalf("refused response carries a receipt: %s", rec.Body.String())
	}
}

func assertUnknown(t *testing.T, rec *httptest.ResponseRecorder, status int, stage string) {
	t.Helper()
	assertStatus(t, rec, status)
	body := decodeBody(t, rec)
	if body["outcome"] != "unknown" || body["stage"] != stage {
		t.Fatalf("body = %v; want outcome=unknown stage=%s", body, stage)
	}
	if _, err := time.Parse(time.RFC3339Nano, body["observed_at"].(string)); err != nil {
		t.Fatalf("unknown observed_at = %v: %v", body["observed_at"], err)
	}
	if _, ok := body["receipt"]; ok {
		t.Fatalf("unknown response carries a receipt: %s", rec.Body.String())
	}
}

func TestConfigRequiresExplicitDevMode(t *testing.T) {
	accessPath := writeAccessFile(t, testScope, time.Now().Add(time.Hour))
	if _, err := NewHandler(Config{Gate: &fakeGate{}, Access: NewAccessFile(accessPath)}); !errors.Is(err, ErrDevModeRequired) {
		t.Fatalf("NewHandler(disabled) = %v; want ErrDevModeRequired", err)
	}

	base := validConfig(t, &fakeGate{}, accessPath)
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "no gate", mutate: func(c *Config) { c.Gate = nil }},
		{name: "no instance", mutate: func(c *Config) { c.InstanceID = "" }},
		{name: "no host allowlist", mutate: func(c *Config) { c.HostAllowlist = nil }},
		{name: "no access file", mutate: func(c *Config) { c.Access = nil }},
		{name: "no schema version", mutate: func(c *Config) { c.SchemaVersion = 0 }},
		{name: "no source label", mutate: func(c *Config) { c.Source = "" }},
		{name: "bad limit", mutate: func(c *Config) { c.MaxListLimit = sessioninput.MaxSessionListLimit + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate = nil; want error")
			}
		})
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config = %v; want nil", err)
	}
}

func TestValidateListenAddr(t *testing.T) {
	for _, tc := range []struct {
		addr string
		ok   bool
	}{
		{addr: "127.0.0.1:0", ok: true},
		{addr: "127.0.0.1:8080", ok: true},
		{addr: "[::1]:0", ok: true},
		{addr: "0.0.0.0:8080", ok: false},
		{addr: ":8080", ok: false},
		{addr: "localhost:8080", ok: false},
		{addr: "127.0.0.1", ok: false},
		{addr: "127.0.0.1:99999", ok: false},
		{addr: "127.0.0.1:notaport", ok: false},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			err := ValidateListenAddr(tc.addr)
			if tc.ok && err != nil {
				t.Fatalf("ValidateListenAddr(%q) = %v; want nil", tc.addr, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("ValidateListenAddr(%q) = nil; want error", tc.addr)
			}
		})
	}
}

func TestHostAllowlistFromAddr(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr *net.TCPAddr
		want []string
	}{
		{name: "ipv4", addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, want: []string{"127.0.0.1:8080", "[::1]:8080"}},
		{name: "ipv6", addr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 9090}, want: []string{"127.0.0.1:9090", "[::1]:9090"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := HostAllowlistFromAddr(tc.addr)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("HostAllowlistFromAddr(%v) = %v; want %v", tc.addr, got, tc.want)
			}
		})
	}
	if got := HostAllowlistFromAddr(nil); got != nil {
		t.Fatalf("HostAllowlistFromAddr(nil) = %v; want nil", got)
	}
}

func TestAccessFileRead(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("valid", func(t *testing.T) {
		f := NewAccessFile(writeAccessFile(t, testScope, now.Add(time.Hour)))
		f.now = func() time.Time { return now }
		grant, err := f.Read()
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if grant.Scope != testScope || grant.Subject != "dev:local" {
			t.Fatalf("grant = %+v; want dev:local", grant)
		}
	})

	t.Run("expired", func(t *testing.T) {
		f := NewAccessFile(writeAccessFile(t, testScope, now.Add(-time.Second)))
		f.now = func() time.Time { return now }
		if _, err := f.Read(); !errors.Is(err, ErrAccessExpired) {
			t.Fatalf("Read = %v; want ErrAccessExpired", err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		f := NewAccessFile(filepath.Join(t.TempDir(), "absent.json"))
		if _, err := f.Read(); !errors.Is(err, ErrAccessMissing) {
			t.Fatalf("Read = %v; want ErrAccessMissing", err)
		}
	})

	t.Run("empty scope", func(t *testing.T) {
		f := NewAccessFile(writeAccessFile(t, "", now.Add(time.Hour)))
		f.now = func() time.Time { return now }
		if _, err := f.Read(); !errors.Is(err, ErrAccessMissing) {
			t.Fatalf("Read = %v; want ErrAccessMissing", err)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "access.json")
		if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := NewAccessFile(path).Read(); !errors.Is(err, ErrAccessMissing) {
			t.Fatalf("Read = %v; want ErrAccessMissing", err)
		}
	})
}

func TestAccessBasisVerifier(t *testing.T) {
	ctx := context.Background()
	if err := AccessBasisVerifier(ctx, sessioninput.Access{GrantedScope: testScope}, testScope); err != nil {
		t.Fatalf("matching scope denied: %v", err)
	}
	for _, tc := range []struct {
		access sessioninput.Access
		scope  sessioninput.Scope
	}{
		{access: sessioninput.Access{}, scope: testScope},
		{access: sessioninput.Access{GrantedScope: testScope}, scope: ""},
		{access: sessioninput.Access{GrantedScope: testScope}, scope: "other"},
	} {
		if err := AccessBasisVerifier(ctx, tc.access, tc.scope); err == nil {
			t.Fatalf("AccessBasisVerifier(%+v,%q) = nil; want error", tc.access, tc.scope)
		}
	}
}

func TestHealth(t *testing.T) {
	// Health must work even while the access file is expired: it is the only
	// route the owner/Client can use to discover the instance.
	expiredPath := writeAccessFile(t, testScope, time.Now().Add(-time.Minute))
	var modelCalls, toolCalls atomic.Int64
	cfg := validConfig(t, &fakeGate{}, expiredPath)
	cfg.Counters = Counters{ModelCalls: &modelCalls, ToolCalls: &toolCalls}
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	rec := do(t, h, http.MethodGet, "/health", "", withoutInstance)
	assertStatus(t, rec, http.StatusOK)
	body := decodeBody(t, rec)
	for key, want := range map[string]any{
		"instance_id":      testInstance,
		"schema_version":   float64(4),
		"contract_version": string(sessioninput.SupportedContractVersion),
		"model_calls":      float64(0),
		"tool_calls":       float64(0),
		"development_only": true,
	} {
		if body[key] != want {
			t.Fatalf("health[%q] = %v; want %v; body=%v", key, body[key], want, body)
		}
	}

	modelCalls.Store(3)
	toolCalls.Store(2)
	body = decodeBody(t, do(t, h, http.MethodGet, "/health", ""))
	if body["model_calls"] != float64(3) || body["tool_calls"] != float64(2) {
		t.Fatalf("counters = %v/%v; want 3/2", body["model_calls"], body["tool_calls"])
	}
}

func TestInstanceMismatchDoesNotTouchGate(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []requestOption
	}{
		{name: "wrong instance", opts: []requestOption{withInstance("wrong-instance")}},
		{name: "missing instance", opts: []requestOption{withoutInstance}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, "/sessions", `{"contract_version":"agent-session-input-v1","operation_id":"x"}`, tc.opts...)
			assertRefused(t, rec, http.StatusForbidden, "denied", "instance_mismatch")
			if gate.calls != 0 {
				t.Fatalf("gate calls = %d; want 0 (instance check must not touch the store)", gate.calls)
			}
		})
	}
}

func TestHostNotAllowed(t *testing.T) {
	gate := &fakeGate{}
	rec := do(t, newTestHandler(t, gate), http.MethodPost, "/sessions", `{"contract_version":"agent-session-input-v1","operation_id":"x"}`, withHost("evil.example"))
	assertRefused(t, rec, http.StatusBadRequest, "invalid", "host_not_allowed")
	if gate.calls != 0 {
		t.Fatalf("gate calls = %d; want 0 (Host check must not touch the store)", gate.calls)
	}

	// Health is also behind the Host check (DNS-rebinding defense).
	rec = do(t, newTestHandler(t, gate), http.MethodGet, "/health", "", withHost("evil.example"))
	assertRefused(t, rec, http.StatusBadRequest, "invalid", "host_not_allowed")
}

func TestAccessFileDenials(t *testing.T) {
	gate := &fakeGate{}
	body := `{"contract_version":"agent-session-input-v1","operation_id":"x"}`

	t.Run("expired", func(t *testing.T) {
		f := NewAccessFile(writeAccessFile(t, testScope, time.Now().Add(-time.Minute)))
		rec := do(t, newHandlerWithAccess(t, gate, f.path), http.MethodPost, "/sessions", body)
		assertRefused(t, rec, http.StatusForbidden, "denied", "access_expired")
		if gate.calls != 0 {
			t.Fatalf("gate calls = %d; want 0", gate.calls)
		}
	})

	t.Run("missing", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "absent.json")
		rec := do(t, newHandlerWithAccess(t, gate, path), http.MethodPost, "/sessions", body)
		assertRefused(t, rec, http.StatusForbidden, "denied", "access_missing")
		if gate.calls != 0 {
			t.Fatalf("gate calls = %d; want 0", gate.calls)
		}
	})

	t.Run("empty scope", func(t *testing.T) {
		path := writeAccessFile(t, "", time.Now().Add(time.Hour))
		rec := do(t, newHandlerWithAccess(t, gate, path), http.MethodPost, "/sessions", body)
		assertRefused(t, rec, http.StatusForbidden, "denied", "access_missing")
	})

	t.Run("file removed at runtime", func(t *testing.T) {
		path := writeAccessFile(t, testScope, time.Now().Add(time.Hour))
		h := newHandlerWithAccess(t, gate, path)
		if err := os.Remove(path); err != nil {
			t.Fatalf("remove access file: %v", err)
		}
		rec := do(t, h, http.MethodPost, "/sessions", body)
		assertRefused(t, rec, http.StatusForbidden, "denied", "access_missing")
	})
}

func TestCreateSessionIsUnsupported(t *testing.T) {
	const path = "/sessions"

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "well formed request", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"create-1"}`, sessioninput.SupportedContractVersion)},
		{name: "malformed json", body: "{"},
		{name: "empty object", body: `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, path, tc.body)
			assertRefused(t, rec, http.StatusUnprocessableEntity, "unsupported", "unsupported_kind")
			if gate.calls != 0 {
				t.Fatalf("gate calls = %d; want 0 (empty-session creation is withdrawn)", gate.calls)
			}
		})
	}

	t.Run("instance binding is checked first", func(t *testing.T) {
		gate := &fakeGate{}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path,
			fmt.Sprintf(`{"contract_version":%q,"operation_id":"create-1"}`, sessioninput.SupportedContractVersion), withoutInstance)
		assertRefused(t, rec, http.StatusForbidden, "denied", "instance_mismatch")
		if gate.calls != 0 {
			t.Fatalf("gate calls = %d; want 0", gate.calls)
		}
	})

	t.Run("self reported query field", func(t *testing.T) {
		gate := &fakeGate{}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path+"?scope=other",
			fmt.Sprintf(`{"contract_version":%q,"operation_id":"create-1"}`, sessioninput.SupportedContractVersion))
		assertRefused(t, rec, http.StatusBadRequest, "invalid", "unknown_field")
		if gate.calls != 0 {
			t.Fatalf("gate calls = %d; want 0", gate.calls)
		}
	})
}

func TestAdmitFirstInputRoutes(t *testing.T) {
	const path = "/sessions/inputs"
	validBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"new"},"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion)

	t.Run("accepted with a new session target", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(_ context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			if access.GrantedScope != testScope || req.Identity.Scope != testScope {
				t.Fatalf("access/identity = %+v / %+v", access, req.Identity)
			}
			if req.Identity.Kind != sessioninput.OperationKindSessionInput {
				t.Fatalf("identity kind = %q; want session-input", req.Identity.Kind)
			}
			if !req.Binding.Target.New || req.Binding.Target.Session != "" {
				t.Fatalf("target = %+v; want the new-session branch with no session id", req.Binding.Target)
			}
			if req.Binding.Content.Text != "hello" {
				t.Fatalf("content = %+v", req.Binding.Content)
			}
			return sessioninput.Accepted{Receipt: testNewSessionReceipt(t)}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "accepted" {
			t.Fatalf("outcome = %v", body["outcome"])
		}
		receipt := object(t, body, "receipt")
		if got := object(t, receipt, "acceptance")["schema_version"]; got != float64(4) {
			t.Fatalf("receipt acceptance.schema_version = %v; want the frozen P00-01 agent-postgres value 4", got)
		}
		if op := object(t, receipt, "operation"); op["kind"] != "session-input" || op["id"] != "op-1" {
			t.Fatalf("operation = %v", op)
		}
		target := object(t, receipt, "target")
		if target["mode"] != "new" {
			t.Fatalf("target = %v; want mode new", target)
		}
		if _, ok := target["session_id"]; ok {
			t.Fatalf("new-target receipt carries target.session_id: %v", target)
		}
		session := object(t, receipt, "session")
		if session["session_id"] != string(testSession) || session["title"] != "Session 11111111" {
			t.Fatalf("session = %v", session)
		}
		content := object(t, receipt, "content")
		sum := sha256.Sum256([]byte("hello"))
		if content["kind"] != "text" || content["digest"] != "sha256:"+hex.EncodeToString(sum[:]) || content["length"] != float64(5) {
			t.Fatalf("content = %v", content)
		}
		if state := object(t, receipt, "processing")["state"]; state != "accepted-not-executed" {
			t.Fatalf("processing.state = %v", state)
		}
	})

	t.Run("client body shape with target mode new", func(t *testing.T) {
		// The exact body a host client sends for a first input: the target
		// branch is an explicit request field, not only a route inference.
		clientBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"new"},"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion)
		gate := &fakeGate{admitFn: func(_ context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			if access.GrantedScope != testScope || req.Identity.Scope != testScope {
				t.Fatalf("access/identity = %+v / %+v", access, req.Identity)
			}
			if !req.Binding.Target.New || req.Binding.Target.Session != "" {
				t.Fatalf("target = %+v; want the new-session branch", req.Binding.Target)
			}
			return sessioninput.Accepted{Receipt: testNewSessionReceipt(t)}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, clientBody)
		assertStatus(t, rec, http.StatusOK)
		if body := decodeBody(t, rec); body["outcome"] != "accepted" {
			t.Fatalf("outcome = %v; want accepted", body["outcome"])
		}
	})

	for _, tc := range []struct {
		name   string
		body   string
		codeID string
		reason string
	}{
		{
			name:   "missing target",
			body:   fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion),
			codeID: "invalid",
			reason: "missing_field",
		},
		{
			name:   "null target",
			body:   fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":null,"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion),
			codeID: "invalid",
			reason: "missing_field",
		},
		{
			name:   "target mode existing",
			body:   fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"existing"},"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion),
			codeID: "invalid",
			reason: "target_mode_not_allowed",
		},
		{
			name:   "target mode unknown",
			body:   fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"other"},"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion),
			codeID: "invalid",
			reason: "target_mode_not_allowed",
		},
		{
			name:   "target without mode",
			body:   fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{},"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion),
			codeID: "invalid",
			reason: "missing_field",
		},
		{
			name:   "target with session id",
			body:   fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"new","session_id":%q},"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion, testSession),
			codeID: "invalid",
			reason: "unknown_field",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, path, tc.body)
			assertRefused(t, rec, http.StatusBadRequest, tc.codeID, tc.reason)
			if gate.calls != 0 {
				t.Fatalf("gate calls = %d; want 0", gate.calls)
			}
		})
	}

	t.Run("replay returns the same session", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Accepted{Receipt: testNewSessionReceipt(t), Replayed: true}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "replayed" {
			t.Fatalf("outcome = %v; want replayed", body["outcome"])
		}
		receipt := object(t, body, "receipt")
		if session := object(t, receipt, "session"); session["session_id"] != string(testSession) {
			t.Fatalf("replayed session = %v; want %s", session, testSession)
		}
		if target := object(t, receipt, "target"); target["mode"] != "new" {
			t.Fatalf("replayed target = %v; want the original new-session mode", target)
		}
	})

	for _, tc := range []struct {
		name   string
		detail sessioninput.RefusalDetail
		reason string
	}{
		{name: "content mismatch", detail: sessioninput.RefusalDetailContentMismatch, reason: "content_mismatch"},
		{name: "target mismatch", detail: sessioninput.RefusalDetailTargetMismatch, reason: "target_mismatch"},
		{name: "premise mismatch", detail: sessioninput.RefusalDetailPremiseMismatch, reason: "premise_mismatch"},
		{name: "identity expired", detail: sessioninput.RefusalDetailIdentityExpired, reason: "identity_expired"},
	} {
		t.Run("conflict "+tc.name, func(t *testing.T) {
			gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
				return sessioninput.Refused{Reason: sessioninput.RefusalConflict, Detail: tc.detail}, nil
			}}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
			assertRefused(t, rec, http.StatusConflict, "conflict", tc.reason)
		})
	}

	for _, tc := range []struct {
		name   string
		body   string
		code   int
		codeID string
		reason string
	}{
		{name: "invalid json", body: "{", code: 400, codeID: "invalid", reason: "invalid_json"},
		{name: "missing operation id", body: fmt.Sprintf(`{"contract_version":%q,"target":{"mode":"new"},"content_text":"hello","premise_basis":"basis-1"}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "missing_field"},
		{name: "missing premise", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"new"},"content_text":"hello"}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "missing_field"},
		{name: "empty content", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"new"},"premise_basis":"basis-1","content_text":""}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "invalid_content"},
		{name: "unknown field session_id", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"new"},"premise_basis":"basis-1","content_text":"hello","session_id":%q}`, sessioninput.SupportedContractVersion, testSession), code: 400, codeID: "invalid", reason: "unknown_field"},
		{name: "unsupported version", body: `{"contract_version":"other","operation_id":"op-1","target":{"mode":"new"},"premise_basis":"basis-1","content_text":"hello"}`, code: 422, codeID: "unsupported", reason: "unsupported_version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodPost, path, tc.body)
			assertRefused(t, rec, tc.code, tc.codeID, tc.reason)
		})
	}

	for _, tc := range []struct {
		name   string
		reason sessioninput.RefusalReason
		status int
		code   string
	}{
		{name: "denied", reason: sessioninput.RefusalDenied, status: 403, code: "denied"},
		{name: "unsupported", reason: sessioninput.RefusalUnsupported, status: 422, code: "unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
				return sessioninput.Refused{Reason: tc.reason}, nil
			}}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
			assertRefused(t, rec, tc.status, tc.code, tc.code)
		})
	}

	t.Run("storage unavailable writes no receipt", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return nil, errors.New("db down")
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertUnknown(t, rec, http.StatusServiceUnavailable, "storage")
		if kind := decodeBody(t, rec)["kind"]; kind != "session-input" {
			t.Fatalf("unknown kind = %v; want session-input", kind)
		}
	})

	t.Run("indeterminate commit reports the operation", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			return nil, &sessioninput.IndeterminateError{Identity: req.Identity, Stage: sessioninput.StageCommit, Cause: sessioninput.ErrIndeterminate}
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertUnknown(t, rec, http.StatusAccepted, "commit")
		body := decodeBody(t, rec)
		if op := object(t, body, "operation"); op["id"] != "op-1" || op["kind"] != "session-input" {
			t.Fatalf("unknown operation = %v", op)
		}
	})
}

// TestFirstInputRequiresExplicitNewTarget is the regression for the first-input
// target requirement: a missing target, "target":null and an empty mode are all
// 400 invalid/missing_field, while an explicit {"mode":"new"} is still accepted.
// The route must never infer the new-session branch from an absent target.
func TestFirstInputRequiresExplicitNewTarget(t *testing.T) {
	const path = "/sessions/inputs"
	baseBody := func(target string) string {
		if target == "" {
			return fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion)
		}
		return fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":%s,"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion, target)
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "missing target", body: baseBody("")},
		{name: "null target", body: baseBody("null")},
		{name: "empty mode", body: baseBody(`{"mode":""}`)},
		{name: "no mode field", body: baseBody(`{}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, path, tc.body)
			assertRefused(t, rec, http.StatusBadRequest, "invalid", "missing_field")
			if gate.calls != 0 {
				t.Fatalf("gate calls = %d; want 0 (no store access)", gate.calls)
			}
		})
	}

	t.Run("explicit new", func(t *testing.T) {
		var gotTarget sessioninput.Target
		gate := &fakeGate{admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			gotTarget = req.Binding.Target
			return sessioninput.Accepted{Receipt: testNewSessionReceipt(t)}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, baseBody(`{"mode":"new"}`))
		assertStatus(t, rec, http.StatusOK)
		if !gotTarget.New || gotTarget.Session != "" {
			t.Fatalf("target = %+v; want the new-session branch", gotTarget)
		}
	})

	t.Run("existing mode still refused", func(t *testing.T) {
		gate := &fakeGate{}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, baseBody(`{"mode":"existing"}`))
		assertRefused(t, rec, http.StatusBadRequest, "invalid", "target_mode_not_allowed")
		if gate.calls != 0 {
			t.Fatalf("gate calls = %d; want 0", gate.calls)
		}
	})
}

// TestInputRouteDispatch pins the routing of the two input paths. The literal
// "/sessions/inputs" segment and the "/sessions/{id}/inputs" wildcard differ in
// segment count, so they coexist; GET on the literal segment still falls
// through to the single-session read, which rejects "inputs" as a session id.
func TestInputRouteDispatch(t *testing.T) {
	admitBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","target":{"mode":"new"},"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion)
	existingBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion)
	createBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"create-1"}`, sessioninput.SupportedContractVersion)

	var targets []sessioninput.Target
	gate := &fakeGate{admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
		targets = append(targets, req.Binding.Target)
		return sessioninput.Accepted{Receipt: testNewSessionReceipt(t)}, nil
	}}
	h := newTestHandler(t, gate)

	rec := do(t, h, http.MethodPost, "/sessions/inputs", admitBody)
	assertStatus(t, rec, http.StatusOK)
	if len(targets) != 1 || !targets[0].New || targets[0].Session != "" {
		t.Fatalf("POST /sessions/inputs target = %+v; want the new-session branch", targets)
	}

	rec = do(t, h, http.MethodPost, "/sessions/"+string(testSession)+"/inputs", existingBody)
	assertStatus(t, rec, http.StatusOK)
	if len(targets) != 2 || targets[1].New || targets[1].Session != testSession {
		t.Fatalf("POST /sessions/{id}/inputs target = %+v; want the existing-session branch", targets)
	}

	// GET on the literal segment is not an input route: it resolves to the
	// single-session read as {id}="inputs" and is refused as an invalid id.
	rec = do(t, h, http.MethodGet, "/sessions/inputs", "")
	assertRefused(t, rec, http.StatusBadRequest, "invalid", "invalid_session_id")

	rec = do(t, h, http.MethodPost, "/sessions", createBody)
	assertRefused(t, rec, http.StatusUnprocessableEntity, "unsupported", "unsupported_kind")
}

func TestListSessionsRoutes(t *testing.T) {
	t.Run("page", func(t *testing.T) {
		gate := &fakeGate{listFn: func(_ context.Context, access sessioninput.Access, q sessioninput.SessionListQuery) (sessioninput.SessionListResult, error) {
			if access.GrantedScope != testScope {
				t.Fatalf("access = %+v; want test scope", access)
			}
			if q.Limit != 1 {
				t.Fatalf("limit = %d; want 1", q.Limit)
			}
			return sessioninput.SessionList{
				Entries: []sessioninput.SessionEntry{testEntry()},
				Next:    &sessioninput.SessionCursor{CreatedAt: testTime, Session: testSession},
			}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, "/sessions?limit=1", "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "listed" || body["has_more"] != true {
			t.Fatalf("body = %v", body)
		}
		sessions := body["sessions"].([]any)
		entry := sessions[0].(map[string]any)
		if entry["session_id"] != string(testSession) || entry["title"] != "Session 11111111" || entry["created_at"] != formatTime(testTime) {
			t.Fatalf("entry = %v", entry)
		}
		if cursor, _ := body["next_cursor"].(string); cursor == "" {
			t.Fatalf("next_cursor missing: %v", body)
		}
		if _, ok := body["local"]; ok {
			t.Fatalf("L1 list carries local: %v", body)
		}
	})

	t.Run("empty page", func(t *testing.T) {
		gate := &fakeGate{listFn: func(context.Context, sessioninput.Access, sessioninput.SessionListQuery) (sessioninput.SessionListResult, error) {
			return sessioninput.SessionList{}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, "/sessions", "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if sessions, ok := body["sessions"].([]any); !ok || len(sessions) != 0 {
			t.Fatalf("sessions = %v; want []", body["sessions"])
		}
		if body["has_more"] != false {
			t.Fatalf("has_more = %v; want false", body["has_more"])
		}
	})

	for _, tc := range []struct {
		name   string
		path   string
		reason string
	}{
		{name: "invalid limit", path: "/sessions?limit=abc", reason: "invalid_limit"},
		{name: "limit over max", path: fmt.Sprintf("/sessions?limit=%d", sessioninput.MaxSessionListLimit+1), reason: "invalid_limit"},
		{name: "invalid cursor", path: "/sessions?cursor=not-base64", reason: "invalid_cursor"},
		{name: "self reported scope", path: "/sessions?scope=other", reason: "unknown_field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodGet, tc.path, "")
			assertRefused(t, rec, http.StatusBadRequest, "invalid", tc.reason)
		})
	}

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{listFn: func(context.Context, sessioninput.Access, sessioninput.SessionListQuery) (sessioninput.SessionListResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, "/sessions", "")
		assertRefused(t, rec, http.StatusForbidden, "denied", "denied")
	})
}

func TestGetSessionRoutes(t *testing.T) {
	path := "/sessions/" + string(testSession)

	t.Run("found", func(t *testing.T) {
		gate := &fakeGate{getFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
			return sessioninput.SessionFound{Entry: testEntry()}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "found" {
			t.Fatalf("outcome = %v", body["outcome"])
		}
		session := object(t, body, "session")
		if session["session_id"] != string(testSession) || session["title"] != "Session 11111111" {
			t.Fatalf("session = %v", session)
		}
		if _, ok := body["local"]; ok {
			t.Fatalf("L1 get carries local: %v", body)
		}
	})

	for _, reason := range []sessioninput.GapReason{sessioninput.GapReasonUnknown, sessioninput.GapReasonExpired} {
		t.Run("gap "+reason.String(), func(t *testing.T) {
			gate := &fakeGate{getFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
				return sessioninput.Gap{Reason: reason, Scope: sessioninput.GapScopeRecord}, nil
			}}
			rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
			assertStatus(t, rec, http.StatusOK)
			body := decodeBody(t, rec)
			if body["outcome"] != "gap" {
				t.Fatalf("outcome = %v", body["outcome"])
			}
			gap := object(t, body, "gap")
			if gap["reason"] != reason.String() || gap["scope"] != "record" {
				t.Fatalf("gap = %v", gap)
			}
			if _, ok := gap["observed_at"]; ok {
				t.Fatalf("session read gap carries observed_at: %v", gap)
			}
			if _, ok := gap["source"]; ok {
				t.Fatalf("session read gap carries source: %v", gap)
			}
			if _, ok := body["session"]; ok {
				t.Fatalf("gap response carries a session: %v", body)
			}
		})
	}

	t.Run("invalid id", func(t *testing.T) {
		rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodGet, "/sessions/not-a-uuid", "")
		assertRefused(t, rec, http.StatusBadRequest, "invalid", "invalid_session_id")
	})

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{getFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertRefused(t, rec, http.StatusForbidden, "denied", "denied")
	})
}

func TestRenameSessionRoutes(t *testing.T) {
	path := "/sessions/" + string(testSession)
	validBody := `{"title":"New title","expected_version":2}`

	t.Run("renamed", func(t *testing.T) {
		gate := &fakeGate{renameFn: func(_ context.Context, access sessioninput.Access, ref sessioninput.SessionRef, q sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error) {
			if access.GrantedScope != testScope || ref != testSession {
				t.Fatalf("access/ref = %+v / %q; want %q / %q", access, ref, testScope, testSession)
			}
			if q.Title != "New title" || q.ExpectedVersion == nil || *q.ExpectedVersion != 2 {
				t.Fatalf("rename query = %+v; want the title and expected version", q)
			}
			entry := testEntry()
			entry.Title = "New title"
			entry.TitleSource = sessioninput.TitleSourceUser
			entry.TitleVersion = 3
			entry.TitleUpdatedAt = testTime
			return sessioninput.SessionFound{Entry: entry}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPatch, path, validBody)
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "renamed" {
			t.Fatalf("outcome = %v; want renamed", body["outcome"])
		}
		session := object(t, body, "session")
		if session["session_id"] != string(testSession) || session["title"] != "New title" ||
			session["title_source"] != "user" || session["title_version"] != float64(3) ||
			session["title_updated_at"] != "2026-12-01T10:00:00Z" {
			t.Fatalf("session = %v; want the updated title metadata", session)
		}
		if _, ok := body["receipt"]; ok {
			t.Fatalf("rename response carries a receipt: %v", body)
		}
	})

	t.Run("invalid title", func(t *testing.T) {
		gate := &fakeGate{renameFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef, sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalInvalid}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPatch, path, `{"title":"two\nlines"}`)
		assertRefused(t, rec, http.StatusBadRequest, "invalid", "invalid")
	})

	// expected_version is bounded to the non-negative int32 range of the
	// persisted column at the parse layer, before the gate: a value that does
	// not fit must never reach PostgreSQL (type error) or SQLite (mismatch) and
	// let the two backends answer differently.
	t.Run("expected version outside int32", func(t *testing.T) {
		bodies := []string{
			`{"title":"x","expected_version":-1}`,
			`{"title":"x","expected_version":2147483648}`,
			`{"title":"x","expected_version":4294967296}`,
			`{"title":"x","expected_version":9223372036854775808}`,
			`{"title":"x","expected_version":"2"}`,
			`{"title":"x","expected_version":1.5}`,
		}
		for _, body := range bodies {
			gate := &fakeGate{}
			rec := do(t, newTestHandler(t, gate), http.MethodPatch, path, body)
			assertRefused(t, rec, http.StatusBadRequest, "invalid", "invalid_expected_version")
			if gate.calls != 0 {
				t.Fatalf("body %s reached the gate (calls=%d); want a parse-layer refusal", body, gate.calls)
			}
		}
	})

	t.Run("stale version", func(t *testing.T) {
		gate := &fakeGate{renameFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef, sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error) {
			return sessioninput.Refused{
				Reason: sessioninput.RefusalConflict,
				Detail: sessioninput.RefusalDetailTitleVersionMismatch,
			}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPatch, path, `{"title":"Stale","expected_version":1}`)
		assertRefused(t, rec, http.StatusConflict, "conflict", "title_version_mismatch")
	})

	t.Run("unknown or cross-scope session", func(t *testing.T) {
		gate := &fakeGate{renameFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef, sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error) {
			return sessioninput.Gap{Reason: sessioninput.GapReasonUnknown, Scope: sessioninput.GapScopeRecord}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPatch, path, `{"title":"New title"}`)
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "gap" || object(t, body, "gap")["reason"] != "unknown" {
			t.Fatalf("body = %v; want 200 gap/unknown", body)
		}
		if _, ok := body["session"]; ok {
			t.Fatalf("unknown-session gap carries a session: %v", body)
		}
	})

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{renameFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef, sessioninput.RenameTitleQuery) (sessioninput.SessionReadResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPatch, path, `{"title":"New title"}`)
		assertRefused(t, rec, http.StatusForbidden, "denied", "denied")
	})

	t.Run("invalid session id", func(t *testing.T) {
		gate := &fakeGate{}
		rec := do(t, newTestHandler(t, gate), http.MethodPatch, "/sessions/not-a-uuid", `{"title":"New title"}`)
		assertRefused(t, rec, http.StatusBadRequest, "invalid", "invalid_session_id")
		if gate.calls != 0 {
			t.Fatalf("gate calls = %d; want 0 (structural refusal before the store)", gate.calls)
		}
	})

	for _, tc := range []struct {
		name   string
		path   string
		body   string
		reason string
	}{
		{name: "unknown body field", path: path, body: `{"title":"New title","scope":"other"}`, reason: "unknown_field"},
		{name: "malformed body", path: path, body: `{"title":`, reason: "invalid_json"},
		{name: "forbidden query field", path: path + "?scope=other", body: `{"title":"New title"}`, reason: "unknown_field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			rec := do(t, newTestHandler(t, gate), http.MethodPatch, tc.path, tc.body)
			assertRefused(t, rec, http.StatusBadRequest, "invalid", tc.reason)
			if gate.calls != 0 {
				t.Fatalf("gate calls = %d; want 0 (structural refusal before the store)", gate.calls)
			}
		})
	}
}

func TestAdmitInputRoutes(t *testing.T) {
	path := "/sessions/" + string(testSession) + "/inputs"
	validBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion)

	t.Run("accepted", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(_ context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			if access.GrantedScope != testScope || req.Identity.Scope != testScope {
				t.Fatalf("access/identity = %+v / %+v", access, req.Identity)
			}
			if req.Binding.Target.Session != testSession {
				t.Fatalf("target = %+v; want %s", req.Binding.Target, testSession)
			}
			if req.Binding.Content.Text != "hello" {
				t.Fatalf("content = %+v", req.Binding.Content)
			}
			return sessioninput.Accepted{Receipt: testReceipt(t)}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "accepted" {
			t.Fatalf("outcome = %v", body["outcome"])
		}
		receipt := object(t, body, "receipt")
		target := object(t, receipt, "target")
		if target["mode"] != "existing" || target["session_id"] != string(testSession) {
			t.Fatalf("target = %v", target)
		}
		content := object(t, receipt, "content")
		sum := sha256.Sum256([]byte("hello"))
		if content["kind"] != "text" || content["digest"] != "sha256:"+hex.EncodeToString(sum[:]) || content["length"] != float64(5) {
			t.Fatalf("content = %v", content)
		}
		session := object(t, receipt, "session")
		if session["session_id"] != string(testSession) || session["title"] != "Session 11111111" {
			t.Fatalf("session = %v", session)
		}
	})

	t.Run("replayed", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Accepted{Receipt: testReceipt(t), Replayed: true}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertStatus(t, rec, http.StatusOK)
		if body := decodeBody(t, rec); body["outcome"] != "replayed" {
			t.Fatalf("outcome = %v; want replayed", body["outcome"])
		}
	})

	for _, tc := range []struct {
		name   string
		detail sessioninput.RefusalDetail
		reason string
	}{
		{name: "content mismatch", detail: sessioninput.RefusalDetailContentMismatch, reason: "content_mismatch"},
		{name: "target mismatch", detail: sessioninput.RefusalDetailTargetMismatch, reason: "target_mismatch"},
		{name: "premise mismatch", detail: sessioninput.RefusalDetailPremiseMismatch, reason: "premise_mismatch"},
		{name: "identity expired", detail: sessioninput.RefusalDetailIdentityExpired, reason: "identity_expired"},
	} {
		t.Run("conflict "+tc.name, func(t *testing.T) {
			gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
				return sessioninput.Refused{Reason: sessioninput.RefusalConflict, Detail: tc.detail}, nil
			}}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
			assertRefused(t, rec, http.StatusConflict, "conflict", tc.reason)
		})
	}

	for _, tc := range []struct {
		name   string
		body   string
		code   int
		codeID string
		reason string
	}{
		{name: "invalid json", body: "{", code: 400, codeID: "invalid", reason: "invalid_json"},
		{name: "missing operation id", body: fmt.Sprintf(`{"contract_version":%q,"content_text":"hello","premise_basis":"basis-1"}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "missing_field"},
		{name: "missing premise", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","content_text":"hello"}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "missing_field"},
		{name: "empty content", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":""}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "invalid_content"},
		{name: "unknown field scope", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello","scope":"other"}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "unknown_field"},
		{name: "unknown field content_ref", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello","content_ref":"c1"}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "unknown_field"},
		{name: "unknown field target", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello","target":{"mode":"new"}}`, sessioninput.SupportedContractVersion), code: 400, codeID: "invalid", reason: "unknown_field"},
		{name: "unsupported version", body: `{"contract_version":"other","operation_id":"op-1","premise_basis":"basis-1","content_text":"hello"}`, code: 422, codeID: "unsupported", reason: "unsupported_version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodPost, path, tc.body)
			assertRefused(t, rec, tc.code, tc.codeID, tc.reason)
		})
	}

	t.Run("invalid session id", func(t *testing.T) {
		rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodPost, "/sessions/not-a-uuid/inputs", validBody)
		assertRefused(t, rec, http.StatusBadRequest, "invalid", "invalid_session_id")
	})

	for _, tc := range []struct {
		name   string
		reason sessioninput.RefusalReason
		status int
		code   string
	}{
		{name: "denied", reason: sessioninput.RefusalDenied, status: 403, code: "denied"},
		{name: "unsupported", reason: sessioninput.RefusalUnsupported, status: 422, code: "unsupported"},
		{name: "unavailable", reason: sessioninput.RefusalUnavailable, status: 503, code: "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
				return sessioninput.Refused{Reason: tc.reason}, nil
			}}
			rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
			assertRefused(t, rec, tc.status, tc.code, tc.code)
		})
	}

	t.Run("storage unavailable", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return nil, errors.New("db down")
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertUnknown(t, rec, http.StatusServiceUnavailable, "storage")
		if kind := decodeBody(t, rec)["kind"]; kind != "session-input" {
			t.Fatalf("unknown kind = %v; want session-input", kind)
		}
	})

	t.Run("indeterminate commit", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			return nil, &sessioninput.IndeterminateError{Identity: req.Identity, Stage: sessioninput.StageCommit, Cause: sessioninput.ErrIndeterminate}
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertUnknown(t, rec, http.StatusAccepted, "commit")
		body := decodeBody(t, rec)
		if kind := body["kind"]; kind != "session-input" {
			t.Fatalf("unknown kind = %v; want session-input", kind)
		}
		if op := object(t, body, "operation"); op["id"] != "op-1" || op["kind"] != "session-input" {
			t.Fatalf("unknown operation = %v", op)
		}
	})
}

func TestLookupRoutes(t *testing.T) {
	inputQuery := fmt.Sprintf("/lookup?version=%s&kind=session-input&id=op-1", sessioninput.SupportedContractVersion)
	createQuery := fmt.Sprintf("/lookup?version=%s&kind=session-create&id=create-1", sessioninput.SupportedContractVersion)

	t.Run("input found", func(t *testing.T) {
		gate := &fakeGate{lookupFn: func(_ context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
			if access.GrantedScope != testScope || q.Identity.Scope != testScope {
				t.Fatalf("access/identity = %+v / %+v", access, q.Identity)
			}
			return sessioninput.Found{Receipt: testReceipt(t)}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "found" || body["kind"] != "session-input" {
			t.Fatalf("body = %v", body)
		}
		finding := object(t, body, "finding")
		if finding["source"] != "agent-postgres" {
			t.Fatalf("finding.source = %v", finding["source"])
		}
		if _, err := time.Parse(time.RFC3339Nano, finding["observed_at"].(string)); err != nil {
			t.Fatalf("observed_at = %v: %v", finding["observed_at"], err)
		}
		coverage := finding["coverage"].([]any)
		if len(coverage) != 2 || coverage[0] != "record" || coverage[1] != "content" {
			t.Fatalf("coverage = %v; want [record content]", coverage)
		}
		receipt := object(t, finding, "receipt")
		if got := object(t, receipt, "acceptance")["schema_version"]; got != float64(4) {
			t.Fatalf("lookup receipt acceptance.schema_version = %v; want the frozen P00-01 agent-postgres value 4", got)
		}
		if object(t, receipt, "operation")["id"] != "op-1" {
			t.Fatalf("receipt = %v", receipt)
		}
		if object(t, receipt, "processing")["state"] != "accepted-not-executed" {
			t.Fatalf("processing = %v", receipt["processing"])
		}
	})

	t.Run("creation found", func(t *testing.T) {
		gate := &fakeGate{lookupCreationFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.SessionReadResult, error) {
			return sessioninput.SessionFound{Entry: testEntry()}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, createQuery, "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "found" || body["kind"] != "session-create" {
			t.Fatalf("body = %v", body)
		}
		finding := object(t, body, "finding")
		session := object(t, finding, "session")
		if session["session_id"] != string(testSession) || session["title"] != "Session 11111111" {
			t.Fatalf("finding.session = %v", session)
		}
		// The original creation receipt must be recoverable from the session
		// row, not just the session projection.
		receipt := object(t, finding, "receipt")
		op := object(t, receipt, "operation")
		if op["version"] != string(sessioninput.SupportedContractVersion) || op["scope"] != string(testScope) ||
			op["kind"] != "session-create" || op["id"] != "create-1" {
			t.Fatalf("creation receipt operation = %v", op)
		}
		acceptance := object(t, receipt, "acceptance")
		if acceptance["fact"] != "accepted" || acceptance["stored_in"] != "agent-postgres" ||
			acceptance["schema_version"] != float64(4) || acceptance["accepted_at"] != formatTime(testTime) {
			t.Fatalf("creation receipt acceptance = %v", acceptance)
		}
		if target := object(t, receipt, "target"); target["mode"] != "new" {
			t.Fatalf("creation receipt target = %v", target)
		}
		if content := object(t, receipt, "content"); content["kind"] != "none" {
			t.Fatalf("creation receipt content = %v", content)
		}
		if receiptSession := object(t, receipt, "session"); receiptSession["session_id"] != string(testSession) {
			t.Fatalf("creation receipt session = %v", receiptSession)
		}
		if state := object(t, receipt, "processing")["state"]; state != "accepted-not-executed" {
			t.Fatalf("creation receipt processing = %v", state)
		}
		if coverage := finding["coverage"].([]any); len(coverage) != 1 || coverage[0] != "record" {
			t.Fatalf("coverage = %v; want [record]", coverage)
		}
	})

	for _, tc := range []struct {
		name   string
		reason sessioninput.GapReason
	}{
		{name: "unknown", reason: sessioninput.GapReasonUnknown},
		{name: "expired", reason: sessioninput.GapReasonExpired},
		{name: "unavailable", reason: sessioninput.GapReasonUnavailable},
	} {
		t.Run("input gap "+tc.name, func(t *testing.T) {
			gate := &fakeGate{lookupFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error) {
				return sessioninput.Gap{Reason: tc.reason, Scope: sessioninput.GapScopeRecord}, nil
			}}
			rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
			assertStatus(t, rec, http.StatusOK)
			body := decodeBody(t, rec)
			if body["outcome"] != "gap" || body["kind"] != "session-input" {
				t.Fatalf("body = %v", body)
			}
			gap := object(t, body, "gap")
			if gap["reason"] != tc.reason.String() || gap["scope"] != "record" {
				t.Fatalf("gap = %v", gap)
			}
			if gap["source"] != "agent-postgres" {
				t.Fatalf("gap.source = %v; want agent-postgres", gap["source"])
			}
			if _, err := time.Parse(time.RFC3339Nano, gap["observed_at"].(string)); err != nil {
				t.Fatalf("gap.observed_at = %v: %v", gap["observed_at"], err)
			}
			if _, ok := body["receipt"]; ok {
				t.Fatalf("gap response carries a receipt: %v", body)
			}
		})
	}

	t.Run("creation gap unknown", func(t *testing.T) {
		gate := &fakeGate{lookupCreationFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.SessionReadResult, error) {
			return sessioninput.Gap{Reason: sessioninput.GapReasonUnknown, Scope: sessioninput.GapScopeRecord}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, createQuery, "")
		assertStatus(t, rec, http.StatusOK)
		if body := decodeBody(t, rec); body["outcome"] != "gap" || body["kind"] != "session-create" {
			t.Fatalf("body = %v", body)
		}
	})

	for _, field := range []string{"scope", "role", "access", "approved"} {
		t.Run("self reported "+field, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodGet, inputQuery+"&"+field+"=x", "")
			assertRefused(t, rec, http.StatusBadRequest, "invalid", "unknown_field")
		})
	}

	for _, tc := range []struct {
		name   string
		path   string
		code   int
		codeID string
		reason string
	}{
		{name: "missing query", path: "/lookup", code: 400, codeID: "invalid", reason: "missing_field"},
		{name: "unsupported version", path: "/lookup?version=other&kind=session-input&id=op-1", code: 422, codeID: "unsupported", reason: "unsupported_version"},
		{name: "unsupported kind", path: fmt.Sprintf("/lookup?version=%s&kind=other&id=op-1", sessioninput.SupportedContractVersion), code: 422, codeID: "unsupported", reason: "unsupported_kind"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodGet, tc.path, "")
			assertRefused(t, rec, tc.code, tc.codeID, tc.reason)
		})
	}

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{lookupFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
		assertRefused(t, rec, http.StatusForbidden, "denied", "denied")
	})

	t.Run("storage unavailable", func(t *testing.T) {
		gate := &fakeGate{lookupFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error) {
			return nil, errors.New("db down")
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
		assertUnknown(t, rec, http.StatusServiceUnavailable, "storage")
		body := decodeBody(t, rec)
		if kind := body["kind"]; kind != "session-input" {
			t.Fatalf("unknown kind = %v; want session-input", kind)
		}
	})
}

func TestCursorRoundTrip(t *testing.T) {
	cursor := sessioninput.SessionCursor{CreatedAt: testTime, Session: testSession}
	encoded := encodeCursor(cursor)
	decoded, err := decodeCursor(encoded)
	if err != nil {
		t.Fatalf("decodeCursor: %v", err)
	}
	if decoded == nil || !decoded.CreatedAt.Equal(cursor.CreatedAt) || decoded.Session != cursor.Session {
		t.Fatalf("round trip = %+v; want %+v", decoded, cursor)
	}
	for _, bad := range []string{"not-base64", encodeCursor(sessioninput.SessionCursor{CreatedAt: testTime, Session: "not-a-uuid"})} {
		if _, err := decodeCursor(bad); err == nil {
			t.Fatalf("decodeCursor(%q) = nil; want error", bad)
		}
	}
	if cursor, err := decodeCursor(""); err != nil || cursor != nil {
		t.Fatalf("decodeCursor(empty) = (%+v,%v); want (nil,nil)", cursor, err)
	}
}

// inputEntry is the handler fixture for one bounded input-history entry.
func inputEntry(id sessioninput.OperationID, acceptedAt time.Time, content sessioninput.Content, bodyBytes int, truncated bool) sessioninput.InputEntry {
	return sessioninput.InputEntry{
		OperationID: id,
		AcceptedAt:  acceptedAt,
		Content:     content,
		BodyBytes:   bodyBytes,
		Truncated:   truncated,
	}
}

func TestListSessionInputsRoutes(t *testing.T) {
	path := "/sessions/" + string(testSession) + "/inputs"

	first := inputEntry("op-1", testTime, sessioninput.Content{Kind: sessioninput.ContentKindBody, Text: "first input"}, 11, false)
	second := inputEntry("op-2", testTime.Add(time.Second), sessioninput.Content{Kind: sessioninput.ContentKindReference, Ref: "content-ref-9"}, 0, false)

	t.Run("page", func(t *testing.T) {
		gate := &fakeGate{listInputsFn: func(_ context.Context, access sessioninput.Access, q sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
			if access.GrantedScope != testScope {
				t.Fatalf("access = %+v; want the trusted test scope", access)
			}
			if q.Session != testSession {
				t.Fatalf("session = %q; want %q", q.Session, testSession)
			}
			if q.Limit != 0 {
				t.Fatalf("limit = %d; want 0 (the gate applies the default)", q.Limit)
			}
			return sessioninput.SessionInputList{Inputs: []sessioninput.InputEntry{first, second}, HasMore: true}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["outcome"] != "listed" || body["has_more"] != true {
			t.Fatalf("body = %v", body)
		}
		inputs, ok := body["inputs"].([]any)
		if !ok || len(inputs) != 2 {
			t.Fatalf("inputs = %v; want 2 entries", body["inputs"])
		}
		firstJSON := inputs[0].(map[string]any)
		if firstJSON["operation_id"] != "op-1" || firstJSON["state"] != "accepted" || firstJSON["created_at"] != formatTime(testTime) {
			t.Fatalf("first entry = %v", firstJSON)
		}
		firstContent := object(t, firstJSON, "content")
		if firstContent["kind"] != "body" || firstContent["text"] != "first input" || firstContent["length"] != float64(11) {
			t.Fatalf("first content = %v", firstContent)
		}
		if _, ok := firstContent["truncated"]; ok {
			t.Fatalf("an untruncated body carries truncated: %v", firstContent)
		}
		secondContent := object(t, inputs[1].(map[string]any), "content")
		if secondContent["kind"] != "reference" || secondContent["ref"] != "content-ref-9" {
			t.Fatalf("reference content = %v", secondContent)
		}
		if _, ok := secondContent["text"]; ok {
			t.Fatalf("a reference carries text: %v", secondContent)
		}
	})

	t.Run("truncated body", func(t *testing.T) {
		entry := inputEntry("op-3", testTime, sessioninput.Content{Kind: sessioninput.ContentKindBody, Text: "prefix"}, 9000, true)
		gate := &fakeGate{listInputsFn: func(context.Context, sessioninput.Access, sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
			return sessioninput.SessionInputList{Inputs: []sessioninput.InputEntry{entry}}, nil
		}}
		body := decodeBody(t, do(t, newTestHandler(t, gate), http.MethodGet, path, ""))
		content := object(t, body["inputs"].([]any)[0].(map[string]any), "content")
		if content["truncated"] != true || content["length"] != float64(9000) || content["text"] != "prefix" {
			t.Fatalf("truncated content = %v; want truncated=true length=9000 text=prefix", content)
		}
	})

	t.Run("explicit limit", func(t *testing.T) {
		gate := &fakeGate{listInputsFn: func(_ context.Context, _ sessioninput.Access, q sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
			if q.Limit != sessioninput.MaxSessionInputListLimit {
				t.Fatalf("limit = %d; want the max %d", q.Limit, sessioninput.MaxSessionInputListLimit)
			}
			return sessioninput.SessionInputList{}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, fmt.Sprintf("%s?limit=%d", path, sessioninput.MaxSessionInputListLimit), "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if inputs, ok := body["inputs"].([]any); !ok || len(inputs) != 0 {
			t.Fatalf("empty page inputs = %v; want []", body["inputs"])
		}
		if body["has_more"] != false {
			t.Fatalf("has_more = %v; want false", body["has_more"])
		}
	})

	t.Run("invalid session id", func(t *testing.T) {
		gate := &fakeGate{}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, "/sessions/not-a-uuid/inputs", "")
		assertRefused(t, rec, http.StatusBadRequest, "invalid", "invalid_session_id")
		if gate.calls != 0 {
			t.Fatalf("gate calls = %d; an invalid id must never reach the store", gate.calls)
		}
	})

	for _, tc := range []struct {
		name   string
		target string
		reason string
	}{
		{name: "invalid limit", target: path + "?limit=abc", reason: "invalid_limit"},
		{name: "zero limit", target: path + "?limit=0", reason: "invalid_limit"},
		{name: "limit over max", target: fmt.Sprintf("%s?limit=%d", path, sessioninput.MaxSessionInputListLimit+1), reason: "invalid_limit"},
		{name: "self reported scope", target: path + "?scope=other", reason: "unknown_field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := &fakeGate{}
			rec := do(t, newTestHandler(t, gate), http.MethodGet, tc.target, "")
			assertRefused(t, rec, http.StatusBadRequest, "invalid", tc.reason)
			if gate.calls != 0 {
				t.Fatalf("gate calls = %d; a structurally invalid request must never reach the store", gate.calls)
			}
		})
	}

	t.Run("unknown session does not leak", func(t *testing.T) {
		gate := &fakeGate{listInputsFn: func(context.Context, sessioninput.Access, sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
			return sessioninput.Gap{Reason: sessioninput.GapReasonUnknown, Scope: sessioninput.GapScopeRecord}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		gap := object(t, body, "gap")
		if body["outcome"] != "gap" || gap["reason"] != "unknown" || gap["scope"] != "record" {
			t.Fatalf("gap body = %v; want the existing unknown-record gap", body)
		}
		if _, ok := body["inputs"]; ok {
			t.Fatalf("a gap response carries inputs: %v", body)
		}
	})

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{listInputsFn: func(context.Context, sessioninput.Access, sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertRefused(t, rec, http.StatusForbidden, "denied", "denied")
	})

	t.Run("storage unavailable fails closed", func(t *testing.T) {
		gate := &fakeGate{listInputsFn: func(context.Context, sessioninput.Access, sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
			return nil, errors.New("db down")
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertUnknown(t, rec, http.StatusServiceUnavailable, "storage")
		if _, ok := decodeBody(t, rec)["inputs"]; ok {
			t.Fatalf("a storage failure carries an input list: %s", rec.Body.String())
		}
	})

	t.Run("no model or tool call", func(t *testing.T) {
		gate := &fakeGate{listInputsFn: func(context.Context, sessioninput.Access, sessioninput.SessionInputListQuery) (sessioninput.SessionInputListResult, error) {
			return sessioninput.SessionInputList{Inputs: []sessioninput.InputEntry{first}}, nil
		}}
		var modelCalls, toolCalls atomic.Int64
		modelCalls.Store(2)
		toolCalls.Store(3)
		cfg := validConfig(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
		cfg.Counters = Counters{ModelCalls: &modelCalls, ToolCalls: &toolCalls}
		h, err := NewHandler(cfg)
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		rec := do(t, h, http.MethodGet, path, "")
		assertStatus(t, rec, http.StatusOK)
		if modelCalls.Load() != 2 || toolCalls.Load() != 3 {
			t.Fatalf("counters changed after a read: model=%d tool=%d; want 2/3", modelCalls.Load(), toolCalls.Load())
		}
	})
}
