// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	testSession = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
)

var testTime = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

type fakeGate struct {
	createFn         func(context.Context, sessioninput.Access, sessioninput.Identity) (sessioninput.CreateResult, error)
	listFn           func(context.Context, sessioninput.Access, sessioninput.SessionListQuery) (sessioninput.SessionListResult, error)
	getFn            func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error)
	admitFn          func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error)
	lookupFn         func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error)
	lookupCreationFn func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.SessionReadResult, error)
	lastAccess       sessioninput.Access
}

func (f *fakeGate) CreateSession(ctx context.Context, access sessioninput.Access, id sessioninput.Identity) (sessioninput.CreateResult, error) {
	f.lastAccess = access
	if f.createFn == nil {
		return nil, errors.New("unexpected CreateSession")
	}
	return f.createFn(ctx, access, id)
}

func (f *fakeGate) ListSessions(ctx context.Context, access sessioninput.Access, q sessioninput.SessionListQuery) (sessioninput.SessionListResult, error) {
	f.lastAccess = access
	if f.listFn == nil {
		return nil, errors.New("unexpected ListSessions")
	}
	return f.listFn(ctx, access, q)
}

func (f *fakeGate) GetSession(ctx context.Context, access sessioninput.Access, ref sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
	f.lastAccess = access
	if f.getFn == nil {
		return nil, errors.New("unexpected GetSession")
	}
	return f.getFn(ctx, access, ref)
}

func (f *fakeGate) Admit(ctx context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
	f.lastAccess = access
	if f.admitFn == nil {
		return nil, errors.New("unexpected Admit")
	}
	return f.admitFn(ctx, access, req)
}

func (f *fakeGate) Lookup(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
	f.lastAccess = access
	if f.lookupFn == nil {
		return nil, errors.New("unexpected Lookup")
	}
	return f.lookupFn(ctx, access, q)
}

func (f *fakeGate) LookupSessionCreation(ctx context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.SessionReadResult, error) {
	f.lastAccess = access
	if f.lookupCreationFn == nil {
		return nil, errors.New("unexpected LookupSessionCreation")
	}
	return f.lookupCreationFn(ctx, access, q)
}

func testIdentity() sessioninput.Identity {
	return sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   DevScope,
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      "op-1",
	}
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
		Identity:   testIdentity(),
		Binding:    sessioninput.ContentBinding{Target: target, Premise: premise, Content: content},
		Session:    testSession,
		AcceptedAt: testTime,
	}
}

func newTestHandler(t *testing.T, gate Gate) http.Handler {
	t.Helper()
	h, err := NewHandler(Config{Enabled: true, Scope: DevScope, Subject: DevSubject, Gate: gate})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h
}

// do sends a request and asserts the development warning on every response.
func do(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-VERA-Warning"); got != "development-only, unauthenticated, unisolated" {
		t.Fatalf("%s %s X-VERA-Warning = %q", method, target, got)
	}
	if got := rec.Header().Get("X-VERA-Dev-Subject"); got != DevSubject {
		t.Fatalf("%s %s X-VERA-Dev-Subject = %q", method, target, got)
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

func assertStatus(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("status = %d; want %d; body=%s", rec.Code, want, rec.Body.String())
	}
}

func assertErrorCode(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	body := decodeBody(t, rec)
	if got := body["error"]; got != want {
		t.Fatalf("error = %v; want %q; body=%s", got, want, rec.Body.String())
	}
}

func TestConfigRequiresExplicitDevMode(t *testing.T) {
	_, err := NewHandler(Config{Gate: &fakeGate{}})
	if !errors.Is(err, ErrDevModeRequired) {
		t.Fatalf("NewHandler(disabled) = %v; want ErrDevModeRequired", err)
	}
	if err := (Config{Enabled: true, Scope: DevScope, Subject: DevSubject}).Validate(); err == nil {
		t.Fatal("Validate without Gate = nil; want error")
	}
	if err := (Config{Enabled: true, Scope: "other", Subject: DevSubject, Gate: &fakeGate{}}).Validate(); err == nil {
		t.Fatal("Validate with non-dev scope = nil; want error")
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

func TestDevAccessVerifierOnlyAllowsFixedScope(t *testing.T) {
	verify := DevAccessVerifier(DevScope)
	ctx := context.Background()

	if err := verify(ctx, sessioninput.Access{GrantedScope: DevScope}, DevScope); err != nil {
		t.Fatalf("fixed scope denied: %v", err)
	}
	if err := verify(ctx, sessioninput.Access{GrantedScope: "other"}, "other"); err == nil {
		t.Fatal("non-dev access approved; want denied")
	}
	if err := verify(ctx, sessioninput.Access{GrantedScope: DevScope}, "other"); err == nil {
		t.Fatal("non-dev request approved; want denied")
	}
	if err := DevAccessVerifier("")(ctx, sessioninput.Access{GrantedScope: DevScope}, DevScope); err == nil {
		t.Fatal("empty configured scope approved; want denied")
	}
}

func TestCreateSessionRoutes(t *testing.T) {
	createBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"create-1"}`, sessioninput.SupportedContractVersion)

	t.Run("created", func(t *testing.T) {
		gate := &fakeGate{createFn: func(_ context.Context, _ sessioninput.Access, id sessioninput.Identity) (sessioninput.CreateResult, error) {
			return sessioninput.SessionCreated{Identity: id, Session: testSession, CreatedAt: testTime}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, "/sessions", createBody)
		assertStatus(t, rec, http.StatusCreated)
		body := decodeBody(t, rec)
		if body["session_id"] != string(testSession) {
			t.Fatalf("session_id = %v; want %s", body["session_id"], testSession)
		}
		if _, ok := body["replayed"]; ok {
			t.Fatalf("replayed present on first create: %v", body)
		}
		if gate.lastAccess.GrantedScope != DevScope {
			t.Fatalf("gate access = %+v; want dev scope", gate.lastAccess)
		}
	})

	t.Run("replayed", func(t *testing.T) {
		gate := &fakeGate{createFn: func(_ context.Context, _ sessioninput.Access, id sessioninput.Identity) (sessioninput.CreateResult, error) {
			return sessioninput.SessionCreated{Identity: id, Session: testSession, CreatedAt: testTime, Replayed: true}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, "/sessions", createBody)
		assertStatus(t, rec, http.StatusOK)
		if body := decodeBody(t, rec); body["replayed"] != true {
			t.Fatalf("replayed = %v; want true", body["replayed"])
		}
	})

	for _, tc := range []struct {
		name string
		body string
		code int
		err  string
	}{
		{name: "invalid json", body: "{", code: 400, err: "invalid_request"},
		{name: "missing identity", body: `{}`, code: 400, err: "invalid_request"},
		{name: "unsupported version", body: `{"contract_version":"other","operation_id":"x"}`, code: 422, err: "unsupported"},
		{name: "self reported scope", body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"x","scope":"other"}`, sessioninput.SupportedContractVersion), code: 400, err: "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodPost, "/sessions", tc.body)
			assertStatus(t, rec, tc.code)
			assertErrorCode(t, rec, tc.err)
		})
	}

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{createFn: func(context.Context, sessioninput.Access, sessioninput.Identity) (sessioninput.CreateResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, "/sessions", createBody)
		assertStatus(t, rec, http.StatusForbidden)
		assertErrorCode(t, rec, "denied")
	})

	t.Run("storage unavailable", func(t *testing.T) {
		gate := &fakeGate{createFn: func(context.Context, sessioninput.Access, sessioninput.Identity) (sessioninput.CreateResult, error) {
			return nil, errors.New("db down")
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, "/sessions", createBody)
		assertStatus(t, rec, http.StatusServiceUnavailable)
		assertErrorCode(t, rec, "storage_unavailable")
	})

	t.Run("indeterminate", func(t *testing.T) {
		gate := &fakeGate{createFn: func(_ context.Context, _ sessioninput.Access, id sessioninput.Identity) (sessioninput.CreateResult, error) {
			return nil, &sessioninput.IndeterminateError{Identity: id, Stage: sessioninput.StageCommit, Cause: sessioninput.ErrIndeterminate}
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, "/sessions", createBody)
		assertStatus(t, rec, http.StatusServiceUnavailable)
		body := decodeBody(t, rec)
		if body["error"] != "indeterminate" || body["outcome"] != "indeterminate" || body["stage"] != "commit" {
			t.Fatalf("indeterminate body = %v", body)
		}
		if body["identity"] == nil {
			t.Fatalf("indeterminate body missing identity: %v", body)
		}
	})
}

func TestListSessionsRoutes(t *testing.T) {
	t.Run("page", func(t *testing.T) {
		gate := &fakeGate{listFn: func(_ context.Context, access sessioninput.Access, q sessioninput.SessionListQuery) (sessioninput.SessionListResult, error) {
			if access.GrantedScope != DevScope {
				t.Fatalf("access = %+v; want dev scope", access)
			}
			if q.Limit != 1 {
				t.Fatalf("limit = %d; want 1", q.Limit)
			}
			return sessioninput.SessionList{
				Entries: []sessioninput.SessionEntry{{Session: testSession, CreatedAt: testTime}},
				Next:    &sessioninput.SessionCursor{CreatedAt: testTime, Session: testSession},
			}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, "/sessions?limit=1", "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		cursor, _ := body["next_cursor"].(string)
		if body["has_more"] != true || cursor == "" {
			t.Fatalf("page body = %v", body)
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
	})

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "invalid limit", path: "/sessions?limit=abc"},
		{name: "limit over max", path: fmt.Sprintf("/sessions?limit=%d", sessioninput.MaxSessionListLimit+1)},
		{name: "invalid cursor", path: "/sessions?cursor=not-base64"},
		{name: "scope is fixed", path: "/sessions?scope=other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodGet, tc.path, "")
			assertStatus(t, rec, http.StatusBadRequest)
			assertErrorCode(t, rec, "invalid_request")
		})
	}

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{listFn: func(context.Context, sessioninput.Access, sessioninput.SessionListQuery) (sessioninput.SessionListResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, "/sessions", "")
		assertStatus(t, rec, http.StatusForbidden)
	})
}

func TestGetSessionRoutes(t *testing.T) {
	path := "/sessions/" + string(testSession)

	t.Run("found", func(t *testing.T) {
		gate := &fakeGate{getFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
			return sessioninput.SessionFound{Entry: sessioninput.SessionEntry{Session: testSession, CreatedAt: testTime}}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertStatus(t, rec, http.StatusOK)
		if body := decodeBody(t, rec); body["session_id"] != string(testSession) {
			t.Fatalf("body = %v", body)
		}
	})

	t.Run("invalid id", func(t *testing.T) {
		rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodGet, "/sessions/not-a-uuid", "")
		assertStatus(t, rec, http.StatusBadRequest)
		assertErrorCode(t, rec, "invalid_request")
	})

	t.Run("unknown", func(t *testing.T) {
		gate := &fakeGate{getFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
			return sessioninput.Gap{Reason: sessioninput.GapReasonUnknown, Scope: sessioninput.GapScopeRecord}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertStatus(t, rec, http.StatusNotFound)
		body := decodeBody(t, rec)
		if body["found"] != false || body["gap"] == nil {
			t.Fatalf("body = %v", body)
		}
	})

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{getFn: func(context.Context, sessioninput.Access, sessioninput.SessionRef) (sessioninput.SessionReadResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, path, "")
		assertStatus(t, rec, http.StatusForbidden)
		assertErrorCode(t, rec, "denied")
	})
}

func TestAdmitInputRoutes(t *testing.T) {
	path := "/sessions/" + string(testSession) + "/inputs"
	validBody := fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion)

	t.Run("accepted", func(t *testing.T) {
		gate := &fakeGate{admitFn: func(_ context.Context, access sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			if access.GrantedScope != DevScope {
				t.Fatalf("access = %+v; want dev scope", access)
			}
			if req.Binding.Target.Session != testSession {
				t.Fatalf("target = %+v; want %s", req.Binding.Target, testSession)
			}
			return sessioninput.Accepted{Receipt: testReceipt(t)}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodPost, path, validBody)
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["accepted"] != true {
			t.Fatalf("body = %v", body)
		}
		receipt, ok := body["receipt"].(map[string]any)
		if !ok || receipt["session_id"] != string(testSession) || receipt["accepted_at"] != formatTime(testTime) {
			t.Fatalf("receipt = %v", body["receipt"])
		}
	})

	for _, tc := range []struct {
		name string
		path string
		body string
		code int
		err  string
	}{
		{name: "invalid json", path: path, body: "{", code: 400, err: "invalid_request"},
		{name: "invalid session id", path: "/sessions/not-a-uuid/inputs", body: validBody, code: 400, err: "invalid_request"},
		{name: "content ref", path: path, body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_basis":"basis-1","content_ref":"c1"}`, sessioninput.SupportedContractVersion), code: 400, err: "invalid_request"},
		{name: "missing premise", path: path, body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","content_text":"hello"}`, sessioninput.SupportedContractVersion), code: 400, err: "invalid_request"},
		{name: "self reported scope", path: path, body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","scope":"other","premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion), code: 400, err: "invalid_request"},
		{name: "wrong kind", path: path, body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","kind":"session-create","premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion), code: 400, err: "invalid_request"},
		{name: "unsupported premise shape", path: path, body: fmt.Sprintf(`{"contract_version":%q,"operation_id":"op-1","premise_shape":2,"premise_basis":"basis-1","content_text":"hello"}`, sessioninput.SupportedContractVersion), code: 400, err: "invalid_request"},
		{name: "unsupported version", path: path, body: `{"contract_version":"other","operation_id":"op-1","premise_basis":"basis-1","content_text":"hello"}`, code: 422, err: "unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodPost, tc.path, tc.body)
			assertStatus(t, rec, tc.code)
			assertErrorCode(t, rec, tc.err)
		})
	}

	for _, tc := range []struct {
		name string
		code int
		err  string
		gate *fakeGate
	}{
		{name: "conflict", code: 409, err: "conflict", gate: &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalConflict}, nil
		}}},
		{name: "unsupported", code: 422, err: "unsupported", gate: &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalUnsupported}, nil
		}}},
		{name: "denied", code: 403, err: "denied", gate: &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}},
		{name: "unavailable", code: 503, err: "unavailable", gate: &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalUnavailable}, nil
		}}},
		{name: "storage", code: 503, err: "storage_unavailable", gate: &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return nil, errors.New("db down")
		}}},
		{name: "indeterminate", code: 503, err: "indeterminate", gate: &fakeGate{admitFn: func(_ context.Context, _ sessioninput.Access, req sessioninput.Request) (sessioninput.AdmitResult, error) {
			return nil, &sessioninput.IndeterminateError{Identity: req.Identity, Stage: sessioninput.StageCommit, Cause: sessioninput.ErrIndeterminate}
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, tc.gate), http.MethodPost, path, validBody)
			assertStatus(t, rec, tc.code)
			assertErrorCode(t, rec, tc.err)
		})
	}
}

func TestLookupRoutes(t *testing.T) {
	inputQuery := fmt.Sprintf("/lookup?version=%s&kind=session-input&id=op-1", sessioninput.SupportedContractVersion)
	createQuery := fmt.Sprintf("/lookup?version=%s&kind=session-create&id=create-1", sessioninput.SupportedContractVersion)

	t.Run("input found", func(t *testing.T) {
		gate := &fakeGate{lookupFn: func(_ context.Context, access sessioninput.Access, q sessioninput.Query) (sessioninput.LookupResult, error) {
			if access.GrantedScope != DevScope || q.Identity.Scope != DevScope {
				t.Fatalf("access/identity = %+v / %+v", access, q.Identity)
			}
			return sessioninput.Found{Receipt: testReceipt(t)}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		if body["kind"] != "session-input" || body["found"] != true || body["receipt"] == nil {
			t.Fatalf("body = %v", body)
		}
	})

	t.Run("input gap unknown", func(t *testing.T) {
		gate := &fakeGate{lookupFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error) {
			return sessioninput.Gap{Reason: sessioninput.GapReasonUnknown, Scope: sessioninput.GapScopeRecord}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
		assertStatus(t, rec, http.StatusNotFound)
		body := decodeBody(t, rec)
		gap, _ := body["gap"].(map[string]any)
		if body["found"] != false || gap["reason"] != "unknown" || gap["scope"] != "record" {
			t.Fatalf("body = %v", body)
		}
	})

	t.Run("input gap unavailable", func(t *testing.T) {
		gate := &fakeGate{lookupFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error) {
			return sessioninput.Gap{Reason: sessioninput.GapReasonUnavailable, Scope: sessioninput.GapScopeContent}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
		assertStatus(t, rec, http.StatusServiceUnavailable)
		body := decodeBody(t, rec)
		gap, _ := body["gap"].(map[string]any)
		if gap["reason"] != "unavailable" || gap["scope"] != "content" {
			t.Fatalf("body = %v", body)
		}
	})

	t.Run("creation found", func(t *testing.T) {
		gate := &fakeGate{lookupCreationFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.SessionReadResult, error) {
			return sessioninput.SessionFound{Entry: sessioninput.SessionEntry{Session: testSession, CreatedAt: testTime}}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, createQuery, "")
		assertStatus(t, rec, http.StatusOK)
		body := decodeBody(t, rec)
		session, _ := body["session"].(map[string]any)
		if body["kind"] != "session-create" || body["found"] != true || session["session_id"] != string(testSession) {
			t.Fatalf("body = %v", body)
		}
	})

	t.Run("creation gap", func(t *testing.T) {
		gate := &fakeGate{lookupCreationFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.SessionReadResult, error) {
			return sessioninput.Gap{Reason: sessioninput.GapReasonUnknown, Scope: sessioninput.GapScopeRecord}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, createQuery, "")
		assertStatus(t, rec, http.StatusNotFound)
	})

	for _, tc := range []struct {
		name string
		path string
		code int
		err  string
	}{
		{name: "missing query", path: "/lookup", code: 400, err: "invalid_request"},
		{name: "unsupported version", path: "/lookup?version=other&kind=session-input&id=op-1", code: 422, err: "unsupported"},
		{name: "unsupported kind", path: fmt.Sprintf("/lookup?version=%s&kind=other&id=op-1", sessioninput.SupportedContractVersion), code: 422, err: "unsupported"},
		{name: "scope is fixed", path: inputQuery + "&scope=other", code: 400, err: "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newTestHandler(t, &fakeGate{}), http.MethodGet, tc.path, "")
			assertStatus(t, rec, tc.code)
			assertErrorCode(t, rec, tc.err)
		})
	}

	t.Run("denied", func(t *testing.T) {
		gate := &fakeGate{lookupFn: func(context.Context, sessioninput.Access, sessioninput.Query) (sessioninput.LookupResult, error) {
			return sessioninput.Refused{Reason: sessioninput.RefusalDenied}, nil
		}}
		rec := do(t, newTestHandler(t, gate), http.MethodGet, inputQuery, "")
		assertStatus(t, rec, http.StatusForbidden)
		assertErrorCode(t, rec, "denied")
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
