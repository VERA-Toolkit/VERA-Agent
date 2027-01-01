// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpagent"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	declRefreshScope   = sessioninput.Scope("dev:local")
	declRefreshSession = sessioninput.SessionRef("11111111-1111-4111-8111-111111111111")
)

// declarationCaptureModel records the provider-ready tool names of every model
// round and never contacts a provider.
type declarationCaptureModel struct {
	mu    sync.Mutex
	calls [][]string
}

func (m *declarationCaptureModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	names := make([]string, 0, len(req.ToolDefinitions))
	for _, definition := range req.ToolDefinitions {
		names = append(names, definition.Name)
	}
	m.mu.Lock()
	m.calls = append(m.calls, names)
	m.mu.Unlock()
	if err := emit("ok"); err != nil {
		return runflow.GenerateResult{}, err
	}
	return runflow.GenerateResult{Text: "ok"}, nil
}

func (m *declarationCaptureModel) ModelIdentity() runflow.ModelIdentity {
	return runflow.ModelIdentity{RequestedModel: "fake-model", Protocol: runflow.ModelProtocolOpenAIChat}
}

func (m *declarationCaptureModel) recorded() [][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]string, len(m.calls))
	for i, call := range m.calls {
		out[i] = append([]string(nil), call...)
	}
	return out
}

type declarationHarness struct {
	fixture *runtimeFixture
	model   *declarationCaptureModel
	svc     *runflow.Service
}

func newDeclarationHarness(t *testing.T) *declarationHarness {
	t.Helper()
	f := newRuntimeFixture(t)
	f.host.executor = mcpagent.NewExecutor(f.catalog, nil, f.host.audit, f.host.caller)
	f.host.specs = f.catalog.ToolSpecs()
	f.host.names = f.catalog.Names()
	model := &declarationCaptureModel{}
	host := &devHost{
		mcp:                  f.host,
		startupGrant:         devhttp.AccessGrant{Subject: cmdFixtureCaller.Subject, Scope: declRefreshScope},
		capabilityAuthorizer: constructionDenyAll{},
		capabilityCaller:     cmdFixtureCaller,
	}
	runConfig := runflow.Config{
		Store: runflow.NewMemoryStore(),
		Model: model,
		ToolDefinitions: []runflow.ToolDefinition{{
			Name: "read_file", Description: "read a file", Parameters: json.RawMessage(`{"type":"object"}`),
		}},
	}
	if code := host.applyMCP(&runConfig); code != 0 {
		t.Fatalf("applyMCP code = %d", code)
	}
	identity, ok := runConfig.Model.(runflow.ModelIdentitySource)
	if !ok || identity.ModelIdentity() != model.ModelIdentity() {
		t.Fatalf("wrapped model lost its identity: %+v ok=%v", identity, ok)
	}
	svc, err := runflow.NewService(runConfig)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return &declarationHarness{fixture: f, model: model, svc: svc}
}

func (h *declarationHarness) refresh(t *testing.T) {
	t.Helper()
	nextCalled := false
	handler := h.fixture.host.refreshBeforeHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/turns", strings.NewReader("{}")))
	if !nextCalled {
		t.Fatalf("refresh handler did not reach next")
	}
}

func (h *declarationHarness) startTurn(t *testing.T, operation string) {
	t.Helper()
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	input := runflow.AdmittedInput{
		OperationID: "input-" + operation, Scope: declRefreshScope, Session: declRefreshSession, Content: content,
	}
	result, err := h.svc.StartTurn(context.Background(), declRefreshScope, declRefreshSession, "request-"+operation, input)
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		view, err := h.svc.GetRun(context.Background(), declRefreshScope, result.Turn.RunID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			if view.Turn.State != runflow.StateCompleted {
				t.Fatalf("turn state = %s, want completed", view.Turn.State)
			}
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("turn %s did not settle", operation)
}

func assertToolNames(t *testing.T, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s tool declarations = %v, want %v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s tool declarations = %v, want %v", label, got, want)
		}
	}
}

func TestMCPRevocationRemovesProviderToolAliasOnNextTurn(t *testing.T) {
	h := newDeclarationHarness(t)
	h.startTurn(t, "turn1")
	assertToolNames(t, "startup", h.model.recorded()[0], []string{"read_file", "mcp__calc__add", "mcp__search__search"})

	revokeSearch(h.fixture, t)
	h.fixture.capture.payloads = nil
	h.fixture.now = h.fixture.now.Add(2 * time.Second)
	h.refresh(t)
	revokes := revokeEffectPayloads(h.fixture.capture)
	if len(revokes) != 1 || revokes[0]["reason"] != mcpagent.ReasonReleaseRevoked || revokes[0]["server_id"] != "search" {
		t.Fatalf("revoke_effect payloads = %v", revokes)
	}
	auditAfterRefresh := len(h.fixture.capture.payloads)

	h.startTurn(t, "turn2")
	recorded := h.model.recorded()
	assertToolNames(t, "after revoke", recorded[1], []string{"read_file", "mcp__calc__add"})
	for _, call := range recorded[1:] {
		for _, name := range call {
			if name == "mcp__search__search" {
				t.Fatalf("revoked alias still declared after refresh: %v", call)
			}
		}
	}
	if len(h.fixture.capture.payloads) != auditAfterRefresh {
		t.Fatalf("text-only turn emitted audit events: %d -> %d", auditAfterRefresh, len(h.fixture.capture.payloads))
	}
	if h.fixture.gateway.calls("search/v1") != 1 {
		t.Fatalf("revoked server discovery calls = %d, want 1", h.fixture.gateway.calls("search/v1"))
	}
}

func TestMCPAuthorityFailureClearsProviderToolDeclarations(t *testing.T) {
	h := newDeclarationHarness(t)
	h.startTurn(t, "turn1")
	assertToolNames(t, "startup", h.model.recorded()[0], []string{"read_file", "mcp__calc__add", "mcp__search__search"})

	h.fixture.capture.payloads = nil
	h.fixture.releases.setErr(errors.New("authority down"))
	h.fixture.now = h.fixture.now.Add(2 * time.Second)
	h.refresh(t)
	if len(h.fixture.catalog.Names()) != 0 {
		t.Fatalf("catalog not cleared on authority error: %v", h.fixture.catalog.Names())
	}
	revokes := revokeEffectPayloads(h.fixture.capture)
	if len(revokes) != 2 {
		t.Fatalf("authority error revoke_effect count = %d, want 2", len(revokes))
	}
	for _, payload := range revokes {
		if payload["reason"] != mcpagent.ReasonAuthorityError {
			t.Fatalf("authority error revoke reason = %v", payload["reason"])
		}
	}

	h.startTurn(t, "turn2")
	assertToolNames(t, "after authority error", h.model.recorded()[1], []string{"read_file"})
}

func TestMCPReleaseUnknownRemovesProviderToolAlias(t *testing.T) {
	h := newDeclarationHarness(t)
	h.startTurn(t, "turn1")
	assertToolNames(t, "startup", h.model.recorded()[0], []string{"read_file", "mcp__calc__add", "mcp__search__search"})

	search := contracts.MCPToolDescriptor{Name: "search"}
	h.fixture.releases.set([]mcpagent.ReleaseRecord{
		runtimeRelease("search", "v1", "search", search, runtimeSnapshot(t, "", search), mcpagent.LifecycleActive, mcpagent.ReviewStateApproved),
	})
	h.fixture.capture.payloads = nil
	h.fixture.now = h.fixture.now.Add(2 * time.Second)
	h.refresh(t)
	revokes := revokeEffectPayloads(h.fixture.capture)
	if len(revokes) != 1 || revokes[0]["reason"] != mcpagent.ReasonReleaseUnknown ||
		revokes[0]["server_id"] != "calc" || revokes[0]["tool"] != "add" {
		t.Fatalf("release_unknown revoke_effect payloads = %v", revokes)
	}

	h.startTurn(t, "turn2")
	assertToolNames(t, "after release_unknown", h.model.recorded()[1], []string{"read_file", "mcp__search__search"})
}
