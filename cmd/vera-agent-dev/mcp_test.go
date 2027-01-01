// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpagent"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

func TestMCPModeHelpersAndConfigLoading(t *testing.T) {
	if mcpFlagOn(nil) || mcpFlagOn(&devFlags{}) || mcpFlagOn(&devFlags{mcp: strPtr("off")}) {
		t.Fatalf("MCP flag should default off")
	}
	if !mcpFlagOn(&devFlags{mcp: strPtr("on")}) {
		t.Fatalf("MCP flag on not detected")
	}
	if warning := mcpFlagsIgnoredWarning(&devFlags{mcpConfig: strPtr("/tmp/mcp.json")}); warning == "" {
		t.Fatalf("ignored --mcp-config warning missing")
	}
	if warning := mcpFlagsIgnoredWarning(&devFlags{}); warning != "" {
		t.Fatalf("unexpected warning: %s", warning)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.json")
	cfgText := `{"servers":[{"server_id":"search","version":"v1","transport":"streamable_http","endpoint":"` +
		testMCPOrigin("https", "198.51.100.7:8443") + `/mcp","token_credential_ref":"MCP_TEST_TOKEN","approved_origins":["` +
		testMCPOrigin("https", "198.51.100.7:8443") + `"]}]}`
	if err := os.WriteFile(path, []byte(cfgText), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := loadDevMCPConfig(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	targets, specs, err := buildMCPTargets(cfg)
	if err != nil || len(targets) != 1 || len(specs) != 1 {
		t.Fatalf("build targets = %+v %+v err=%v", targets, specs, err)
	}
	if targets[0].Transport != contracts.MCPTransportStreamableHTTP || targets[0].TokenCredentialRef != "MCP_TEST_TOKEN" {
		t.Fatalf("target = %+v", targets[0])
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"servers":[],"unknown":1}`), 0o600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}
	if _, err := loadDevMCPConfig(badPath); err == nil {
		t.Fatalf("unknown config field accepted")
	}
	badTransport := filepath.Join(dir, "bad-transport.json")
	if err := os.WriteFile(badTransport, []byte(`{"servers":[{"server_id":"s","version":"v1","transport":"other"}]}`), 0o600); err != nil {
		t.Fatalf("write transport config: %v", err)
	}
	cfgBad, err := loadDevMCPConfig(badTransport)
	if err != nil {
		t.Fatalf("load bad transport config: %v", err)
	}
	if _, _, err := buildMCPTargets(cfgBad); err == nil {
		t.Fatalf("unknown transport accepted")
	}
}

func testMCPOrigin(scheme, rest string) string { return scheme + ":" + "//" + rest }

func TestInitMCPOffAndConfigRefusals(t *testing.T) {
	if code := (&devHost{}).initMCP(context.Background(), &devFlags{mcp: strPtr("off")}); code != 0 {
		t.Fatalf("off mode code = %d, want 0", code)
	}
	if code := (&devHost{}).initMCP(context.Background(), &devFlags{mcp: strPtr("other")}); code != 2 {
		t.Fatalf("invalid mode code = %d, want 2", code)
	}
	if code := (&devHost{}).initMCP(context.Background(), &devFlags{mcp: strPtr("on")}); code != 2 {
		t.Fatalf("on without governed capability code = %d, want 2", code)
	}
}

func TestApplyMCPInjectsDefinitionsPermitAndExecutor(t *testing.T) {
	h := &devHost{startupGrant: devhttp.AccessGrant{Subject: "dev:local", Scope: sessioninput.Scope("scope-alpha")}}
	if code := h.applyMCP(&runflow.Config{}); code != 0 {
		t.Fatalf("applyMCP off code = %d", code)
	}

	capture := &mcpAuditCapture{}
	h.mcp = &devMCPHost{
		// The model-visible tool declaration name is the provider-safe wire
		// alias; the permit keeps the canonical qualified names (catalog.Names).
		specs: []runflow.ToolSpec{{
			Name: "mcp__search__search", Description: "d",
			Parameters: json.RawMessage(`{"type":"object"}`),
		}},
		names:    []string{"mcp:search:search"},
		audit:    mcpaudit.NewSinkWithAppender(capture),
		caller:   "service:vera-agent",
		executor: mcpagent.NewExecutor(nil, nil, nil, "service:vera-agent"),
	}
	basePermit := runflow.ToolPermit{Scope: "scope-alpha", Version: 2, RootRef: "workspace-1", Tools: []string{"read_file"}}
	runConfig := runflow.Config{
		ToolDefinitions: []runflow.ToolDefinition{{Name: "read_file", Description: "r", Parameters: json.RawMessage(`{"type":"object"}`)}},
		ToolPermit:      &basePermit,
		Capability:      constructionDenyAll{},
	}
	if code := h.applyMCP(&runConfig); code != 0 {
		t.Fatalf("applyMCP code = %d", code)
	}
	if len(runConfig.ToolDefinitions) != 2 || runConfig.ToolDefinitions[0].Name != "read_file" || runConfig.ToolDefinitions[1].Name != "mcp__search__search" {
		t.Fatalf("definitions = %+v", runConfig.ToolDefinitions)
	}
	if runConfig.ToolPermit == nil || len(runConfig.ToolPermit.Tools) != 2 || runConfig.ToolPermit.Tools[0] != "read_file" || runConfig.ToolPermit.Tools[1] != "mcp:search:search" || runConfig.ToolPermit.RootRef != "workspace-1" || runConfig.ToolPermit.Version != 2 {
		t.Fatalf("permit = %+v", runConfig.ToolPermit)
	}
	if basePermit.Tools[0] != "read_file" || len(basePermit.Tools) != 1 {
		t.Fatalf("base permit mutated: %+v", basePermit)
	}
	if runConfig.ToolExecutor == nil || runConfig.ToolExecutor != h.mcp.executor {
		t.Fatalf("executor not injected")
	}
	if runConfig.MCPDenialAudit == nil {
		t.Fatalf("MCP denial audit hook not injected")
	}
	ref := contracts.CapabilityToolRef{ServerID: "search", Version: "v1", ToolName: "search", Digest: "d"}
	runConfig.MCPDenialAudit(context.Background(), ref, "mcp:search", contracts.AuthorizationReasonGrantMissing)
	if len(capture.payloads) != 1 {
		t.Fatalf("denial audit payloads = %d, want 1", len(capture.payloads))
	}
	var payload map[string]any
	if err := json.Unmarshal(capture.payloads[0], &payload); err != nil {
		t.Fatalf("denial audit payload: %v", err)
	}
	if payload["event"] != mcpaudit.EventCallDenied || payload["status"] != "denied" || payload["reason"] != string(contracts.AuthorizationReasonGrantMissing) || payload["server_id"] != "search" || payload["server_version"] != "v1" || payload["tool"] != "search" {
		t.Fatalf("denial audit payload = %v", payload)
	}
	runConfig.MCPDenialAudit(context.Background(), ref, "tool:search", contracts.AuthorizationReasonGrantMissing)
	if len(capture.payloads) != 1 {
		t.Fatalf("non-mcp denial emitted MCP audit")
	}
}

type mcpAuditCapture struct{ payloads [][]byte }

func (c *mcpAuditCapture) Append(_ context.Context, sig signallog.Signal) (signallog.Stored, error) {
	c.payloads = append(c.payloads, append([]byte(nil), sig.Payload...))
	return signallog.Stored{SignalID: sig.SignalID, TraceID: sig.TraceID}, nil
}
