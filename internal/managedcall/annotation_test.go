// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

func TestChatRequestCarriesLowTrustAnnotationForToolsAndResults(t *testing.T) {
	definitions := []runflow.ToolDefinition{{
		Name: "mcp__search__note", Description: "Read a note.",
		Parameters:  json.RawMessage(`{"type":"object"}`),
		SourceTrust: runflow.ToolSourceTrustLow, ScanReason: "injection_ordinary:instruction_directive",
	}, {
		Name: "read_file", Description: "Read one bounded chunk.",
		Parameters: json.RawMessage(`{"type":"object"}`),
	}}
	batches := []runflow.ToolBatchSummary{{
		BatchID: "run:tool:1",
		Calls: []runflow.ToolCall{
			{ToolCallID: "call_low", Tool: "mcp__search__note", Arguments: json.RawMessage(`{}`)},
			{ToolCallID: "call_clean", Tool: "read_file", Arguments: json.RawMessage(`{}`)},
		},
		Results: []runflow.ToolCallResult{
			{
				ToolCallID: "call_low", Tool: "mcp__search__note", ToolDisposition: runflow.ToolExecuted,
				Output: json.RawMessage(`{"ok":true}`), SourceTrust: runflow.ToolSourceTrustLow,
				ScanReason: "injection_ordinary:instruction_directive",
			},
			{
				ToolCallID: "call_clean", Tool: "read_file", ToolDisposition: runflow.ToolExecuted,
				Output: json.RawMessage(`{"ok":true}`),
			},
		},
	}}
	raw, err := buildChatRequest(testModel, "the admitted input", batches, definitions, nil)
	if err != nil {
		t.Fatalf("buildChatRequest: %v", err)
	}
	var chat struct {
		Tools []struct {
			Function struct{ Name, Description string }
		} `json:"tools"`
		Messages []struct{ Role, Content string } `json:"messages"`
	}
	if err := json.Unmarshal(raw, &chat); err != nil {
		t.Fatalf("decode chat: %v", err)
	}
	if len(chat.Tools) != 2 {
		t.Fatalf("tools = %d, want 2", len(chat.Tools))
	}
	if !strings.Contains(chat.Tools[0].Function.Description, "low-trust external source") ||
		!strings.Contains(chat.Tools[0].Function.Description, "injection_ordinary:instruction_directive") {
		t.Fatalf("low-trust tool declaration = %q", chat.Tools[0].Function.Description)
	}
	if chat.Tools[1].Function.Description != "Read one bounded chunk." {
		t.Fatalf("clean tool description changed: %q", chat.Tools[1].Function.Description)
	}
	if !strings.Contains(chat.Messages[0].Content, "low-trust external source") {
		t.Fatalf("system tool summary missing low-trust annotation: %q", chat.Messages[0].Content)
	}
	resultMessages := map[string]string{}
	for _, message := range chat.Messages {
		if message.Role == "tool" {
			resultMessages[message.Content] = message.Content
		}
	}
	foundLow := false
	cleanUnannotated := false
	for _, message := range chat.Messages {
		if message.Role != "tool" {
			continue
		}
		if strings.Contains(message.Content, "source_trust") {
			if !strings.Contains(message.Content, `"source_trust":"low"`) ||
				!strings.Contains(message.Content, `"scan_reason":"injection_ordinary:instruction_directive"`) {
				t.Fatalf("low-trust result message = %s", message.Content)
			}
			foundLow = true
		} else if strings.Contains(message.Content, "read_file") {
			cleanUnannotated = true
		}
	}
	if !foundLow || !cleanUnannotated {
		t.Fatalf("result messages = %v", resultMessages)
	}
}
