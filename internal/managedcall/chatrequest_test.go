// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
)

// decodeChat decodes the request bytes buildChatRequest produced.
func decodeChat(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var chat map[string]any
	if err := json.Unmarshal(raw, &chat); err != nil {
		t.Fatalf("decode chat request: %v", err)
	}
	return chat
}

func decodedChatMessages(t *testing.T, chat map[string]any) []map[string]any {
	t.Helper()
	raw, ok := chat["messages"].([]any)
	if !ok {
		t.Fatalf("messages = %v; want an array", chat["messages"])
	}
	messages := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		message, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("message = %v; want an object", item)
		}
		messages = append(messages, message)
	}
	return messages
}

// TestBuildChatRequestM1IsThePlainUserMessage pins the M1 request: exactly one
// user message, no tools array and no tool messages.
func TestBuildChatRequestM1IsThePlainUserMessage(t *testing.T) {
	raw, err := buildChatRequest(testModel, "the admitted input", nil, nil)
	if err != nil {
		t.Fatalf("buildChatRequest: %v", err)
	}
	chat := decodeChat(t, raw)
	if chat["model"] != testModel || chat["stream"] != true {
		t.Fatalf("chat = %v; want the fixed model with streaming", chat)
	}
	if _, present := chat["tools"]; present {
		t.Fatalf("M1 request carries a tools array: %v", chat["tools"])
	}
	messages := decodedChatMessages(t, chat)
	if len(messages) != 1 || messages[0]["role"] != "user" || messages[0]["content"] != "the admitted input" {
		t.Fatalf("M1 messages = %v; want only the admitted user message", messages)
	}
}

// TestBuildChatRequestReplaysAssistantToolCallsAndPairedResults proves a
// continued round is a valid Chat history: the assistant message carries the
// exact proposals and each one is paired with one role=tool result.
func TestBuildChatRequestReplaysAssistantToolCallsAndPairedResults(t *testing.T) {
	batches := []runflow.ToolBatchSummary{{
		BatchID: "run:tool:1",
		Text:    "Looking up.",
		Calls: []runflow.ToolCall{
			{ToolCallID: "call_a", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`)},
		},
		Results: []runflow.ToolCallResult{
			{
				ToolCallID:      "call_a",
				Tool:            "read_file",
				ToolVersion:     1,
				ToolDisposition: runflow.ToolExecuted,
				Output:          json.RawMessage(`{"path":"a.txt","content":"alpha hello","truncated":false}`),
			},
		},
	}}
	definitions := []runflow.ToolDefinition{{
		Name:        "read_file",
		Description: "Read one bounded chunk.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`),
	}}
	raw, err := buildChatRequest(testModel, "the admitted input", batches, definitions)
	if err != nil {
		t.Fatalf("buildChatRequest: %v", err)
	}
	chat := decodeChat(t, raw)
	tools, ok := chat["tools"].([]any)
	if !ok || len(tools) != 1 {
		t.Fatalf("tools = %v; want the one host tool declaration", chat["tools"])
	}
	tool, _ := tools[0].(map[string]any)
	function, _ := tool["function"].(map[string]any)
	if tool["type"] != "function" || function["name"] != "read_file" {
		t.Fatalf("tool declaration = %v", tool)
	}

	messages := decodedChatMessages(t, chat)
	if len(messages) != 3 {
		t.Fatalf("messages = %d; want user + assistant + tool", len(messages))
	}
	if messages[0]["role"] != "user" || messages[0]["content"] != "the admitted input" {
		t.Fatalf("message[0] = %v; want the admitted user text first", messages[0])
	}
	assistant := messages[1]
	if assistant["role"] != "assistant" || assistant["content"] != "Looking up." {
		t.Fatalf("assistant = %v", assistant)
	}
	calls, ok := assistant["tool_calls"].([]any)
	if !ok || len(calls) != 1 {
		t.Fatalf("assistant tool_calls = %v", assistant["tool_calls"])
	}
	call, _ := calls[0].(map[string]any)
	callFunction, _ := call["function"].(map[string]any)
	if call["id"] != "call_a" || call["type"] != "function" || callFunction["name"] != "read_file" ||
		callFunction["arguments"] != `{"path":"a.txt"}` {
		t.Fatalf("assistant tool call = %v", call)
	}
	toolMessage := messages[2]
	if toolMessage["role"] != "tool" || toolMessage["tool_call_id"] != "call_a" {
		t.Fatalf("tool message = %v; want role=tool with the paired id", toolMessage)
	}
	content, _ := toolMessage["content"].(string)
	if !strings.Contains(content, `"tool_disposition":"executed"`) || !strings.Contains(content, "alpha hello") {
		t.Fatalf("tool result content = %q; want the paired executed result", content)
	}
}

// TestBuildChatRequestRefusesAnUnpairedCall fails the request closed instead of
// inventing a pairing the Chat protocol would not accept.
func TestBuildChatRequestRefusesAnUnpairedCall(t *testing.T) {
	batches := []runflow.ToolBatchSummary{{
		BatchID: "run:tool:1",
		Calls:   []runflow.ToolCall{{ToolCallID: "call_a", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`)}},
	}}
	if _, err := buildChatRequest(testModel, "text", batches, nil); err == nil {
		t.Fatal("buildChatRequest accepted a batch with calls but no results")
	}
}

// TestBuildChatRequestRefusesIncompleteArguments fails the request closed when
// a replayed proposal has no complete JSON object arguments.
func TestBuildChatRequestRefusesIncompleteArguments(t *testing.T) {
	batches := []runflow.ToolBatchSummary{{
		BatchID: "run:tool:1",
		Calls:   []runflow.ToolCall{{ToolCallID: "call_a", Tool: "read_file", Arguments: json.RawMessage(`"half`)}},
		Results: []runflow.ToolCallResult{{ToolCallID: "call_a", Tool: "read_file", ToolDisposition: runflow.ToolDenied}},
	}}
	if _, err := buildChatRequest(testModel, "text", batches, nil); err == nil {
		t.Fatal("buildChatRequest accepted a non-object tool argument")
	}
}

// TestCallIDForRound pins the round identity: round 0 stays the run id, a later
// round is a different canonical UUID v4 derived deterministically from
// (run id, round) so a replay keeps one identity.
func TestCallIDForRound(t *testing.T) {
	if got := callIDForRound(testRunID, 0); got != testRunID {
		t.Fatalf("round 0 call id = %q; want the run id %q", got, testRunID)
	}
	first := callIDForRound(testRunID, 1)
	second := callIDForRound(testRunID, 1)
	if first != second {
		t.Fatalf("round 1 call id is not deterministic: %q vs %q", first, second)
	}
	if first == testRunID {
		t.Fatal("round 1 reused the run id")
	}
	if other := callIDForRound(testRunID, 2); other == first {
		t.Fatal("round 2 reused the round 1 call id")
	}
	for _, id := range []string{first, callIDForRound(testRunID, 2)} {
		if !isCanonicalUUIDv4(id) {
			t.Fatalf("round call id %q is not a canonical lowercase UUID v4", id)
		}
	}
}

// isCanonicalUUIDv4 checks the shape the managed wire requires (the derivation
// is deterministic but must still be accepted by the Router's UUID check).
func isCanonicalUUIDv4(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, char := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')) {
			return false
		}
	}
	return value[14] == '4'
}
