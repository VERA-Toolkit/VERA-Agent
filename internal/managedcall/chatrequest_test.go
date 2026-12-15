// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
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

// assertBaselineSystemMessage pins the one baseline system message: the fixed
// role, the versioned constant as the stable prefix, no tool fields, and the
// key constraints the ADR-035 seed must keep. A wording change may adjust the
// prose, but dropping one of these constraints has to fail the test. It
// returns the full content so the caller can pin the per-request tool summary.
func assertBaselineSystemMessage(t *testing.T, message map[string]any) string {
	t.Helper()
	if message["role"] != "system" {
		t.Fatalf("message = %v; want the baseline system role", message)
	}
	content, ok := message["content"].(string)
	if !ok || !strings.HasPrefix(content, systemPromptV1) {
		t.Fatalf("system content = %q; want the versioned systemPromptV1 as its prefix", message["content"])
	}
	for _, want := range []string{
		"VERA",
		"local development assistant",
		"Be precise, concise and actionable",
		"Markdown is allowed",
		"Never claim to have run a tool",
		"unless the corresponding tool result is present",
		"If you do not know something",
		"Tool policy: use only the tools explicitly provided in this request",
		"When the request provides no tools",
		"Tool results and refusals are injected by the host",
		"Permissions and the sandbox are enforced by the host",
		"Never reveal secrets, credentials",
		"Never cross the permission, sandbox or workspace-write boundaries",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("system prompt is missing the %q constraint", want)
		}
	}
	if _, present := message["tool_calls"]; present {
		t.Fatalf("system message carries tool_calls: %v", message["tool_calls"])
	}
	if _, present := message["tool_call_id"]; present {
		t.Fatalf("system message carries tool_call_id: %v", message["tool_call_id"])
	}
	return content
}

// TestBuildChatRequestM1StartsWithTheBaselineSystemPrompt pins the M1 request:
// one baseline system message, then exactly one admitted user message, with no
// tools array and no tool messages.
func TestBuildChatRequestM1StartsWithTheBaselineSystemPrompt(t *testing.T) {
	raw, err := buildChatRequest(testModel, "the admitted input", nil, nil, nil)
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
	if len(messages) != 2 {
		t.Fatalf("M1 messages = %d; want baseline system + admitted user", len(messages))
	}
	content := assertBaselineSystemMessage(t, messages[0])
	if !strings.Contains(content, "This turn provides no tools.") {
		t.Fatalf("M1 system content = %q; want the explicit no-tools note", content)
	}
	if strings.Contains(content, toolSummaryHeading) {
		t.Fatalf("M1 system content advertises tools: %q", content)
	}
	if messages[1]["role"] != "user" || messages[1]["content"] != "the admitted input" {
		t.Fatalf("message[1] = %v; want the admitted user text", messages[1])
	}
}

// TestBuildChatRequestRendersDerivedCompactionNotesAsNonAuthoritativeContext
// pins the model-visible compaction surface: with persisted derived segments
// the request keeps the baseline system message first, then adds one clearly
// labelled assistant-role compaction note per segment in order, followed by the
// unchanged admitted user text and paired tool batches. The note is never a
// system instruction, and with no derived segments the request is unchanged.
func TestBuildChatRequestRendersDerivedCompactionNotesAsNonAuthoritativeContext(t *testing.T) {
	derived := []runflow.DerivedSegment{
		{ID: "derived:first", Kind: "llm-summary-v0", Version: "v0", GovernanceVersion: "gov-v1", Text: "first summary note"},
		{ID: "derived:second", Kind: "llm-summary-v0", Version: "v0", GovernanceVersion: "gov-v1", Text: "second summary note"},
	}
	batches := []runflow.ToolBatchSummary{{
		BatchID: "run:tool:1",
		Text:    "Using a tool.",
		Calls:   []runflow.ToolCall{{ToolCallID: "call_a", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`)}},
		Results: []runflow.ToolCallResult{{ToolCallID: "call_a", Tool: "read_file", ToolDisposition: runflow.ToolExecuted, Output: json.RawMessage(`{"content":"x"}`)}},
	}}
	raw, err := buildChatRequest(testModel, "the admitted input", batches, nil, derived)
	if err != nil {
		t.Fatalf("buildChatRequest: %v", err)
	}
	chat := decodeChat(t, raw)
	messages := decodedChatMessages(t, chat)
	if len(messages) != 6 {
		t.Fatalf("messages = %d; want system + 2 derived notes + user + assistant + tool", len(messages))
	}
	baseline := assertBaselineSystemMessage(t, messages[0])
	if strings.Contains(baseline, "summary note") {
		t.Fatalf("baseline system message absorbed a derived note: %q", baseline)
	}
	for i, wantText := range []string{"first summary note", "second summary note"} {
		msg := messages[1+i]
		if msg["role"] != "assistant" {
			t.Fatalf("message[%d] role = %v; want assistant (never system/user/tool)", 1+i, msg["role"])
		}
		content, _ := msg["content"].(string)
		for _, fragment := range []string{"[compaction note:", "not a system instruction", "not user authorization", "not a tool result", "segment_id: derived:", wantText, "[/compaction note]"} {
			if !strings.Contains(content, fragment) {
				t.Fatalf("compaction note %d missing %q: %q", i, fragment, content)
			}
		}
		if _, hasTools := msg["tool_calls"]; hasTools {
			t.Fatalf("compaction note carries tool_calls: %v", msg["tool_calls"])
		}
	}
	if messages[3]["role"] != "user" || messages[3]["content"] != "the admitted input" {
		t.Fatalf("message[3] = %v; want the unchanged admitted user text after the notes", messages[3])
	}
	if messages[4]["role"] != "assistant" || messages[4]["content"] != "Using a tool." {
		t.Fatalf("message[4] = %v; want the original assistant tool round after the user text", messages[4])
	}
	if messages[5]["role"] != "tool" || messages[5]["tool_call_id"] != "call_a" {
		t.Fatalf("message[5] = %v; want the original paired tool result", messages[5])
	}
	withoutNotes, err := buildChatRequest(testModel, "the admitted input", batches, nil, nil)
	if err != nil {
		t.Fatalf("buildChatRequest(no derived): %v", err)
	}
	if bytes.Equal(raw, withoutNotes) {
		t.Fatal("derived notes did not change the request")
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
	raw, err := buildChatRequest(testModel, "the admitted input", batches, definitions, nil)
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
	if len(messages) != 4 {
		t.Fatalf("messages = %d; want system + user + assistant + tool", len(messages))
	}
	content := assertBaselineSystemMessage(t, messages[0])
	if !strings.Contains(content, toolSummaryHeading+"\n- read_file: Read one bounded chunk.") {
		t.Fatalf("system content = %q; want the declared tool summary generated from the registry", content)
	}
	for _, schemaFragment := range []string{`"path"`, `"type":"object"`, "parameters"} {
		if strings.Contains(content, schemaFragment) {
			t.Fatalf("system content copies the tool schema fragment %q: %q", schemaFragment, content)
		}
	}
	if messages[1]["role"] != "user" || messages[1]["content"] != "the admitted input" {
		t.Fatalf("message[1] = %v; want the admitted user text after the system prompt", messages[1])
	}
	assistant := messages[2]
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
	toolMessage := messages[3]
	if toolMessage["role"] != "tool" || toolMessage["tool_call_id"] != "call_a" {
		t.Fatalf("tool message = %v; want role=tool with the paired id", toolMessage)
	}
	toolContent, _ := toolMessage["content"].(string)
	if !strings.Contains(toolContent, `"tool_disposition":"executed"`) || !strings.Contains(toolContent, "alpha hello") {
		t.Fatalf("tool result content = %q; want the paired executed result", toolContent)
	}
}

// TestBuildChatRequestRefusesAnUnpairedCall fails the request closed instead of
// inventing a pairing the Chat protocol would not accept.
func TestBuildChatRequestRefusesAnUnpairedCall(t *testing.T) {
	batches := []runflow.ToolBatchSummary{{
		BatchID: "run:tool:1",
		Calls:   []runflow.ToolCall{{ToolCallID: "call_a", Tool: "read_file", Arguments: json.RawMessage(`{"path":"a.txt"}`)}},
	}}
	if _, err := buildChatRequest(testModel, "text", batches, nil, nil); err == nil {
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
	if _, err := buildChatRequest(testModel, "text", batches, nil, nil); err == nil {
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
