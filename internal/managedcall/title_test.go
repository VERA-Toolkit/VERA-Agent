// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const testTitleCallID = "3f0e4a7c-1c2b-4c3d-8e9f-0000000000bb"

// TestGenerateTitleUsesADedicatedTitleRequest pins the title call: a dedicated
// title instruction instead of the assistant prompt, the bounded admitted text
// as the only user message, no tools, the same managed envelope for admission
// and dispatch, and the projected usage recorded in the result.
func TestGenerateTitleUsesADedicatedTitleRequest(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Deltas: []string{"Fix ", "parser bug"}})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := adapter.GenerateTitle(context.Background(), TitleRequest{
		Session: string(testSession),
		Scope:   string(testScope),
		CallID:  testTitleCallID,
		Text:    "please fix the parser bug in server.go\nand add a test",
	})
	if err != nil {
		t.Fatalf("GenerateTitle: %v", err)
	}
	if result.Title != "Fix parser bug" || result.Model != testModel {
		t.Fatalf("result = (%q,%q); want the model text and the configured model", result.Title, result.Model)
	}
	if result.Usage != (TokenUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8}) {
		t.Fatalf("usage = %+v; want the projected provider usage", result.Usage)
	}

	admit, dispatch, stop := router.Counts()
	if admit != 1 || dispatch != 1 || stop != 0 {
		t.Fatalf("router counts = (%d,%d,%d); want one admission, one dispatch, no stop", admit, dispatch, stop)
	}
	if !router.SameEnvelope() {
		t.Fatal("admission and dispatch envelopes differ; the managed original-bytes invariant is broken")
	}

	envelope := decodeTitleEnvelope(t, router.AdmissionBodies()[0])
	if envelope.Call.Namespace != string(testScope) || envelope.Call.Generation != devGeneration || envelope.Call.CallID != testTitleCallID {
		t.Fatalf("call identity = %+v; want the requested namespace/generation/call id", envelope.Call)
	}
	chat := decodeTitleChat(t, envelope.RequestB64)
	if chat["model"] != testModel || chat["stream"] != true {
		t.Fatalf("chat = %v; want the configured model with streaming", chat)
	}
	if _, present := chat["tools"]; present {
		t.Fatalf("title request carries tools: %v", chat["tools"])
	}
	messages := decodedChatMessages(t, chat)
	if len(messages) != 2 {
		t.Fatalf("messages = %d; want the title instruction and the admitted text", len(messages))
	}
	if messages[0]["role"] != "system" || messages[0]["content"] != titleSystemPrompt {
		t.Fatalf("system message = %v; want the dedicated title instruction", messages[0])
	}
	if messages[1]["role"] != "user" || messages[1]["content"] != "please fix the parser bug in server.go\nand add a test" {
		t.Fatalf("user message = %v; want the admitted text", messages[1])
	}
}

// TestGenerateTitleFailsClosedWithoutTextOrIdentity proves an unusable title
// request never reaches the Router.
func TestGenerateTitleFailsClosedWithoutTextOrIdentity(t *testing.T) {
	router := managedtest.New()
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	cases := []TitleRequest{
		{Session: string(testSession), Scope: string(testScope), CallID: testTitleCallID, Text: "   "},
		{Session: "", Scope: string(testScope), CallID: testTitleCallID, Text: "text"},
		{Session: string(testSession), Scope: "", CallID: testTitleCallID, Text: "text"},
		{Session: string(testSession), Scope: string(testScope), CallID: "", Text: "text"},
	}
	for _, req := range cases {
		if _, err := adapter.GenerateTitle(context.Background(), req); err == nil {
			t.Fatalf("GenerateTitle(%+v) = nil error; want a structural refusal", req)
		}
	}
	if admit, dispatch, stop := router.Counts(); admit != 0 || dispatch != 0 || stop != 0 {
		t.Fatalf("router counts = (%d,%d,%d); want no request", admit, dispatch, stop)
	}
}

// TestGenerateTitleReturnsNoTitleOnProviderFailure proves a terminal failure
// never becomes a title.
func TestGenerateTitleReturnsNoTitleOnProviderFailure(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Terminal: "failed", FailureCode: "provider_error"})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := adapter.GenerateTitle(context.Background(), TitleRequest{
		Session: string(testSession), Scope: string(testScope), CallID: testTitleCallID, Text: "fix it",
	})
	if err == nil {
		t.Fatal("GenerateTitle = nil error; want the provider failure")
	}
	if result != (TitleResult{}) {
		t.Fatalf("result = %+v; want no title on failure", result)
	}
}

// TestGenerateTitleTimeout proves a hung title call is a bounded failure.
func TestGenerateTitleTimeout(t *testing.T) {
	router := managedtest.New()
	router.Configure(managedtest.Scenario{Deltas: []string{"late"}, DeltaDelay: 5 * time.Second})
	t.Cleanup(router.Close)
	adapter := newTestAdapter(t, router.URL, 50*time.Millisecond)

	if _, err := adapter.GenerateTitle(context.Background(), TitleRequest{
		Session: string(testSession), Scope: string(testScope), CallID: testTitleCallID, Text: "fix it",
	}); err == nil {
		t.Fatal("GenerateTitle = nil error; want the deadline failure")
	} else if got := runflow.ModelErrorReason(err); got != reasonDeadlineExceeded {
		t.Fatalf("failure reason = %q; want %q", got, reasonDeadlineExceeded)
	}
}

// TestBoundTitleInput proves the title prompt is bounded on a rune boundary.
func TestBoundTitleInput(t *testing.T) {
	if got := boundTitleInput("  hello  "); got != "hello" {
		t.Fatalf("boundTitleInput(short) = %q; want the trimmed text", got)
	}
	long := strings.Repeat("a", maxTitleInputBytes-1) + "好" + strings.Repeat("b", 100)
	got := boundTitleInput(long)
	if len(got) > maxTitleInputBytes {
		t.Fatalf("bounded length = %d; want <= %d", len(got), maxTitleInputBytes)
	}
	if !utf8.ValidString(got) {
		t.Fatal("bounded title input is not valid UTF-8")
	}
	if strings.Contains(got, "好") {
		t.Fatal("bounded title input includes a rune that crosses the byte bound")
	}
}

// decodeTitleEnvelope decodes one managed start envelope for assertions.
func decodeTitleEnvelope(t *testing.T, raw []byte) startEnvelopeJSON {
	t.Helper()
	var envelope startEnvelopeJSON
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode start envelope: %v", err)
	}
	return envelope
}

// decodeTitleChat decodes the base64 provider request inside a start envelope.
func decodeTitleChat(t *testing.T, encoded string) map[string]any {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode request_b64: %v", err)
	}
	var chat map[string]any
	if err := json.Unmarshal(raw, &chat); err != nil {
		t.Fatalf("decode chat request: %v", err)
	}
	return chat
}
