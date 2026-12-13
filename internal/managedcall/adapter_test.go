// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// decodedEnvelope is the admission body decoded for assertions. It uses maps so
// the test does not duplicate the production wire structs.
type decodedEnvelope struct {
	Version  int
	Protocol string
	Call     map[string]string
	Binding  map[string]string
	Deadline string
	Chat     map[string]any
}

func decodeAdmissionBody(t *testing.T, body []byte) decodedEnvelope {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode start envelope: %v", err)
	}
	var out decodedEnvelope
	if err := json.Unmarshal(doc["version"], &out.Version); err != nil {
		t.Fatalf("decode version: %v", err)
	}
	if err := json.Unmarshal(doc["protocol"], &out.Protocol); err != nil {
		t.Fatalf("decode protocol: %v", err)
	}
	if err := json.Unmarshal(doc["call"], &out.Call); err != nil {
		t.Fatalf("decode call: %v", err)
	}
	if err := json.Unmarshal(doc["binding"], &out.Binding); err != nil {
		t.Fatalf("decode binding: %v", err)
	}
	var deadline *string
	if err := json.Unmarshal(doc["deadline"], &deadline); err != nil || deadline == nil {
		t.Fatalf("decode deadline = %v (err %v); want a non-null canonical string", deadline, err)
	}
	out.Deadline = *deadline
	var b64 string
	if err := json.Unmarshal(doc["request_b64"], &b64); err != nil {
		t.Fatalf("decode request_b64: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("request_b64 is not canonical base64: %v", err)
	}
	if err := json.Unmarshal(raw, &out.Chat); err != nil {
		t.Fatalf("request_b64 is not JSON: %v", err)
	}
	return out
}

func TestGenerateReusesTheAdmittedInputAndOneEnvelope(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Deltas: []string{"Hel", "lo"}})
	a := newTestAdapter(t, router.URL, 5*time.Second)

	var deltas []string
	result, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "the admitted input"), func(d string) error {
		deltas = append(deltas, d)
		return nil
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if result.Text != "Hello" {
		t.Fatalf("text = %q; want Hello", result.Text)
	}
	if strings.Join(deltas, "") != "Hello" {
		t.Fatalf("deltas = %v; want Hello", deltas)
	}
	if len(result.ToolCalls) != 0 {
		t.Fatalf("tool calls = %+v; the text path must not invent calls", result.ToolCalls)
	}

	admit, dispatch, stop := router.Counts()
	if admit != 1 || dispatch != 1 || stop != 0 {
		t.Fatalf("router counts = admit %d dispatch %d stop %d; want 1/1/0", admit, dispatch, stop)
	}
	if !router.SameEnvelope() {
		t.Fatal("admission and dispatch bodies are not byte-identical: the original bytes were not reused")
	}
	for _, path := range router.Paths() {
		if strings.Contains(path, "chat/completions") {
			t.Fatalf("the adapter used a chat-completions bypass path %q", path)
		}
	}
	for _, auth := range router.AuthHeaders() {
		if auth != "Bearer "+testCredential {
			t.Fatalf("Authorization header = %q; want the configured credential", auth)
		}
	}

	env := decodeAdmissionBody(t, router.AdmissionBodies()[0])
	if env.Version != 1 || env.Protocol != "openai-chat" {
		t.Fatalf("envelope version/protocol = %d/%q", env.Version, env.Protocol)
	}
	if env.Call["namespace"] != string(testScope) || env.Call["generation"] != devGeneration || env.Call["call_id"] != testRunID {
		t.Fatalf("call identity = %v; want the admitted scope and the turn run id", env.Call)
	}
	for _, field := range []string{"responsibility_ref", "resource_arrangement_ref", "assembly_ref"} {
		if env.Binding[field] == "" {
			t.Fatalf("binding.%s is empty", field)
		}
	}
	if _, err := time.Parse(deadlineLayout, env.Deadline); err != nil {
		t.Fatalf("deadline %q is not the canonical millisecond form: %v", env.Deadline, err)
	}
	if env.Chat["model"] != testModel || env.Chat["stream"] != true {
		t.Fatalf("chat request = %v; want the fixed model with stream enabled", env.Chat)
	}
	messages, ok := env.Chat["messages"].([]any)
	if !ok || len(messages) != 2 {
		t.Fatalf("chat messages = %v; want the baseline system message and the admitted user message", env.Chat["messages"])
	}
	system, _ := messages[0].(map[string]any)
	systemContent := assertBaselineSystemMessage(t, system)
	if !strings.Contains(systemContent, "This turn provides no tools.") {
		t.Fatalf("system content = %q; want the explicit no-tools note for this tool-free request", systemContent)
	}
	userMessage, _ := messages[1].(map[string]any)
	if userMessage["role"] != "user" || userMessage["content"] != "the admitted input" {
		t.Fatalf("chat message = %v; want the admitted input text verbatim after the system prompt", userMessage)
	}
	streamOptions, _ := env.Chat["stream_options"].(map[string]any)
	if streamOptions["include_usage"] != true {
		t.Fatalf("stream_options = %v; want include_usage", env.Chat["stream_options"])
	}
	thinking, _ := env.Chat["thinking"].(map[string]any)
	if thinking["type"] != "disabled" {
		t.Fatalf("thinking = %v; want explicitly disabled", env.Chat["thinking"])
	}
}

func TestGenerateClassifiesAdmissionRejection(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{AdmissionStatus: 503, AdmissionCode: "recording_unavailable"})
	a := newTestAdapter(t, router.URL, 5*time.Second)
	_, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "text"), nil)
	if !errors.Is(err, runflow.ErrModelFailure) {
		t.Fatalf("err = %v; want a confirmed failure", err)
	}
	if got := runflow.ModelErrorReason(err); got != "router_storage_unavailable" {
		t.Fatalf("reason = %q; want router_storage_unavailable", got)
	}
	if admit, dispatch, _ := router.Counts(); admit != 1 || dispatch != 0 {
		t.Fatalf("router counts = %d/%d; want 1 admission and no dispatch", admit, dispatch)
	}
}

func TestGenerateClassifiesDispatchRejection(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{DispatchStatus: 503, DispatchCode: "configuration_unavailable"})
	a := newTestAdapter(t, router.URL, 5*time.Second)
	_, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "text"), nil)
	if !errors.Is(err, runflow.ErrModelFailure) {
		t.Fatalf("err = %v; want a confirmed failure", err)
	}
	if got := runflow.ModelErrorReason(err); got != "configuration_unavailable" {
		t.Fatalf("reason = %q; want configuration_unavailable", got)
	}
	if admit, dispatch, _ := router.Counts(); admit != 1 || dispatch != 1 {
		t.Fatalf("router counts = %d/%d; want one admission then a rejected dispatch", admit, dispatch)
	}
}

func TestGenerateReportsLostStreamAsUnknown(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Deltas: []string{"partial"}, DropAfterDeltas: true})
	a := newTestAdapter(t, router.URL, 5*time.Second)
	result, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "text"), nil)
	if !errors.Is(err, runflow.ErrModelUnknown) {
		t.Fatalf("err = %v; want an unconfirmed outcome", err)
	}
	if got := runflow.ModelErrorReason(err); got != "stream_lost" {
		t.Fatalf("reason = %q; want stream_lost", got)
	}
	if result.Text != "partial" {
		t.Fatalf("partial text = %q; want the delivered delta", result.Text)
	}
}

func TestGenerateReportsTimeoutAsFailure(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Deltas: []string{"slow"}, DeltaDelay: 500 * time.Millisecond})
	a := newTestAdapter(t, router.URL, 80*time.Millisecond)
	_, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "text"), nil)
	if !errors.Is(err, runflow.ErrModelFailure) {
		t.Fatalf("err = %v; want a confirmed timeout failure", err)
	}
	if got := runflow.ModelErrorReason(err); got != "deadline_exceeded" {
		t.Fatalf("reason = %q; want deadline_exceeded", got)
	}
}

func TestGenerateRefusesSecondDispatchOfTheSameCall(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{Deltas: []string{"first"}, DeltaDelay: 150 * time.Millisecond})
	a := newTestAdapter(t, router.URL, 5*time.Second)

	type outcome struct {
		result runflow.GenerateResult
		err    error
	}
	firstDone := make(chan outcome, 1)
	go func() {
		r, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "text"), nil)
		firstDone <- outcome{result: r, err: err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if admit, dispatch, _ := router.Counts(); admit == 1 && dispatch == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	_, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "text"), nil)
	if got := runflow.ModelErrorReason(err); got != "call_conflict" {
		t.Fatalf("second dispatch reason = %q; want call_conflict", got)
	}
	select {
	case out := <-firstDone:
		if out.err != nil {
			t.Fatalf("first Generate: %v", out.err)
		}
		if out.result.Text != "first" {
			t.Fatalf("first text = %q", out.result.Text)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first Generate did not finish")
	}

	// A replay after the terminal outcome is still refused locally and creates
	// no second attempt.
	_, err = a.Generate(context.Background(), testGenerateRequest(testRunID, "text"), nil)
	if got := runflow.ModelErrorReason(err); got != "call_conflict" {
		t.Fatalf("post-terminal replay reason = %q; want call_conflict", got)
	}
	if admit, dispatch, _ := router.Counts(); admit != 1 || dispatch != 1 {
		t.Fatalf("router counts = %d/%d; want exactly one admission and one dispatch", admit, dispatch)
	}
}

func TestGenerateRefusesStopBeforeAnyRouterContact(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	a := newTestAdapter(t, router.URL, 5*time.Second)
	stop := make(chan struct{})
	close(stop)
	req := testGenerateRequest(testRunID, "text")
	req.Stop = stop
	_, err := a.Generate(context.Background(), req, nil)
	if !errors.Is(err, runflow.ErrStopRequested) {
		t.Fatalf("err = %v; want ErrStopRequested", err)
	}
	if admit, dispatch, stopCount := router.Counts(); admit != 0 || dispatch != 0 || stopCount != 0 {
		t.Fatalf("router counts = %d/%d/%d; want no contact", admit, dispatch, stopCount)
	}
}

// TestGenerateAggregatesProjectedToolCallsFromTheRouter is the fake-Router
// end-to-end path: the Router projects interleaved tool-call fragments, and the
// adapter returns complete GenerateResult.ToolCalls in index order.
func TestGenerateAggregatesProjectedToolCallsFromTheRouter(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{
		Deltas: []string{"Let me look."},
		ToolCalls: []managedtest.ToolCallDelta{
			{Index: 1, ToolCallID: "call_b", Name: "read_file"},
			{Index: 0, ToolCallID: "call_a", Name: "read_file"},
			{Index: 1, Arguments: `{"path":"b`},
			{Index: 0, Arguments: `{"path":"a`},
			{Index: 1, Arguments: `.txt"}`},
			{Index: 0, Arguments: `.txt"}`},
		},
	})
	a := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "the admitted input"), nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if result.Text != "Let me look." {
		t.Fatalf("text = %q; want the content fragment", result.Text)
	}
	if len(result.ToolCalls) != 2 {
		t.Fatalf("tool calls = %+v; want two complete proposals", result.ToolCalls)
	}
	if result.ToolCalls[0].ToolCallID != "call_a" || result.ToolCalls[0].Tool != "read_file" ||
		string(result.ToolCalls[0].Arguments) != `{"path":"a.txt"}` {
		t.Fatalf("call 0 = %+v", result.ToolCalls[0])
	}
	if result.ToolCalls[1].ToolCallID != "call_b" || string(result.ToolCalls[1].Arguments) != `{"path":"b.txt"}` {
		t.Fatalf("call 1 = %+v", result.ToolCalls[1])
	}
	if admit, dispatch, stop := router.Counts(); admit != 1 || dispatch != 1 || stop != 0 {
		t.Fatalf("router counts = admit %d dispatch %d stop %d; want 1/1/0", admit, dispatch, stop)
	}
}

// TestGenerateHalfToolArgumentsStaysUnknownPartial covers the half-argument
// case end to end: the adapter never returns a fabricated complete call.
func TestGenerateHalfToolArgumentsStaysUnknownPartial(t *testing.T) {
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{
		ToolCalls: []managedtest.ToolCallDelta{
			{Index: 0, ToolCallID: "call_a", Name: "read_file", Arguments: `{"path":"a`},
		},
	})
	a := newTestAdapter(t, router.URL, 5*time.Second)

	result, err := a.Generate(context.Background(), testGenerateRequest(testRunID, "the admitted input"), nil)
	if !errors.Is(err, runflow.ErrModelUnknown) {
		t.Fatalf("err = %v; want an unconfirmed outcome", err)
	}
	if got := runflow.ModelErrorReason(err); got != reasonToolCallsPartial {
		t.Fatalf("reason = %q; want %q", got, reasonToolCallsPartial)
	}
	if len(result.ToolCalls) != 0 {
		t.Fatalf("tool calls = %+v; a half argument must not become a complete call", result.ToolCalls)
	}
}
