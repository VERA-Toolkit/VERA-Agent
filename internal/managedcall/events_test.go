// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

func TestReadDispatchStreamCompleted(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) + testDeltaFrame(call, "hello ") + testDeltaFrame(call, "world") + testCompletedFrame(call)
	var deltas []string
	projection, err := readDispatchStream(strings.NewReader(stream), call, func(d string) error {
		deltas = append(deltas, d)
		return nil
	})
	if err != nil {
		t.Fatalf("readDispatchStream: %v", err)
	}
	if projection.Text != "hello world" {
		t.Fatalf("text = %q; want %q", projection.Text, "hello world")
	}
	if strings.Join(deltas, "") != projection.Text {
		t.Fatalf("deltas = %v; want the projection text", deltas)
	}
}

func TestReadDispatchStreamTerminalFailure(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) + testFailedFrame(call, "provider_error")
	_, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if !errors.Is(err, runflow.ErrModelFailure) {
		t.Fatalf("err = %v; want ErrModelFailure", err)
	}
	if got := runflow.ModelErrorReason(err); got != "provider_error" {
		t.Fatalf("reason = %q; want provider_error", got)
	}
}

func TestReadDispatchStreamProviderTransportErrorClassification(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) + testFailedFrame(call, "provider_transport_error")
	_, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if !errors.Is(err, runflow.ErrModelFailure) {
		t.Fatalf("provider_transport_error err = %v; want ErrModelFailure", err)
	}
	if got := runflow.ModelErrorReason(err); got != "provider_transport_error" {
		t.Fatalf("reason = %q; want provider_transport_error", got)
	}
}

// TestTerminalFailureReasonClosedTransportOnly pins the closed mapping: only
// the exact transport code becomes provider_transport_error; HTTP status and
// every other failure class keeps its previous bounded reason, and an unknown
// legacy code still fails closed as provider_failure. The provider message is
// never consulted.
func TestTerminalFailureReasonClosedTransportOnly(t *testing.T) {
	cases := map[string]string{
		"provider_transport_error":     "provider_transport_error",
		"provider_error":               "provider_error",
		"stream_truncated":             "stream_truncated",
		"stream_incomplete":            "stream_incomplete",
		"decode_error":                 "decode_error",
		"deadline_exceeded":            "deadline_exceeded",
		"internal_error":               "internal_error",
		"aborted":                      "aborted",
		"insufficient_system_resource": "insufficient_system_resource",
		"unsupported_response_field":   "unsupported_response_field",
		"canceled":                     "canceled",
		"request_canceled":             "canceled",
		"provider_internal_detail":     "provider_failure",
		"http_400_provider_error":      "provider_failure",
		"":                             "provider_failure",
	}
	for code, want := range cases {
		ev := &dispatchEventJSON{Error: &wireErrorJSON{Code: code, Message: "provider_transport_error must not be read from message"}}
		if got := terminalFailureReason(ev); got != want {
			t.Errorf("terminalFailureReason(code=%q) = %q; want %q", code, got, want)
		}
	}
	// A message that looks like the transport code must not change a status
	// failure code.
	ev := &dispatchEventJSON{Error: &wireErrorJSON{Code: "provider_error", Message: "stream read failed: provider_transport_error 400"}}
	if got := terminalFailureReason(ev); got != "provider_error" {
		t.Fatalf("message text changed classification: got %q; want provider_error", got)
	}
}

func TestReadDispatchStreamUnknownFailureCodeIsBounded(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) + testFailedFrame(call, "provider_internal_detail")
	_, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if got := runflow.ModelErrorReason(err); got != "provider_failure" {
		t.Fatalf("reason = %q; want the bounded provider_failure class", got)
	}
}

func TestReadDispatchStreamInterruptedMappings(t *testing.T) {
	call := testCall(testRunID)
	_, err := readDispatchStream(strings.NewReader(testStartedFrame(call)+testInterruptedFrame(call, "stop_requested")), call, nil)
	if !errors.Is(err, errStoppedByRouter) {
		t.Fatalf("stop_requested err = %v; want errStoppedByRouter", err)
	}

	_, err = readDispatchStream(strings.NewReader(testStartedFrame(call)+testInterruptedFrame(call, "stream_truncated")), call, nil)
	if got := runflow.ModelErrorReason(err); got != "stream_truncated" {
		t.Fatalf("stream_truncated reason = %q; want stream_truncated", got)
	}

	_, err = readDispatchStream(strings.NewReader(testStartedFrame(call)+testInterruptedFrame(call, "request_canceled")), call, nil)
	if !errors.Is(err, errCanceledStream) {
		t.Fatalf("request_canceled err = %v; want errCanceledStream", err)
	}
}

func TestReadDispatchStreamProtocolViolations(t *testing.T) {
	call := testCall(testRunID)
	tests := []struct {
		name   string
		stream string
	}{
		{"delta before started", testDeltaFrame(call, "x") + testCompletedFrame(call)},
		{"duplicate started", testStartedFrame(call) + testStartedFrame(call) + testCompletedFrame(call)},
		{"unknown event type", testStartedFrame(call) + testFrame("call.unknown", testEventData(call, "call.unknown", nil))},
		{"malformed payload", testStartedFrame(call) + testFrame("content.delta", "{")},
		{"mismatched call identity", testStartedFrame(testCall("11111111-1111-4111-8111-111111111199")) + testCompletedFrame(call)},
		{"data after terminal", testStartedFrame(call) + testCompletedFrame(call) + testDeltaFrame(call, "late")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readDispatchStream(strings.NewReader(tc.stream), call, nil)
			if err == nil {
				t.Fatal("readDispatchStream = nil; want a protocol failure")
			}
			if !strings.Contains(err.Error(), "protocol") && !strings.Contains(err.Error(), "invalid event") {
				t.Fatalf("error = %v; want a protocol failure", err)
			}
		})
	}
}

func TestReadDispatchStreamLostWithoutTerminal(t *testing.T) {
	call := testCall(testRunID)
	_, err := readDispatchStream(strings.NewReader(testStartedFrame(call)+testDeltaFrame(call, "partial")), call, nil)
	if !errors.Is(err, errStreamLost) {
		t.Fatalf("err = %v; want errStreamLost", err)
	}
}

func TestReadDispatchStreamEmitFailure(t *testing.T) {
	call := testCall(testRunID)
	sinkErr := errors.New("storage write failed")
	_, err := readDispatchStream(strings.NewReader(testStartedFrame(call)+testDeltaFrame(call, "x")), call, func(string) error {
		return sinkErr
	})
	var emitErr *emitFailure
	if !errors.As(err, &emitErr) || !errors.Is(emitErr, sinkErr) {
		t.Fatalf("err = %v; want an emit failure wrapping the sink error", err)
	}
}

func TestReadDispatchStreamIgnoresCommentsAndEmptyDeltas(t *testing.T) {
	call := testCall(testRunID)
	stream := ": heartbeat" + testLineFeed + testLineFeed + testStartedFrame(call) + testDeltaFrame(call, "") + testCompletedFrame(call)
	projection, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if err != nil {
		t.Fatalf("readDispatchStream: %v", err)
	}
	if projection.Text != "" {
		t.Fatalf("text = %q; want empty", projection.Text)
	}
}

func TestReadDispatchStreamAggregatesInterleavedToolCalls(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) + testDeltaFrame(call, "Let me look.") +
		testToolCallFrame(call, 1, "call_b", "read_file", "") +
		testToolCallFrame(call, 0, "call_a", "read_file", "") +
		testToolCallFrame(call, 1, "", "", `{"path":"b`) +
		testToolCallFrame(call, 0, "", "", `{"path":"a`) +
		testToolCallFrame(call, 1, "", "", `.txt"}`) +
		testToolCallFrame(call, 0, "", "", `.txt"}`) +
		testCompletedReasonFrame(call, "tool_calls")
	projection, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if err != nil {
		t.Fatalf("readDispatchStream: %v", err)
	}
	if projection.Text != "Let me look." {
		t.Fatalf("text = %q; want the content fragment", projection.Text)
	}
	if len(projection.ToolCalls) != 2 {
		t.Fatalf("tool calls = %+v; want two complete proposals", projection.ToolCalls)
	}
	if projection.ToolCalls[0].ToolCallID != "call_a" || projection.ToolCalls[0].Tool != "read_file" ||
		string(projection.ToolCalls[0].Arguments) != `{"path":"a.txt"}` {
		t.Fatalf("call 0 = %+v", projection.ToolCalls[0])
	}
	if projection.ToolCalls[1].ToolCallID != "call_b" || string(projection.ToolCalls[1].Arguments) != `{"path":"b.txt"}` {
		t.Fatalf("call 1 = %+v", projection.ToolCalls[1])
	}
}

func TestReadDispatchStreamHalfArgumentsIsUnknownPartial(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) +
		testToolCallFrame(call, 0, "call_a", "read_file", "") +
		testToolCallFrame(call, 0, "", "", `{"path":"a`) +
		testCompletedReasonFrame(call, "tool_calls")
	projection, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if !errors.Is(err, runflow.ErrModelUnknown) {
		t.Fatalf("err = %v; want an unconfirmed outcome", err)
	}
	if got := runflow.ModelErrorReason(err); got != reasonToolCallsPartial {
		t.Fatalf("reason = %q; want %q", got, reasonToolCallsPartial)
	}
	if len(projection.ToolCalls) != 0 {
		t.Fatalf("tool calls = %+v; a half argument must never become a complete call", projection.ToolCalls)
	}
}

// TestReadDispatchStreamToolFragmentsWithNonToolFinishReasonIsUnknownPartial is
// the negative case for the finish_reason check: a completed stream that carried
// complete-looking tool-call fragments but finished with "stop" must not yield a
// proposal; it is an unconfirmed/partial outcome.
func TestReadDispatchStreamToolFragmentsWithNonToolFinishReasonIsUnknownPartial(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) +
		testToolCallFrame(call, 0, "call_a", "read_file", "") +
		testToolCallFrame(call, 0, "", "", `{"path":"a.txt"}`) +
		testCompletedReasonFrame(call, "stop")
	projection, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if !errors.Is(err, runflow.ErrModelUnknown) {
		t.Fatalf("err = %v; want an unconfirmed outcome", err)
	}
	if got := runflow.ModelErrorReason(err); got != reasonToolCallsPartial {
		t.Fatalf("reason = %q; want %q", got, reasonToolCallsPartial)
	}
	if len(projection.ToolCalls) != 0 {
		t.Fatalf("tool calls = %+v; finish_reason stop must never yield a complete proposal", projection.ToolCalls)
	}
}

func TestReadDispatchStreamMissingIDOrNameIsUnknownPartial(t *testing.T) {
	call := testCall(testRunID)
	for _, tc := range []struct {
		name string
		args string
	}{
		{name: "missing id", args: `{"path":"a.txt"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := testStartedFrame(call) +
				testToolCallFrame(call, 0, "", "read_file", tc.args) +
				testCompletedReasonFrame(call, "tool_calls")
			projection, err := readDispatchStream(strings.NewReader(stream), call, nil)
			if got := runflow.ModelErrorReason(err); got != reasonToolCallsPartial {
				t.Fatalf("reason = %q; want %q", got, reasonToolCallsPartial)
			}
			if len(projection.ToolCalls) != 0 {
				t.Fatalf("tool calls = %+v; want none", projection.ToolCalls)
			}
		})
	}
}

func TestReadDispatchStreamLostStreamDoesNotFabricateToolCalls(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) +
		testToolCallFrame(call, 0, "call_a", "read_file", `{"path":"a`)
	projection, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if !errors.Is(err, errStreamLost) {
		t.Fatalf("err = %v; want errStreamLost", err)
	}
	if len(projection.ToolCalls) != 0 {
		t.Fatalf("tool calls = %+v; a lost stream must not yield proposals", projection.ToolCalls)
	}
}

func TestReadDispatchStreamInterruptedStreamDoesNotFabricateToolCalls(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) +
		testToolCallFrame(call, 0, "call_a", "read_file", `{"path":"a.txt"}`) +
		testInterruptedFrame(call, "stream_truncated")
	projection, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if got := runflow.ModelErrorReason(err); got != "stream_truncated" {
		t.Fatalf("reason = %q; want stream_truncated", got)
	}
	if len(projection.ToolCalls) != 0 {
		t.Fatalf("tool calls = %+v; an interrupted stream must not yield proposals", projection.ToolCalls)
	}
}

func TestReadDispatchStreamToolCallProtocolViolations(t *testing.T) {
	call := testCall(testRunID)
	tests := []struct {
		name   string
		stream string
	}{
		{"tool call before started", testToolCallFrame(call, 0, "call_a", "read_file", "{}") + testCompletedReasonFrame(call, "tool_calls")},
		{"tool call without payload", testStartedFrame(call) + testFrame("tool_call.delta", testEventData(call, "tool_call.delta", nil)) + testCompletedReasonFrame(call, "tool_calls")},
		{"tool call index out of range", testStartedFrame(call) + testToolCallFrame(call, maxProjectedToolCalls, "call_a", "read_file", "{}") + testCompletedReasonFrame(call, "tool_calls")},
		{"id changes mid-stream", testStartedFrame(call) + testToolCallFrame(call, 0, "call_a", "read_file", "") + testToolCallFrame(call, 0, "call_b", "", "{}") + testCompletedReasonFrame(call, "tool_calls")},
		{"name changes mid-stream", testStartedFrame(call) + testToolCallFrame(call, 0, "", "read_file", "") + testToolCallFrame(call, 0, "", "search_text", "{}") + testCompletedReasonFrame(call, "tool_calls")},
		{"tool calls without fragments", testStartedFrame(call) + testCompletedReasonFrame(call, "tool_calls")},
		{"tool call payload on a content event", testStartedFrame(call) + testFrame("content.delta", testEventData(call, "content.delta", map[string]any{"delta": "x", "tool_call": map[string]any{"index": 0}})) + testCompletedReasonFrame(call, "stop")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			projection, err := readDispatchStream(strings.NewReader(tc.stream), call, nil)
			if err == nil {
				t.Fatal("readDispatchStream = nil; want a protocol or partial failure")
			}
			if len(projection.ToolCalls) != 0 {
				t.Fatalf("tool calls = %+v; a violation must not yield proposals", projection.ToolCalls)
			}
		})
	}
}
