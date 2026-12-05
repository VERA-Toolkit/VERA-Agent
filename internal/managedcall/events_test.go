// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
)

func TestReadDispatchStreamCompleted(t *testing.T) {
	call := testCall(testRunID)
	stream := testStartedFrame(call) + testDeltaFrame(call, "hello ") + testDeltaFrame(call, "world") + testCompletedFrame(call)
	var deltas []string
	text, err := readDispatchStream(strings.NewReader(stream), call, func(d string) error {
		deltas = append(deltas, d)
		return nil
	})
	if err != nil {
		t.Fatalf("readDispatchStream: %v", err)
	}
	if text != "hello world" {
		t.Fatalf("text = %q; want %q", text, "hello world")
	}
	if strings.Join(deltas, "") != text {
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
	text, err := readDispatchStream(strings.NewReader(stream), call, nil)
	if err != nil {
		t.Fatalf("readDispatchStream: %v", err)
	}
	if text != "" {
		t.Fatalf("text = %q; want empty", text)
	}
}
