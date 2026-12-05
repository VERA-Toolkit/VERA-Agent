// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Event types of the VERA-owned projection. They are not the provider's SSE
// events: the provider stream, its usage facts and its error envelopes are
// consumed by the Router and never forwarded to this adapter or the Client.
const (
	eventCallStarted     = "call.started"
	eventContentDelta    = "content.delta"
	eventCallCompleted   = "call.completed"
	eventCallFailed      = "call.failed"
	eventCallInterrupted = "call.interrupted"
)

const (
	// maxSSELineBytes bounds one SSE line; maxStreamBytes bounds the accumulated
	// assistant text of one turn. Exceeding either is a protocol failure, never a
	// success.
	maxSSELineBytes = 1 << 20
	maxStreamBytes  = 32 << 20
)

// errStreamLost reports a dispatch stream that ended without the one terminal
// event. The call outcome is unconfirmed: it is never treated as success and
// never retried automatically.
var errStreamLost = errors.New("managedcall: dispatch stream ended without a terminal event")

// errStoppedByRouter reports a terminal call.interrupted carrying the Router's
// stop_requested reason. It still proves no provider-side effect was withdrawn
// and no cost was settled.
var errStoppedByRouter = errors.New("managedcall: the router reported the call interrupted by stop")

// errCanceledStream reports a terminal call.interrupted carrying the Router's
// request_canceled reason (the dispatch connection or a parent context was
// canceled). The caller decides whether a Stop or another cancellation caused it.
var errCanceledStream = errors.New("managedcall: the dispatch stream was canceled")

// emitFailure wraps an error returned by the run's delta sink. The run's own
// storage failed, which is not a provider outcome.
type emitFailure struct{ err error }

func (e *emitFailure) Error() string { return "managedcall: delta sink failed" }
func (e *emitFailure) Unwrap() error { return e.err }

// lineFeed joins multi-line SSE data fields. A package-level value (not a
// string literal escape) keeps the file free of control-character escapes.
var lineFeed = string(rune(10))

// sseFrame is one decoded SSE frame. Only the fields of the VERA projection are
// inspected; comments/heartbeats and unrelated SSE fields are skipped.
type sseFrame struct {
	Event string
	Data  string
	// sawData distinguishes an empty data field from an absent one.
	sawData bool
}

// readSSEFrame reads one frame from sc. io.EOF means the stream ended normally
// between frames; any other error is a transport/protocol failure.
func readSSEFrame(sc *bufio.Scanner) (sseFrame, error) {
	var frame sseFrame
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if frame.Event != "" || frame.sawData {
				return frame, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			// Comment/heartbeat: never an event, never a progress claim.
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			frame.Event = value
		case "data":
			if frame.sawData {
				frame.Data += lineFeed
			}
			frame.Data += value
			frame.sawData = true
		case "id", "retry":
			// Not part of the minimal projection; no replay/ack semantics are
			// claimed by this slice.
		}
	}
	if err := sc.Err(); err != nil {
		return sseFrame{}, err
	}
	if frame.Event != "" || frame.sawData {
		return frame, nil
	}
	return sseFrame{}, io.EOF
}

// dispatchEventJSON is one VERA-owned event of the projection. Optional fields
// are absent from events that do not carry them.
type dispatchEventJSON struct {
	Version            int                `json:"version"`
	Type               string             `json:"type"`
	Call               callJSON           `json:"call"`
	Delta              string             `json:"delta,omitempty"`
	FinishReason       string             `json:"finish_reason,omitempty"`
	Usage              *eventUsageJSON    `json:"usage,omitempty"`
	Knowledge          wireKnowledgeJSON  `json:"knowledge"`
	Reason             string             `json:"reason,omitempty"`
	Error              *wireErrorJSON     `json:"error,omitempty"`
	LocalPriceEstimate *eventEstimateJSON `json:"local_price_estimate,omitempty"`
}

// eventUsageJSON mirrors the provider usage the Router may report. The Agent
// does not forward or act on it; it decodes it only so a projection event with
// usage is not rejected as an unknown field.
type eventUsageJSON struct {
	PromptTokens        int64                    `json:"prompt_tokens"`
	CompletionTokens    int64                    `json:"completion_tokens"`
	TotalTokens         int64                    `json:"total_tokens"`
	PromptTokensDetails *promptTokensDetailsJSON `json:"prompt_tokens_details,omitempty"`
}

type promptTokensDetailsJSON struct {
	CachedTokens int64 `json:"cached_tokens"`
}

// eventEstimateJSON is the Router's clearly non-settled local price estimate.
// It is never treated as a bill or a confirmed cost.
type eventEstimateJSON struct {
	Currency       string `json:"currency"`
	Unit           string `json:"unit"`
	InputTokens    int64  `json:"input_tokens"`
	OutputTokens   int64  `json:"output_tokens"`
	InputMicroUSD  int64  `json:"input_micro_usd"`
	OutputMicroUSD int64  `json:"output_micro_usd"`
	TotalMicroUSD  int64  `json:"total_micro_usd"`
	Basis          string `json:"basis"`
	Settled        bool   `json:"settled"`
}

// decodeDispatchEvent validates one frame against the projected event contract
// and the call identity this adapter asked for.
func decodeDispatchEvent(frame sseFrame, want callIdentity) (*dispatchEventJSON, error) {
	if frame.Event == "" {
		return nil, errors.New("SSE frame has no event name")
	}
	if !frame.sawData {
		return nil, errors.New("SSE frame has no data")
	}
	var ev dispatchEventJSON
	if err := decodeStrict([]byte(frame.Data), &ev); err != nil {
		return nil, fmt.Errorf("invalid event payload: %w", err)
	}
	if ev.Version != 1 {
		return nil, fmt.Errorf("unsupported event version %d", ev.Version)
	}
	if ev.Type != frame.Event {
		return nil, fmt.Errorf("event name %q does not match payload type %q", frame.Event, ev.Type)
	}
	switch ev.Type {
	case eventCallStarted, eventContentDelta, eventCallCompleted, eventCallFailed, eventCallInterrupted:
	default:
		return nil, fmt.Errorf("unknown event type %q", ev.Type)
	}
	if ev.Call.Namespace != want.Namespace || ev.Call.Generation != want.Generation || ev.Call.CallID != want.CallID {
		return nil, errors.New("event call identity does not match the dispatched call")
	}
	if ev.Knowledge.P1 == "" || ev.Knowledge.Dispatch == "" || ev.Knowledge.Content == "" || ev.Knowledge.Cost == "" {
		return nil, errors.New("event knowledge is incomplete")
	}
	switch ev.Type {
	case eventCallFailed:
		if ev.Error == nil || ev.Error.Code == "" {
			return nil, errors.New("call.failed event has no error code")
		}
	case eventCallInterrupted:
		if ev.Reason == "" && (ev.Error == nil || ev.Error.Code == "") {
			return nil, errors.New("call.interrupted event has no reason")
		}
	}
	return &ev, nil
}

// terminalFailureReason maps a terminal event's Router code to a bounded reason.
// The provider's own message is never forwarded: only the class reaches the
// client-facing turn event.
func terminalFailureReason(ev *dispatchEventJSON) string {
	code := ""
	if ev.Error != nil {
		code = ev.Error.Code
	}
	if code == "" {
		code = ev.Reason
	}
	switch code {
	case "provider_error", "stream_truncated", "stream_incomplete", "decode_error", "deadline_exceeded", "internal_error":
		return code
	case "canceled", "request_canceled":
		return "canceled"
	default:
		return "provider_failure"
	}
}

// newSSEScanner returns the bound scanner used for one dispatch stream.
func newSSEScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxSSELineBytes)
	return sc
}

// readDispatchStream consumes one dispatch SSE stream and returns the assistant
// text that arrived. It enforces the event order: exactly one call.started
// first, content.delta only between the start and the terminal, exactly one
// terminal event last, and nothing after it. Any deviation is a protocol
// failure, never a synthesized success.
func readDispatchStream(r io.Reader, want callIdentity, emit func(string) error) (string, error) {
	sc := newSSEScanner(r)
	var text strings.Builder
	started := false
	total := 0
	for {
		frame, err := readSSEFrame(sc)
		if errors.Is(err, io.EOF) {
			return text.String(), errStreamLost
		}
		if err != nil {
			return text.String(), err
		}
		ev, err := decodeDispatchEvent(frame, want)
		if err != nil {
			return text.String(), fmt.Errorf("protocol error: %w", err)
		}
		switch ev.Type {
		case eventCallStarted:
			if started {
				return text.String(), errors.New("protocol error: duplicate call.started")
			}
			started = true
		case eventContentDelta:
			if !started {
				return text.String(), errors.New("protocol error: content.delta before call.started")
			}
			total += len(ev.Delta)
			if total > maxStreamBytes {
				return text.String(), errors.New("protocol error: stream exceeds the text bound")
			}
			text.WriteString(ev.Delta)
			if emit != nil {
				if err := emit(ev.Delta); err != nil {
					return text.String(), &emitFailure{err: err}
				}
			}
		case eventCallCompleted:
			if !started {
				return text.String(), errors.New("protocol error: call.completed before call.started")
			}
			if err := ensureStreamEnd(sc); err != nil {
				return text.String(), err
			}
			return text.String(), nil
		case eventCallFailed:
			if !started {
				return text.String(), errors.New("protocol error: call.failed before call.started")
			}
			return text.String(), modelFailure(terminalFailureReason(ev), nil)
		case eventCallInterrupted:
			if !started {
				return text.String(), errors.New("protocol error: call.interrupted before call.started")
			}
			switch ev.Reason {
			case "stop_requested":
				return text.String(), errStoppedByRouter
			case "request_canceled":
				return text.String(), errCanceledStream
			}
			return text.String(), modelFailure(terminalFailureReason(ev), nil)
		}
	}
}

// ensureStreamEnd rejects data after the terminal event. The Router closes the
// response after the terminal frame, so the next read is io.EOF.
func ensureStreamEnd(sc *bufio.Scanner) error {
	frame, err := readSSEFrame(sc)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	if frame.Event != "" || frame.sawData {
		return errors.New("protocol error: data after the terminal event")
	}
	return nil
}
