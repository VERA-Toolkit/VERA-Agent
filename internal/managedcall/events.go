// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// Event types of the VERA-owned projection. They are not the provider's SSE
// events: the provider stream, its usage facts and its error envelopes are
// consumed by the Router and never forwarded to this adapter or the Client.
const (
	eventCallStarted  = "call.started"
	eventContentDelta = "content.delta"
	// eventReasoningDelta is the Router's internal reasoning channel. It is
	// never a public Client event and its delta is never mixed into
	// content.delta; the adapter accumulates it separately.
	eventReasoningDelta = "reasoning.delta"
	// eventToolCallDelta is one Router-projected provider tool-call fragment.
	// It is not a complete proposal: this adapter aggregates fragments by index
	// and only returns complete proposals for a completed stream.
	eventToolCallDelta   = "tool_call.delta"
	eventCallCompleted   = "call.completed"
	eventCallFailed      = "call.failed"
	eventCallInterrupted = "call.interrupted"
)

// reasonToolCallsPartial is the bounded reason reported when a completed stream
// carried tool-call fragments that cannot be proven to be complete proposals.
// It is an unknown outcome, never a fabricated complete call and never success.
const reasonToolCallsPartial = "tool_calls_partial"

const (
	// maxSSELineBytes bounds one SSE line; maxStreamBytes bounds the accumulated
	// assistant text of one turn. Exceeding either is a protocol failure, never a
	// success.
	maxSSELineBytes = 1 << 20
	maxStreamBytes  = 32 << 20
	// maxProjectedToolCalls mirrors the Router's per-choice tool-call index
	// bound: an index outside it can never be a legal projection.
	maxProjectedToolCalls = 256
	// maxToolArgumentsBytes bounds the raw arguments of one accumulated
	// proposal; the runflow proposal bound is 16 KiB.
	maxToolArgumentsBytes = 16 << 10
)

// errProtocol is the sentinel for a malformed Router projection (unknown event,
// unknown semantic field, invalid reasoning completion and similar). It is a
// classified protocol_error failure, never a silent success or an unknown
// provider outcome.
var errProtocol = errors.New("protocol error")

// protocolError wraps errProtocol while preserving the "protocol error:" prefix
// of the existing diagnostics.
func protocolError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errProtocol}, args...)...)
}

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
	ToolCall           *toolCallJSON      `json:"tool_call,omitempty"`
	FinishReason       string             `json:"finish_reason,omitempty"`
	Usage              *eventUsageJSON    `json:"usage,omitempty"`
	Knowledge          wireKnowledgeJSON  `json:"knowledge"`
	Reason             string             `json:"reason,omitempty"`
	Error              *wireErrorJSON     `json:"error,omitempty"`
	LocalPriceEstimate *eventEstimateJSON `json:"local_price_estimate,omitempty"`
	// ReasoningContent is the optional full final provider reasoning on
	// call.completed (enabled thinking only). It must equal the accumulated
	// reasoning.delta fragments.
	ReasoningContent *string `json:"reasoning_content,omitempty"`
	// Transport metadata projected on call.completed when available.
	RequestedModel    string `json:"requested_model,omitempty"`
	ServedModel       string `json:"served_model,omitempty"`
	SystemFingerprint string `json:"system_fingerprint,omitempty"`
	// Diagnostics are bounded metadata (path/length/sha256, never raw values)
	// attached by the Router when unknown response fields caused an explicit
	// unsupported_response_field terminal failure.
	Diagnostics []projectionDiagnosticJSON `json:"diagnostics,omitempty"`
}

// projectionDiagnosticJSON is the bounded unsupported-field diagnostic the
// Router may attach to a terminal failure. It carries metadata only (never the
// raw field value) and is never written to a log or audit payload; the bounded
// metadata may be persisted only on the non-wire model.replied fact plane.
type projectionDiagnosticJSON struct {
	Path   string `json:"path"`
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

// ProjectionDiagnostic is the exported metadata view of one Router diagnostic.
type ProjectionDiagnostic struct {
	Path   string
	Length int64
	SHA256 string
}

// ProjectionDiagnosticError carries Router unsupported-field diagnostics as
// the internal cause of a classified model failure. Error() never includes raw
// field values, and the bounded metadata may be surfaced through the
// non-wire model.replied fact-plane diagnostics.
type ProjectionDiagnosticError struct {
	Diagnostics []ProjectionDiagnostic
}

func (e *ProjectionDiagnosticError) Error() string {
	return fmt.Sprintf("managedcall: router reported %d unsupported response field diagnostic(s)", len(e.Diagnostics))
}

// toolCallJSON is one tool-call fragment of the Router projection. ID, name and
// arguments are raw fragments; index is always present. This adapter never
// executes a tool and never treats one fragment as a complete proposal.
type toolCallJSON struct {
	Index      int    `json:"index"`
	ToolCallID string `json:"tool_call_id,omitempty"`
	Name       string `json:"name,omitempty"`
	Arguments  string `json:"arguments,omitempty"`
}

// eventUsageJSON mirrors the provider usage the Router may report. Pointer
// fields keep "not reported" distinct from a reported zero: a missing token
// count is unknown and is never silently turned into 0. CachedTokens is itself
// optional because prompt_tokens_details is optional in the projection. The
// top-level usage object stays strict: an unknown usage key is a protocol
// error rather than a silently ignored field.
type eventUsageJSON struct {
	PromptTokens        *int64                   `json:"prompt_tokens"`
	CompletionTokens    *int64                   `json:"completion_tokens"`
	TotalTokens         *int64                   `json:"total_tokens"`
	PromptTokensDetails *promptTokensDetailsJSON `json:"prompt_tokens_details,omitempty"`
	// CompletionTokensDetails carries reasoning_tokens and vendor breakdowns
	// such as safety_tokens. Every breakdown is already included in the
	// reported completion/total counts and is never added again.
	CompletionTokensDetails *completionTokensDetailsJSON `json:"completion_tokens_details,omitempty"`
	PromptCacheHitTokens    *int64                       `json:"prompt_cache_hit_tokens,omitempty"`
	PromptCacheMissTokens   *int64                       `json:"prompt_cache_miss_tokens,omitempty"`
}

// promptTokensDetailsJSON and completionTokensDetailsJSON are open objects:
// providers add vendor breakdown keys inside them that are already included in
// the reported counts. Known keys keep pointer presence; unknown keys are
// tolerated without being folded into any total.
type promptTokensDetailsJSON struct {
	CachedTokens *int64 `json:"cached_tokens"`
}

func (d *promptTokensDetailsJSON) UnmarshalJSON(data []byte) error {
	var known struct {
		CachedTokens *int64 `json:"cached_tokens"`
	}
	if err := json.Unmarshal(data, &known); err != nil {
		return err
	}
	d.CachedTokens = known.CachedTokens
	return nil
}

type completionTokensDetailsJSON struct {
	ReasoningTokens *int64 `json:"reasoning_tokens"`
	SafetyTokens    *int64 `json:"safety_tokens,omitempty"`
}

func (d *completionTokensDetailsJSON) UnmarshalJSON(data []byte) error {
	var known struct {
		ReasoningTokens *int64 `json:"reasoning_tokens"`
		SafetyTokens    *int64 `json:"safety_tokens"`
	}
	if err := json.Unmarshal(data, &known); err != nil {
		return err
	}
	d.ReasoningTokens = known.ReasoningTokens
	d.SafetyTokens = known.SafetyTokens
	return nil
}

// projectedUsageValue reads one optional projected token count. A missing
// field maps to 0 only for callers that keep the pre-existing value-shaped
// TokenUsage; new callers that must distinguish unknown use the pointer fields
// directly.
func projectedUsageValue(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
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
	if ev.Version != 1 && ev.Version != 2 {
		return nil, fmt.Errorf("unsupported event version %d", ev.Version)
	}
	if ev.Type != frame.Event {
		return nil, fmt.Errorf("event name %q does not match payload type %q", frame.Event, ev.Type)
	}
	switch ev.Type {
	case eventCallStarted, eventContentDelta, eventReasoningDelta, eventCallCompleted, eventCallFailed, eventCallInterrupted:
		if ev.ToolCall != nil {
			return nil, fmt.Errorf("event type %q carries a tool_call payload", ev.Type)
		}
	case eventToolCallDelta:
		if ev.ToolCall == nil {
			return nil, errors.New("tool_call.delta event has no tool_call payload")
		}
		if ev.ToolCall.Index < 0 || ev.ToolCall.Index >= maxProjectedToolCalls {
			return nil, fmt.Errorf("tool call index %d is out of range", ev.ToolCall.Index)
		}
	default:
		return nil, fmt.Errorf("unknown event type %q", ev.Type)
	}
	if ev.Call.Namespace != want.Namespace || ev.Call.Generation != want.Generation || ev.Call.CallID != want.CallID {
		return nil, errors.New("event call identity does not match the dispatched call")
	}
	if ev.Knowledge.P1 == "" || ev.Knowledge.Dispatch == "" || ev.Knowledge.Content == "" || ev.Knowledge.Cost == "" {
		return nil, errors.New("event knowledge is incomplete")
	}
	if err := validateProjectionExtras(&ev); err != nil {
		return nil, err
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

// validateProjectionExtras enforces the additive semantic field contract:
// reasoning_content belongs only to call.completed; usage and transport
// metadata belong to call.completed or to the provider-finish
// call.interrupted projection (bounded diagnostics only to terminal
// failures/interruptions).
func validateProjectionExtras(ev *dispatchEventJSON) error {
	if ev.ReasoningContent != nil && ev.Type != eventCallCompleted {
		return fmt.Errorf("event type %q carries reasoning_content", ev.Type)
	}
	completedOrInterrupted := ev.Type == eventCallCompleted || ev.Type == eventCallInterrupted
	if (ev.RequestedModel != "" || ev.ServedModel != "" || ev.SystemFingerprint != "") && !completedOrInterrupted {
		return fmt.Errorf("event type %q carries completed/interrupted-only transport metadata", ev.Type)
	}
	if ev.Usage != nil && !completedOrInterrupted {
		return fmt.Errorf("event type %q carries usage", ev.Type)
	}
	if len(ev.Diagnostics) > 0 {
		if ev.Type != eventCallFailed && ev.Type != eventCallInterrupted {
			return fmt.Errorf("event type %q carries diagnostics", ev.Type)
		}
		if err := validateProjectionDiagnostics(ev.Diagnostics); err != nil {
			return err
		}
	}
	return nil
}

const (
	maxProjectionDiagnostics    = 16
	maxProjectionDiagnosticPath = 256
	sha256HexLength             = 64
)

func validateProjectionDiagnostics(diags []projectionDiagnosticJSON) error {
	if len(diags) > maxProjectionDiagnostics {
		return fmt.Errorf("diagnostics count %d exceeds the bound", len(diags))
	}
	for i, diag := range diags {
		if diag.Path == "" || len(diag.Path) > maxProjectionDiagnosticPath {
			return fmt.Errorf("diagnostic %d has an invalid path", i)
		}
		if diag.Length < 0 {
			return fmt.Errorf("diagnostic %d has a negative length", i)
		}
		if !isLowerHexSHA256(diag.SHA256) {
			return fmt.Errorf("diagnostic %d has an invalid sha256", i)
		}
	}
	return nil
}

func isLowerHexSHA256(value string) bool {
	if len(value) != sha256HexLength {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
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
	case "provider_transport_error":
		// Only the structured Router transport classification may become the
		// retryable failure reason. It is mapped by exact code, never by
		// inspecting a provider message.
		return "provider_transport_error"
	case "provider_error", "stream_truncated", "stream_incomplete", "decode_error", "deadline_exceeded", "internal_error",
		"aborted", "insufficient_system_resource", "unsupported_response_field":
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

// dispatchProjection is the decoded result of one completed dispatch stream:
// the assistant text and the complete tool proposals, in index order. ToolCalls
// is empty unless the terminal event proved a complete set of proposals; a
// half-argument, truncated or interrupted stream never yields a tool call.
type dispatchProjection struct {
	Text      string
	ToolCalls []runflow.ToolCall
	// ReasoningContent is the accumulated reasoning of an enabled-thinking
	// call. ReasoningPresent is false for a disabled call (even if the Router
	// sent reasoning, which is discarded) or an enabled call with no reasoning.
	ReasoningContent    string
	ReasoningPresent    bool
	ReasoningProvenance string
	// FinishReason is the provider finish_reason the completed projection
	// reported. Normal turn/title paths keep their existing behavior; the
	// summary path requires "stop" and rejects every other value.
	FinishReason string
	// Usage is the provider usage the terminal call.completed event projected.
	// UsageReported records whether the terminal event carried a usage object
	// at all: false means unknown, never zero-filled.
	Usage eventUsageJSON
	// UsageReported distinguishes an absent usage object from a reported one.
	UsageReported bool
	// Knowledge is the terminal event's Knowledge axes, including cost state.
	Knowledge wireKnowledgeJSON
	// CostEstimate is the Router's optional, explicitly non-settled local price
	// estimate. nil means none was reported (unknown), never zero-filled.
	CostEstimate *eventEstimateJSON
	// Transport metadata projected on call.completed when available.
	RequestedModel    string
	ServedModel       string
	SystemFingerprint string
}

// readDispatchStream consumes one dispatch SSE stream and returns the assistant
// text and any complete tool proposals that arrived. It enforces the event
// order: exactly one call.started first, content.delta and tool_call.delta only
// between the start and the terminal, exactly one terminal event last, and
// nothing after it. Any deviation is a protocol failure, never a synthesized
// success.
//
// Tool-call fragments are aggregated by index. A completed stream returns a
// call only when its id, name and JSON-object arguments are all present and the
// terminal finish_reason is tool_calls; otherwise the outcome is reported as
// unknown(partial) and no call is fabricated.
func readDispatchStream(r io.Reader, want callIdentity, emit func(string) error) (dispatchProjection, error) {
	return readDispatchStreamWithReasoning(r, want, false, emit)
}

// readDispatchStreamWithReasoning is readDispatchStream with the run's
// immutable thinking mode. Under enabled thinking reasoning.delta fragments
// are accumulated separately from content; the completed event's
// reasoning_content must equal the accumulation. Under disabled thinking any
// reasoning the Router sends is discarded and never enters the projection.
func readDispatchStreamWithReasoning(r io.Reader, want callIdentity, reasoningEnabled bool, emit func(string) error) (dispatchProjection, error) {
	state := &dispatchStreamState{
		sc: newSSEScanner(r), want: want, reasoningEnabled: reasoningEnabled,
		emit: emit, toolCalls: newToolCallSet(),
	}
	return state.run()
}

// dispatchStreamState is the bounded accumulator of one dispatch SSE stream.
// It keeps assistant text and reasoning separate and enforces the event order.
type dispatchStreamState struct {
	sc               *bufio.Scanner
	want             callIdentity
	reasoningEnabled bool
	emit             func(string) error
	text             strings.Builder
	reasoning        strings.Builder
	reasoningTotal   int
	total            int
	toolCalls        *toolCallSet
	started          bool
}

func (s *dispatchStreamState) fail(err error) (dispatchProjection, error) {
	return dispatchProjection{Text: s.text.String()}, err
}

// run reads one frame at a time until the one terminal event or a failure.
func (s *dispatchStreamState) run() (dispatchProjection, error) {
	for {
		frame, err := readSSEFrame(s.sc)
		if errors.Is(err, io.EOF) {
			return s.fail(errStreamLost)
		}
		if err != nil {
			return s.fail(err)
		}
		ev, err := decodeDispatchEvent(frame, s.want)
		if err != nil {
			return s.fail(protocolError("%w", err))
		}
		done, projection, err := s.handleEvent(ev)
		if done {
			return projection, err
		}
		if err != nil {
			return s.fail(err)
		}
	}
}

// handleEvent applies one decoded non-terminal event or completes the stream.
func (s *dispatchStreamState) handleEvent(ev *dispatchEventJSON) (bool, dispatchProjection, error) {
	var zero dispatchProjection
	switch ev.Type {
	case eventCallStarted:
		if s.started {
			return false, zero, protocolError("duplicate call.started")
		}
		s.started = true
	case eventContentDelta:
		if !s.started {
			return false, zero, protocolError("content.delta before call.started")
		}
		s.total += len(ev.Delta)
		if s.total > maxStreamBytes {
			return false, zero, protocolError("stream exceeds the text bound")
		}
		s.text.WriteString(ev.Delta)
		if s.emit != nil {
			if err := s.emit(ev.Delta); err != nil {
				return false, zero, &emitFailure{err: err}
			}
		}
	case eventReasoningDelta:
		if !s.started {
			return false, zero, protocolError("reasoning.delta before call.started")
		}
		if !s.reasoningEnabled {
			// C8: disabled thinking never projects, emits or persists
			// upstream reasoning; the event is explicitly discarded.
			return false, zero, nil
		}
		s.reasoningTotal += len(ev.Delta)
		if s.reasoningTotal > maxStreamBytes {
			return false, zero, protocolError("reasoning stream exceeds the bound")
		}
		s.reasoning.WriteString(ev.Delta)
	case eventToolCallDelta:
		if !s.started {
			return false, zero, protocolError("tool_call.delta before call.started")
		}
		if err := s.toolCalls.add(ev.ToolCall); err != nil {
			return false, zero, protocolError("%w", err)
		}
	case eventCallCompleted:
		projection, err := s.complete(ev)
		return true, projection, err
	case eventCallFailed:
		if !s.started {
			return false, zero, protocolError("call.failed before call.started")
		}
		return true, dispatchProjection{Text: s.text.String()}, modelFailure(terminalFailureReason(ev), diagnosticCause(ev.Diagnostics))
	case eventCallInterrupted:
		projection, err := s.interrupted(ev)
		return true, projection, err
	}
	return false, zero, nil
}

// complete validates the completed terminal, tool-call completeness, reasoning
// presence and observed usage, and builds the projection.
func (s *dispatchStreamState) complete(ev *dispatchEventJSON) (dispatchProjection, error) {
	fail := func(err error) (dispatchProjection, error) {
		return dispatchProjection{Text: s.text.String()}, err
	}
	if !s.started {
		return fail(protocolError("call.completed before call.started"))
	}
	if err := ensureStreamEnd(s.sc); err != nil {
		return fail(err)
	}
	switch ev.FinishReason {
	case "aborted", "insufficient_system_resource":
		// C11: an explicit interrupted/incomplete finish reason is never
		// reported as a completed success or decode error.
		return fail(modelFailure(ev.FinishReason, nil))
	case "", "stop", "length", "content_filter", "tool_calls":
	default:
		return fail(protocolError("unsupported finish_reason %q", ev.FinishReason))
	}
	proposals, err := s.toolCalls.complete(ev.FinishReason)
	if err != nil {
		// The provider stream finished but the proposals cannot be proven
		// complete: report an unconfirmed outcome, never a fabricated call.
		return fail(err)
	}
	projection := dispatchProjection{
		Text: s.text.String(), ToolCalls: proposals, FinishReason: ev.FinishReason,
		Knowledge: ev.Knowledge, CostEstimate: ev.LocalPriceEstimate,
		RequestedModel: ev.RequestedModel, ServedModel: ev.ServedModel,
		SystemFingerprint: ev.SystemFingerprint,
	}
	if s.reasoningEnabled {
		if err := s.applyCompletedReasoning(&projection, ev.ReasoningContent); err != nil {
			return fail(err)
		}
	}
	if ev.Usage != nil {
		projection.Usage = *ev.Usage
		projection.UsageReported = true
	}
	return projection, nil
}

// applyCompletedReasoning enforces the projection v2 pointer-presence rule:
// a present reasoning_content (including explicit empty) must equal the
// accumulated reasoning.delta fragments; an absent key is allowed only when
// the accumulation is empty.
func (s *dispatchStreamState) applyCompletedReasoning(projection *dispatchProjection, final *string) error {
	accumulated := s.reasoning.String()
	if final == nil {
		if accumulated != "" {
			return protocolError("reasoning deltas were not confirmed by the final reasoning_content")
		}
		return nil
	}
	if *final != accumulated {
		return protocolError("final reasoning_content does not match the accumulated reasoning deltas")
	}
	projection.ReasoningContent = accumulated
	projection.ReasoningPresent = true
	projection.ReasoningProvenance = runflow.ReasoningProvenanceProvider
	return nil
}

// interrupted builds the provider-finish interrupted projection preserving the
// observed usage, local price estimate and model metadata while dropping any
// partial reasoning accumulation.
func (s *dispatchStreamState) interrupted(ev *dispatchEventJSON) (dispatchProjection, error) {
	if !s.started {
		return s.fail(protocolError("call.interrupted before call.started"))
	}
	switch ev.Reason {
	case "stop_requested":
		return s.fail(errStoppedByRouter)
	case "request_canceled":
		return s.fail(errCanceledStream)
	}
	projection := dispatchProjection{
		Text: s.text.String(), FinishReason: ev.FinishReason,
		Knowledge: ev.Knowledge, CostEstimate: ev.LocalPriceEstimate,
		RequestedModel: ev.RequestedModel, ServedModel: ev.ServedModel,
		SystemFingerprint: ev.SystemFingerprint,
	}
	if ev.Usage != nil {
		projection.Usage = *ev.Usage
		projection.UsageReported = true
	}
	return projection, modelFailure(terminalFailureReason(ev), diagnosticCause(ev.Diagnostics))
}

// diagnosticCause converts bounded Router diagnostics into the internal error
// cause of a classified model failure. Raw field values are never present.
func diagnosticCause(diags []projectionDiagnosticJSON) error {
	if len(diags) == 0 {
		return nil
	}
	out := make([]ProjectionDiagnostic, 0, len(diags))
	for _, diag := range diags {
		out = append(out, ProjectionDiagnostic{Path: diag.Path, Length: diag.Length, SHA256: diag.SHA256})
	}
	return &ProjectionDiagnosticError{Diagnostics: out}
}

// toolCallSet accumulates Router tool-call fragments by index. A fragment is
// never a proposal; only complete() may turn an aggregate into a ToolCall.
type toolCallSet struct {
	byIndex map[int]*toolCallAggregate
}

type toolCallAggregate struct {
	id   string
	name string
	args strings.Builder
}

func newToolCallSet() *toolCallSet {
	return &toolCallSet{byIndex: make(map[int]*toolCallAggregate)}
}

// add merges one fragment. A call id or name that changes mid-stream is a
// protocol failure; repeated identical values are accepted because the Router
// may project the same provider fragment more than once.
func (s *toolCallSet) add(fragment *toolCallJSON) error {
	if fragment == nil {
		return errors.New("tool_call.delta has no tool call")
	}
	call, ok := s.byIndex[fragment.Index]
	if !ok {
		call = &toolCallAggregate{}
		s.byIndex[fragment.Index] = call
	}
	if fragment.ToolCallID != "" {
		if call.id == "" {
			call.id = fragment.ToolCallID
		} else if call.id != fragment.ToolCallID {
			return fmt.Errorf("tool call %d changed its id mid-stream", fragment.Index)
		}
	}
	if fragment.Name != "" {
		if call.name == "" {
			call.name = fragment.Name
		} else if call.name != fragment.Name {
			return fmt.Errorf("tool call %d changed its name mid-stream", fragment.Index)
		}
	}
	if fragment.Arguments != "" {
		if call.args.Len()+len(fragment.Arguments) > maxToolArgumentsBytes {
			return fmt.Errorf("tool call %d arguments exceed %d bytes", fragment.Index, maxToolArgumentsBytes)
		}
		call.args.WriteString(fragment.Arguments)
	}
	return nil
}

// complete turns the accumulated fragments into complete proposals, in index
// order, but only when the terminal event proves them complete. Any missing id,
// name or JSON-object arguments returns an unknown(partial) outcome.
func (s *toolCallSet) complete(finishReason string) ([]runflow.ToolCall, error) {
	if len(s.byIndex) == 0 {
		if finishReason == "tool_calls" {
			return nil, protocolError("call.completed reports tool_calls without tool call fragments")
		}
		return nil, nil
	}
	if finishReason != "tool_calls" {
		return nil, modelUnknown(reasonToolCallsPartial,
			fmt.Errorf("finish_reason %q does not complete %d projected tool calls", finishReason, len(s.byIndex)))
	}
	indexes := make([]int, 0, len(s.byIndex))
	for index := range s.byIndex {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	proposals := make([]runflow.ToolCall, 0, len(indexes))
	for _, index := range indexes {
		call := s.byIndex[index]
		raw := call.args.String()
		if call.id == "" || call.name == "" {
			return nil, modelUnknown(reasonToolCallsPartial,
				fmt.Errorf("tool call %d is missing its id or name", index))
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &object); err != nil || object == nil {
			return nil, modelUnknown(reasonToolCallsPartial,
				fmt.Errorf("tool call %d arguments are not a complete JSON object", index))
		}
		proposals = append(proposals, runflow.ToolCall{
			ToolCallID: call.id,
			Tool:       call.name,
			Arguments:  json.RawMessage(raw),
		})
	}
	return proposals, nil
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
		return protocolError("data after the terminal event")
	}
	return nil
}
