// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// Bounded, client-visible failure classes. A provider message, credential or
// transport detail never becomes one of these strings.
const (
	reasonModelUnavailable   = "model_unavailable"
	reasonInvalidInput       = "invalid_input"
	reasonUnsupportedContent = "unsupported_content"
	reasonRequestBuild       = "request_build_failed"
	reasonCallConflict       = "call_conflict"
	reasonRouterUnavailable  = "router_unavailable"
	reasonDispatchRejected   = "dispatch_rejected"
	reasonDispatchUnknown    = "dispatch_unknown"
	reasonProtocolError      = "protocol_error"
	reasonDeadlineExceeded   = "deadline_exceeded"
	reasonStreamLost         = "stream_lost"
	reasonStorageError       = "storage_error"
	reasonStopUnconfirmed    = "stop_unconfirmed"
	reasonCanceled           = "canceled"
	reasonThinkingInvalid    = "thinking_config_invalid"
	// reasonReasoningHistoryUnavailable is the local fail-closed reason for an
	// enabled-thinking tool history with missing, empty or non-provenance
	// reasoning.
	reasonReasoningHistoryUnavailable = "reasoning_history_unavailable"
	reasonModelBindingMismatch        = "model_binding_mismatch"
	maxRecordedCalls                  = 1024
)

// Adapter is the Agent's runflow.Model implementation for the Router managed
// model chain. It is safe for concurrent use. One adapter instance is shared by
// every turn of the process; one model round is one managed call, so a turn
// that continues after a tool round makes one managed call per round with a
// distinct managed-call identity.
type Adapter struct {
	cfg     Config
	baseURL string
	now     func() time.Time

	mu    sync.Mutex
	seen  map[callIdentity]struct{}
	order []callIdentity
}

var _ runflow.Model = (*Adapter)(nil)

// ModelIdentity exposes the configured requested model and protocol to the run
// service so the immutable binding is persisted with every controlled round.
func (a *Adapter) ModelIdentity() runflow.ModelIdentity {
	return runflow.ModelIdentity{RequestedModel: a.cfg.Model, Protocol: runflow.ModelProtocolOpenAIChat}
}

var _ runflow.ModelIdentitySource = (*Adapter)(nil)

// NewAdapter validates the fixed Router connection configuration and returns a
// fail-closed adapter. It performs no I/O.
func NewAdapter(cfg Config) (*Adapter, error) {
	normalized, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	return &Adapter{
		cfg:     normalized,
		baseURL: normalized.BaseURL,
		now:     time.Now,
		seen:    make(map[callIdentity]struct{}),
	}, nil
}

// preparedTurn is one immutable managed call: its identity and the exact start
// envelope bytes used for both P1 admission and dispatch.
type preparedTurn struct {
	call     callIdentity
	envelope []byte
	thinking runflow.ThinkingSnapshot
}

// Generate implements runflow.Model over the Router managed-call surface:
//
//  1. build the provider request and the start envelope once from the
//     already-admitted input;
//  2. claim the per-call single-flight slot (a second dispatch of the same call
//     is refused locally with zero Router requests);
//  3. P1-admit the call with that exact envelope;
//  4. dispatch the same envelope bytes and project content.delta into emit;
//  5. classify the single terminal event into completed / stopped / failed /
//     unknown without ever forwarding provider frames or claiming a provider
//     stop or a settled cost.
func (a *Adapter) Generate(ctx context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	prepared, err := a.prepare(req)
	if err != nil {
		return runflow.GenerateResult{}, err
	}
	if err := a.claim(prepared.call); err != nil {
		return runflow.GenerateResult{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()

	// A Stop accepted before any dispatch means no managed call is sent at all.
	if stopped(req.Stop) {
		return runflow.GenerateResult{}, runflow.ErrStopRequested
	}

	// P1 admission proves the Router committed the logical call. It sends no
	// provider request; dispatch is the only path to the provider.
	if err := a.admit(ctx, prepared.envelope); err != nil {
		return runflow.GenerateResult{}, admissionFailure(err)
	}
	if stopped(req.Stop) {
		return runflow.GenerateResult{}, runflow.ErrStopRequested
	}

	dctx, dcancel := context.WithCancel(ctx)
	defer dcancel()
	progress := newStopProgress()
	go a.watchStop(dctx, dcancel, req.Stop, prepared.call, progress)

	resp, err := a.dispatch(dctx, prepared.envelope)
	if err != nil {
		return runflow.GenerateResult{}, dispatchFailure(err)
	}
	defer func() { _ = resp.Body.Close() }()

	projection, streamErr := readDispatchStreamWithReasoning(resp.Body, prepared.call, prepared.thinking.Enabled(), emit)
	// ToolCalls is non-empty only when the completed stream proved complete
	// proposals. A partial, truncated or interrupted stream keeps the slice
	// empty and classifyStream reports the unconfirmed outcome instead.
	result := runflow.GenerateResult{
		Text: projection.Text, ToolCalls: projection.ToolCalls,
		FinishReason: projection.FinishReason, RequestedModel: a.cfg.Model,
		ServedModel: projection.ServedModel, SystemFingerprint: projection.SystemFingerprint,
	}
	if projection.ReasoningPresent {
		result.ReasoningContent = projection.ReasoningContent
		result.ReasoningPresent = true
		result.ReasoningProvenance = runflow.ReasoningProvenanceProvider
	}
	switch {
	case projection.UsageReported:
		result.Usage = tokenUsageFrom(projection.Usage)
		if !prepared.thinking.Enabled() {
			// C8: a disabled run carries no reasoning metadata even if the
			// upstream injected reasoning or a reasoning-token breakdown.
			result.Usage.ReasoningTokens = nil
		}
		result.UsageStatus = runflow.UsageStatusReported
	case streamErr != nil:
		result.UsageStatus = runflow.UsageStatusUnsettled
	default:
		result.UsageStatus = runflow.UsageStatusUnknown
	}
	if streamErr == nil && projection.RequestedModel != "" && projection.RequestedModel != a.cfg.Model {
		return result, modelFailure(reasonModelBindingMismatch, nil)
	}
	return result, a.classifyStream(ctx, prepared.call, req.Stop, progress, streamErr)
}

// tokenUsageFrom maps the projected usage with pointer presence preserved:
// an unreported field stays nil and an explicit zero stays zero.
// reasoning_tokens is a breakdown of completion_tokens and is not added again.
func tokenUsageFrom(usage eventUsageJSON) *runflow.TokenUsage {
	out := &runflow.TokenUsage{}
	copyCount := func(src *int64) *int64 {
		if src == nil {
			return nil
		}
		value := *src
		return &value
	}
	out.PromptTokens = copyCount(usage.PromptTokens)
	out.CompletionTokens = copyCount(usage.CompletionTokens)
	out.TotalTokens = copyCount(usage.TotalTokens)
	out.PromptCacheHitTokens = copyCount(usage.PromptCacheHitTokens)
	out.PromptCacheMissTokens = copyCount(usage.PromptCacheMissTokens)
	if usage.PromptTokensDetails != nil {
		out.CachedTokens = copyCount(usage.PromptTokensDetails.CachedTokens)
	}
	if usage.CompletionTokensDetails != nil {
		out.ReasoningTokens = copyCount(usage.CompletionTokensDetails.ReasoningTokens)
	}
	return out
}

// prepare validates the admitted input value and builds the one provider request
// and start envelope of the call. No Router request is sent here.
func (a *Adapter) prepare(req runflow.GenerateRequest) (preparedTurn, error) {
	input := req.Input
	if req.RunID == "" || req.Round < 0 || input.OperationID == "" || input.Scope == "" || input.Session == "" {
		return preparedTurn{}, modelFailure(reasonInvalidInput, nil)
	}
	if req.SessionID != "" && input.Session != req.SessionID {
		return preparedTurn{}, modelFailure(reasonInvalidInput, nil)
	}
	if input.Content.Kind != sessioninput.ContentKindBody || input.Content.Text == "" {
		// A content reference is not resolvable here and M1 has no tool or
		// reference machinery; it is refused, never guessed.
		return preparedTurn{}, modelFailure(reasonUnsupportedContent, nil)
	}
	thinking, err := req.Thinking.Normalized()
	if err != nil {
		return preparedTurn{}, modelFailure(reasonThinkingInvalid, err)
	}
	// The first round is exactly the M1 request when thinking is disabled. A
	// continued round replays the earlier assistant tool_calls and their paired
	// results (plus reasoning under enabled thinking) so the provider receives
	// a valid Chat history rather than the admitted text alone.
	chatRequest, err := buildChatRequestWithThinkingBlocks(a.cfg.Model, input.Content.Text, req.ToolBatches, req.ToolDefinitions, req.DerivedSegments, thinking, req.SkillBlocks)
	if err != nil {
		if errors.Is(err, errInvalidThinking) {
			return preparedTurn{}, modelFailure(reasonThinkingInvalid, err)
		}
		if errors.Is(err, errReasoningHistoryUnavailable) {
			return preparedTurn{}, modelFailure(reasonReasoningHistoryUnavailable, err)
		}
		return preparedTurn{}, modelFailure(reasonRequestBuild, err)
	}
	call := callIdentity{
		Namespace:  string(input.Scope),
		Generation: devGeneration,
		CallID:     callIDForRound(string(req.RunID), req.Round),
	}
	// Development-only opaque binding references: non-empty immutable values
	// derived from the admitted input identity, not resolved against a trusted
	// source. Assembly-criteria consumption is not implemented; it gets an
	// interface when a real caller lands, not a speculative seam.
	binding := bindingJSON{
		ResponsibilityRef:      "dev-responsibility/" + string(input.Scope),
		ResourceArrangementRef: "dev-resource-arrangement/" + string(input.Session),
		AssemblyRef:            "dev-assembly/" + input.OperationID,
	}
	envelope, err := buildStartEnvelope(call, chatRequest, binding, a.now().Add(a.cfg.Timeout))
	if err != nil {
		return preparedTurn{}, modelFailure(reasonRequestBuild, err)
	}
	return preparedTurn{call: call, envelope: envelope, thinking: thinking}, nil
}

// claim takes the per-call single-flight slot. It keeps a bounded memory of used
// call identities so a repeat dispatch of the same call is refused locally and
// creates no second attempt.
func (a *Adapter) claim(call callIdentity) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.seen[call]; exists {
		return modelFailure(reasonCallConflict, nil)
	}
	a.seen[call] = struct{}{}
	a.order = append(a.order, call)
	for len(a.order) > maxRecordedCalls {
		delete(a.seen, a.order[0])
		a.order = a.order[1:]
	}
	return nil
}

// classifyStream maps a processed dispatch stream to the runflow model outcome.
// Completed/failed/unknown terminal events are authoritative; a locally induced
// cancellation is attributed to Stop only when the Router accepted the Stop.
func (a *Adapter) classifyStream(ctx context.Context, call callIdentity, stop <-chan struct{}, progress *stopProgress, streamErr error) error {
	var emitErr *emitFailure
	switch {
	case streamErr == nil:
		return nil
	case errors.Is(streamErr, errStoppedByRouter):
		return runflow.ErrStopRequested
	case errors.As(streamErr, &emitErr):
		// The run's own storage failed while a provider call was in flight;
		// cancel it best-effort. This is a local failure, not a provider result.
		a.stopUpstream(call)
		return modelFailure(reasonStorageError, emitErr.err)
	}
	if isModelError(streamErr) {
		// The Router delivered a terminal failure or an unconfirmed outcome.
		return streamErr
	}
	if errors.Is(streamErr, errProtocol) {
		// A malformed projection is an explicit local protocol failure, never
		// a silent success and never an unconfirmed provider outcome.
		return modelFailure(reasonProtocolError, streamErr)
	}
	// A stopped dispatch can end as a lost stream before the stop response is
	// processed locally. Give the single in-flight stop request a bounded moment
	// to settle so an accepted stop is never misreported as stream_lost.
	if stopped(stop) && !progress.finished() {
		progress.waitSettled(stopTimeout)
	}
	if progress.requested() {
		return runflow.ErrStopRequested
	}
	if progress.unknown() {
		return modelUnknown(reasonStopUnconfirmed, streamErr)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return modelFailure(reasonDeadlineExceeded, streamErr)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		if stopped(stop) {
			return runflow.ErrStopRequested
		}
		return modelUnknown(reasonCanceled, streamErr)
	}
	// The dispatch request was sent but no terminal event arrived: the outcome is
	// unconfirmed, never success and never a confirmed failure.
	return modelUnknown(reasonStreamLost, streamErr)
}

// watchStop turns an accepted Stop into one Router stop request. It cancels the
// dispatch connection only after the Router accepted the cancel; when the Router
// reports the call already finished, the stream is left to deliver its terminal
// event so a completed call is never rewritten as stopped.
func (a *Adapter) watchStop(dctx context.Context, cancel context.CancelFunc, stop <-chan struct{}, call callIdentity, progress *stopProgress) {
	if stop == nil {
		return
	}
	select {
	case <-stop:
	case <-dctx.Done():
		return
	}
	sctx, scancel := context.WithTimeout(context.WithoutCancel(dctx), stopTimeout)
	defer scancel()
	result, err := a.requestStop(sctx, call)
	progress.record(result, err)
	if err != nil || result != stopAlreadyFinished {
		cancel()
	}
}

// stopUpstream is a best-effort cancel used when the run itself fails while a
// provider call may be in flight. Its result is never reported as a turn outcome.
func (a *Adapter) stopUpstream(call callIdentity) {
	ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	_, _ = a.requestStop(ctx, call)
}

// stopProgress records the single in-flight stop outcome so the stream
// classifier can attribute a locally induced cancellation honestly.
type stopProgress struct {
	mu     sync.Mutex
	result string
	err    error
	done   bool
	doneCh chan struct{}
}

func newStopProgress() *stopProgress {
	return &stopProgress{doneCh: make(chan struct{})}
}

func (p *stopProgress) record(result string, err error) {
	p.mu.Lock()
	p.result = result
	p.err = err
	p.done = true
	p.mu.Unlock()
	close(p.doneCh)
}

// finished reports whether the stop request already returned.
func (p *stopProgress) finished() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done
}

// waitSettled waits at most d for the stop request to return.
func (p *stopProgress) waitSettled(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-p.doneCh:
	case <-timer.C:
	}
}

// requested reports that the Router accepted a cancel request.
func (p *stopProgress) requested() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done && p.err == nil && p.result == stopRequested
}

// unknown reports that the stop request itself could not be confirmed.
func (p *stopProgress) unknown() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done && (p.err != nil || p.result == stopUnknownResult)
}

// stopped reports whether the run's Stop signal was already closed.
func stopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// isModelError reports whether err is one of this package's classified model
// failures/unknowns.
func isModelError(err error) bool {
	var me *runflow.ModelError
	return errors.As(err, &me)
}

func modelFailure(reason string, cause error) error {
	var diagErr *ProjectionDiagnosticError
	if errors.As(cause, &diagErr) && len(diagErr.Diagnostics) > 0 {
		return runflow.NewModelFailureWithDiagnostics(reason, cause, managedDiagnostics(diagErr.Diagnostics))
	}
	return runflow.NewModelFailure(reason, cause)
}

// managedDiagnostics converts the adapter's already-validated bounded
// diagnostics into the shareable runflow metadata. Only the bounded
// path/length/sha256 fields are copied; no raw response value exists here.
func managedDiagnostics(diagnostics []ProjectionDiagnostic) []runflow.ModelDiagnostic {
	out := make([]runflow.ModelDiagnostic, 0, len(diagnostics))
	for _, diag := range diagnostics {
		out = append(out, runflow.ModelDiagnostic{
			Path: diag.Path, Length: diag.Length, SHA256: diag.SHA256,
		})
	}
	return out
}

func modelUnknown(reason string, cause error) error {
	return runflow.NewModelUnknown(reason, cause)
}

// admissionFailure classifies a P1 admission failure. The Router sent no
// provider request on every path that reaches this point.
func admissionFailure(err error) error {
	var rej *routerRejection
	if errors.As(err, &rej) {
		return modelFailure(admissionReason(rej.Code), nil)
	}
	return modelFailure(reasonRouterUnavailable, err)
}

func admissionReason(code string) string {
	switch code {
	case "not_admitted":
		return "admission_not_admitted"
	case "binding_conflict":
		return "admission_binding_conflict"
	case "configuration_unavailable":
		return "configuration_unavailable"
	case "recording_unavailable":
		return "router_storage_unavailable"
	case "unauthenticated":
		return "router_unauthenticated"
	case "verification_unavailable":
		return "router_unavailable"
	case "unsupported_contract", "unsupported_protocol":
		return "unsupported_contract"
	case "invalid_envelope":
		return "invalid_envelope"
	case "invalid_response", "admission_rejected", "admission_unconfirmed":
		return "admission_rejected"
	case "internal_error":
		return "router_internal_error"
	default:
		return "admission_rejected"
	}
}

// dispatchFailure classifies a dispatch start failure. A complete Router error
// envelope proves the dispatch was rejected before any provider send; a
// transport failure does not prove that, so it is reported as unknown.
func dispatchFailure(err error) error {
	var rej *routerRejection
	switch {
	case errors.As(err, &rej):
		if rej.Unknown || rej.Code == "protocol_error" {
			return modelUnknown(reasonDispatchUnknown, err)
		}
		if rej.Status == http.StatusGatewayTimeout || rej.Status == http.StatusRequestTimeout {
			return modelFailure(reasonDeadlineExceeded, err)
		}
		switch rej.Code {
		case "configuration_unavailable":
			return modelFailure("configuration_unavailable", nil)
		case "not_admitted":
			return modelFailure("dispatch_not_admitted", nil)
		case "dispatch_conflict":
			return modelFailure("dispatch_conflict", nil)
		case "binding_conflict":
			return modelFailure("dispatch_binding_conflict", nil)
		case "recording_unavailable":
			return modelFailure("router_storage_unavailable", nil)
		case "unsupported_contract":
			return modelFailure("unsupported_contract", nil)
		case "internal_error":
			return modelFailure("router_internal_error", nil)
		default:
			return modelFailure(reasonDispatchRejected, nil)
		}
	default:
		return modelUnknown(reasonDispatchUnknown, err)
	}
}

// Unavailable is a fail-closed runflow.Model used when the Router connection
// configuration is absent or unusable. It performs no I/O and never falls back
// to a fake model.
type Unavailable struct {
	cause error
}

// NewUnavailable returns a model that fails every turn closed. cause is kept
// internal; only a bounded reason reaches the turn event payload.
func NewUnavailable(cause error) *Unavailable { return &Unavailable{cause: cause} }

var _ runflow.Model = (*Unavailable)(nil)

// Generate implements runflow.Model without contacting the Router.
func (u *Unavailable) Generate(context.Context, runflow.GenerateRequest, func(string) error) (runflow.GenerateResult, error) {
	return runflow.GenerateResult{}, modelFailure(reasonModelUnavailable, u.cause)
}
