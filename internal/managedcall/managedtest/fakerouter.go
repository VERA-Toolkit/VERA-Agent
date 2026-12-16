// SPDX-License-Identifier: Apache-2.0

// Package managedtest is a deterministic fake Router HTTP server for the
// development-only managed model chain (#262). It is test support only: no
// product entry point imports it, it contacts no provider and it holds no
// credential. It implements exactly the three managed-call operations the Agent
// adapter consumes so a managed turn can be exercised repeatably without a
// Router, PostgreSQL or a real DeepSeek credential.
package managedtest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

// The managed-call operations of Router #262.
const (
	PathAdmit    = "/vera/managed/v1/calls"
	PathDispatch = "/vera/managed/v1/calls/dispatch"
	PathStop     = "/vera/managed/v1/calls/stop"
)

// lineFeed separates SSE lines without embeddiing a control-character escape
// in the source.
var lineFeed = string(rune(10))

// Scenario scripts one fake Router. The zero values are a normal completed
// stream, a new P1 admission, a stop_requested stop result and no delays.
type Scenario struct {
	// Deltas are the assistant text fragments sent between call.started and the
	// terminal event.
	Deltas []string
	// ReasoningDeltas are the internal reasoning.delta fragments sent before
	// the content deltas. They model the Router's separate reasoning channel.
	ReasoningDeltas []string
	// ReasoningContent overrides the final reasoning_content on call.completed.
	// When nil and ReasoningDeltas is non-empty, the concatenation is sent
	// unless OmitReasoningContent is set.
	ReasoningContent *string
	// OmitReasoningContent omits the final reasoning_content even when
	// ReasoningDeltas were streamed (a malformed/legacy projection fixture).
	OmitReasoningContent bool
	// Transport metadata sent on call.completed when non-empty.
	RequestedModel    string
	ServedModel       string
	SystemFingerprint string
	// Usage overrides the default completed usage object. A non-nil map is
	// marshaled verbatim, so explicit zero counts and details can be modeled.
	Usage map[string]any
	// Diagnostics are attached to a failed/interrupted terminal event.
	Diagnostics []ScenarioDiagnostic
	// ProjectionVersion selects the SSE envelope version; zero means 1. A
	// scenario with version 2 models a v2-negotiating Router.
	ProjectionVersion int
	// InterruptedFacts models the provider-finish call.interrupted projection
	// (aborted / insufficient_system_resource): the usage, non-settled local
	// price estimate and requested/served model metadata already observed are
	// carried on the interrupted terminal event. It is never set for
	// stop_requested/canceled interruptions.
	InterruptedFacts bool
	// ToolCalls are projected tool-call fragments sent after the text deltas, in
	// stream order. Index may interleave. Empty fields are omitted from the
	// frame, mirroring the Router projection.
	ToolCalls []ToolCallDelta
	// FinishReason overrides the completed finish_reason. It defaults to
	// tool_calls when ToolCalls is non-empty and stop otherwise.
	FinishReason string
	// DeltaDelay is inserted before each delta; a dispatch that is stopped or
	// canceled during the delay returns early.
	DeltaDelay time.Duration
	// HoldStream pauses the dispatch stream after call.started and before the
	// first delta or terminal event. A test observes the hold point through
	// Router.HoldReached and ends it through Router.ReleaseHold or an accepted
	// Stop. A held dispatch that is stopped returns early without a terminal
	// event. A Router supports one hold; create a new Router for another.
	HoldStream bool
	// Terminal selects the terminal event: "completed" (default), "failed" or
	// "interrupted".
	Terminal string
	// FailureCode is the call.failed error code; it defaults to provider_error.
	FailureCode string
	// InterruptReason is the call.interrupted reason; it defaults to
	// stop_requested.
	InterruptReason string
	// DropAfterDeltas closes the response after the deltas without a terminal
	// event, which models a lost stream.
	DropAfterDeltas bool
	// OmitUsage omits the usage object from call.completed, modelling a
	// provider/projection that did not report usage (unknown, not zero).
	OmitUsage bool
	// OmitPriceEstimate omits the non-settled local price estimate from
	// call.completed, modelling an absent cost estimate (unknown, not zero).
	OmitPriceEstimate bool
	// StopResult is the stop operation result; it defaults to stop_requested.
	StopResult string
	// AdmissionStatus, when non-zero, rejects P1 admission with that HTTP status.
	AdmissionStatus int
	AdmissionCode   string
	// DispatchStatus, when non-zero, rejects dispatch with that HTTP status.
	DispatchStatus int
	DispatchCode   string
}

// ToolCallDelta is one tool-call fragment the fake Router projects. It is a
// fragment, not a complete proposal: the Agent must aggregate by index.
type ToolCallDelta struct {
	Index      int
	ToolCallID string
	Name       string
	Arguments  string
}

// ScenarioDiagnostic is one bounded unsupported-field diagnostic frame.
type ScenarioDiagnostic struct {
	Path   string `json:"path"`
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

// Router is a running fake Router server. Configure Scenario (or a per-round
// sequence) before making the first request; the scenario of a call is chosen
// at admission and reused for that call's dispatch and stop.
type Router struct {
	*httptest.Server

	mu               sync.Mutex
	scenario         Scenario
	sequence         []Scenario
	byCall           map[string]Scenario
	admits           int
	admins           [][]byte
	disps            [][]byte
	stops            [][]byte
	auths            []string
	paths            []string
	dispatchVersions []string
	stopCh           chan struct{}
	stopOnce         sync.Once

	holdReached chan struct{}
	holdRelease chan struct{}
	holdOnce    sync.Once
	releaseOnce sync.Once
}

// New starts a fake Router over an httptest server. Call Close when done.
func New() *Router {
	r := &Router{
		stopCh:      make(chan struct{}),
		holdReached: make(chan struct{}),
		holdRelease: make(chan struct{}),
		byCall:      make(map[string]Scenario),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PathAdmit, r.handleAdmission)
	mux.HandleFunc("POST "+PathDispatch, r.handleDispatch)
	mux.HandleFunc("POST "+PathStop, r.handleStop)
	mux.HandleFunc("/", r.handleUnknown)
	r.Server = httptest.NewServer(mux)
	return r
}

// Configure replaces the scenario. It must be called before the first request.
func (r *Router) Configure(s Scenario) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scenario = s
	r.sequence = nil
	r.byCall = make(map[string]Scenario)
}

// ConfigureSequence scripts a different scenario per admission, in order: the
// first admitted call gets sequence[0], the second sequence[1], and so on. A
// call beyond the sequence keeps the last scenario. It models the M2 multi-round
// path where one Agent turn makes one managed call per model round.
func (r *Router) ConfigureSequence(sequence []Scenario) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sequence = append([]Scenario(nil), sequence...)
	r.scenario = Scenario{}
	r.byCall = make(map[string]Scenario)
}

// assignScenario picks the scenario of the next admitted call and remembers it
// under the call id for the dispatch/stop of that same call.
func (r *Router) assignScenario(callID string) Scenario {
	r.mu.Lock()
	defer r.mu.Unlock()
	sc := r.scenario
	if len(r.sequence) > 0 {
		index := r.admits
		if index >= len(r.sequence) {
			index = len(r.sequence) - 1
		}
		sc = r.sequence[index]
	}
	r.admits++
	if callID != "" {
		r.byCall[callID] = sc
	}
	return sc
}

// scenarioFor returns the scenario assigned to one call at admission, falling
// back to the configured scenario for a call the fake never admitted.
func (r *Router) scenarioFor(callID string) Scenario {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sc, ok := r.byCall[callID]; ok {
		return sc
	}
	return r.scenario
}

func (r *Router) record(rq *http.Request, kind string, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paths = append(r.paths, rq.URL.Path)
	r.auths = append(r.auths, rq.Header.Get("Authorization"))
	if rq.URL.Path == PathDispatch {
		r.dispatchVersions = append(r.dispatchVersions, rq.Header.Get("X-VERA-Projection-Version"))
	}
	switch kind {
	case "admit":
		r.admins = append(r.admins, append([]byte(nil), body...))
	case "dispatch":
		r.disps = append(r.disps, append([]byte(nil), body...))
	case "stop":
		r.stops = append(r.stops, append([]byte(nil), body...))
	}
}

// DispatchProjectionVersions returns the X-VERA-Projection-Version header of
// every dispatch request in arrival order.
func (r *Router) DispatchProjectionVersions() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.dispatchVersions...)
}

// Counts reports how many admit/dispatch/stop operations were received.
func (r *Router) Counts() (admit, dispatch, stop int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.admins), len(r.disps), len(r.stops)
}

// AdmissionBodies returns a copy of every P1 admission body.
func (r *Router) AdmissionBodies() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.admins))
	for i := range r.admins {
		out[i] = append([]byte(nil), r.admins[i]...)
	}
	return out
}

// DispatchBodies returns a copy of every dispatch body.
func (r *Router) DispatchBodies() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.disps))
	for i := range r.disps {
		out[i] = append([]byte(nil), r.disps[i]...)
	}
	return out
}

// StopBodies returns a copy of every stop body.
func (r *Router) StopBodies() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.stops))
	for i := range r.stops {
		out[i] = append([]byte(nil), r.stops[i]...)
	}
	return out
}

// AuthHeaders returns every recorded Authorization header.
func (r *Router) AuthHeaders() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auths...)
}

// Paths returns every request path in arrival order, including the paths of
// refused or unknown requests.
func (r *Router) Paths() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

// SameEnvelope reports whether the only admission body and the only dispatch
// body are byte-identical, which is the managed-call original-bytes invariant.
func (r *Router) SameEnvelope() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.admins) != 1 || len(r.disps) != 1 {
		return false
	}
	return string(r.admins[0]) == string(r.disps[0])
}

// HoldReached returns a channel closed once a dispatch stream configured with
// HoldStream has sent call.started and reached its hold point. It stays open
// when the scenario does not set HoldStream.
func (r *Router) HoldReached() <-chan struct{} {
	return r.holdReached
}

// ReleaseHold ends a held dispatch stream so it can continue normally. It is
// idempotent and also safe to call when no stream is held.
func (r *Router) ReleaseHold() {
	r.releaseOnce.Do(func() { close(r.holdRelease) })
}

// holdDispatch blocks a held dispatch stream at the hold point. It reports
// false when the stream must end without a terminal event because a stop was
// accepted or the dispatch request was canceled.
func (r *Router) holdDispatch(rq *http.Request) bool {
	r.holdOnce.Do(func() { close(r.holdReached) })
	select {
	case <-r.holdRelease:
		return true
	case <-r.stopCh:
		return false
	case <-rq.Context().Done():
		return false
	}
}

// startDispatchStream writes the dispatch SSE headers and call.started frame,
// then applies the scripted stream hold. It reports false when a held stream
// must end early without a terminal event.
func (r *Router) startDispatchStream(w http.ResponseWriter, rq *http.Request, call map[string]string, sc Scenario) bool {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	writeSSEFrame(w, fl, "call.started", eventDataVersion(call, "call.started", knowledge("committed", "started", "open", "unknown"), nil, projectionVersion(sc)))
	if sc.HoldStream {
		return r.holdDispatch(rq)
	}
	return true
}

// callFromBody extracts the call identity of a request envelope. This is test
// support: a malformed fake request yields an empty identity rather than a
// panic.
func callFromBody(body []byte) map[string]string {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return map[string]string{}
	}
	var call map[string]string
	if err := json.Unmarshal(doc["call"], &call); err != nil {
		return map[string]string{}
	}
	return call
}

func knowledge(p1, dispatch, content, cost string) map[string]string {
	return map[string]string{"p1": p1, "dispatch": dispatch, "content": content, "cost": cost}
}

func eventData(call map[string]string, typ string, knowledge map[string]string, extra map[string]any) []byte {
	return eventDataVersion(call, typ, knowledge, extra, 1)
}

func projectionVersion(sc Scenario) int {
	if sc.ProjectionVersion == 0 {
		return 1
	}
	return sc.ProjectionVersion
}

func eventDataVersion(call map[string]string, typ string, knowledge map[string]string, extra map[string]any, version int) []byte {
	doc := map[string]any{
		"version":   version,
		"type":      typ,
		"call":      call,
		"knowledge": knowledge,
	}
	for k, v := range extra {
		doc[k] = v
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return []byte("{}")
	}
	return data
}

func writeSSEFrame(w http.ResponseWriter, fl http.Flusher, typ string, data []byte) {
	_, _ = w.Write([]byte("event: " + typ + lineFeed + "data: " + string(data) + lineFeed + lineFeed))
	if fl != nil {
		fl.Flush()
	}
}

func writeJSONBody(w http.ResponseWriter, status int, doc map[string]any) {
	data, _ := json.Marshal(doc)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (r *Router) handleUnknown(w http.ResponseWriter, rq *http.Request) {
	r.record(rq, "unknown", nil)
	http.NotFound(w, rq)
}

func (r *Router) handleAdmission(w http.ResponseWriter, rq *http.Request) {
	body := readBody(w, rq)
	if body == nil {
		return
	}
	r.record(rq, "admit", body)
	call := callFromBody(body)
	sc := r.assignScenario(call["call_id"])
	if sc.AdmissionStatus != 0 {
		code := sc.AdmissionCode
		if code == "" {
			code = "recording_unavailable"
		}
		writeJSONBody(w, sc.AdmissionStatus, map[string]any{
			"version": 1, "call": call, "result": "error",
			"knowledge": map[string]string{"p1": "unknown", "dispatch": "unknown", "content": "unknown", "cost": "unknown"},
			"receipt":   nil, "availability": "unknown", "ack": nil,
			"error": map[string]string{"code": code, "message": "fake router rejection"},
		})
		return
	}
	admittedAt := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	writeJSONBody(w, http.StatusCreated, map[string]any{
		"version": 1, "call": call, "result": "accepted",
		"knowledge":    map[string]string{"p1": "committed", "dispatch": "not_started", "content": "not_started", "cost": "not_started"},
		"receipt":      map[string]string{"receipt_id": "3f0e4a7c-1c2b-4c3d-8e9f-0000000000aa", "admitted_at": admittedAt, "admission": "new"},
		"availability": "available", "ack": nil, "error": nil,
	})
}

func (r *Router) handleDispatch(w http.ResponseWriter, rq *http.Request) {
	body := readBody(w, rq)
	if body == nil {
		return
	}
	r.record(rq, "dispatch", body)
	call := callFromBody(body)
	sc := r.scenarioFor(call["call_id"])
	if sc.DispatchStatus != 0 {
		code := sc.DispatchCode
		if code == "" {
			code = "configuration_unavailable"
		}
		writeJSONBody(w, sc.DispatchStatus, map[string]any{
			"version": 1, "call": call, "result": "error",
			"knowledge": map[string]string{"p1": "committed", "dispatch": "unknown", "content": "unknown", "cost": "unknown"},
			"receipt":   nil, "availability": "unknown", "ack": nil,
			"error": map[string]string{"code": code, "message": "fake router rejection"},
		})
		return
	}

	if !r.startDispatchStream(w, rq, call, sc) {
		return
	}
	fl, _ := w.(http.Flusher)
	version := projectionVersion(sc)

	for _, delta := range sc.ReasoningDeltas {
		if !r.waitDelta(rq, sc.DeltaDelay) {
			return
		}
		writeSSEFrame(w, fl, "reasoning.delta", eventDataVersion(call, "reasoning.delta", knowledge("committed", "started", "open", "unknown"), map[string]any{"delta": delta}, version))
	}
	for _, delta := range sc.Deltas {
		if !r.waitDelta(rq, sc.DeltaDelay) {
			return
		}
		writeSSEFrame(w, fl, "content.delta", eventDataVersion(call, "content.delta", knowledge("committed", "started", "open", "unknown"), map[string]any{"delta": delta}, version))
	}
	for _, toolCall := range sc.ToolCalls {
		if !r.waitDelta(rq, sc.DeltaDelay) {
			return
		}
		payload := map[string]any{"index": toolCall.Index}
		if toolCall.ToolCallID != "" {
			payload["tool_call_id"] = toolCall.ToolCallID
		}
		if toolCall.Name != "" {
			payload["name"] = toolCall.Name
		}
		if toolCall.Arguments != "" {
			payload["arguments"] = toolCall.Arguments
		}
		writeSSEFrame(w, fl, "tool_call.delta", eventDataVersion(call, "tool_call.delta", knowledge("committed", "started", "open", "unknown"), map[string]any{"tool_call": payload}, version))
	}
	if sc.DropAfterDeltas {
		return
	}
	switch sc.Terminal {
	case "", "completed":
		finishReason := sc.FinishReason
		if finishReason == "" {
			finishReason = "stop"
			if len(sc.ToolCalls) > 0 {
				finishReason = "tool_calls"
			}
		}
		completed := map[string]any{"finish_reason": finishReason}
		if !sc.OmitUsage {
			if sc.Usage != nil {
				completed["usage"] = sc.Usage
			} else {
				completed["usage"] = map[string]any{"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}
			}
		}
		if sc.RequestedModel != "" {
			completed["requested_model"] = sc.RequestedModel
		}
		if sc.ServedModel != "" {
			completed["served_model"] = sc.ServedModel
		}
		if sc.SystemFingerprint != "" {
			completed["system_fingerprint"] = sc.SystemFingerprint
		}
		if sc.ReasoningContent != nil {
			completed["reasoning_content"] = *sc.ReasoningContent
		} else if len(sc.ReasoningDeltas) > 0 && !sc.OmitReasoningContent {
			joined := ""
			for _, delta := range sc.ReasoningDeltas {
				joined += delta
			}
			completed["reasoning_content"] = joined
		}
		if !sc.OmitPriceEstimate {
			completed["local_price_estimate"] = map[string]any{
				"currency": "USD", "unit": "micro-USD", "input_tokens": 3, "output_tokens": 5,
				"input_micro_usd": 1, "output_micro_usd": 2, "total_micro_usd": 3,
				"basis": "fixed-local-price, not a provider bill", "settled": false,
			}
		}
		writeSSEFrame(w, fl, "call.completed", eventDataVersion(call, "call.completed", knowledge("committed", "started", "ended", "unknown"), completed, version))
	case "failed":
		code := sc.FailureCode
		if code == "" {
			code = "provider_error"
		}
		failed := map[string]any{"error": map[string]string{"code": code, "message": "fake provider failure detail"}}
		if len(sc.Diagnostics) > 0 {
			failed["diagnostics"] = sc.Diagnostics
		}
		writeSSEFrame(w, fl, "call.failed", eventDataVersion(call, "call.failed", knowledge("committed", "started", "unknown", "unknown"), failed, version))
	case "interrupted":
		reason := sc.InterruptReason
		if reason == "" {
			reason = "stop_requested"
		}
		interrupted := map[string]any{"reason": reason}
		if sc.FinishReason != "" {
			interrupted["finish_reason"] = sc.FinishReason
		}
		if len(sc.Diagnostics) > 0 {
			interrupted["diagnostics"] = sc.Diagnostics
		}
		if sc.InterruptedFacts {
			if !sc.OmitUsage {
				if sc.Usage != nil {
					interrupted["usage"] = sc.Usage
				} else {
					interrupted["usage"] = map[string]any{"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}
				}
			}
			if sc.RequestedModel != "" {
				interrupted["requested_model"] = sc.RequestedModel
			}
			if sc.ServedModel != "" {
				interrupted["served_model"] = sc.ServedModel
			}
			if sc.SystemFingerprint != "" {
				interrupted["system_fingerprint"] = sc.SystemFingerprint
			}
			if !sc.OmitPriceEstimate {
				interrupted["local_price_estimate"] = map[string]any{
					"currency": "USD", "unit": "micro-USD", "input_tokens": 3, "output_tokens": 5,
					"input_micro_usd": 1, "output_micro_usd": 2, "total_micro_usd": 3,
					"basis": "fixed-local-price, not a provider bill", "settled": false,
				}
			}
		}
		writeSSEFrame(w, fl, "call.interrupted", eventDataVersion(call, "call.interrupted", knowledge("committed", "started", "interrupted", "unknown"), interrupted, version))
	}
}

// waitDelta waits before one delta. It reports false when the dispatch should
// stop: a stop was accepted by the fake Router or the request was canceled.
func (r *Router) waitDelta(rq *http.Request, delay time.Duration) bool {
	if delay <= 0 {
		select {
		case <-r.stopCh:
			return false
		case <-rq.Context().Done():
			return false
		default:
			return true
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-r.stopCh:
		return false
	case <-rq.Context().Done():
		return false
	}
}

func (r *Router) handleStop(w http.ResponseWriter, rq *http.Request) {
	body := readBody(w, rq)
	if body == nil {
		return
	}
	r.record(rq, "stop", body)
	call := callFromBody(body)
	sc := r.scenarioFor(call["call_id"])
	result := sc.StopResult
	if result == "" {
		result = "stop_requested"
	}
	if result == "stop_requested" {
		r.stopOnce.Do(func() { close(r.stopCh) })
	}
	status := http.StatusOK
	if result == "stop_requested" {
		status = http.StatusAccepted
	}
	writeJSONBody(w, status, map[string]any{
		"version": 1, "call": call, "result": result,
		"knowledge": map[string]string{"p1": "committed", "dispatch": "started", "content": "open", "cost": "unknown"},
		"receipt":   nil, "availability": "available", "ack": nil, "error": nil,
	})
}

func readBody(w http.ResponseWriter, rq *http.Request) []byte {
	body, err := io.ReadAll(io.LimitReader(rq.Body, 1<<20))
	if err != nil {
		http.Error(w, "fake router: request body could not be read", http.StatusBadRequest)
		return nil
	}
	return body
}
