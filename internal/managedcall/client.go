// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Router operations of the development-only model chain (#262). They are
// additions on the managed-call surface, not a generic Chat Completions proxy:
// the Agent has no /chat/completions path and the Router has no such route.
const (
	pathAdmit    = "/vera/managed/v1/calls"
	pathDispatch = "/vera/managed/v1/calls/dispatch"
	pathStop     = "/vera/managed/v1/calls/stop"
)

const (
	protocolOpenAIChat = "openai-chat"

	// deadlineLayout is the exact managed-call wire deadline form: UTC RFC3339
	// with millisecond precision and a trailing Z.
	deadlineLayout = "2006-01-02T15:04:05.000Z"

	// maxWireBodyBytes bounds one non-stream Router response body.
	maxWireBodyBytes = 1 << 20

	// devGeneration is the fixed development-only generation of the managed
	// call identity. Router #262 deliberately implements no generation/epoch
	// control, and the Agent has no persisted generation scheme; this constant
	// gives the identity a canonical UUID v4 value without pretending to own
	// production generation semantics.
	devGeneration = "00000000-0000-4000-8000-000000000001"
)

// errTransport marks a Router HTTP exchange that produced no usable response, or
// a transport-level failure on the streaming request. The call may already have
// reached the Router, so such failures are reported as unknown, never retried.
var errTransport = errors.New("managedcall: router transport failed")

// routerRejection is a complete, classified Router refusal or a response that
// does not satisfy the development wire. Unknown is true when the response does
// not prove the affected action was not taken.
type routerRejection struct {
	Code    string
	Status  int
	Unknown bool
}

// Error implements error without echoing the response body.
func (e *routerRejection) Error() string {
	return fmt.Sprintf("managedcall: router rejected the operation (code=%s, status=%d)", e.Code, e.Status)
}

// callIdentity is the managed-call identity of one Agent turn. One turn is one
// logical call: namespace is the trusted scope, call_id is the durable run id,
// and generation is the fixed development generation.
type callIdentity struct {
	Namespace  string
	Generation string
	CallID     string
}

type callJSON struct {
	Namespace  string `json:"namespace"`
	Generation string `json:"generation"`
	CallID     string `json:"call_id"`
}

func (c callIdentity) json() callJSON {
	return callJSON{Namespace: c.Namespace, Generation: c.Generation, CallID: c.CallID}
}

type bindingJSON struct {
	ResponsibilityRef      string `json:"responsibility_ref"`
	ResourceArrangementRef string `json:"resource_arrangement_ref"`
	AssemblyRef            string `json:"assembly_ref"`
}

// startEnvelopeJSON is the managed-call start envelope. Exactly one instance is
// built per turn and its marshaled bytes are used for both P1 admission and
// dispatch, so the two requests cannot disagree about the original bytes.
type startEnvelopeJSON struct {
	Version    int         `json:"version"`
	Call       callJSON    `json:"call"`
	Protocol   string      `json:"protocol"`
	RequestB64 string      `json:"request_b64"`
	Binding    bindingJSON `json:"binding"`
	Deadline   *string     `json:"deadline"`
}

type stopEnvelopeJSON struct {
	Version int      `json:"version"`
	Call    callJSON `json:"call"`
}

// chatRequestJSON is the whitelisted OpenAI Chat Completions request the Agent
// builds from the admitted input. The Router strictly decodes these bytes,
// requires streaming, stream usage and explicitly disabled thinking, and sends
// them to the provider verbatim.
type chatRequestJSON struct {
	Model         string             `json:"model"`
	Messages      []chatMessageJSON  `json:"messages"`
	Stream        bool               `json:"stream"`
	StreamOptions *streamOptionsJSON `json:"stream_options,omitempty"`
	Thinking      *thinkingJSON      `json:"thinking,omitempty"`
}

type chatMessageJSON struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type streamOptionsJSON struct {
	IncludeUsage bool `json:"include_usage"`
}

type thinkingJSON struct {
	Type string `json:"type"`
}

// buildChatRequest builds the one provider request of a turn from the admitted
// input text. The bytes are built once; the envelope carries them base64-encoded
// and both admission and dispatch re-submit that same envelope.
func buildChatRequest(model, text string) ([]byte, error) {
	if model == "" {
		return nil, errors.New("managedcall: model is not configured")
	}
	if text == "" {
		return nil, errors.New("managedcall: admitted input text is empty")
	}
	return json.Marshal(chatRequestJSON{
		Model:         model,
		Messages:      []chatMessageJSON{{Role: "user", Content: text}},
		Stream:        true,
		StreamOptions: &streamOptionsJSON{IncludeUsage: true},
		Thinking:      &thinkingJSON{Type: "disabled"},
	})
}

// buildStartEnvelope builds the immutable start envelope once. The returned
// bytes are the exact body of both control requests, and the deadline is the
// immutable call deadline that bounds the provider call.
func buildStartEnvelope(call callIdentity, chatRequest []byte, binding bindingJSON, deadline time.Time) ([]byte, error) {
	dl := deadline.UTC().Format(deadlineLayout)
	return json.Marshal(startEnvelopeJSON{
		Version:    1,
		Call:       call.json(),
		Protocol:   protocolOpenAIChat,
		RequestB64: base64.StdEncoding.EncodeToString(chatRequest),
		Binding:    binding,
		Deadline:   &dl,
	})
}

// wire shapes of the managed-call responses this adapter consumes. Only the
// fields it actually reads are modeled; strict decoding still rejects any
// unknown field so a contract drift is a visible error rather than silent
// misreading.
type wireErrorJSON struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type wireKnowledgeJSON struct {
	P1       string `json:"p1"`
	Dispatch string `json:"dispatch"`
	Content  string `json:"content"`
	Cost     string `json:"cost"`
}

type wireReceiptJSON struct {
	ReceiptID  string `json:"receipt_id"`
	AdmittedAt string `json:"admitted_at"`
	Admission  string `json:"admission"`
}

type admitResponseJSON struct {
	Version      int               `json:"version"`
	Call         *callJSON         `json:"call"`
	Result       string            `json:"result"`
	Knowledge    wireKnowledgeJSON `json:"knowledge"`
	Receipt      *wireReceiptJSON  `json:"receipt"`
	Availability string            `json:"availability"`
	Ack          json.RawMessage   `json:"ack"`
	Error        *wireErrorJSON    `json:"error"`
}

type rejectionResponseJSON struct {
	Version      int               `json:"version"`
	Call         *callJSON         `json:"call"`
	Result       string            `json:"result"`
	Knowledge    wireKnowledgeJSON `json:"knowledge"`
	Availability string            `json:"availability"`
	Receipt      json.RawMessage   `json:"receipt"`
	Ack          json.RawMessage   `json:"ack"`
	Error        *wireErrorJSON    `json:"error"`
}

type stopResponseJSON struct {
	Version      int               `json:"version"`
	Call         *callJSON         `json:"call"`
	Result       string            `json:"result"`
	Knowledge    wireKnowledgeJSON `json:"knowledge"`
	Availability string            `json:"availability"`
	Receipt      json.RawMessage   `json:"receipt"`
	Ack          json.RawMessage   `json:"ack"`
	Error        *wireErrorJSON    `json:"error"`
}

// Stop result values. stop_requested only means the cancel was accepted; it
// never proves the provider stopped and it never settles a cost.
const (
	stopRequested       = "stop_requested"
	stopAlreadyFinished = "already_finished"
	stopUnknownResult   = "unknown"
)

// decodeStrict decodes one complete JSON value and rejects unknown fields and
// trailing data. Duplicate-key rejection is unnecessary on the Router responses
// this adapter consumes; the request side is built by this package.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// sanitizeCode keeps a Router-supplied error code bounded and boring so it can
// become part of a client-visible reason. Anything unexpected becomes "".
func sanitizeCode(code string) string {
	if code == "" || len(code) > 48 {
		return ""
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return ""
	}
	return code
}

func (a *Adapter) send(ctx context.Context, path string, body []byte, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %v", errTransport, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", accept)
	// The #262 development entry point authenticates a fixed development
	// principal and ignores this value; the header is the one place a real
	// controlled authentication channel would carry the Agent credential.
	req.Header.Set("Authorization", "Bearer "+a.cfg.Credential)
	resp, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errTransport, err)
	}
	return resp, nil
}

// admit performs P1 admission with the exact start envelope bytes dispatch will
// re-submit. It contacts the Router but no provider request is sent for P1.
func (a *Adapter) admit(ctx context.Context, envelope []byte) error {
	resp, err := a.send(ctx, pathAdmit, envelope, "application/json")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxWireBodyBytes))
	if err != nil {
		return fmt.Errorf("%w: read admission response", errTransport)
	}

	var env admitResponseJSON
	if err := decodeStrict(raw, &env); err != nil {
		return &routerRejection{Code: "invalid_response", Status: resp.StatusCode, Unknown: resp.StatusCode >= 500}
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return &routerRejection{Code: rejectionCode(env.Error), Status: resp.StatusCode}
	}
	if env.Version != 1 || env.Result != "accepted" || env.Receipt == nil || env.Error != nil {
		return &routerRejection{Code: "admission_rejected", Status: resp.StatusCode}
	}
	if env.Knowledge.P1 != "committed" {
		return &routerRejection{Code: "admission_unconfirmed", Status: resp.StatusCode}
	}
	return nil
}

func rejectionCode(w *wireErrorJSON) string {
	if w == nil {
		return ""
	}
	return sanitizeCode(w.Code)
}

// dispatch re-submits the exact admission envelope and returns the SSE response
// body for streaming. A non-200 response is classified as a pre-stream rejection
// when the Router's complete error envelope is present.
func (a *Adapter) dispatch(ctx context.Context, envelope []byte) (*http.Response, error) {
	resp, err := a.send(ctx, pathDispatch, envelope, "text/event-stream")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxWireBodyBytes))
		_ = resp.Body.Close()
		var rej rejectionResponseJSON
		if err := decodeStrict(raw, &rej); err == nil && rej.Error != nil && rej.Error.Code != "" {
			return nil, &routerRejection{Code: sanitizeCode(rej.Error.Code), Status: resp.StatusCode}
		}
		// No complete pre-stream error envelope: the request may or may not have
		// been processed, so the outcome cannot be confirmed.
		return nil, &routerRejection{Code: "dispatch_rejected", Status: resp.StatusCode, Unknown: true}
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.HasPrefix(contentType, "text/event-stream") {
		_ = resp.Body.Close()
		return nil, &routerRejection{Code: "protocol_error", Status: resp.StatusCode, Unknown: true}
	}
	return resp, nil
}

// requestStop asks the Router to cancel an in-flight upstream dispatch. The
// returned value reports only what the Router knows.
func (a *Adapter) requestStop(ctx context.Context, call callIdentity) (string, error) {
	body, err := json.Marshal(stopEnvelopeJSON{Version: 1, Call: call.json()})
	if err != nil {
		return "", fmt.Errorf("%w: build stop request: %v", errTransport, err)
	}
	resp, err := a.send(ctx, pathStop, body, "application/json")
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxWireBodyBytes))
	if err != nil {
		return "", fmt.Errorf("%w: read stop response", errTransport)
	}
	var env stopResponseJSON
	if err := decodeStrict(raw, &env); err != nil {
		return "", fmt.Errorf("%w: invalid stop response", errTransport)
	}
	switch env.Result {
	case stopRequested, stopAlreadyFinished, stopUnknownResult:
		return env.Result, nil
	default:
		return "", fmt.Errorf("%w: unexpected stop result", errTransport)
	}
}
