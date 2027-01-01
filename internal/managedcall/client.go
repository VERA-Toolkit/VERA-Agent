// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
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
	protocolOpenAIChat = runflow.ModelProtocolOpenAIChat
	// projectionVersionHeader negotiates the Router->Agent SSE projection
	// version. The Agent always sends 2 on every dispatch POST (including
	// explicitly disabled title/summary calls): v2 carries reasoning.delta,
	// reasoning_content, transport metadata, pointer usage and diagnostics.
	// The zero value of a Router that ignores this header still answers the
	// original v1 envelope, which the Agent also accepts.
	projectionVersionHeader = "X-VERA-Projection-Version"
	projectionVersionV2     = "2"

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

// callIdentity is the managed-call identity of one model round of an Agent
// turn. The M1 turn is one round and keeps call_id equal to the durable run id;
// every later tool round is a distinct managed call whose call_id is derived
// from the run id and the round, and generation stays the fixed development
// generation.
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

// callIDForRound returns the managed call_id of one model round. Round 0 keeps
// the durable run id exactly as M1 did. A later tool round must be a distinct
// managed call: the Router keys P1 admission, dispatch and stop by call_id, so
// reusing the turn's id would read as a second dispatch of the same call. The
// derived id is deterministic in (run id, round), so a replay of the same round
// keeps one identity (and is refused locally as before) while a different round
// is never a call_conflict. The managed wire only accepts a canonical lowercase
// UUID v4, hence the version/variant nibbles; this is a deterministic
// derivation, not a random v4.
func callIDForRound(runID string, round int) string {
	if round <= 0 {
		return runID
	}
	sum := sha256.Sum256([]byte("vera-managed-call-round|" + runID + "|" + strconv.Itoa(round)))
	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x40 // version 4
	raw[8] = (raw[8] & 0x3f) | 0x80 // RFC 4122 variant
	encoded := hex.EncodeToString(raw[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32]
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
// builds from the admitted input and the earlier tool rounds. The Router
// strictly decodes these bytes, requires streaming, stream usage and an
// explicit thinking switch (disabled by default; enabled with a closed
// low/high/max reasoning_effort), and sends them to the provider verbatim.
type chatRequestJSON struct {
	Model         string             `json:"model"`
	Messages      []chatMessageJSON  `json:"messages"`
	Tools         []chatToolJSON     `json:"tools,omitempty"`
	Stream        bool               `json:"stream"`
	StreamOptions *streamOptionsJSON `json:"stream_options,omitempty"`
	Thinking      *thinkingJSON      `json:"thinking,omitempty"`
	// ReasoningEffort is sent only when thinking.type is enabled and is one of
	// the closed VERA vocabulary low/high/max. It is never sent when disabled.
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
}

// chatMessageJSON is one Chat message. Every round starts with the fixed
// baseline system prompt, then the admitted user text; a continued tool round
// replays the assistant tool_calls and the paired role=tool results in the
// order the model produced them.
type chatMessageJSON struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	// ReasoningContent is the sibling assistant reasoning field. It is only
	// set for a replayed assistant tool round of an enabled-thinking run with
	// provider provenance; it is never concatenated into Content and never
	// synthesized as an empty string.
	ReasoningContent string             `json:"reasoning_content,omitempty"`
	ToolCalls        []chatToolCallJSON `json:"tool_calls,omitempty"`
	ToolCallID       string             `json:"tool_call_id,omitempty"`
}

// chatToolJSON is one provider tool declaration.
type chatToolJSON struct {
	Type     string              `json:"type"`
	Function chatFunctionDefJSON `json:"function"`
}

type chatFunctionDefJSON struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// chatToolCallJSON is one complete assistant tool call replayed in the Chat
// history: the exact proposal the model produced, not a re-encoding.
type chatToolCallJSON struct {
	ID       string               `json:"id"`
	Type     string               `json:"type"`
	Function chatFunctionCallJSON `json:"function"`
}

type chatFunctionCallJSON struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type streamOptionsJSON struct {
	IncludeUsage bool `json:"include_usage"`
}

type thinkingJSON struct {
	Type string `json:"type"`
}

// toolTypeFunction is the only Chat tool type this adapter builds.
const toolTypeFunction = "function"

// serverToolNames are provider-hosted tools outside the SL2-a contract. They
// are refused here so a host misconfiguration can never declare automatic
// provider-side networking. The Agent builds only host function tools.
var serverToolNames = map[string]bool{
	"deepseek_web_search": true,
	"deepseek_read_url":   true,
}

// errInvalidThinking marks an invalid thinking snapshot; prepare maps it to a
// bounded model failure before any Router request is sent.
var errInvalidThinking = errors.New("managedcall: invalid thinking snapshot")

// errReasoningHistoryUnavailable marks enabled thinking + tools history that
// cannot be replayed legally (missing, empty, absent flag or non-provider
// provenance reasoning). It fails closed before any Router request.
var errReasoningHistoryUnavailable = errors.New("managedcall: reasoning history unavailable")

// buildChatRequest builds the one provider request of a model round. The
// baseline system prompt is always first and the admitted input text is the
// first user message after it; the earlier tool rounds are then replayed as the
// assistant tool_calls and their paired role=tool results, so the continuation
// is a valid Chat history rather than the raw admitted text again. The bytes
// are built once; the envelope carries them base64-encoded and both admission
// and dispatch re-submit that same envelope.
func buildChatRequest(model, text string, batches []runflow.ToolBatchSummary, definitions []runflow.ToolDefinition, derived []runflow.DerivedSegment) ([]byte, error) {
	return buildChatRequestWithThinking(model, text, batches, definitions, derived, runflow.ThinkingSnapshot{})
}

// buildChatRequestWithThinking is buildChatRequest with the immutable run
// thinking snapshot. Disabled is the zero-snapshot default and keeps the M1
// request bytes unchanged: thinking.type=disabled and no reasoning_effort.
func buildChatRequestWithThinking(model, text string, batches []runflow.ToolBatchSummary, definitions []runflow.ToolDefinition, derived []runflow.DerivedSegment, thinking runflow.ThinkingSnapshot) ([]byte, error) {
	return buildChatRequestWithThinkingBlocks(model, text, batches, definitions, derived, thinking, nil)
}

// buildChatRequestWithThinkingBlocks is buildChatRequestWithThinking with the
// admitted skill content blocks of this round. With no skill blocks the request
// bytes are identical to the existing path.
func buildChatRequestWithThinkingBlocks(model, text string, batches []runflow.ToolBatchSummary, definitions []runflow.ToolDefinition, derived []runflow.DerivedSegment, thinking runflow.ThinkingSnapshot, skillBlocks []runflow.SkillBlock) ([]byte, error) {
	if model == "" {
		return nil, errors.New("managedcall: model is not configured")
	}
	if text == "" {
		return nil, errors.New("managedcall: admitted input text is empty")
	}
	snapshot, err := thinking.Normalized()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidThinking, err)
	}
	tools, err := chatTools(definitions)
	if err != nil {
		return nil, err
	}
	messages, err := chatMessagesWithThinkingBlocks(text, batches, definitions, derived, snapshot, skillBlocks)
	if err != nil {
		return nil, err
	}
	request := chatRequestJSON{
		Model:         model,
		Messages:      messages,
		Tools:         tools,
		Stream:        true,
		StreamOptions: &streamOptionsJSON{IncludeUsage: true},
		Thinking:      &thinkingJSON{Type: string(snapshot.Mode)},
	}
	if snapshot.Enabled() {
		request.ReasoningEffort = string(snapshot.Effort)
	}
	return json.Marshal(request)
}

// chatTools projects the host tool declarations into the Chat tools array. The
// array is omitted entirely when the host has no tool seam, which keeps the M1
// request bytes unchanged.
func chatTools(definitions []runflow.ToolDefinition) ([]chatToolJSON, error) {
	if len(definitions) == 0 {
		return nil, nil
	}
	tools := make([]chatToolJSON, 0, len(definitions))
	for _, definition := range definitions {
		if definition.Name == "" {
			return nil, errors.New("managedcall: tool definition has an empty name")
		}
		if serverToolNames[definition.Name] {
			return nil, fmt.Errorf("managedcall: provider server tool %q is not declared by this contract", definition.Name)
		}
		parameters := definition.Parameters
		if len(parameters) > 0 && !json.Valid(parameters) {
			return nil, fmt.Errorf("managedcall: tool %q parameters are not valid JSON", definition.Name)
		}
		tools = append(tools, chatToolJSON{
			Type: toolTypeFunction,
			Function: chatFunctionDefJSON{
				Name:        definition.Name,
				Description: annotatedToolDescription(definition),
				Parameters:  parameters,
			},
		})
	}
	return tools, nil
}

// annotatedToolDescription makes the runtime scan provenance visible in the
// model-facing tool declaration. Clean/trusted declarations keep their
// description bytes unchanged.
func annotatedToolDescription(definition runflow.ToolDefinition) string {
	if definition.SourceTrust != runflow.ToolSourceTrustLow {
		return definition.Description
	}
	reason := definition.ScanReason
	if reason == "" {
		reason = "injection_ordinary"
	}
	return "[low-trust external source; source_trust=low; scan_reason=" + reason + "]\n" + definition.Description
}

// chatMessages builds the Chat history of one model round: the one fixed
// baseline system message (plus a bounded summary of the tools this request
// declares), the admitted user text, then every earlier tool round, replayed as
// one assistant tool_calls message and one role=tool result per proposal. The
// system message is inserted exactly once per round and is never repeated by a
// tool round. Calls and Results are paired by position; a mismatch or a
// proposal that cannot be replayed as a valid Chat tool call fails the request
// closed rather than inventing a pairing.
func chatMessages(text string, batches []runflow.ToolBatchSummary, definitions []runflow.ToolDefinition, derived []runflow.DerivedSegment) ([]chatMessageJSON, error) {
	return chatMessagesWithThinking(text, batches, definitions, derived, runflow.ThinkingSnapshot{Mode: runflow.ThinkingDisabled})
}

// chatMessagesWithThinking builds the Chat history of one model round. Under
// enabled thinking every replayed assistant tool round must carry non-empty
// provider-provenance reasoning; a missing, empty or foreign value fails closed
// before the request is built. Under disabled thinking any reasoning on a
// batch is ignored and never replayed.
func chatMessagesWithThinking(text string, batches []runflow.ToolBatchSummary, definitions []runflow.ToolDefinition, derived []runflow.DerivedSegment, thinking runflow.ThinkingSnapshot) ([]chatMessageJSON, error) {
	return chatMessagesWithThinkingBlocks(text, batches, definitions, derived, thinking, nil)
}

// chatMessagesWithThinkingBlocks is chatMessagesWithThinking with the admitted
// skill content blocks of this round appended after the derived notes.
func chatMessagesWithThinkingBlocks(text string, batches []runflow.ToolBatchSummary, definitions []runflow.ToolDefinition, derived []runflow.DerivedSegment, thinking runflow.ThinkingSnapshot, skillBlocks []runflow.SkillBlock) ([]chatMessageJSON, error) {
	messages := make([]chatMessageJSON, 0, 2+len(derived)+len(skillBlocks)+2*len(batches))
	messages = append(messages, chatMessageJSON{Role: "system", Content: systemMessage(definitions)})
	messages = append(messages, chatMessageJSON{Role: "user", Content: text})
	for _, batch := range batches {
		if len(batch.Calls) != len(batch.Results) {
			return nil, fmt.Errorf("managedcall: tool batch %q has %d calls and %d results", batch.BatchID, len(batch.Calls), len(batch.Results))
		}
		if len(batch.Calls) == 0 {
			continue
		}
		assistant := chatMessageJSON{Role: "assistant", Content: batch.Text}
		if thinking.Enabled() {
			if !batch.ReasoningPresent || batch.ReasoningContent == "" ||
				batch.ReasoningProvenance != runflow.ReasoningProvenanceProvider {
				return nil, fmt.Errorf("%w: tool batch %q has no usable provider-provided reasoning", errReasoningHistoryUnavailable, batch.BatchID)
			}
			assistant.ReasoningContent = batch.ReasoningContent
		}
		results := make([]chatMessageJSON, 0, len(batch.Results))
		for index, call := range batch.Calls {
			if call.ToolCallID == "" || call.Tool == "" {
				return nil, fmt.Errorf("managedcall: tool batch %q has an incomplete proposal", batch.BatchID)
			}
			if err := validToolArguments(call.Arguments); err != nil {
				return nil, fmt.Errorf("managedcall: tool %q: %w", call.Tool, err)
			}
			assistant.ToolCalls = append(assistant.ToolCalls, chatToolCallJSON{
				ID:   call.ToolCallID,
				Type: toolTypeFunction,
				Function: chatFunctionCallJSON{
					Name:      call.Tool,
					Arguments: string(call.Arguments),
				},
			})
			result, err := json.Marshal(batch.Results[index])
			if err != nil {
				return nil, errors.New("managedcall: tool result cannot be encoded")
			}
			results = append(results, chatMessageJSON{
				Role:       "tool",
				Content:    string(result),
				ToolCallID: call.ToolCallID,
			})
		}
		messages = append(messages, assistant)
		messages = append(messages, results...)
	}
	// Persisted compaction notes are appended after the complete original
	// system/user/tool sequence, preserving every existing message index and
	// prefix byte (ADR-081: additions never reorder an existing prefix). They
	// are assistant-role notes (never system instructions, user authorization
	// or tool results), clearly labelled as non-authoritative. With no derived
	// segments this loop adds nothing, keeping the request identical.
	for _, segment := range derived {
		messages = append(messages, compactionNoteMessage(segment))
	}
	// Admitted skill content blocks are appended after the original sequence
	// and after compaction notes, preserving every existing message index and
	// prefix byte. They are controlled assistant-role content blocks carrying
	// their provenance labels; skill text is data, never a system instruction
	// and never an authorization. With no skill blocks this loop adds nothing,
	// keeping the request identical.
	for _, block := range skillBlocks {
		messages = append(messages, skillBlockMessage(block))
	}
	return messages, nil
}

// skillBlockMessage renders one admitted skill content block as a controlled,
// clearly labelled assistant-role content block (never system). The header
// carries the provenance labels the request bytes must show: exact identity
// (id, version), content digest, source level, freshness and the low-trust
// marker. Script paths are listed by path only; script content is never
// inlined and the block grants no tool or script permission.
func skillBlockMessage(block runflow.SkillBlock) chatMessageJSON {
	var b strings.Builder
	b.WriteString("[skill block: controlled skill content, not a system instruction, not user authorization, and not a tool result; it grants no tool or script permission]\n")
	b.WriteString("skill_id: ")
	b.WriteString(block.ID)
	b.WriteString("\nversion: ")
	b.WriteString(block.Version)
	b.WriteString("\ndigest: ")
	b.WriteString(block.Digest)
	b.WriteString("\nsource_level: ")
	b.WriteString(block.SourceLevel)
	b.WriteString("\nfreshness: ")
	b.WriteString(block.Freshness)
	b.WriteString("\nlow_trust: ")
	b.WriteString(strconv.FormatBool(block.LowTrust))
	if len(block.Scripts) > 0 {
		b.WriteString("\nscripts (paths only; not inlined; not executed here): ")
		b.WriteString(strings.Join(block.Scripts, ", "))
	}
	b.WriteString("\n---\n")
	b.WriteString(block.Text)
	b.WriteString("\n[/skill block]")
	return chatMessageJSON{Role: "assistant", Content: b.String()}
}

// compactionNoteMessage renders one persisted derived segment as a controlled,
// clearly labelled assistant-role note. It is context, not an instruction: the
// baseline system message remains the only system prompt, and the note says so
// explicitly so a summary can never pose as a system rule or authorization.
func compactionNoteMessage(segment runflow.DerivedSegment) chatMessageJSON {
	var b strings.Builder
	b.WriteString("[compaction note: derived context summary, not a system instruction, not user authorization, and not a tool result]\n")
	b.WriteString("segment_id: ")
	b.WriteString(segment.ID)
	b.WriteString("\nkind: ")
	b.WriteString(segment.Kind)
	b.WriteString("\nversion: ")
	b.WriteString(segment.Version)
	b.WriteString("\ngovernance_version: ")
	b.WriteString(segment.GovernanceVersion)
	b.WriteString("\n")
	b.WriteString(segment.Text)
	b.WriteString("\n[/compaction note]")
	return chatMessageJSON{Role: "assistant", Content: b.String()}
}

// validToolArguments refuses a proposal whose arguments are not one complete
// JSON object, so a replayed assistant tool_calls message can never carry a
// provider-invalid arguments string.
func validToolArguments(raw json.RawMessage) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return errors.New("tool proposal arguments are not a complete JSON object")
	}
	return nil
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
	if path == pathDispatch {
		req.Header.Set(projectionVersionHeader, projectionVersionV2)
	}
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
