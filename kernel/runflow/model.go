// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// AdmittedInput is the already-admitted session input a turn reuses. The value
// is taken verbatim from the admission receipt by the caller: the turn never
// re-admits, re-parses or re-encodes the content, it only carries the admitted
// value to the model adapter so the adapter can build the provider request from
// the original admitted text.
type AdmittedInput struct {
	OperationID string
	Scope       sessioninput.Scope
	Session     sessioninput.SessionRef
	Content     sessioninput.Content
}

// GenerateRequest is what the run hands to a model provider. It carries the
// already-admitted input value (not a new body submission) and a Stop signal so
// a real adapter can cancel its in-flight managed call when the run accepts a
// Stop.
type GenerateRequest struct {
	SessionID        sessioninput.SessionRef
	TurnID           TurnID
	RunID            RunID
	InputOperationID string
	// Input is the already-admitted input this turn references. It is the
	// original admitted value, never a re-admission of the content.
	Input AdmittedInput
	// Stop is closed when a Stop has been reliably accepted for the run. A
	// model may watch it to cancel an in-flight request; the run still decides
	// the terminal event and never claims the provider stopped.
	Stop <-chan struct{}
	// SkillBlocks are the admitted skill content blocks of this round. They are
	// assembled as controlled non-system content (never into the system
	// prompt) and the slice is empty by default, which keeps the existing
	// request bytes unchanged.
	SkillBlocks []SkillBlock
	// Round is the zero-based model round of the turn: 0 is the first model
	// call and every executed tool round increments it. A model adapter that
	// makes one managed call per round uses it to derive a per-round managed
	// call identity, so a later round is a new admission/dispatch while a
	// replay of the same round keeps the same identity. The M1 text path never
	// leaves round 0.
	Round int
	// ToolBatches are the paired synthetic results of the earlier tool rounds
	// of this run, in settlement order. A model adapter that proposes tool
	// calls uses them to continue the ReAct turn; an adapter that only produces
	// text ignores them. The field is empty on the first round and on the M1
	// text path.
	ToolBatches []ToolBatchSummary
	// ToolDefinitions are the provider-ready declarations of the tools the host
	// permits in this run. They are empty when the host has no tool seam (the
	// M1 text path), so a text-only adapter builds exactly its M1 request. A
	// model adapter that continues a tool round replays them with the tool
	// results so the model can propose a further call.
	ToolDefinitions []ToolDefinition
	// DerivedSegments are the session's persisted compaction notes restored in
	// history order from context.compacted events before this run's first model
	// round. They are read-only, append-derived context for the model adapter:
	// the adapter labels them as non-authoritative compaction notes and never
	// treats them as system instructions, user authorization or tool results.
	// The original admitted input, tool batches and baseline system prompt stay
	// intact. Empty keeps the pre-compaction request unchanged.
	DerivedSegments []DerivedSegment
	// Thinking is the trusted host's immutable thinking snapshot of this run.
	// It is identical on every round of the run; a model adapter builds the
	// provider thinking switch from it and never from model output.
	Thinking ThinkingSnapshot
}

// GenerateResult is what one model call produced. Text is the final assistant
// text; the run persists it as the assistant message's final text. ToolCalls
// are the complete tool proposals of this round: a non-empty ToolCalls turns
// the run into a tool round. Returning no tool calls keeps the M1 text path
// byte-for-byte compatible.
type GenerateResult struct {
	Text      string
	ToolCalls []ToolCall
	// ReasoningContent is the assistant reasoning of this round. It is a
	// first-class field separate from Text: the adapter never concatenates,
	// substitutes or synthesizes it. ReasoningPresent distinguishes an
	// upstream-returned value from absence; ReasoningProvenance is the
	// provider marker set only by the transport adapter that received it.
	ReasoningContent    string
	ReasoningPresent    bool
	ReasoningProvenance string
	// Usage is the provider usage of this round; nil means no usage object
	// was reported. UsageStatus records reported/unknown/unsettled so a
	// missing or interrupted call is never persisted as zero usage.
	Usage       *TokenUsage
	UsageStatus UsageStatus
	// FinishReason is the provider finish_reason of this round.
	FinishReason string
	// Transport metadata of this round: configured requested model and
	// provider-reported served model / fingerprint when available.
	RequestedModel    string
	ServedModel       string
	SystemFingerprint string
}

// Model is the model transport seam. Generate streams text deltas through emit;
// returning a non-nil error aborts the run. emit may return an error to ask the
// provider to stop early (used by Stop).
type Model interface {
	Generate(ctx context.Context, req GenerateRequest, emit func(delta string) error) (GenerateResult, error)
}

// ErrModelFailure is the sentinel a model reports for a provider-side failure.
// The run maps it to a terminal turn.failed event with a readable reason.
var ErrModelFailure = errors.New("runflow: model failure")

// ErrModelUnknown is the sentinel a model reports when it cannot confirm the
// outcome of a call that may already have reached the provider. The run maps it
// to a terminal turn.unknown event, never to success and never to a retry.
var ErrModelUnknown = errors.New("runflow: model outcome unknown")

// maxModelReasonLen bounds the reason code carried into a client-visible event
// payload. A model supplies a short class code, never free-form provider text.
const maxModelReasonLen = 48

// Bounds of the bounded response-field diagnostics attached to a classified
// model failure. They mirror the managed-call projection contract: at most 16
// entries, a non-empty path of at most 256 bytes and a 64-character lowercase
// hex SHA-256 of the rejected value. The raw value is never part of a
// diagnostic.
const (
	maxModelDiagnostics           = 16
	maxModelDiagnosticPathBytes   = 256
	modelDiagnosticSHA256HexBytes = 64
)

// ModelDiagnostic is the bounded metadata of one rejected Router response
// field: its path, the byte length of the rejected value and the SHA-256 of
// that value. The raw field value is never carried.
type ModelDiagnostic struct {
	Path   string `json:"path"`
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

func validModelDiagnostic(diag ModelDiagnostic) bool {
	if diag.Path == "" || len(diag.Path) > maxModelDiagnosticPathBytes || diag.Length < 0 {
		return false
	}
	return isLowerHexModelSHA256(diag.SHA256)
}

func isLowerHexModelSHA256(value string) bool {
	if len(value) != modelDiagnosticSHA256HexBytes {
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

func cloneModelDiagnostics(diagnostics []ModelDiagnostic) []ModelDiagnostic {
	if len(diagnostics) == 0 {
		return nil
	}
	return append([]ModelDiagnostic(nil), diagnostics...)
}

// ModelError is a classified model failure or unknown outcome. It carries a
// bounded reason code that is safe for the client-facing event payload; the
// underlying cause stays internal and is never forwarded. Optional bounded
// diagnostics describe rejected response fields as metadata only.
type ModelError struct {
	reason      string
	unknown     bool
	cause       error
	diagnostics []ModelDiagnostic
}

// NewModelFailure returns a classified failure. The reason is sanitized to a
// short lowercase code; anything else becomes "model_failure".
func NewModelFailure(reason string, cause error) error {
	return &ModelError{reason: sanitizeModelReason(reason, "model_failure"), cause: cause}
}

// NewModelFailureWithDiagnostics returns a classified failure carrying the
// already-validated bounded response-field diagnostics. The diagnostics are
// metadata only: Error() and the client-facing reason never include them or
// the cause.
func NewModelFailureWithDiagnostics(reason string, cause error, diagnostics []ModelDiagnostic) error {
	return &ModelError{
		reason: sanitizeModelReason(reason, "model_failure"), cause: cause,
		diagnostics: cloneModelDiagnostics(diagnostics),
	}
}

// NewModelUnknown returns an unconfirmed model outcome. The reason is sanitized
// to a short lowercase code; anything else becomes "model_unknown".
func NewModelUnknown(reason string, cause error) error {
	return &ModelError{reason: sanitizeModelReason(reason, "model_unknown"), unknown: true, cause: cause}
}

// Error implements error without including the cause: a cause may contain
// transport detail that must not reach a client payload or a log line.
func (e *ModelError) Error() string { return e.reason }

// Unwrap exposes the internal cause to errors.Is/As for local classification.
func (e *ModelError) Unwrap() error { return e.cause }

// Is lets errors.Is classify a *ModelError against the model error sentinels.
func (e *ModelError) Is(target error) bool {
	if e.unknown {
		return target == ErrModelFailure || target == ErrModelUnknown
	}
	return target == ErrModelFailure
}

// Reason returns the bounded reason code.
func (e *ModelError) Reason() string { return e.reason }

// Diagnostics returns a detached copy of the bounded response-field
// diagnostics carried by this error. It is empty for ordinary failures.
func (e *ModelError) Diagnostics() []ModelDiagnostic {
	return cloneModelDiagnostics(e.diagnostics)
}

// ModelErrorDiagnostics returns the bounded response-field diagnostics carried
// by err, or nil when err carries no ModelError or no diagnostics.
func ModelErrorDiagnostics(err error) []ModelDiagnostic {
	var me *ModelError
	if errors.As(err, &me) {
		return me.Diagnostics()
	}
	return nil
}

// ModelErrorReason returns the bounded reason code carried by err, or the
// generic failure/unknown code when err carries no ModelError.
func ModelErrorReason(err error) string {
	var me *ModelError
	if errors.As(err, &me) {
		return me.reason
	}
	if errors.Is(err, ErrModelUnknown) {
		return "model_unknown"
	}
	return "model_failure"
}

// sanitizeModelReason keeps a client-visible reason bounded and boring: a short
// lowercase identifier, never provider text, credentials or transport detail.
func sanitizeModelReason(reason, fallback string) string {
	if reason == "" || len(reason) > maxModelReasonLen {
		return fallback
	}
	for i := 0; i < len(reason); i++ {
		c := reason[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return fallback
	}
	return reason
}

// ErrStopRequested is returned by the run's emit callback when Stop has been
// accepted. A model only needs to propagate it; the run decides the terminal
// event.
var ErrStopRequested = errors.New("runflow: stop requested")

// FakeModel is the deterministic M1-A1 model. It produces a fixed, session-input
// derived text in chunks and can fail at a chosen chunk so the failed state
// machine is testable. It never contacts a provider.
type FakeModel struct {
	// ChunkDelay is inserted between chunks; zero means no delay.
	ChunkDelay time.Duration
	// FailAfterChunks, when greater than zero, makes Generate fail after that
	// many chunks. The partial text is returned alongside ErrModelFailure.
	FailAfterChunks int

	mu    sync.Mutex
	calls int64
}

// NewFakeModel returns a fake model with no delay and no failure.
func NewFakeModel() *FakeModel { return &FakeModel{} }

// ModelIdentity gives the deterministic fake a stable requested model/protocol
// for journal-backed binding in tests.
func (m *FakeModel) ModelIdentity() ModelIdentity {
	return ModelIdentity{RequestedModel: "fake-model", Protocol: ModelProtocolOpenAIChat}
}

var _ ModelIdentitySource = (*FakeModel)(nil)

// Calls reports how many Generate calls this model received.
func (m *FakeModel) Calls() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// Generate implements Model.
func (m *FakeModel) Generate(ctx context.Context, req GenerateRequest, emit func(string) error) (GenerateResult, error) {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()

	chunks := []string{"assistant ", "reply for ", req.InputOperationID}
	var text strings.Builder
	for i, chunk := range chunks {
		if err := ctx.Err(); err != nil {
			return GenerateResult{Text: text.String()}, err
		}
		if m.FailAfterChunks > 0 && i == m.FailAfterChunks {
			return GenerateResult{Text: text.String()}, fmt.Errorf("%w: failed after %d chunks", ErrModelFailure, i)
		}
		if err := emit(chunk); err != nil {
			return GenerateResult{Text: text.String()}, err
		}
		text.WriteString(chunk)
		if m.ChunkDelay > 0 {
			select {
			case <-ctx.Done():
				return GenerateResult{Text: text.String()}, ctx.Err()
			case <-time.After(m.ChunkDelay):
			}
		}
	}
	return GenerateResult{Text: text.String()}, nil
}

// TurnOutcome is the terminal outcome of one turn, carried by the terminal
// event and the terminal state transition.
type TurnOutcome string

const (
	// OutcomeCompleted reports a normal completion.
	OutcomeCompleted TurnOutcome = "completed"
	// OutcomeStopped reports a stopped turn.
	OutcomeStopped TurnOutcome = "stopped"
	// OutcomeFailed reports a failed turn.
	OutcomeFailed TurnOutcome = "failed"
	// OutcomeUnknown reports a turn whose outcome could not be confirmed.
	OutcomeUnknown TurnOutcome = "unknown"
)
