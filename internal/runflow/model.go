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
}

// GenerateResult is what one model call produced. Text is the final assistant
// text; the run persists it as the assistant message's final text. ToolCalls
// are the complete tool proposals of this round: a non-empty ToolCalls turns
// the run into a tool round. Returning no tool calls keeps the M1 text path
// byte-for-byte compatible.
type GenerateResult struct {
	Text      string
	ToolCalls []ToolCall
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

// ModelError is a classified model failure or unknown outcome. It carries a
// bounded reason code that is safe for the client-facing event payload; the
// underlying cause stays internal and is never forwarded.
type ModelError struct {
	reason  string
	unknown bool
	cause   error
}

// NewModelFailure returns a classified failure. The reason is sanitized to a
// short lowercase code; anything else becomes "model_failure".
func NewModelFailure(reason string, cause error) error {
	return &ModelError{reason: sanitizeModelReason(reason, "model_failure"), cause: cause}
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

// RouterRequest is one Managed Call start request. It names the run and turn,
// never model content.
type RouterRequest struct {
	RunID     RunID
	TurnID    TurnID
	SessionID sessioninput.SessionRef
}

// RouterCall identifies one in-flight managed call.
type RouterCall struct {
	CallID string
}

// TurnOutcome is the terminal outcome reported to the Router for one call.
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

// Router is the optional Agent-to-Router start/finish seam used by the M1-A1
// fake Router. The real managed transport (P1 admission, dispatch, Stop) lives
// in internal/managedcall and is reached through Model, not through this seam.
type Router interface {
	Start(ctx context.Context, req RouterRequest) (RouterCall, error)
	Finish(ctx context.Context, call RouterCall, outcome TurnOutcome) error
}

// FakeRouter records managed-call starts and finishes. It never contacts a
// Router. A read path must never touch it, which the tests assert through the
// call counters.
type FakeRouter struct {
	// FailStart makes every Start fail, for the router-failure state test.
	FailStart bool

	mu       sync.Mutex
	starts   int64
	finishes int64
}

// NewFakeRouter returns a fake Router.
func NewFakeRouter() *FakeRouter { return &FakeRouter{} }

// Start implements Router.
func (r *FakeRouter) Start(_ context.Context, _ RouterRequest) (RouterCall, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.FailStart {
		return RouterCall{}, errors.New("runflow: fake router unavailable")
	}
	r.starts++
	return RouterCall{CallID: fmt.Sprintf("call-%d", r.starts)}, nil
}

// Finish implements Router.
func (r *FakeRouter) Finish(_ context.Context, _ RouterCall, _ TurnOutcome) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finishes++
	return nil
}

// Starts reports how many managed calls were started.
func (r *FakeRouter) Starts() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.starts
}

// Finishes reports how many managed calls were finished.
func (r *FakeRouter) Finishes() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finishes
}
