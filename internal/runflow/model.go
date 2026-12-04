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

// GenerateRequest is what the run hands to a model provider. It deliberately
// carries no admitted body text: a turn references an already-admitted input
// operation and never re-admits or re-sends the content through this seam.
type GenerateRequest struct {
	SessionID        sessioninput.SessionRef
	TurnID           TurnID
	RunID            RunID
	InputOperationID string
}

// GenerateResult is the final text a model produced. The run persists it as the
// assistant message's final text.
type GenerateResult struct {
	Text string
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
)

// Router is the Agent-to-Router seam. M1-A1 only needs to start and finish a
// managed call; the real start/lookup/observe/ack mapping is M1-A2.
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
