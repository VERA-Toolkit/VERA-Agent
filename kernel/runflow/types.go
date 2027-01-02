// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// State is the run state machine value. The wire spellings are the ones the M1
// seam contract uses; they are Go-side placeholders until the contract freezes
// them.
type State string

const (
	// StateTurnStarted means the run exists and the turn has started.
	StateTurnStarted State = "turn-started"
	// StateStreaming means assistant text is being produced.
	StateStreaming State = "streaming"
	// StateStopping means a Stop was reliably accepted but actual stopping is
	// not yet proven.
	StateStopping State = "stopping"
	// StateCompleted means the turn finished normally with a terminal message.
	StateCompleted State = "completed"
	// StateStopped means Stop took effect and the turn ended.
	StateStopped State = "stopped"
	// StateFailed means the turn failed; the reason is carried by turn.failed.
	StateFailed State = "failed"
	// StateUnknown means the run could not be confirmed either way (for
	// example the process restarted while the run was open). It is terminal for
	// the consumer and is never auto-retried.
	StateUnknown State = "unknown"
)

// Valid reports whether s is one of the defined states.
func (s State) Valid() bool {
	switch s {
	case StateTurnStarted, StateStreaming, StateStopping, StateCompleted, StateStopped, StateFailed, StateUnknown:
		return true
	default:
		return false
	}
}

// Terminal reports whether s is a terminal state for the consumer.
func (s State) Terminal() bool {
	switch s {
	case StateCompleted, StateStopped, StateFailed, StateUnknown:
		return true
	default:
		return false
	}
}

// Active reports whether s is a non-terminal state owned by a live run.
func (s State) Active() bool { return s.Valid() && !s.Terminal() }

// EventType is the minimal VERA event type. External protocols (for example
// AG-UI) are intentionally not mapped in this batch.
type EventType string

const (
	EventTurnStarted      EventType = "turn.started"
	EventMessageStarted   EventType = "message.started"
	EventMessageDelta     EventType = "message.delta"
	EventMessageCompleted EventType = "message.completed"
	EventTurnStopping     EventType = "turn.stopping"
	EventTurnCompleted    EventType = "turn.completed"
	EventTurnStopped      EventType = "turn.stopped"
	EventTurnFailed       EventType = "turn.failed"
	EventTurnUnknown      EventType = "turn.unknown"
	// EventToolCallSettled is the durable per-call disposition record: one
	// event per model tool call, carrying its fingerprint, tool_disposition,
	// reason, output reference and the batch-level partial fact.
	EventToolCallSettled EventType = "tool_call.settled"
	// EventToolBatchSettled is the durable per-batch record: one event per
	// model tool round, carrying the batch-level partial fact and disposition
	// counts.
	EventToolBatchSettled EventType = "tool_batch.settled"
	// EventContextCompacted is the append-only derived context segment record
	// produced by an opted-in Compactor. It never rewrites the original prefix.
	EventContextCompacted EventType = "context.compacted"
	// EventContextCompactionFailed reports a failed or invalid compaction
	// attempt. It carries a bounded reason and never a derived segment.
	EventContextCompactionFailed EventType = "context.compaction_failed"
)

// Valid reports whether t is one of the defined event types.
func (t EventType) Valid() bool {
	switch t {
	case EventTurnStarted, EventMessageStarted, EventMessageDelta, EventMessageCompleted,
		EventTurnStopping, EventTurnCompleted, EventTurnStopped, EventTurnFailed, EventTurnUnknown,
		EventToolCallSettled, EventToolBatchSettled, EventContextCompacted, EventContextCompactionFailed:
		return true
	default:
		return false
	}
}

// Terminal reports whether t is a terminal event. A run has at most one, and it
// is always the last event of the stream.
func (t EventType) Terminal() bool {
	switch t {
	case EventTurnCompleted, EventTurnStopped, EventTurnFailed, EventTurnUnknown:
		return true
	default:
		return false
	}
}

// TurnID, RunID and MessageID are canonical lowercase hyphenated UUID strings.
// In M1 a turn and its run are 1:1, but they are separate identities because the
// turn is a conversation fact and the run is an execution fact.
type (
	TurnID    string
	RunID     string
	MessageID string
)

const (
	// MessageRoleAssistant is the only message role this batch produces.
	MessageRoleAssistant = "assistant"
	// MessageStateStreaming means the assistant message exists but is not final.
	MessageStateStreaming = "streaming"
	// MessageStateCompleted means the assistant message has its final text.
	MessageStateCompleted = "completed"
)

// Turn is the durable conversation fact: one explicit turn of one session that
// references one already-admitted input operation, and its 1:1 run.
type Turn struct {
	TurnID             TurnID
	RunID              RunID
	SessionID          sessioninput.SessionRef
	Scope              sessioninput.Scope
	InputOperationID   string
	RequestOperationID string
	State              State
	MessageID          MessageID
	CreatedAt          time.Time
	StartedAt          time.Time
	EndedAt            time.Time
	Summary            string
}

// Terminal reports whether the turn's run is terminal.
func (t Turn) Terminal() bool { return t.State.Terminal() }

// Message is one assistant message fact of a turn. Text and Digest are only set
// once the message is completed; a streaming message never carries final text.
type Message struct {
	MessageID   MessageID
	RunID       RunID
	Role        string
	State       string
	Text        string
	Digest      string
	Length      int
	CreatedAt   time.Time
	CompletedAt time.Time
}

// Completed reports whether the message is final.
func (m Message) Completed() bool { return m.State == MessageStateCompleted }

// Event is one persisted run event. Seq is assigned per run, starts at 1 and
// never moves backwards. EventID is RunID + ":" + Seq.
type Event struct {
	RunID   RunID
	TurnID  TurnID
	Seq     int64
	EventID string
	Type    EventType
	At      time.Time
	Payload json.RawMessage
}

// EventDraft is an event before the store assigns its seq. Payload is marshaled
// once; it must never carry credentials, provider SSE frames, tool arguments or
// internal reasoning.
type EventDraft struct {
	Type    EventType
	At      time.Time
	Payload any
}

// Transition is the durable run-state change published together with an event.
// Putting both in one commit is what keeps a terminal event and its terminal
// state from disagreeing.
type Transition struct {
	State   State
	Summary string
	EndedAt time.Time
	Message *Message
}

// Cursor is the unique sort key of a turn history page:
// (CreatedAt ASC, TurnID ASC).
type Cursor struct {
	CreatedAt time.Time
	TurnID    TurnID
}

// TurnView is one history row: the durable turn plus its assistant messages.
type TurnView struct {
	Turn     Turn
	Messages []Message
}

// StartResult is the result of starting a turn. Replayed is true when the same
// input operation (or the same turn-start operation) already owned a turn; no
// second turn was created and the model was not called again.
type StartResult struct {
	Turn     Turn
	Replayed bool
}

// StopOutcome is what a Stop request can honestly report.
type StopOutcome string

const (
	// StopRequested means the Stop was reliably accepted but actual stopping is
	// not yet proven. The run enters stopping; a later turn.stopped proves it.
	StopRequested StopOutcome = "stop-requested"
	// StopAlreadyFinished means the run is terminal (completed/failed/stopped)
	// and its history is not rewritten.
	StopAlreadyFinished StopOutcome = "already-finished"
	// StopStopped means the run's terminal state is already stopped; the Stop
	// request changes nothing.
	StopStopped StopOutcome = "stopped"
	// StopUnknown means the run cannot be confirmed either way. The caller must
	// keep the unknown; it is not a claim that the run stopped.
	StopUnknown StopOutcome = "stop-unknown"
)

// StopReceipt is the durable result of one idempotent Stop operation.
type StopReceipt struct {
	RunID       RunID
	OperationID string
	Outcome     StopOutcome
	RequestedAt time.Time
}

// Stream is one open event stream: the replay snapshot to write first, then an
// optional live continuation. C is nil for a stream that is already complete.
// Cancel must be called when the consumer stops reading.
type Stream struct {
	Events []Event
	C      <-chan Event
	Cancel func()
}

// Errors classify domain failures. Callers use errors.Is, never error text.
var (
	// ErrInvalid reports a structurally invalid request or argument.
	ErrInvalid = errors.New("runflow: invalid request")
	// ErrNotFound reports that no visible turn/run exists for the reference in
	// the request's scope. A run owned by another scope is reported the same
	// way, so existence is not leaked.
	ErrNotFound = errors.New("runflow: run not found")
	// ErrConflict reports a request that conflicts with a persisted fact (for
	// example a turn-start operation already used for a different input).
	ErrConflict = errors.New("runflow: conflict")
	// ErrResumeUnavailable reports that the requested replay point is outside
	// the bounded replay window. The caller should read the durable history
	// snapshot instead; it must not re-run the model or tools.
	ErrResumeUnavailable = errors.New("runflow: resume unavailable")
	// ErrSignalUnavailable reports that a turn could not open its audit signal
	// chain, so the turn was recorded as failed and never started. It is a
	// storage-class failure of the optional signal seam, never a model result.
	ErrSignalUnavailable = errors.New("runflow: signal audit unavailable")
	// ErrClosed reports that the service is closed: Close has begun, so a new
	// turn, successor commit or continued-run activation is refused before any
	// durable write or goroutine registration. An operation already registered
	// before Close began is waited for and is not refused with ErrClosed.
	ErrClosed = errors.New("runflow: service closed")
)

// Page limits are Go-side limits, not frozen wire values.
const (
	// DefaultPageLimit is the page size used when a caller asks for zero.
	DefaultPageLimit = 50
	// MaxPageLimit bounds one turn history page.
	MaxPageLimit = 200
	// DefaultReplayLimit bounds how many events a resuming consumer may lag
	// behind before the service asks it to take a history snapshot instead.
	DefaultReplayLimit = 256
	// DefaultFinishTimeout bounds one journal terminal commit (Finish or
	// FinishUnknown). A commit that does not complete in time is logged with
	// its failure class; the stream stays non-terminal for a later fenced
	// Recover to mark unknown, and the run's live resources are still released.
	DefaultFinishTimeout = 10 * time.Second
)

// NewEventID renders the stable event id for a persisted event.
func NewEventID(runID RunID, seq int64) string {
	return fmt.Sprintf("%s:%d", runID, seq)
}

// DigestText returns the sha256 digest of the UTF-8 text in the
// prefixed form the wire uses.
func DigestText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// MarshalPayload marshals an event payload once. A nil payload marshals as null;
// callers that need an empty object pass an explicit struct or map.
func MarshalPayload(v any) (json.RawMessage, error) {
	if raw, ok := v.(json.RawMessage); ok {
		if len(raw) == 0 {
			return json.RawMessage("null"), nil
		}
		return raw, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("runflow: marshal event payload: %w", err)
	}
	return b, nil
}
