// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// StreamKind is the closed stream population: run streams have the run state
// machine, case streams are append-only without a state machine.
type StreamKind string

const (
	KindRun  StreamKind = "run"
	KindCase StreamKind = "case"
)

// Valid reports whether k is a defined stream kind.
func (k StreamKind) Valid() bool { return k == KindRun || k == KindCase }

// FactKind is a fact kind from the closed journal registry.
type FactKind string

// Run-stream fact kinds.
const (
	FactInputAccepted FactKind = "input.accepted"
	FactRunStarted    FactKind = "run.started"
	// FactRunResumed is the StartOnly run-lineage fact of an explicit successor
	// run: it names the predecessor run stream, its terminal sequence and round
	// count, the checkpoint digest of the history prefix it continues and the
	// binding digest that prefix was produced under. It is fact-plane only and
	// has no audit projection; the predecessor stream is never rewritten.
	FactRunResumed       FactKind = "run.resumed"
	FactMessageStarted   FactKind = "message.started"
	FactMessageDelta     FactKind = "message.delta"
	FactMessageCompleted FactKind = "message.completed"
	FactModelDispatched  FactKind = "model.dispatched"
	FactModelReplied     FactKind = "model.replied"
	// FactToolCallIntent is the run-stream admission fact committed before an
	// admitted tool call executes (design I6). It is fact-plane only: there is
	// no legacy audit signal or run event for an intent, so it is neither
	// WireVisible nor projected.
	FactToolCallIntent          FactKind = "tool_call.intent"
	FactToolCallSettled         FactKind = "tool_call.settled"
	FactToolBatchSettled        FactKind = "tool_batch.settled"
	FactContextCompacted        FactKind = "context.compacted"
	FactContextCompactionFailed FactKind = "context.compaction_failed"
	FactRunStopping             FactKind = "run.stopping"
	FactRunCompleted            FactKind = "run.completed"
	FactRunStopped              FactKind = "run.stopped"
	FactRunFailed               FactKind = "run.failed"
	FactRunUnknown              FactKind = "run.unknown"
)

// Case-stream fact kinds.
const (
	FactPolicyDecision     FactKind = "policy.decision"
	FactPolicyTierDeclared FactKind = "policy.tier_declared"
	// ControlledChange task-lifecycle facts (EJ-3). They live on the task case
	// stream of one task generation (scope, external_key) and are written by the
	// ControlledChange PostgreSQL adapter in the same transaction as its task,
	// gate, evidence and review domain rows via TxJournal.AppendCaseTx.
	FactTaskOpened       FactKind = "task.opened"
	FactTaskClosed       FactKind = "task.closed"
	FactGateTransitioned FactKind = "gate.transitioned"
	FactEvidenceRecorded FactKind = "evidence.recorded"
	FactReviewDecided    FactKind = "review.decided"
)

// State is the run stream state, owned by vera-core/contracts. Journal code
// uses the contracts type and constants directly (alias, not a second
// vocabulary); terminal states are completed, stopped, failed and unknown.
type State = contracts.RunState

const (
	StateTurnStarted = contracts.RunStateTurnStarted
	StateStreaming   = contracts.RunStateStreaming
	StateStopping    = contracts.RunStateStopping
	StateCompleted   = contracts.RunStateCompleted
	StateStopped     = contracts.RunStateStopped
	StateFailed      = contracts.RunStateFailed
	StateUnknown     = contracts.RunStateUnknown
)

// Terminal outcomes accepted by Finish.
const (
	TerminalCompleted = string(contracts.RunStateCompleted)
	TerminalStopped   = string(contracts.RunStateStopped)
	TerminalFailed    = string(contracts.RunStateFailed)
	TerminalUnknown   = string(contracts.RunStateUnknown)
)

// StopOutcome is the honest outcome of one idempotent Stop request, owned by
// vera-core/contracts.
type StopOutcome = contracts.StopOutcome

const (
	StopRequested       = contracts.StopOutcomeRequested
	StopAlreadyFinished = contracts.StopOutcomeAlreadyFinished
	StopStopped         = contracts.StopOutcomeStopped
	StopUnknown         = contracts.StopOutcomeUnknown
)

// TraceID is the canonical lowercase UUID of an audit trace.
type TraceID string

// OpKey is an idempotency key for Record, Finish or RequestStop.
type OpKey string

// StreamRef names one journal stream.
type StreamRef struct {
	Kind StreamKind
	ID   string
}

// EvidenceKind is the closed evidence vocabulary owned by contracts.
type EvidenceKind = contracts.EvidenceKind

// EvidenceRef is an opaque reference to evidence, never evidence body text.
// Kind uses the contracts EvidenceKind vocabulary; SHA256 is the journal's
// optional content digest for the referenced evidence, not evidence content.
type EvidenceRef struct {
	Kind   contracts.EvidenceKind `json:"kind"`
	Ref    string                 `json:"ref"`
	SHA256 string                 `json:"sha256,omitempty"`
}

// FactDraft is one fact a caller asks the journal to append. At must be
// non-zero. Payload is validated against the closed fact-plane key set of Kind.
// AuditEventID is never supplied by the caller.
type FactDraft struct {
	Kind     FactKind
	At       time.Time
	Payload  any
	Evidence []EvidenceRef
}

// TraceSpec creates a new trace when ID is empty, or joins (or creates) the
// trace named by ID. ParentSignalID optionally overrides the default causal
// parent (the previous committed outbox signal of the trace) for the first
// projected fact of this command; later facts always default to the previous
// outbox signal. ParentSignalID is trusted causal metadata (an earlier outbox
// signal of the same trace or an external pre-existing signal such as a group
// dispatch); EJ-1 validates its UUID syntax but does not cross-check that it
// already exists in signal_log.
type TraceSpec struct {
	ID             string
	ParentSignalID string
}

// OwnerFence is the scope ownership epoch returned by AcquireOwner.
type OwnerFence struct {
	Scope  string
	Epoch  int64
	Holder string
}

// StartSpec opens one run stream and its first facts in one transaction.
type StartSpec struct {
	Fence              OwnerFence
	Scope              string
	SessionID          string
	TurnID             string
	RunID              string
	MessageID          string
	RequestOperationID string
	InputOperationID   string
	Trace              TraceSpec
	First              []FactDraft
}

// CaseSpec opens one case stream (scope, external key) with optional first
// facts. Case streams have no session, input or request operation identity.
type CaseSpec struct {
	Fence       OwnerFence
	Scope       string
	ExternalKey string
	Trace       TraceSpec
	First       []FactDraft
}

// TaskCaseExternalKey is the identity of the M3 task case stream of one task
// generation ((scope, external_key) is the case identity). The ControlledChange
// PostgreSQL adapter and the M3 host policy adapter must spell it identically.
func TaskCaseExternalKey(taskID string, generation int64) string {
	return fmt.Sprintf("task:%s:gen:%d", taskID, generation)
}

// Outcome is the request to finish a run stream. OpKey is required for
// idempotency. Terminal is completed, stopped or failed for the Journal.Finish
// seam; unknown is reserved for the fenced RecoverOpen path. The PostgreSQL
// runflow adapter extension FinishUnknown (D10/errata) additionally closes the
// current fence owner's own active streaming/stopping stream as unknown to
// preserve the M1 ErrModelUnknown contract; it never applies to terminal
// streams, turn-started streams or old-epoch streams.
type Outcome struct {
	Terminal string
	Reason   string
	Summary  string
	OpKey    OpKey
	Evidence []EvidenceRef
}

// CommitResult is the committed receipt of a fact append. Seq and FactID name
// the last fact appended by the call. AuditEventID is the signal id generated
// in the journal transaction for the (at most one) InjectAuditEventID fact, or
// empty when none was injected. Replayed is true on an idempotent replay.
type CommitResult struct {
	Seq          int64
	FactID       string
	AuditEventID string
	Replayed     bool
}

// StartResult is the result of Start: the stream view and whether it was an
// idempotent replay of an existing run.
type StartResult struct {
	Stream   StreamView
	Replayed bool
}

// OpenResult is the result of OpenCase.
type OpenResult struct {
	Stream   StreamView
	Replayed bool
}

// FinishResult is the result of a terminal Finish.
type FinishResult struct {
	CommitResult
	State State
}

// StopReceipt is the idempotent receipt of one Stop request.
type StopReceipt struct {
	StreamID    string      `json:"stream_id"`
	OperationID string      `json:"operation_id"`
	Outcome     StopOutcome `json:"outcome"`
	RequestedAt time.Time   `json:"requested_at"`
}

// StreamView is the committed aggregate view of one journal stream.
type StreamView struct {
	ID                 string
	Kind               StreamKind
	Scope              string
	SessionID          string
	TurnID             string
	RunID              string
	MessageID          string
	ExternalKey        string
	RequestOperationID string
	InputOperationID   string
	TraceID            string
	State              State
	LastSeq            int64
	TerminalSeq        int64
	OwnerEpoch         int64
	Summary            string
	CreatedAt          time.Time
	StartedAt          time.Time
	EndedAt            time.Time
}

// Fact is one committed journal fact. Payload is the exact committed JSON,
// including any journal-injected audit_event_id.
type Fact struct {
	Seq      int64
	FactID   string
	Kind     FactKind
	At       time.Time
	Payload  json.RawMessage
	Evidence []EvidenceRef
}

// Cursor is the (created_at, stream_id) keyset position for List.
type Cursor struct {
	CreatedAt time.Time
	StreamID  string
}

// Tx is the opaque caller-owned transaction seam for AppendCaseTx. The journal
// core never dereferences it; the storage adapter type-asserts its own
// concrete transaction type (for PostgreSQL, pgx.Tx).
type Tx interface{}

// Journal is the caller-facing durable authority seam. Every write command
// validates its OwnerFence against journal_owners and the stream's owner_epoch.
type Journal interface {
	Start(ctx context.Context, spec StartSpec) (StartResult, error)
	OpenCase(ctx context.Context, spec CaseSpec) (OpenResult, error)
	Record(ctx context.Context, fence OwnerFence, stream StreamRef, op OpKey, facts ...FactDraft) (CommitResult, error)
	Finish(ctx context.Context, fence OwnerFence, stream StreamRef, out Outcome) (FinishResult, error)
	RequestStop(ctx context.Context, fence OwnerFence, stream StreamRef, operationID string) (StopReceipt, error)

	AcquireOwner(ctx context.Context, scope string) (OwnerFence, error)
	RecoverOpen(ctx context.Context, fence OwnerFence, at time.Time) (int, error)

	Get(ctx context.Context, stream StreamRef) (StreamView, error)
	List(ctx context.Context, scope, session string, after Cursor, limit int) ([]StreamView, error)
	Facts(ctx context.Context, stream StreamRef, after int64) ([]Fact, error)
	Evidence(ctx context.Context, stream StreamRef) ([]EvidenceRef, error)
}

// TxJournal is the same-transaction seam for case-only domain adapters. It
// never exposes run transitions or Finish.
type TxJournal interface {
	AppendCaseTx(ctx context.Context, tx Tx, fence OwnerFence, stream StreamRef, op OpKey, facts ...FactDraft) (CommitResult, error)
}

// Projector delivers one committed outbox row using the signal fixed at commit
// time. Returning an error wrapping ErrDuplicateSignal means the signal was
// already delivered and counts as delivered.
type Projector interface {
	Project(ctx context.Context, row OutboxRow) error
}

// OutboxAdmin is the operational read/drain seam of the journal module.
type OutboxAdmin interface {
	Drain(ctx context.Context, limit int) (DrainReport, error)
	Gap(ctx context.Context, trace TraceID) (GapView, error)
}

// Error identities. Callers classify with errors.Is, never by matching text.
var (
	ErrInvalid           = errors.New("journal: invalid request")
	ErrNotFound          = errors.New("journal: stream not found")
	ErrConflict          = errors.New("journal: operation key already used for a different request")
	ErrAlreadyTerminal   = errors.New("journal: stream is already terminal")
	ErrFenced            = errors.New("journal: owner fence is stale")
	ErrOwnerLost         = fmt.Errorf("%w: owner session advisory lock lost", ErrFenced)
	ErrOwnerBusy         = errors.New("journal: scope ownership is held by another session")
	ErrNotConnected      = errors.New("journal: not connected")
	ErrNoPartition       = errors.New("journal: no signal_log partition covers the fact month")
	ErrDuplicateSignal   = errors.New("journal: signal already projected")
	ErrProjectorRejected = errors.New("journal: projector rejected signal")
	ErrStore             = errors.New("journal: store failed")
	ErrNotConfigured     = errors.New("journal: projector is not configured")
	// ErrTooLarge means a bounded journal read refused to return the requested
	// page because its payload bytes exceeded the caller's bound. The oversized
	// payload is never transferred from PostgreSQL.
	ErrTooLarge = errors.New("journal: bounded read limit exceeded")
	// ErrAlreadyContinued means a run.resumed Start tried to create a second
	// successor of a predecessor stream that already has one.
	ErrAlreadyContinued = errors.New("journal: predecessor run already has a successor")
)
