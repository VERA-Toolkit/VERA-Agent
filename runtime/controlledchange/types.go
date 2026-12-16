// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// SchemaVersion is the compiled schema version of the Task document.
const SchemaVersion = 1

// EvidenceSchemaVersion is the compiled schema version of an EvidenceRecord.
const EvidenceSchemaVersion = 1

// CandidateKey is the content-addressed candidate identity shared with the
// worktree, precheck, verification and review vocabularies. Aliasing the domain
// type keeps one spelling and one digest contract; the module owns how a review
// decision binds to it.
type CandidateKey = m3workspace.CandidateKey

// GateStatus is the bounded status vocabulary of the automatic
// precheck -> verification gate of the latest task-bound run.
type GateStatus string

// Gate statuses. Every transition into a terminal status is decided by this
// module; a handler only renders the value.
const (
	GateRunning           GateStatus = "running"
	GatePrecheckFailed    GateStatus = "precheck_failed"
	GatePrecheckError     GateStatus = "precheck_error"
	GateAwaitingReview    GateStatus = "awaiting_review"
	GateVerificationError GateStatus = "verification_error"
	GateRunStopped        GateStatus = "run_stopped"
	GateRunFailed         GateStatus = "run_failed"
	GateRunUnknown        GateStatus = "run_unknown"
)

// Verification values of the gate's verification dimension. The gate is always
// explicit about verification; it never relies on a missing key.
const (
	VerificationNotRun = "not_run"
	VerificationError  = "error"
)

// Closed gate reason vocabulary of a non-passed precheck.
const (
	PrecheckReasonFailed     = "precheck_failed"
	PrecheckReasonNeedsHuman = "precheck_needs_human"
	PrecheckReasonUnknown    = "precheck_unknown"
)

// Host-assigned constants of the automatic verification attempt and of a
// verification attempt the host cancelled before reading a candidate.
const (
	AutoVerifyOwner                = "m3-task-run-host"
	CancelledBeforeCandidateReason = "cancelled_before_candidate"
)

// Gate is the host-side fact of the automatic precheck -> verification step.
// Reason is a bounded machine-readable code, never model or provider text.
type Gate struct {
	Status       GateStatus `json:"status"`
	Reason       string     `json:"reason,omitempty"`
	Verification string     `json:"verification,omitempty"`
}

// TaskState is the lifecycle state of a Task record.
type TaskState string

// TaskStateOpen is the only state returned by Get; a closed task reads as not
// found on the task routes, while its journal history stays in the durable log.
const TaskStateOpen TaskState = "open"

// TaskSpec is the host-injected open request. Every field is host configuration
// or a validated request value; the target repository and tiers are never
// widened by an adapter.
type TaskSpec struct {
	TaskID         string               `json:"task_id"`
	Scope          sessioninput.Scope   `json:"scope"`
	TargetRepo     string               `json:"target_repo"`
	BaselineCommit string               `json:"baseline_commit"`
	WriteSet       m3workspace.WriteSet `json:"write_set"`
	Tiers          string               `json:"tiers"`
	// TraceID is the pre-allocated ExecutionJournal trace of this task
	// generation (one task, one trace). The M3 journal host allocates it before
	// the task opens so the run stream and the task case stream share it. Empty
	// on the legacy in-memory/file-store path.
	TraceID string `json:"trace_id,omitempty"`
}

// Task is the durable record of one opened controlled change. Generation is the
// journal sequence of its task.opened event: a reopened task id gets a new
// generation and never inherits evidence from the previous lifetime.
type Task struct {
	SchemaVersion     int                  `json:"schema_version"`
	TaskID            string               `json:"task_id"`
	Generation        int64                `json:"generation"`
	Scope             sessioninput.Scope   `json:"scope"`
	TargetRepo        string               `json:"target_repo"`
	RepoRef           string               `json:"repo_ref"`
	BaselineCommit    string               `json:"baseline_commit"`
	WriteSet          m3workspace.WriteSet `json:"write_set"`
	WriteSetDigest    string               `json:"write_set_digest"`
	Tiers             string               `json:"tiers"`
	State             TaskState            `json:"state"`
	OpenedAt          string               `json:"opened_at"`
	ClosedAt          string               `json:"closed_at,omitempty"`
	LatestRunID       string               `json:"latest_run_id,omitempty"`
	LatestOperationID string               `json:"latest_operation_id,omitempty"`
	Gate              Gate                 `json:"gate"`
	// TraceID is the ExecutionJournal trace binding of this task generation on
	// the journal-backed PostgreSQL path. Empty on the legacy store path.
	TraceID string `json:"trace_id,omitempty"`
	// WorktreeDir and RunSessionID are the persisted task locator of the
	// journal-backed M3 path: the resolved worktree path created at open and
	// the synthetic run session of the task-bound run service. They are
	// optional and empty on legacy task.opened payloads; recovery refuses to
	// guess a worktree or a session when they are missing.
	WorktreeDir  string `json:"worktree_dir,omitempty"`
	RunSessionID string `json:"run_session_id,omitempty"`
	// Recovered is process-local: it marks a task replayed from the durable
	// journal whose worktree handle belongs to a previous process. Adapters that
	// can rehydrate the handle report HasTask=true; otherwise the task is
	// abandoned (retired) explicitly instead of silently pretending it is live.
	Recovered bool `json:"-"`
}

// EvidenceRecordKind is the closed vocabulary of persisted M3 evidence.
type EvidenceRecordKind string

// Persisted evidence kinds. A review decision binding is journaled separately
// as review.bound; the evidence chain covers the two agent-produced documents.
const (
	EvidencePrecheck     EvidenceRecordKind = "precheck"
	EvidenceVerification EvidenceRecordKind = "verification"
)

// Valid reports whether kind is a known evidence record kind.
func (k EvidenceRecordKind) Valid() bool {
	return k == EvidencePrecheck || k == EvidenceVerification
}

// EvidenceRecord is one append-only evidence fact of a task generation. The
// record binds the candidate key and the recorded document digest, and chains to
// the previous evidence record of the same task generation so replay detects a
// reordered or rewritten history.
type EvidenceRecord struct {
	SchemaVersion int                `json:"schema_version"`
	TaskID        string             `json:"task_id"`
	Generation    int64              `json:"generation"`
	Sequence      int64              `json:"sequence"`
	Kind          EvidenceRecordKind `json:"kind"`
	Candidate     CandidateKey       `json:"candidate"`
	Digest        string             `json:"digest"`
	Document      json.RawMessage    `json:"document"`
	RecordedAt    string             `json:"recorded_at"`
	PrevSHA256    string             `json:"prev_sha256"`
	RecordSHA256  string             `json:"record_sha256"`
}

// RunEndKind is the terminal fact a RunAdapter reports for one task-bound run.
type RunEndKind string

// Run end kinds. RunEndCompleted is the only kind that enters the automatic
// precheck -> verification gate.
const (
	RunEndCompleted   RunEndKind = "completed"
	RunEndStopped     RunEndKind = "stopped"
	RunEndFailed      RunEndKind = "failed"
	RunEndUnknown     RunEndKind = "unknown"
	RunEndNotTerminal RunEndKind = "not_terminal"
	RunEndReadFailed  RunEndKind = "read_failed"
)

// RunEnd is the bounded terminal fact of a run. It carries no free-form model
// or provider text; the module maps it onto the closed gate vocabulary.
type RunEnd struct {
	Kind RunEndKind `json:"kind"`
}

// Store error identities. Callers classify them with errors.Is.
var (
	ErrInvalid                = errors.New("controlledchange: request is invalid")
	ErrConflict               = errors.New("controlledchange: task id is already open")
	ErrTaskNotFound           = errors.New("controlledchange: task is not open")
	ErrRequestCancelled       = errors.New("controlledchange: request was cancelled")
	ErrRunInProgress          = errors.New("controlledchange: another run is in progress for this task")
	ErrNotConfigured          = errors.New("controlledchange: precheck reviewer is not configured")
	ErrCandidateRead          = errors.New("controlledchange: live candidate is unavailable")
	ErrEvidenceNotCurrent     = errors.New("controlledchange: review evidence is not current for the candidate")
	ErrReviewStoreUnavailable = errors.New("controlledchange: review decision store is unavailable")
	ErrScopeMismatch          = errors.New("controlledchange: access scope does not cover the task")
	ErrStoreInvalid           = errors.New("controlledchange: store record is invalid")
	ErrStoreCorrupt           = errors.New("controlledchange: durable store is corrupt")
	ErrStoreLocked            = errors.New("controlledchange: durable store is locked by another writer")
	ErrStorePoisoned          = errors.New("controlledchange: durable store failed an append and must be reopened")
	ErrRollbackPending        = errors.New("controlledchange: a previous open rollback is still pending")
	ErrReviewOriginUnproven   = errors.New("controlledchange: existing review decision cannot be proven module-produced for this task generation")
	// ErrEvidenceStore marks an evidence record that could not be committed or
	// read back from the durable store (including ambiguous-commit read-back
	// failures). The automatic gate must treat it as a retryable storage fault,
	// never as an ordinary precheck/verification host failure terminal.
	ErrEvidenceStore = errors.New("controlledchange: evidence could not be committed or read back")
)

// WorkspaceHandle is the opaque identity of one process-local live worktree
// handle. The module never inspects the handle beyond passing it back to the
// adapter, so a rollback or close always targets the exact opened handle rather
// than whatever currently occupies the task id.
type WorkspaceHandle interface {
	HandleTaskID() string
}

// Workspace is the injected worktree adapter. It owns process-local live
// worktree handles; the module owns the Task record and lifecycle facts.
type Workspace interface {
	OpenTask(ctx context.Context, spec TaskSpec) (WorkspaceHandle, error)
	CloseTask(ctx context.Context, taskID string, handle WorkspaceHandle) error
	Candidate(ctx context.Context, taskID string) (*m3workspace.Candidate, error)
}

// TaskPresence is the optional workspace probe the module uses to decide whether
// a recovered task from a previous process still has a live worktree handle.
type TaskPresence interface {
	HasTask(taskID string) bool
}

// TaskHandleLookup is the optional workspace probe the module uses after journal
// replay to reattach a recovered task to a still-live worktree handle. A nil
// result means the handle belonged to a previous process and the task can only
// be abandoned or closed as a recovered record.
type TaskHandleLookup interface {
	LookupTaskHandle(taskID string) WorkspaceHandle
}

// TaskLocator is the optional workspace-handle probe that exposes the durable
// task locator of a live handle at open time: the resolved worktree path and
// the synthetic run session bound to the handle. The Task snapshot published
// to task.opened records them so a new owner process can validate and
// reattach the same worktree and run session. A handle that does not expose
// a locator (legacy/non-PG paths) yields empty fields and is not recoverable.
type TaskLocator interface {
	LocateTask() (worktreeDir, runSessionID string)
}

// Prechecker is the injected same-candidate precheck adapter.
type Prechecker interface {
	Precheck(ctx context.Context, taskID string, candidate *m3workspace.Candidate) (*m3precheck.Result, error)
}

// Verifier is the injected fixed-verification adapter and the source of the
// task-scoped unresolved cleanup responsibilities.
type Verifier interface {
	Verify(ctx context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, owner string) (*m3verify.Result, error)
	Unresolved(taskID string) []m3verify.Unresolved
}

// Config is the host-injected assembly of the ControlledChange module. Store,
// Workspace and Verifier are mandatory; Prechecker is nil when the precheck
// reviewer is not configured; Reviews is the durable review-decision store the
// Decide operation writes through.
type Config struct {
	Store          Store
	Workspace      Workspace
	Prechecker     Prechecker
	Verifier       Verifier
	Reviews        m3review.Store
	VerifyManifest m3verify.Manifest
	Now            func() time.Time
}

// OpenRequest is the validated host request that opens one controlled change.
// The handler has already validated the wire fields; the module re-checks the
// invariant bounds before reserving the task id.
type OpenRequest struct {
	TaskID         string
	Scope          sessioninput.Scope
	TargetRepo     string
	BaselineCommit string
	WriteSet       m3workspace.WriteSet
	Tiers          string
	// TraceID is allocated by the host when the journal-backed path is active;
	// the run stream and the task case stream join this trace.
	TraceID string
}

// DecideRequest is one human review decision as supplied to the module. Actor
// and operation id come from the trusted host; scope is the trusted access
// scope. For a controlled-change task the module derives the evidence packet
// itself; Evidence is optional and, when supplied, must equal that packet.
type DecideRequest struct {
	Scope             sessioninput.Scope
	OperationID       string
	CandidateManifest []byte
	Evidence          []m3review.EvidenceRef
	Decision          m3review.Decision
	Reason            string
	Actor             string
}

// DecideResult is the durable review record plus whether the store replayed an
// existing operation and whether the decision was bound to a controlled-change
// task's module-produced evidence.
type DecideResult struct {
	Record   m3review.Record
	Replayed bool
	Bound    bool
	// EvidenceSource names where the recorded evidence came from: "module"
	// (module-built packet for a controlled-change task), "none" (task-bound
	// rejection before evidence existed), or "caller" (legacy free-standing
	// review decision whose caller-supplied evidence was only structurally
	// validated).
	EvidenceSource string
}

// ReviewBinding is the journaled fact that a human decision was bound to one
// candidate and (for a controlled-change task) one module-produced evidence
// snapshot. It is append-only history, never rewritten by a later candidate.
type ReviewBinding struct {
	SchemaVersion  int               `json:"schema_version"`
	TaskID         string            `json:"task_id"`
	Generation     int64             `json:"generation"`
	OperationID    string            `json:"operation_id"`
	DecisionID     string            `json:"decision_id"`
	Candidate      CandidateKey      `json:"candidate"`
	Decision       m3review.Decision `json:"decision"`
	RecordSHA256   string            `json:"record_sha256"`
	EvidenceSHA256 string            `json:"evidence_sha256,omitempty"`
	Bound          bool              `json:"bound"`
	RecordedAt     string            `json:"recorded_at"`
	// EvidenceRefs are the opaque evidence references carried by the
	// review.decided journal fact (the accept packet classes, or the candidate
	// manifest reference of a task-bound rejection). They never carry the
	// evidence content itself; the content stays in the review record.
	EvidenceRefs []journal.EvidenceRef `json:"evidence_refs,omitempty"`
}

// ReviewCommitter is the optional same-transaction review seam of a durable
// store adapter (PostgreSQL). CommitReviewDecision persists the review decision
// row, its binding row and the review.decided case fact in ONE database
// transaction with the journal. On replay it returns the stored binding so the
// service read face stays rebuildable from committed facts.
type ReviewCommitter interface {
	CommitReviewDecision(ctx context.Context, scope sessioninput.Scope, record m3review.Record,
		binding ReviewBinding) (stored m3review.Record, storedBinding ReviewBinding, replayed bool, err error)
}

// TaskOpenedReader is the optional replay seam of a durable store adapter: it
// returns the committed task.opened payload of a task generation when one
// exists, so Open can adopt the canonical Task after an ambiguous commit error
// (original OpenedAt/TraceID, same generation) instead of conflicting or
// publishing a divergent snapshot.
type TaskOpenedReader interface {
	CommittedTaskOpened(ctx context.Context, taskID string) (json.RawMessage, bool, error)
}

// EvidenceReader is the optional read-back seam of a durable store adapter: it
// returns the committed append-only evidence records of one task generation in
// sequence order. The service uses it to adopt already-committed evidence after
// an ambiguous commit (retry) and to reconcile its in-memory evidence chain
// before appending a new record, so a retry that produces a fresh result
// timestamp/digest never conflicts with the committed record.
type EvidenceReader interface {
	CommittedEvidence(ctx context.Context, taskID string, generation int64) ([]EvidenceRecord, bool, error)
}

// NewJournalRecord builds one canonical hash-chained journal record. It is the
// single implementation used by the service and by durable store adapters that
// rebuild the chain from committed facts (no second digest implementation).
func NewJournalRecord(sequence int64, previous string, kind EventKind, payload any) (JournalRecord, error) {
	return newJournalRecord(sequence, previous, kind, payload)
}
