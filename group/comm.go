// SPDX-License-Identifier: Apache-2.0

package group

import (
	"context"
	"errors"
	"io"
)

// TaskID identifies one roster member inside a group run. It is the stable,
// bounded name the supervisor dispatches to and collects from; it is never a
// database identity (the durable identities live in exec.task_plans/task_steps).
type TaskID string

// Task is one subtask the supervisor dispatches to one roster member. Goal is
// the group goal the deterministic supervisor split; File is the workspace
// relative path that member must read (ADR-053 §二: the split decision belongs
// to the supervisor, the transport is GroupComm). PlanID is the exec plan the
// worker appends its own step row to; it is a dispatch field, not a signal
// payload field.
type Task struct {
	ID     TaskID
	PlanID string
	Goal   string
	File   string
}

// Result is one collected subtask result: the worker's bounded answer plus the
// worker run identity when the worker executed a real runflow turn. StepID is
// the exec.task_steps row the worker appended for itself (empty when the worker
// could not append one). Err is the worker-level failure; the supervisor never
// treats a non-nil Err as success.
type Result struct {
	TaskID TaskID
	Text   string
	RunID  string
	StepID string
	Err    error
}

// Progress is one progress event of a dispatched subtask. Status and Reason are
// bounded words, never free provider or file text.
type Progress struct {
	TaskID TaskID
	Status string
	Reason string
}

// Message is one group-level broadcast. Stage 3 keeps the peer channel as an
// extension point (ADR-053 §三: peer direct links are authorized later), so the
// in-process implementation only records broadcasts.
type Message struct {
	Topic   string
	Payload map[string]any
}

// GroupComm is the group-internal communication seam of ADR-053 §一. The four
// methods are synchronous and context-first; the interface deliberately exposes
// no channel, goroutine or callback, so stage 4 can swap a middleware-backed
// implementation in without touching a caller (ADR-053 §一/§七).
type GroupComm interface {
	// Dispatch hands one subtask to the addressed roster member. It returns
	// once the task has been accepted by the transport, not when it completed.
	Dispatch(ctx context.Context, task Task) error
	// Collect blocks until one dispatched subtask has a result or ctx is done.
	// The returned Result identifies its source task.
	Collect(ctx context.Context) (Result, error)
	// Progress records one progress event of a dispatched subtask.
	Progress(ctx context.Context, event Progress) error
	// Broadcast records one group-level broadcast message.
	Broadcast(ctx context.Context, msg Message) error
}

// CloserComm is the GroupComm a group run consumes. The transport owns the
// in-flight worker goroutines, so the lifecycle is part of the seam instead of a
// hidden io.Closer type assertion: Close stops every in-flight worker, waits
// until their own step appends are durable, and is idempotent. The supervisor
// closes the transport before it settles missing subtasks, validates the step
// log and finalizes the plan, so a reported timeout can never be followed by a
// late worker step append (ADR-053 §六: exactly one step row per subtask).
type CloserComm interface {
	GroupComm
	io.Closer
}

// Worker executes exactly one dispatched subtask. It is the execution seam the
// supervisor does not see through: a runflow-backed worker runs one read-only
// M2 turn, while tests inject deterministic fake workers.
type Worker interface {
	Run(ctx context.Context, task Task) (Result, error)
}

// WorkerFactory creates the worker of one roster member. It is called once per
// dispatch, so a worker instance never carries state between runs.
type WorkerFactory func(member Member) (Worker, error)

// Member is one explicit roster entry (ADR-053 §二: an explicit list, no
// service discovery). File is the workspace relative file this member reads.
type Member struct {
	ID   string
	File string
}

// Bounded subtask outcome words. They are audit metadata, never wire IDs.
const (
	// OutcomeCompleted means the worker returned a final answer.
	OutcomeCompleted = "completed"
	// OutcomeFailed means the worker reported a failure.
	OutcomeFailed = "failed"
	// OutcomeTimedOut means the worker did not deliver a result within the
	// supervisor's join window.
	OutcomeTimedOut = "timed_out"
)

// Error identities. Callers classify with errors.Is, never by matching text.
var (
	// ErrInvalid reports a structurally invalid request or configuration.
	ErrInvalid = errors.New("group: invalid request")
	// ErrClosed reports a GroupComm that has already been closed.
	ErrClosed = errors.New("group: group comm is closed")
	// ErrWorkerFailed reports that at least one worker failed. The group run
	// still recorded its plan, steps and signals.
	ErrWorkerFailed = errors.New("group: worker failed")
	// ErrWorkerTimeout reports that at least one worker did not deliver within
	// the join window. The group run still recorded its plan, steps and signals.
	ErrWorkerTimeout = errors.New("group: worker timed out")
	// ErrProtocol reports a group message that this supervisor cannot place
	// (an unknown task id, a duplicate result or a malformed result).
	ErrProtocol = errors.New("group: protocol violation")
	// ErrStore reports a failed exec-layer state write.
	ErrStore = errors.New("group: exec state write failed")
)
