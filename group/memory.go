// SPDX-License-Identifier: Apache-2.0

package group

import (
	"context"
	"fmt"
	"sync"
)

// memoryComm is the stage-3 in-process GroupComm implementation of ADR-053 §一:
// dispatch starts one worker goroutine per subtask, collect hands the completed
// results back to the supervisor, and progress/broadcast are recorded in memory.
//
// The goroutines and channels are strictly private to this implementation; the
// GroupComm interface exposes none of them, so stage 4 can replace this type
// with a middleware-backed one without touching the supervisor or its callers
// (ADR-053 §七). Close is the lifecycle operation: it cancels every in-flight
// worker, waits for them, and is idempotent. A comm is single-run: a new group
// run builds a new one.
type memoryComm struct {
	mu       sync.Mutex
	members  map[TaskID]Member
	factory  WorkerFactory
	closed   bool
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	results  chan Result
	progress []Progress
	messages []Message
}

// NewMemoryComm builds the in-process GroupComm over one explicit roster. The
// roster is the supervisor's dispatch table: a Task whose id is not a member is
// refused by Dispatch instead of being silently dropped. The returned value is a
// CloserComm: the supervisor closes it after the collect phase and before it
// settles missing subtasks, so a timeout can never race a worker step append.
func NewMemoryComm(roster []Member, factory WorkerFactory) (CloserComm, error) {
	if factory == nil {
		return nil, fmt.Errorf("%w: worker factory is required", ErrInvalid)
	}
	if len(roster) == 0 {
		return nil, fmt.Errorf("%w: roster is empty", ErrInvalid)
	}
	members := make(map[TaskID]Member, len(roster))
	for _, member := range roster {
		if member.ID == "" || member.File == "" {
			return nil, fmt.Errorf("%w: every roster member needs an id and a file", ErrInvalid)
		}
		id := TaskID(member.ID)
		if _, exists := members[id]; exists {
			return nil, fmt.Errorf("%w: duplicate roster member %q", ErrInvalid, member.ID)
		}
		members[id] = member
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &memoryComm{
		members: members,
		factory: factory,
		ctx:     ctx,
		cancel:  cancel,
		results: make(chan Result, len(roster)),
	}, nil
}

var _ CloserComm = (*memoryComm)(nil)

// Dispatch accepts one subtask and starts its worker goroutine. It returns once
// the goroutine is running; it never waits for the subtask result.
func (c *memoryComm) Dispatch(_ context.Context, task Task) error {
	member, worker, err := c.prepareDispatch(task)
	if err != nil {
		return err
	}
	c.wg.Add(1)
	go c.runWorker(worker, Task{ID: TaskID(member.ID), PlanID: task.PlanID, Goal: task.Goal, File: member.File})
	return nil
}

// prepareDispatch resolves the addressed member and its worker under the comm
// lock, so Close and Dispatch never race on the closed flag.
func (c *memoryComm) prepareDispatch(task Task) (Member, Worker, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return Member{}, nil, ErrClosed
	}
	member, ok := c.members[task.ID]
	if !ok {
		return Member{}, nil, fmt.Errorf("%w: task %q is not on the roster", ErrInvalid, task.ID)
	}
	worker, err := c.factory(member)
	if err != nil {
		return Member{}, nil, fmt.Errorf("group: build the worker of %q: %w", member.ID, err)
	}
	return member, worker, nil
}

// runWorker executes one worker and publishes its result unless the comm was
// closed first. The result buffer is roster-sized, so a published result never
// blocks even when the supervisor has already given up.
func (c *memoryComm) runWorker(worker Worker, task Task) {
	defer c.wg.Done()
	result, err := worker.Run(c.ctx, task)
	if err != nil {
		result.Err = err
	}
	result.TaskID = task.ID
	select {
	case c.results <- result:
	case <-c.ctx.Done():
	}
}

// Collect returns the next subtask result, or the context failure. A comm close
// is reported as ErrClosed so the supervisor can tell transport teardown from a
// worker failure.
func (c *memoryComm) Collect(ctx context.Context) (Result, error) {
	select {
	case result := <-c.results:
		return result, nil
	case <-c.ctx.Done():
		return Result{}, ErrClosed
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

// Progress records one progress event of a dispatched subtask.
func (c *memoryComm) Progress(_ context.Context, event Progress) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	c.progress = append(c.progress, event)
	return nil
}

// Broadcast records one group-level broadcast message. Stage 3 implements no
// peer routing (ADR-053 §三 defers it), so recording is the whole behavior.
func (c *memoryComm) Broadcast(_ context.Context, msg Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	c.messages = append(c.messages, msg)
	return nil
}

// Close cancels every in-flight worker, waits until every worker returned
// (including its own step append), and marks the comm closed. It is idempotent
// and safe to call from a defer; the supervisor calls it before it appends a
// missing step, validates the step log or finalizes the plan.
func (c *memoryComm) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	c.wg.Wait()
	return nil
}
