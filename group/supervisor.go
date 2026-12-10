// SPDX-License-Identifier: Apache-2.0

package group

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
)

// runState is the supervisor's per-run bookkeeping. It holds no goroutine and no
// channel: the transport stays behind GroupComm.
type runState struct {
	trace         runflow.TraceID
	requestSignal runflow.SignalID
	planID        string
	startedAt     time.Time
	members       map[TaskID]Member
	dispatch      map[TaskID]runflow.SignalID
	settled       map[TaskID]bool
	stepIDs       map[TaskID]string
	stepOrder     []TaskID
	outcomes      map[TaskID]Outcome
	texts         map[TaskID]string
}

// newRunState builds the supervisor bookkeeping from the fixed roster.
func newRunState(trace runflow.TraceID, parent runflow.SignalID, planID string, now func() time.Time, roster []Member) *runState {
	state := &runState{
		trace:         trace,
		requestSignal: parent,
		planID:        planID,
		startedAt:     now(),
		members:       make(map[TaskID]Member, len(roster)),
		dispatch:      make(map[TaskID]runflow.SignalID, len(roster)),
		settled:       make(map[TaskID]bool, len(roster)),
		stepIDs:       make(map[TaskID]string, len(roster)),
		stepOrder:     make([]TaskID, 0, len(roster)),
		outcomes:      make(map[TaskID]Outcome, len(roster)),
		texts:         make(map[TaskID]string, len(roster)),
	}
	for _, member := range roster {
		state.members[TaskID(member.ID)] = member
	}
	return state
}

// supervise is the deterministic stage-3 supervisor of ADR-053 §二: it splits
// the fixed roster into two subtasks, dispatches them in parallel, collects both
// outcomes and aggregates them. The plan is always finalized (completed or
// failed) before Run returns, even when a worker failed or timed out.
func (r *Runner) supervise(ctx context.Context, comm GroupComm, trace runflow.TraceID, parent runflow.SignalID, goal string, res RunResult) (RunResult, error) {
	state := newRunState(trace, parent, res.PlanID, r.now, r.cfg.Roster)
	completed := false

	var err error
	if err = r.dispatchAll(ctx, comm, state, goal); err != nil {
		return res, err
	}
	joinErr := r.collectAll(ctx, comm, state)
	if joinErr != nil && !isJoinInterruption(joinErr) {
		return res, joinErr
	}
	if err = r.settleUncollected(ctx, state, joinErr); err != nil {
		return res, err
	}
	if err = r.validateSteps(ctx, state); err != nil {
		return res, err
	}
	res, completed, err = r.buildResult(res, state)
	if finalErr := r.finalizePlan(ctx, res.PlanID, completed); finalErr != nil {
		if err == nil {
			err = finalErr
		}
	}
	return res, err
}

// dispatchAll writes the two dispatch messages (both parented on the external
// request signal, never chained to each other) and hands both subtasks to the
// transport before the first collect. The progress message of a subtask is
// parented on its own dispatch message.
func (r *Runner) dispatchAll(ctx context.Context, comm GroupComm, state *runState, goal string) error {
	for _, member := range r.cfg.Roster {
		id := TaskID(member.ID)
		dispatchID, err := emitGroupSignal(ctx, r.cfg.Signals, state.trace, r.now(), groupSignal{
			event:  SignalEventTaskDispatched,
			status: SignalStatusDispatched,
			parent: state.requestSignal,
		})
		if err != nil {
			return err
		}
		state.dispatch[id] = dispatchID
		if err := comm.Dispatch(ctx, Task{ID: id, PlanID: state.planID, Goal: goal, File: member.File}); err != nil {
			return fmt.Errorf("group: dispatch subtask %q: %w", member.ID, err)
		}
		if _, err := emitGroupSignal(ctx, r.cfg.Signals, state.trace, r.now(), groupSignal{
			event:  SignalEventTaskProgress,
			status: SignalStatusInProgress,
			parent: dispatchID,
		}); err != nil {
			return err
		}
		if err := comm.Progress(ctx, Progress{TaskID: id, Status: SignalStatusInProgress}); err != nil {
			return fmt.Errorf("group: report progress of subtask %q: %w", member.ID, err)
		}
	}
	return nil
}

// collectAll collects exactly one result per roster member within the join
// window. A non-interruption transport failure aborts the run; a timeout or a
// caller cancellation is deferred to settleUncollected, which records the
// missing subtasks honestly instead of pretending they completed.
func (r *Runner) collectAll(ctx context.Context, comm GroupComm, state *runState) error {
	joinCtx, cancel := context.WithTimeout(ctx, r.cfg.WorkerTimeout)
	defer cancel()
	for len(state.settled) < len(r.cfg.Roster) {
		result, err := comm.Collect(joinCtx)
		if err != nil {
			return err
		}
		if err := r.settleResult(joinCtx, state, result); err != nil {
			return err
		}
	}
	return nil
}

// settleUncollected records every subtask that delivered no result within the
// join window as timed out (or failed when the caller cancelled the run). It uses
// a finalize context so the state writes still land after the join window
// expired.
func (r *Runner) settleUncollected(ctx context.Context, state *runState, joinErr error) error {
	pending := state.pending(r.cfg.Roster)
	if len(pending) == 0 {
		return nil
	}
	settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeTimeout)
	defer cancel()
	for _, id := range pending {
		missing := Result{TaskID: id, Err: fmt.Errorf("%w: join window expired", ErrWorkerTimeout)}
		if errors.Is(joinErr, context.Canceled) && !errors.Is(joinErr, context.DeadlineExceeded) {
			missing.Err = fmt.Errorf("%w: run cancelled", ErrWorkerFailed)
		}
		if err := r.settleResult(settleCtx, state, missing); err != nil {
			return err
		}
	}
	return nil
}

// settleResult writes the collect message of one subtask and appends its exec
// step. The collect message is parented on that subtask's dispatch message and
// carries only bounded metadata: the outcome word and the content digest/length,
// never the file body or the model completion.
func (r *Runner) settleResult(ctx context.Context, state *runState, result Result) error {
	member, known := state.members[result.TaskID]
	if !known {
		return fmt.Errorf("%w: result for unknown subtask %q", ErrProtocol, result.TaskID)
	}
	if state.settled[result.TaskID] {
		return fmt.Errorf("%w: duplicate result for subtask %q", ErrProtocol, result.TaskID)
	}
	state.settled[result.TaskID] = true
	outcome := Outcome{TaskID: result.TaskID, RunID: result.RunID, Status: OutcomeCompleted}
	if result.Err != nil {
		outcome.Status = classifyWorkerError(result.Err)
	}
	if result.Text != "" {
		outcome.ContentLength = len(result.Text)
		outcome.ContentSHA256 = runflow.DigestText(result.Text)
	}
	if err := r.emitCollected(ctx, state, member, outcome); err != nil {
		return err
	}
	if result.StepID == "" {
		// A worker that delivered a result without its own step row (or never
		// delivered one, on the timeout path) cannot leave a silent gap in the
		// append-only step log: the supervisor appends the bounded failed step.
		stepID, err := r.appendSupervisorStep(ctx, state, result.TaskID, outcome)
		if err != nil {
			return err
		}
		result.StepID = stepID
	}
	state.outcomes[result.TaskID] = outcome
	state.texts[result.TaskID] = result.Text
	state.stepIDs[result.TaskID] = result.StepID
	return nil
}

// appendSupervisorStep appends the honest step of a subtask whose worker could
// not append its own (join timeout, cancellation or a failed worker step write).
// It appends exactly one bounded failed row and never updates an existing one.
func (r *Runner) appendSupervisorStep(ctx context.Context, state *runState, taskID TaskID, outcome Outcome) (string, error) {
	member := state.members[taskID]
	bounded := stepOutcome{
		Outcome:       outcome.Status,
		ContentLength: outcome.ContentLength,
		ContentSHA256: outcome.ContentSHA256,
		RunID:         outcome.RunID,
	}
	if outcome.Status != OutcomeCompleted {
		bounded.Reason = outcome.Status
	}
	step, err := r.cfg.Exec.AppendStep(ctx, execstore.AppendStepParams{
		PlanID:      state.planID,
		Description: stepDescription(Task{ID: taskID, File: member.File}, outcome.Status),
		Status:      stepStatus(outcome.Status),
		Result:      bounded.marshal(),
	})
	if err != nil {
		return "", fmt.Errorf("%w: append the step of subtask %q: %v", ErrStore, taskID, err)
	}
	return step.StepID, nil
}

// emitCollected writes the task_collected message of one subtask.
func (r *Runner) emitCollected(ctx context.Context, state *runState, member Member, outcome Outcome) error {
	extra := map[string]any{"duration_ms": r.now().Sub(state.startedAt).Milliseconds()}
	reason := ""
	if outcome.Status != OutcomeCompleted {
		reason = outcome.Status
	}
	if outcome.ContentLength > 0 {
		extra["content_length"] = outcome.ContentLength
		extra["content_sha256"] = outcome.ContentSHA256
	}
	_, err := emitGroupSignal(ctx, r.cfg.Signals, state.trace, r.now(), groupSignal{
		event:  SignalEventTaskCollected,
		status: outcome.Status,
		reason: reason,
		parent: state.dispatch[outcome.TaskID],
		extra:  extra,
	})
	return err
}

// validateSteps reads the durable step log back (ListSteps) and proves the append
// contract the supervisor relies on: exactly one contiguous step per roster
// member. It also fixes the step id order to the durable seq order.
func (r *Runner) validateSteps(ctx context.Context, state *runState) error {
	listCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeTimeout)
	defer cancel()
	steps, err := r.cfg.Exec.ListSteps(listCtx, state.planID)
	if err != nil {
		return fmt.Errorf("%w: list steps: %v", ErrStore, err)
	}
	if len(steps) != len(r.cfg.Roster) {
		return fmt.Errorf("%w: plan has %d steps; want one per roster member (%d)", ErrStore, len(steps), len(r.cfg.Roster))
	}
	order := make([]TaskID, 0, len(steps))
	for index, step := range steps {
		if step.Seq != index+1 {
			return fmt.Errorf("%w: step seq = %d; want contiguous %d", ErrStore, step.Seq, index+1)
		}
		taskID, err := r.stepOwner(state, step)
		if err != nil {
			return err
		}
		order = append(order, taskID)
	}
	state.stepOrder = order
	return nil
}

// stepOwner resolves the roster member a durable step belongs to. The bounded
// step description carries the member id, so the append-only log stays
// self-describing without a task column in exec.task_steps.
func (r *Runner) stepOwner(state *runState, step execstore.Step) (TaskID, error) {
	for _, member := range r.cfg.Roster {
		if strings.Contains(step.Description, member.ID) {
			return TaskID(member.ID), nil
		}
	}
	return "", fmt.Errorf("%w: step %q names no roster member", ErrProtocol, step.Description)
}

// isJoinInterruption reports whether a collect failure is the join window
// expiring or the caller cancelling, both of which are recorded per subtask
// instead of aborting the whole run.
func isJoinInterruption(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// finalizePlan writes the single terminal plan status. It runs under a context
// detached from the caller's cancellation, so a cancelled HTTP request still
// leaves a terminal plan instead of a plan stuck in progress.
func (r *Runner) finalizePlan(ctx context.Context, planID string, completed bool) error {
	status := execstore.PlanFailed
	if completed {
		status = execstore.PlanCompleted
	}
	finalCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeTimeout)
	defer cancel()
	if _, err := r.cfg.Exec.UpdatePlanStatus(finalCtx, planID, status); err != nil {
		return fmt.Errorf("%w: finalize plan as %s: %v", ErrStore, status, err)
	}
	return nil
}

// buildResult assembles the roster-ordered outcomes, the step ids in append
// order, the bounded aggregate and the run classification.
func (r *Runner) buildResult(res RunResult, state *runState) (RunResult, bool, error) {
	for _, id := range state.stepOrder {
		res.StepIDs = append(res.StepIDs, state.stepIDs[id])
	}
	allCompleted := true
	timedOut := false
	for _, member := range r.cfg.Roster {
		id := TaskID(member.ID)
		outcome, ok := state.outcomes[id]
		if !ok {
			allCompleted = false
			continue
		}
		res.Outcomes = append(res.Outcomes, outcome)
		switch outcome.Status {
		case OutcomeCompleted:
		case OutcomeTimedOut:
			allCompleted = false
			timedOut = true
		default:
			allCompleted = false
		}
	}
	res.Aggregate = aggregate(state)
	if allCompleted {
		return res, true, nil
	}
	if timedOut {
		return res, false, fmt.Errorf("%w", ErrWorkerTimeout)
	}
	return res, false, fmt.Errorf("%w", ErrWorkerFailed)
}

// aggregate renders the bounded supervisor aggregate: one line per roster member
// in roster order. A failed or timed-out member contributes its outcome word, not
// a fabricated text.
func aggregate(state *runState) string {
	var builder strings.Builder
	for _, member := range rosterOrder(state) {
		id := TaskID(member.ID)
		outcome, ok := state.outcomes[id]
		if !ok {
			continue
		}
		if outcome.Status == OutcomeCompleted {
			builder.WriteString(member.ID + ": " + state.texts[id] + "\n")
			continue
		}
		builder.WriteString(member.ID + ": " + outcome.Status + "\n")
	}
	text := builder.String()
	if len(text) > maxAggregateBytes {
		text = text[:maxAggregateBytes] + "\n[truncated]"
	}
	return text
}

// rosterOrder returns the state members in a deterministic order. The map has no
// order; this sorts by id so the aggregate is reproducible.
func rosterOrder(state *runState) []Member {
	members := make([]Member, 0, len(state.members))
	for _, member := range state.members {
		members = append(members, member)
	}
	for i := 1; i < len(members); i++ {
		for j := i; j > 0 && members[j].ID < members[j-1].ID; j-- {
			members[j], members[j-1] = members[j-1], members[j]
		}
	}
	return members
}

// pending returns the roster member ids that delivered no result yet, in a
// deterministic order.
func (s *runState) pending(roster []Member) []TaskID {
	pending := make([]TaskID, 0, len(roster))
	for _, member := range roster {
		id := TaskID(member.ID)
		if !s.settled[id] {
			pending = append(pending, id)
		}
	}
	return pending
}
