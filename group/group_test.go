// SPDX-License-Identifier: Apache-2.0

package group_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"

	"github.com/VERA-Toolkit/VERA-Agent/group"
)

// AC4's caller suite: this file drives the exported group package exactly as a
// production caller would. The same suite function runs against the in-process
// GroupComm (real workers, real read-only tools, deterministic fake model) and
// against the scripted fake GroupComm (failure/timeout injection). Nothing in
// the suite knows which implementation is behind the interface.

const suiteGoal = "read both group files and report their contents"

// commBuilder builds one GroupComm implementation and returns the worker texts
// the aggregate is expected to carry. The transport is a CloserComm: Run
// cancels and joins it before it settles missing subtasks.
type commBuilder func(t *testing.T, env *suiteEnv) (comm group.CloserComm, wantTexts [2]string)

// commBuilders returns one builder per implementation under test.
func commBuilders() map[string]commBuilder {
	return map[string]commBuilder{
		// The in-process implementation over real runflow workers: the worker
		// turn reads the workspace file through the compiled M2 table.
		"memory": func(t *testing.T, env *suiteEnv) (group.CloserComm, [2]string) {
			factory := func(member group.Member) (group.Worker, error) {
				return group.NewRunflowWorker(newReadFileModel(member.File), testScope, env.dir, env.exec, groupFixtureAuthorizerInstance, groupFixtureCaller)
			}
			comm, err := group.NewMemoryComm(env.roster, factory)
			if err != nil {
				t.Fatalf("NewMemoryComm: %v", err)
			}
			return comm, env.texts
		},
		// The scripted fake implementation: no worker runs, results are injected.
		"fake": func(t *testing.T, env *suiteEnv) (group.CloserComm, [2]string) {
			texts := [2]string{"alpha scripted answer", "beta scripted answer"}
			return newScriptedComm(t, env.roster, texts, env.exec), texts
		},
	}
}

// TestGroupRunSameCallerSuiteAcrossImplementations is AC4: one caller test body
// passes under both GroupComm implementations, proving the swap is zero-change.
func TestGroupRunSameCallerSuiteAcrossImplementations(t *testing.T) {
	for name, build := range commBuilders() {
		build := build
		t.Run(name, func(t *testing.T) {
			runCallerSuite(t, build)
		})
	}
}

// runCallerSuite is the shared caller test: one successful group run end to end
// over whatever GroupComm implementation the builder returns.
func runCallerSuite(t *testing.T, build commBuilder) {
	t.Helper()
	env := newSuiteEnv(t)
	comm, wantTexts := build(t, env)
	t.Cleanup(func() { _ = comm.Close() })
	assertLiveCommLifecycle(t, env, comm)
	runner := mustRunner(t, env, comm)
	res, err := runner.Run(context.Background(), group.RunRequest{
		TraceID:        env.trace,
		ParentSignalID: env.parent,
		Goal:           suiteGoal,
	})
	if err != nil {
		t.Fatalf("group Run: %v", err)
	}
	assertRunResult(t, res, env, wantTexts)
	assertGroupSignals(t, env, wantTexts)
	assertExecState(t, env, res, wantTexts)
	assertCommLifecycle(t, env, comm)
}

// mustRunner builds the runner under test and fails the test on a config error.
func mustRunner(t *testing.T, env *suiteEnv, comm group.CloserComm) *group.Runner {
	t.Helper()
	return mustRunnerWithTimeout(t, env, comm, 5*time.Second)
}

// mustRunnerWithTimeout builds a runner with an explicit join window.
func mustRunnerWithTimeout(t *testing.T, env *suiteEnv, comm group.CloserComm, timeout time.Duration) *group.Runner {
	t.Helper()
	runner, err := group.NewRunner(env.configOf(comm, timeout))
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return runner
}

// newProductionRunner builds the runner with the production in-process transport:
// Config.Comm stays nil, so Run builds and owns the memory comm from NewWorker.
func newProductionRunner(t *testing.T, env *suiteEnv, factory group.WorkerFactory, timeout time.Duration) *group.Runner {
	t.Helper()
	cfg := env.configOf(nil, timeout)
	cfg.NewWorker = factory
	runner, err := group.NewRunner(cfg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return runner
}

// assertRunResult proves AC1: one completed group run whose aggregate really
// carries both worker answers.
func assertRunResult(t *testing.T, res group.RunResult, env *suiteEnv, wantTexts [2]string) {
	t.Helper()
	if res.TraceID != env.trace {
		t.Fatalf("trace id = %q; want the caller trace %q", res.TraceID, env.trace)
	}
	if res.RequestSignalID != env.parent {
		t.Fatalf("request signal id = %q; want the caller parent %q", res.RequestSignalID, env.parent)
	}
	if res.PlanID == "" {
		t.Fatal("run result has no plan id")
	}
	if len(res.StepIDs) != 2 || len(res.Outcomes) != 2 {
		t.Fatalf("step ids = %v, outcomes = %v; want two of each", res.StepIDs, res.Outcomes)
	}
	for index, outcome := range res.Outcomes {
		if outcome.TaskID != group.TaskID(env.roster[index].ID) {
			t.Fatalf("outcome %d task = %q; want roster order %q", index, outcome.TaskID, env.roster[index].ID)
		}
		if outcome.Status != group.OutcomeCompleted {
			t.Fatalf("outcome %d status = %q; want completed", index, outcome.Status)
		}
		if outcome.ContentSHA256 != runflow.DigestText(wantTexts[index]) {
			t.Fatalf("outcome %d digest = %q; want the digest of its worker text", index, outcome.ContentSHA256)
		}
		if !strings.Contains(res.Aggregate, wantTexts[index]) {
			t.Fatalf("aggregate does not carry worker %d text: %q", index, res.Aggregate)
		}
	}
}

// signalPayloadWhitelist restates the closed audit-metadata whitelist. The suite
// asserts what the group actually emitted, not that the guard agrees with itself.
var signalPayloadWhitelist = map[string]bool{
	"event": true, "status": true, "state": true, "reason": true, "outcome": true, "kind": true,
	"content_sha256": true, "content_length": true, "digest": true, "length": true, "media_type": true,
	"prompt_tokens": true, "completion_tokens": true, "total_tokens": true,
	"tool": true, "tool_call_id": true, "model": true, "attempt": true, "duration_ms": true,
	"signal_id": true, "trace_id": true, "channel_type": true, "source": true,
	"destination": true, "topic": true, "priority": true,
}

// assertGroupSignals proves AC2's audit half: every group message is on the one
// caller trace, parented as the ADR-053 §五 subtree, and carries only bounded
// whitelisted metadata (no body text).
func assertGroupSignals(t *testing.T, env *suiteEnv, wantTexts [2]string) {
	t.Helper()
	drafts := env.sink.all()
	if len(drafts) != 6 {
		t.Fatalf("group wrote %d signals; want 6 (2 dispatch + 2 progress + 2 collect)", len(drafts))
	}
	dispatch := [2]runflow.SignalID{"signal-0001", "signal-0003"}
	for index, draft := range drafts {
		if draft.TraceID != runflow.TraceID(env.trace) {
			t.Fatalf("signal %d trace = %q; want the caller trace", index, draft.TraceID)
		}
		if draft.ChannelType != runflow.SignalChannelAgent ||
			draft.Source != runflow.SignalSourceAgent ||
			draft.Destination != runflow.SignalDestinationAgent ||
			draft.Topic != group.SignalTopicGroup ||
			draft.Priority != runflow.SignalPriorityP1 {
			t.Fatalf("signal %d envelope = %+v; want the bounded group envelope", index, draft)
		}
		if draft.At.IsZero() {
			t.Fatalf("signal %d has a zero timestamp", index)
		}
		assertAuditPayload(t, index, draft.Payload, wantTexts)
	}
	for index, dispatchID := range dispatch {
		if drafts[index*2].Payload["event"] != group.SignalEventTaskDispatched ||
			drafts[index*2].Payload["status"] != group.SignalStatusDispatched {
			t.Fatalf("signal %d = %v; want task_dispatched/dispatched", index*2, drafts[index*2].Payload)
		}
		if drafts[index*2].ParentSignalID != runflow.SignalID(env.parent) {
			t.Fatalf("dispatch %d parent = %q; want the external request signal", index, drafts[index*2].ParentSignalID)
		}
		if drafts[index*2+1].Payload["event"] != group.SignalEventTaskProgress ||
			drafts[index*2+1].Payload["status"] != group.SignalStatusInProgress {
			t.Fatalf("signal %d = %v; want task_progress/in_progress", index*2+1, drafts[index*2+1].Payload)
		}
		if drafts[index*2+1].ParentSignalID != dispatchID {
			t.Fatalf("progress %d parent = %q; want its dispatch %q", index, drafts[index*2+1].ParentSignalID, dispatchID)
		}
	}
	parents := map[runflow.SignalID]bool{}
	for _, draft := range drafts[4:] {
		if draft.Payload["event"] != group.SignalEventTaskCollected {
			t.Fatalf("signal = %v; want task_collected", draft.Payload)
		}
		if draft.Payload["status"] != group.OutcomeCompleted {
			t.Fatalf("collect status = %v; want completed", draft.Payload["status"])
		}
		parents[draft.ParentSignalID] = true
	}
	if !parents[dispatch[0]] || !parents[dispatch[1]] {
		t.Fatalf("collect parents = %v; want exactly the two dispatch signal ids", parents)
	}
}

// assertAuditPayload proves one signal payload stays inside the closed audit
// whitelist and never echoes file body text or a secret-shaped token.
func assertAuditPayload(t *testing.T, index int, payload map[string]any, wantTexts [2]string) {
	t.Helper()
	for key := range payload {
		if !signalPayloadWhitelist[key] {
			t.Fatalf("signal %d payload key %q is not audit metadata", index, key)
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("signal %d payload marshal: %v", index, err)
	}
	lower := strings.ToLower(string(raw))
	for _, text := range append(wantTexts[:], "alpha group file", "beta group file") {
		if text != "" && strings.Contains(lower, strings.ToLower(text)) {
			t.Fatalf("signal %d payload carries body text: %s", index, raw)
		}
	}
	for _, token := range []string{"sk-", "bearer ", "password=", "secret=", "authorization:", "passed"} {
		if strings.Contains(lower, token) {
			t.Fatalf("signal %d payload carries forbidden token %q: %s", index, token, raw)
		}
	}
}

// assertExecState proves AC3/T5: exactly one plan (draft -> in_progress ->
// completed), two append-only steps with contiguous seq, and the supervisor as
// the only plan-status writer.
func assertExecState(t *testing.T, env *suiteEnv, res group.RunResult, wantTexts [2]string) {
	t.Helper()
	plans, steps, transitions, creates := env.exec.snapshot()
	if len(plans) != 1 {
		t.Fatalf("exec plans = %d; want 1", len(plans))
	}
	if plans[0].PlanID != res.PlanID || plans[0].Goal != suiteGoal {
		t.Fatalf("plan = %+v; want the run plan with the caller goal", plans[0])
	}
	if len(creates) != 1 || creates[0].Goal != suiteGoal {
		t.Fatalf("plan creates = %+v; want exactly one with the caller goal", creates)
	}
	wantTransitions := []execstore.PlanStatus{execstore.PlanDraft, execstore.PlanInProgress, execstore.PlanCompleted}
	if len(transitions) != len(wantTransitions) {
		t.Fatalf("plan transitions = %v; want %v", transitions, wantTransitions)
	}
	for index := range wantTransitions {
		if transitions[index] != wantTransitions[index] {
			t.Fatalf("plan transitions = %v; want %v", transitions, wantTransitions)
		}
	}
	assertExecSteps(t, steps, env, res, wantTexts)
}

// assertExecSteps proves the two appended steps: contiguous seq, done status and
// a digest-only JSON result. Steps are in append order, so the expected digest is
// resolved from the roster member named in the step description.
func assertExecSteps(t *testing.T, steps []execstore.Step, env *suiteEnv, res group.RunResult, wantTexts [2]string) {
	t.Helper()
	if len(steps) != 2 {
		t.Fatalf("exec steps = %d; want 2", len(steps))
	}
	for index, step := range steps {
		if step.PlanID != res.PlanID {
			t.Fatalf("step %d plan = %q; want %q", index, step.PlanID, res.PlanID)
		}
		if step.Seq != index+1 {
			t.Fatalf("step %d seq = %d; want %d", index, step.Seq, index+1)
		}
		if step.Status != execstore.StepDone {
			t.Fatalf("step %d status = %q; want done", index, step.Status)
		}
		if step.StepID != res.StepIDs[index] {
			t.Fatalf("step %d id = %q; want the result step id %q", index, step.StepID, res.StepIDs[index])
		}
		memberIndex := -1
		for candidate, member := range env.roster {
			if strings.Contains(step.Description, member.ID) {
				memberIndex = candidate
			}
		}
		if memberIndex < 0 {
			t.Fatalf("step %d description %q names no roster member", index, step.Description)
		}
		wantDigest := runflow.DigestText(wantTexts[memberIndex])
		if !strings.Contains(string(step.Result), wantDigest) {
			t.Fatalf("step %d result = %s; want the content digest %q", index, step.Result, wantDigest)
		}
		if strings.Contains(string(step.Result), wantTexts[memberIndex]) {
			t.Fatalf("step %d result carries body text: %s", index, step.Result)
		}
	}
}

// assertLiveCommLifecycle exercises the seam's non-dispatch methods before the
// run consumes the transport. The runner closes the comm on every Run path, so
// these can only be asserted on a live comm.
func assertLiveCommLifecycle(t *testing.T, env *suiteEnv, comm group.CloserComm) {
	t.Helper()
	ctx := context.Background()
	if err := comm.Progress(ctx, group.Progress{TaskID: group.TaskID(env.roster[0].ID)}); err != nil {
		t.Fatalf("Progress on a live comm: %v", err)
	}
	if err := comm.Broadcast(ctx, group.Message{Topic: "group"}); err != nil {
		t.Fatalf("Broadcast on a live comm: %v", err)
	}
}

// assertCommLifecycle proves the transport lifecycle through the seam: Run
// closed the comm, Close stays idempotent and a closed comm refuses dispatches.
func assertCommLifecycle(t *testing.T, env *suiteEnv, comm group.CloserComm) {
	t.Helper()
	ctx := context.Background()
	if err := comm.Close(); err != nil {
		t.Fatalf("Close on the already consumed comm: %v", err)
	}
	err := comm.Dispatch(ctx, group.Task{ID: group.TaskID(env.roster[0].ID)})
	if !errors.Is(err, group.ErrClosed) {
		t.Fatalf("Dispatch after Close = %v; want ErrClosed", err)
	}
}

// TestGroupRunWorkerFailureIsRecorded injects one failing worker: the run
// reports ErrWorkerFailed, still writes both steps and finalizes the plan failed.
func TestGroupRunWorkerFailureIsRecorded(t *testing.T) {
	env := newSuiteEnv(t)
	comm := newScriptedComm(t, env.roster, [2]string{"alpha answer", "beta answer"}, env.exec)
	comm.failures[group.TaskID(env.roster[0].ID)] = fmt.Errorf("injected worker failure")
	t.Cleanup(func() { _ = comm.Close() })
	runner := mustRunner(t, env, comm)

	res, err := runner.Run(context.Background(), group.RunRequest{
		TraceID: env.trace, ParentSignalID: env.parent, Goal: suiteGoal,
	})
	if !errors.Is(err, group.ErrWorkerFailed) {
		t.Fatalf("Run error = %v; want ErrWorkerFailed", err)
	}
	plans, steps, transitions, _ := env.exec.snapshot()
	if len(plans) != 1 || plans[0].Status != execstore.PlanFailed {
		t.Fatalf("plans = %+v; want one failed plan", plans)
	}
	if transitions[len(transitions)-1] != execstore.PlanFailed {
		t.Fatalf("last plan transition = %q; want failed", transitions[len(transitions)-1])
	}
	if len(steps) != 2 || steps[0].Status != execstore.StepFailed || steps[1].Status != execstore.StepDone {
		t.Fatalf("steps = %+v; want one failed and one done step", steps)
	}
	if len(res.Outcomes) != 2 || res.Outcomes[0].Status != group.OutcomeFailed {
		t.Fatalf("outcomes = %+v; want the first outcome failed", res.Outcomes)
	}
	assertCollectStatus(t, env, group.OutcomeFailed)
}

// TestGroupRunWorkerTimeoutIsRecorded injects a hanging worker: the join window
// expires, the missing subtask is recorded as timed out and the plan fails.
func TestGroupRunWorkerTimeoutIsRecorded(t *testing.T) {
	env := newSuiteEnv(t)
	comm := newScriptedComm(t, env.roster, [2]string{"alpha answer", "beta answer"}, env.exec)
	comm.hanging[group.TaskID(env.roster[1].ID)] = true
	t.Cleanup(func() { _ = comm.Close() })
	runner := mustRunnerWithTimeout(t, env, comm, 150*time.Millisecond)

	res, err := runner.Run(context.Background(), group.RunRequest{
		TraceID: env.trace, ParentSignalID: env.parent, Goal: suiteGoal,
	})
	if !errors.Is(err, group.ErrWorkerTimeout) {
		t.Fatalf("Run error = %v; want ErrWorkerTimeout", err)
	}
	plans, steps, transitions, _ := env.exec.snapshot()
	if len(plans) != 1 || plans[0].Status != execstore.PlanFailed {
		t.Fatalf("plans = %+v; want one failed plan", plans)
	}
	if transitions[len(transitions)-1] != execstore.PlanFailed {
		t.Fatalf("last plan transition = %q; want failed", transitions[len(transitions)-1])
	}
	if len(steps) != 2 || steps[0].Status != execstore.StepDone || steps[1].Status != execstore.StepFailed {
		t.Fatalf("steps = %+v; want one done and one failed step", steps)
	}
	if len(res.Outcomes) != 2 || res.Outcomes[1].Status != group.OutcomeTimedOut {
		t.Fatalf("outcomes = %+v; want the second outcome timed out", res.Outcomes)
	}
	assertCollectStatus(t, env, group.OutcomeTimedOut)
}

// assertCollectStatus proves the failed/timed-out subtask still has its
// task_collected audit message with the bounded outcome word as status.
func assertCollectStatus(t *testing.T, env *suiteEnv, want string) {
	t.Helper()
	found := false
	for _, draft := range env.sink.all() {
		if draft.Payload["event"] == group.SignalEventTaskCollected && draft.Payload["status"] == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("no task_collected message with status %q in %v", want, env.sink.all())
	}
}

// TestRunnerRejectsInvalidCallerIdentity proves the group never opens a trace or
// invents a parent on the caller's behalf (ADR-053 §五).
func TestRunnerRejectsInvalidCallerIdentity(t *testing.T) {
	env := newSuiteEnv(t)
	comm := newScriptedComm(t, env.roster, [2]string{"a", "b"}, env.exec)
	t.Cleanup(func() { _ = comm.Close() })
	runner := mustRunner(t, env, comm)

	cases := []struct {
		name string
		req  group.RunRequest
	}{
		{name: "empty trace", req: group.RunRequest{TraceID: "", ParentSignalID: env.parent, Goal: suiteGoal}},
		{name: "malformed trace", req: group.RunRequest{TraceID: "not-a-uuid", ParentSignalID: env.parent, Goal: suiteGoal}},
		{name: "empty parent", req: group.RunRequest{TraceID: env.trace, ParentSignalID: "", Goal: suiteGoal}},
		{name: "malformed parent", req: group.RunRequest{TraceID: env.trace, ParentSignalID: "nope", Goal: suiteGoal}},
		{name: "empty goal", req: group.RunRequest{TraceID: env.trace, ParentSignalID: env.parent, Goal: "  "}},
	}
	for _, testCase := range cases {
		if _, err := runner.Run(context.Background(), testCase.req); !errors.Is(err, group.ErrInvalid) {
			t.Fatalf("%s: Run error = %v; want ErrInvalid", testCase.name, err)
		}
	}
	if drafts := env.sink.all(); len(drafts) != 0 {
		t.Fatalf("an invalid request wrote %d signals; want none", len(drafts))
	}
}

// TestNewRunnerRejectsUnsafeConfiguration proves the host configuration is
// validated at startup: roster shape, workspace files and plan identities.
func TestNewRunnerRejectsUnsafeConfiguration(t *testing.T) {
	env := newSuiteEnv(t)
	valid := env.configOf(nil, time.Second)
	valid.NewWorker = func(group.Member) (group.Worker, error) { return nil, group.ErrInvalid }
	valid.Roster = env.roster

	mutations := map[string]func(cfg *group.Config){
		"no signals":     func(cfg *group.Config) { cfg.Signals = nil },
		"no exec":        func(cfg *group.Config) { cfg.Exec = nil },
		"no scope":       func(cfg *group.Config) { cfg.Scope = "" },
		"one member":     func(cfg *group.Config) { cfg.Roster = env.roster[:1] },
		"duplicate file": func(cfg *group.Config) { cfg.Roster[1].File = cfg.Roster[0].File },
		"missing file":   func(cfg *group.Config) { cfg.Roster[1].File = "absent.txt" },
		"escaping file":  func(cfg *group.Config) { cfg.Roster[1].File = "../escape.txt" },
		"bad project":    func(cfg *group.Config) { cfg.ProjectID = "not-a-uuid" },
		"no owner":       func(cfg *group.Config) { cfg.OwnerSubjectID = "" },
		"no workspace":   func(cfg *group.Config) { cfg.WorkspaceRoot = "" },
	}
	for name, mutate := range mutations {
		cfg := valid
		cfg.Roster = append([]group.Member(nil), env.roster...)
		mutate(&cfg)
		if _, err := group.NewRunner(cfg); !errors.Is(err, group.ErrInvalid) {
			t.Fatalf("%s: NewRunner error = %v; want ErrInvalid", name, err)
		}
	}
	if _, err := group.NewRunner(valid); err != nil {
		t.Fatalf("the unmutated configuration was rejected: %v", err)
	}
}

// assertPlanFailed proves the single terminal plan write of an error arm: one
// plan row whose durable status and last status transition are both failed.
func assertPlanFailed(t *testing.T, env *suiteEnv) {
	t.Helper()
	plans, _, transitions, _ := env.exec.snapshot()
	if len(plans) != 1 {
		t.Fatalf("exec plans = %d; want 1", len(plans))
	}
	if plans[0].Status != execstore.PlanFailed {
		t.Fatalf("plan status = %q; want failed", plans[0].Status)
	}
	if len(transitions) == 0 || transitions[len(transitions)-1] != execstore.PlanFailed {
		t.Fatalf("plan transitions = %v; want a final failed write", transitions)
	}
}

// TestGroupRunFinalizesPlanOnErrorArm is std-1 of the #389 review: every error
// return path of a group run still writes the single terminal plan status. The
// audit sink, the worker step write, the step read and the in-progress status
// write are each made to fail; the plan must end failed, never draft/in_progress.
func TestGroupRunFinalizesPlanOnErrorArm(t *testing.T) {
	injected := errors.New("injected failure")
	tests := []struct {
		name  string
		setup func(env *suiteEnv)
		want  error
		steps int
	}{
		{
			name:  "audit sink failure",
			setup: func(env *suiteEnv) { env.sink.emitErr = injected },
			want:  injected,
			steps: 0,
		},
		{
			name:  "worker step write failure",
			setup: func(env *suiteEnv) { env.exec.appendErr = injected },
			want:  injected,
			steps: 0,
		},
		{
			name:  "step read failure",
			setup: func(env *suiteEnv) { env.exec.listErr = injected },
			want:  group.ErrStore,
			steps: 2,
		},
		{
			name:  "mark in progress failure",
			setup: func(env *suiteEnv) { env.exec.updateErrOnce = injected },
			want:  group.ErrStore,
			steps: 0,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			env := newSuiteEnv(t)
			comm := newScriptedComm(t, env.roster, [2]string{"alpha answer", "beta answer"}, env.exec)
			t.Cleanup(func() { _ = comm.Close() })
			test.setup(env)
			runner := mustRunner(t, env, comm)
			_, err := runner.Run(context.Background(), group.RunRequest{
				TraceID: env.trace, ParentSignalID: env.parent, Goal: suiteGoal,
			})
			if !errors.Is(err, test.want) {
				t.Fatalf("Run error = %v; want %v", err, test.want)
			}
			assertPlanFailed(t, env)
			_, steps, _, _ := env.exec.snapshot()
			if len(steps) != test.steps {
				t.Fatalf("exec steps = %d; want %d", len(steps), test.steps)
			}
		})
	}
}

// TestGroupRunCompletedResultWithoutStepFailsClosed is spec-1 of the #389
// review: a completed result without the worker's own step row is an unreachable
// state, so the supervisor fails closed instead of appending a fabricated done
// step.
func TestGroupRunCompletedResultWithoutStepFailsClosed(t *testing.T) {
	env := newSuiteEnv(t)
	comm := newScriptedComm(t, env.roster, [2]string{"alpha answer", "beta answer"}, env.exec)
	comm.incomplete[group.TaskID(env.roster[1].ID)] = true
	t.Cleanup(func() { _ = comm.Close() })
	runner := mustRunner(t, env, comm)

	_, err := runner.Run(context.Background(), group.RunRequest{
		TraceID: env.trace, ParentSignalID: env.parent, Goal: suiteGoal,
	})
	if !errors.Is(err, group.ErrProtocol) {
		t.Fatalf("Run error = %v; want ErrProtocol", err)
	}
	assertPlanFailed(t, env)
	_, steps, _, _ := env.exec.snapshot()
	if len(steps) != 1 {
		t.Fatalf("exec steps = %d; want 1 (only the delivered worker's own row)", len(steps))
	}
	if strings.Contains(steps[0].Description, env.roster[1].ID) {
		t.Fatalf("supervisor fabricated a step for the incomplete worker: %q", steps[0].Description)
	}
}

// TestGroupRunRealWorkerTimeoutKeepsTwoSteps is std-2 of the #389 review: the
// production worker (real runflow service, real step append) is joined by the
// supervisor before it settles, validates or finalizes, so a join timeout or a
// caller cancellation still leaves exactly two step rows and no late append.
func TestGroupRunRealWorkerTimeoutKeepsTwoSteps(t *testing.T) {
	t.Run("join timeout", func(t *testing.T) {
		env := newSuiteEnv(t)
		parked := newParkedModel()
		factory := func(member group.Member) (group.Worker, error) {
			if member.File == env.files[1] {
				return group.NewRunflowWorker(parked, testScope, env.dir, env.exec, groupFixtureAuthorizerInstance, groupFixtureCaller)
			}
			return group.NewRunflowWorker(newReadFileModel(member.File), testScope, env.dir, env.exec, groupFixtureAuthorizerInstance, groupFixtureCaller)
		}
		runner := newProductionRunner(t, env, factory, 150*time.Millisecond)
		res, err := runner.Run(context.Background(), group.RunRequest{
			TraceID: env.trace, ParentSignalID: env.parent, Goal: suiteGoal,
		})
		if !errors.Is(err, group.ErrWorkerTimeout) {
			t.Fatalf("Run error = %v; want ErrWorkerTimeout", err)
		}
		assertPlanFailed(t, env)
		assertTwoStepRows(t, env, res, [2]execstore.StepStatus{execstore.StepDone, execstore.StepFailed})
		assertNoLateStep(t, env)
	})

	t.Run("caller cancellation", func(t *testing.T) {
		env := newSuiteEnv(t)
		parked := [2]*parkedModel{newParkedModel(), newParkedModel()}
		factory := func(member group.Member) (group.Worker, error) {
			for index, file := range env.files {
				if member.File == file {
					return group.NewRunflowWorker(parked[index], testScope, env.dir, env.exec, groupFixtureAuthorizerInstance, groupFixtureCaller)
				}
			}
			return nil, group.ErrInvalid
		}
		runner := newProductionRunner(t, env, factory, 5*time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var res group.RunResult
		var runErr error
		done := make(chan struct{})
		go func() {
			res, runErr = runner.Run(ctx, group.RunRequest{
				TraceID: env.trace, ParentSignalID: env.parent, Goal: suiteGoal,
			})
			close(done)
		}()
		select {
		case <-parked[0].started:
		case <-time.After(5 * time.Second):
			t.Fatal("the parked worker never started its turn")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Run did not return after the caller cancelled")
		}
		if !errors.Is(runErr, group.ErrWorkerFailed) {
			t.Fatalf("Run error = %v; want ErrWorkerFailed", runErr)
		}
		assertPlanFailed(t, env)
		assertTwoStepRows(t, env, res, [2]execstore.StepStatus{execstore.StepFailed, execstore.StepFailed})
		assertNoLateStep(t, env)
	})
}

// assertTwoStepRows proves the durable one-row-per-subtask invariant of a failed
// run: exactly two rows, one per roster member, in the given statuses, and the
// response step ids are exactly those durable rows.
func assertTwoStepRows(t *testing.T, env *suiteEnv, res group.RunResult, want [2]execstore.StepStatus) {
	t.Helper()
	_, steps, _, _ := env.exec.snapshot()
	if len(steps) != 2 {
		t.Fatalf("exec steps = %d; want exactly one row per roster member (2): %+v", len(steps), steps)
	}
	seen := make(map[string]bool, len(env.roster))
	for _, step := range steps {
		for index, member := range env.roster {
			if !strings.Contains(step.Description, member.ID) {
				continue
			}
			if seen[member.ID] {
				t.Fatalf("subtask %q has more than one step row: %+v", member.ID, steps)
			}
			seen[member.ID] = true
			if step.Status != want[index] {
				t.Fatalf("subtask %q step status = %q; want %q", member.ID, step.Status, want[index])
			}
		}
	}
	if len(seen) != len(env.roster) {
		t.Fatalf("steps cover %d roster members; want %d: %+v", len(seen), len(env.roster), steps)
	}
	if len(res.StepIDs) != 2 || res.StepIDs[0] == res.StepIDs[1] {
		t.Fatalf("result step ids = %v; want exactly the two durable row ids", res.StepIDs)
	}
}

// assertNoLateStep proves Run returned only after the transport and every worker
// were joined: a short wait must not add a step row or rewrite the plan.
func assertNoLateStep(t *testing.T, env *suiteEnv) {
	t.Helper()
	time.Sleep(150 * time.Millisecond)
	_, steps, _, _ := env.exec.snapshot()
	if len(steps) != 2 {
		t.Fatalf("exec steps after Run returned = %d; want 2 (a worker appended a late step)", len(steps))
	}
	assertPlanFailed(t, env)
}
