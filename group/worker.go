// SPDX-License-Identifier: Apache-2.0

package group

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/capabilitybuiltin"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// workerPermitVersion is the fixed permit version of every group worker: one
// compiled read-only workspace root, no write tool and no version drift inside
// one run.
const workerPermitVersion = 1

// workerRootRef is the opaque, non-secret host reference of the group workspace
// carried in the worker tool permit. The absolute host path never enters the
// permit or the audit chain.
const workerRootRef = "group-workspace"

// workerSessionPrefix names the synthetic session of one worker turn so the
// worker runs can never be confused with a P00-01 session.
const workerSessionPrefix = "group-worker"

// NewRunflowWorker returns the production Worker of one dispatched subtask: one
// runflow service over an in-memory turn store, the compiled M2 read-only tool
// table rooted at the host-injected group workspace, and the injected model. It
// is deliberately the same assembly the M3 task-bound run host uses
// (internal/devhttp/m3run.go), minus the write table.
//
// The worker's runflow.Config has NO Signals sink. A non-nil sink would make
// every worker turn open its own trace (runflow.signals.go), which would split
// the group's single trace subtree and violate AC2. Group audit is emitted by
// the supervisor through GroupComm; the worker turn facts are process-local.
func NewRunflowWorker(model runflow.Model, scope sessioninput.Scope, workspaceRoot string, steps execstore.Store, capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller) (Worker, error) {
	if model == nil {
		return nil, fmt.Errorf("%w: worker model is required", ErrInvalid)
	}
	if scope == "" {
		return nil, fmt.Errorf("%w: worker scope is required", ErrInvalid)
	}
	if steps == nil {
		return nil, fmt.Errorf("%w: worker exec store is required (the executing agent appends its own step)", ErrInvalid)
	}
	// The worker's read-only tool surface requires a capability gate: the
	// composition root injects the same authority the M2/M3 model paths use.
	// There is no ungoverned worker construction.
	if capability == nil {
		return nil, fmt.Errorf("%w: worker capability authorizer is required", ErrInvalid)
	}
	if strings.TrimSpace(caller.Subject) == "" || len(caller.Roles) == 0 {
		return nil, fmt.Errorf("%w: worker trusted capability caller is required", ErrInvalid)
	}
	for _, role := range caller.Roles {
		if strings.TrimSpace(role) == "" {
			return nil, fmt.Errorf("%w: worker capability caller contains an empty role", ErrInvalid)
		}
	}
	caller.Roles = append([]string(nil), caller.Roles...)
	root, err := tools.NewRoot(workspaceRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: group workspace is not a readable root: %v", ErrInvalid, err)
	}
	table, err := tools.New(root)
	if err != nil {
		return nil, fmt.Errorf("%w: build the group read-only tool table: %v", ErrInvalid, err)
	}
	definitions, err := runflow.ToolDefinitions(table.Tools())
	if err != nil {
		return nil, fmt.Errorf("%w: project the group tool declarations: %v", ErrInvalid, err)
	}
	names := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		names = append(names, definition.Name)
	}
	return &runflowWorker{
		model:       model,
		scope:       scope,
		exec:        steps,
		executor:    runflow.NewToolsExecutorWithResolver(table, capabilitybuiltin.Compiled()),
		definitions: definitions,
		capability:  capability,
		caller:      caller,
		permit: &runflow.ToolPermit{
			Scope:   scope,
			Version: workerPermitVersion,
			RootRef: workerRootRef,
			Tools:   names,
		},
	}, nil
}

// runflowWorker executes one subtask as a single M2 read-only turn and appends
// its own exec step. It is stateless between subtasks; the service, session and
// run are allocated per Run call so two dispatched subtasks never share turn
// facts.
type runflowWorker struct {
	model       runflow.Model
	scope       sessioninput.Scope
	exec        execstore.Store
	executor    runflow.ToolExecutor
	definitions []runflow.ToolDefinition
	permit      *runflow.ToolPermit
	capability  contracts.CapabilityAuthorizer
	caller      contracts.TrustedCaller
}

var _ Worker = (*runflowWorker)(nil)

// Run executes one subtask synchronously: start the turn, wait for its terminal
// event, read the final answer back from the turn summary, and append the
// worker's own exec step (ADR-053 §六: the executing agent only appends step
// rows). A cancelled ctx or a non-completed terminal state is a bounded failure,
// never a completed result with empty text. The step append deliberately uses a
// context detached from ctx: the transport's Close waits for Run to return, so
// this append is durable before the supervisor settles, validates and finalizes.
func (w *runflowWorker) Run(ctx context.Context, task Task) (Result, error) {
	result := w.runTurn(ctx, task)
	stepCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalizeTimeout)
	defer cancel()
	stepID, err := w.appendWorkerStep(stepCtx, task, result)
	if err != nil {
		return result, err
	}
	result.StepID = stepID
	return result, result.Err
}

// runTurn runs one worker turn and classifies its outcome into the result. The
// worker service is closed before the step append so the step write never races
// the turn goroutine.
func (w *runflowWorker) runTurn(ctx context.Context, task Task) Result {
	result := Result{TaskID: task.ID}
	content, err := sessioninput.BodyContent(workerInstruction(task))
	if err != nil {
		result.Err = fmt.Errorf("%w: %v", ErrInvalid, err)
		return result
	}
	session, err := workerSession(task)
	if err != nil {
		result.Err = err
		return result
	}
	operations, err := workerOperations(task)
	if err != nil {
		result.Err = err
		return result
	}
	svc, err := runflow.NewService(runflow.Config{
		Store:            runflow.NewMemoryStore(),
		Model:            w.model,
		ToolExecutor:     w.executor,
		ToolPermit:       w.permit,
		ToolDefinitions:  w.definitions,
		Capability:       w.capability,
		CapabilityCaller: w.caller,
	})
	if err != nil {
		result.Err = fmt.Errorf("group: build the worker run service: %w", err)
		return result
	}
	defer svc.Close()
	return w.executeTurn(ctx, svc, session, operations, content, result)
}

// executeTurn starts and awaits the turn, filling the result with the final
// answer or the bounded failure classification.
func (w *runflowWorker) executeTurn(ctx context.Context, svc *runflow.Service, session sessioninput.SessionRef,
	operations workerOperationIDs, content sessioninput.Content, result Result) Result {
	started, err := svc.StartTurn(ctx, w.scope, session, operations.request, runflow.AdmittedInput{
		OperationID: operations.input,
		Scope:       w.scope,
		Session:     session,
		Content:     content,
	})
	if err != nil {
		result.Err = fmt.Errorf("group: start the worker turn: %w", err)
		return result
	}
	runID := started.Turn.RunID
	result.RunID = string(runID)
	if err := w.awaitTerminal(ctx, svc, runID); err != nil {
		result.Err = err
		return result
	}
	view, err := svc.GetRun(ctx, w.scope, runID)
	if err != nil {
		result.Err = fmt.Errorf("group: read the worker turn: %w", err)
		return result
	}
	if view.Turn.State != runflow.StateCompleted {
		result.Err = fmt.Errorf("%w: worker turn ended %q", ErrWorkerFailed, view.Turn.State)
		return result
	}
	result.Text = view.Turn.Summary
	return result
}

// awaitTerminal drains the worker run event stream until the terminal event
// closes it. A cancelled ctx stops the run explicitly and reports the
// cancellation; the caller must never read a cancelled turn as a success.
func (w *runflowWorker) awaitTerminal(ctx context.Context, svc *runflow.Service, runID runflow.RunID) error {
	stream, err := svc.OpenStream(context.WithoutCancel(ctx), w.scope, runID, 0, false)
	if err != nil {
		return fmt.Errorf("group: open the worker event stream: %w", err)
	}
	if stream.C == nil {
		return nil
	}
	defer stream.Cancel()
	for {
		select {
		case <-ctx.Done():
			w.stopOnCancel(ctx, svc, runID)
			return fmt.Errorf("%w: %v", ErrWorkerTimeout, context.Cause(ctx))
		case _, ok := <-stream.C:
			if !ok {
				return nil
			}
		}
	}
}

// stopOnCancel asks the worker service to stop a run whose join window expired.
// The Stop request is best-effort: the service is closed right after Run returns,
// and the group records the subtask as timed out instead of trusting a late
// terminal event.
func (w *runflowWorker) stopOnCancel(ctx context.Context, svc *runflow.Service, runID runflow.RunID) {
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, _ = svc.Stop(stopCtx, w.scope, runID, string(runID)+"-group-stop")
}

// workerInstruction is the bounded instruction of one worker turn. It names the
// workspace relative file only; the file body never enters the instruction.
func workerInstruction(task Task) string {
	return fmt.Sprintf("Read the workspace file %q with the read_file tool, then reply with the file's contents exactly.", task.File)
}

// workerSession allocates the synthetic UUID session reference of one worker
// turn. runflow validates that a session reference is a UUID; the group worker
// has no P00-01 session input, so the reference only groups this one run.
func workerSession(task Task) (sessioninput.SessionRef, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", fmt.Errorf("group: generate the worker session: %w", err)
	}
	return sessioninput.SessionRef(storeid.FormatUUID(raw)), nil
}

// workerOperations allocates the two distinct operation ids runflow requires for
// one turn. They are never derived from the subtask id (the id is not a UUID).
func workerOperations(task Task) (workerOperationIDs, error) {
	request, err := storeid.NewUUIDv4()
	if err != nil {
		return workerOperationIDs{}, fmt.Errorf("group: generate the worker request operation: %w", err)
	}
	input, err := storeid.NewUUIDv4()
	if err != nil {
		return workerOperationIDs{}, fmt.Errorf("group: generate the worker input operation: %w", err)
	}
	return workerOperationIDs{
		request: workerSessionPrefix + "/" + string(task.ID) + "/" + storeid.FormatUUID(request),
		input:   workerSessionPrefix + "/" + string(task.ID) + "/" + storeid.FormatUUID(input),
	}, nil
}

// workerOperationIDs are the two operation identities of one worker turn.
type workerOperationIDs struct {
	request string
	input   string
}
