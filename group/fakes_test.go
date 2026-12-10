// SPDX-License-Identifier: Apache-2.0

package group_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"

	"github.com/VERA-Toolkit/VERA-Agent/group"
)

// This file holds the test doubles of the group shared caller suite. The suite
// itself (group_test.go) is written against the exported group package only, so
// the same suite runs unchanged against the in-process GroupComm and against the
// scripted fake GroupComm (AC4: swapping the implementation changes nothing).

const testScope = sessioninput.Scope("dev:local")

// newUUID returns one fresh canonical UUID string.
func newUUID(t *testing.T) string {
	t.Helper()
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		t.Fatalf("new uuid: %v", err)
	}
	return storeid.FormatUUID(raw)
}

// recordingSink implements runflow.SignalSink deterministically. It records every
// draft and returns sequential non-UUID signal ids: the group only propagates
// the ids it gets back as parent links, it never parses them, so the writer's
// UUID identity stays the production writer's business.
type recordingSink struct {
	mu      sync.Mutex
	next    int
	drafts  []runflow.SignalDraft
	emitErr error
}

func (s *recordingSink) Emit(_ context.Context, draft runflow.SignalDraft) (runflow.SignalID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emitErr != nil {
		return "", s.emitErr
	}
	s.next++
	s.drafts = append(s.drafts, draft)
	return runflow.SignalID(fmt.Sprintf("signal-%04d", s.next)), nil
}

func (s *recordingSink) all() []runflow.SignalDraft {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]runflow.SignalDraft(nil), s.drafts...)
}

// fakeExecStore is the in-memory execstore.Store of the group tests. It keeps
// the same observable contract as the PostgreSQL store (plan created as draft,
// single status writer, append-only contiguous step seq) without a database.
type fakeExecStore struct {
	mu            sync.Mutex
	planSeq       int
	stepSeq       int
	plans         map[string]execstore.Plan
	steps         map[string][]execstore.Step
	transitions   []execstore.PlanStatus
	creates       []execstore.CreatePlanParams
	appendErr     error
	listErr       error
	updateErrOnce error
}

func newFakeExecStore() *fakeExecStore {
	return &fakeExecStore{
		plans: make(map[string]execstore.Plan),
		steps: make(map[string][]execstore.Step),
	}
}

func (s *fakeExecStore) CreatePlan(_ context.Context, params execstore.CreatePlanParams) (execstore.Plan, error) {
	if err := params.Validate(); err != nil {
		return execstore.Plan{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	planID := newUUIDLocked()
	plan := execstore.Plan{
		PlanID:         planID,
		ProjectID:      params.ProjectID,
		ProjectTaskID:  params.ProjectTaskID,
		OwnerSubjectID: params.OwnerSubjectID,
		AssigneeID:     params.AssigneeID,
		Goal:           params.Goal,
		Status:         execstore.PlanDraft,
	}
	s.planSeq++
	s.plans[planID] = plan
	s.creates = append(s.creates, params)
	s.transitions = append(s.transitions, execstore.PlanDraft)
	return plan, nil
}

func (s *fakeExecStore) UpdatePlanStatus(_ context.Context, planID string, status execstore.PlanStatus) (execstore.Plan, error) {
	if err := execstore.ValidateUpdatePlanStatus(planID, status); err != nil {
		return execstore.Plan{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.updateErrOnce != nil {
		err := s.updateErrOnce
		s.updateErrOnce = nil
		return execstore.Plan{}, err
	}
	plan, ok := s.plans[planID]
	if !ok {
		return execstore.Plan{}, execstore.ErrNotFound
	}
	plan.Status = status
	s.plans[planID] = plan
	s.transitions = append(s.transitions, status)
	return plan, nil
}

func (s *fakeExecStore) AppendStep(_ context.Context, params execstore.AppendStepParams) (execstore.Step, error) {
	if err := params.Validate(); err != nil {
		return execstore.Step{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.appendErr != nil {
		return execstore.Step{}, s.appendErr
	}
	if _, ok := s.plans[params.PlanID]; !ok {
		return execstore.Step{}, execstore.ErrNotFound
	}
	s.stepSeq++
	step := execstore.Step{
		StepID:      newUUIDLocked(),
		PlanID:      params.PlanID,
		Seq:         len(s.steps[params.PlanID]) + 1,
		Description: params.Description,
		Status:      params.EffectiveStatus(),
		Result:      params.Result,
	}
	s.steps[params.PlanID] = append(s.steps[params.PlanID], step)
	return step, nil
}

func (s *fakeExecStore) ListSteps(_ context.Context, planID string) ([]execstore.Step, error) {
	if err := execstore.ValidateListStepsPlanID(planID); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	return append([]execstore.Step(nil), s.steps[planID]...), nil
}

func (s *fakeExecStore) snapshot() (plans []execstore.Plan, steps []execstore.Step, transitions []execstore.PlanStatus, creates []execstore.CreatePlanParams) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, plan := range s.plans {
		plans = append(plans, plan)
	}
	for _, list := range s.steps {
		steps = append(steps, list...)
	}
	return plans, steps, append([]execstore.PlanStatus(nil), s.transitions...), append([]execstore.CreatePlanParams(nil), s.creates...)
}

// newUUIDLocked allocates a UUID without a testing.T so it can be called with the
// fake store's lock held.
func newUUIDLocked() string {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		panic(err)
	}
	return storeid.FormatUUID(raw)
}

// scriptedComm is the fake GroupComm of the shared caller suite. It simulates the
// transport without a runflow turn: a dispatched subtask either publishes a
// scripted text immediately, publishes a scripted worker error, or never
// publishes (the join window has to expire). Like a real worker it appends its
// own exec step before publishing a delivered result (ADR-053 §六).
type scriptedComm struct {
	mu         sync.Mutex
	roster     map[group.TaskID]group.Member
	texts      map[group.TaskID]string
	failures   map[group.TaskID]error
	hanging    map[group.TaskID]bool
	incomplete map[group.TaskID]bool
	exec       execstore.Store
	results    chan group.Result
	closed     bool
	progress   []group.Progress
	messages   []group.Message
}

func newScriptedComm(t *testing.T, roster []group.Member, texts [2]string, exec execstore.Store) *scriptedComm {
	t.Helper()
	comm := &scriptedComm{
		roster:     make(map[group.TaskID]group.Member, len(roster)),
		texts:      make(map[group.TaskID]string, len(roster)),
		failures:   make(map[group.TaskID]error),
		hanging:    make(map[group.TaskID]bool),
		incomplete: make(map[group.TaskID]bool),
		exec:       exec,
		results:    make(chan group.Result, len(roster)),
	}
	for index, member := range roster {
		id := group.TaskID(member.ID)
		comm.roster[id] = member
		comm.texts[id] = texts[index]
	}
	return comm
}

var _ group.CloserComm = (*scriptedComm)(nil)

func (c *scriptedComm) Dispatch(ctx context.Context, task group.Task) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return group.ErrClosed
	}
	member, ok := c.roster[task.ID]
	if !ok {
		return fmt.Errorf("%w: task %q is not on the roster", group.ErrInvalid, task.ID)
	}
	if c.hanging[task.ID] {
		return nil
	}
	result := group.Result{TaskID: task.ID, Text: c.texts[task.ID], RunID: "run-" + string(task.ID), Err: c.failures[task.ID]}
	if c.incomplete[task.ID] {
		// Simulate an unreachable transport: a completed result with no worker
		// step row. The supervisor must fail closed, never fabricate a done step.
		c.results <- result
		return nil
	}
	stepID, err := c.appendStep(ctx, task, member, result)
	if err != nil {
		return err
	}
	result.StepID = stepID
	c.results <- result
	return nil
}

// appendStep is the fake worker's own exec-step append: append-only, bounded
// result JSON, description naming the member and file.
func (c *scriptedComm) appendStep(ctx context.Context, task group.Task, member group.Member, result group.Result) (string, error) {
	status := execstore.StepDone
	outcome := map[string]any{"outcome": group.OutcomeCompleted}
	if result.Err != nil {
		status = execstore.StepFailed
		outcome["outcome"] = group.OutcomeFailed
		outcome["reason"] = group.OutcomeFailed
	} else if result.Text != "" {
		outcome["content_length"] = len(result.Text)
		outcome["content_sha256"] = runflow.DigestText(result.Text)
	}
	raw, err := json.Marshal(outcome)
	if err != nil {
		return "", err
	}
	step, err := c.exec.AppendStep(ctx, execstore.AppendStepParams{
		PlanID:      task.PlanID,
		Description: fmt.Sprintf("%s read %s", member.ID, member.File),
		Status:      status,
		Result:      raw,
	})
	if err != nil {
		return "", err
	}
	return step.StepID, nil
}

func (c *scriptedComm) Collect(ctx context.Context) (group.Result, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return group.Result{}, group.ErrClosed
	}
	select {
	case result := <-c.results:
		return result, nil
	case <-ctx.Done():
		return group.Result{}, ctx.Err()
	}
}

func (c *scriptedComm) Progress(_ context.Context, event group.Progress) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return group.ErrClosed
	}
	c.progress = append(c.progress, event)
	return nil
}

func (c *scriptedComm) Broadcast(_ context.Context, msg group.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return group.ErrClosed
	}
	c.messages = append(c.messages, msg)
	return nil
}

func (c *scriptedComm) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

// readFileModel is the deterministic two-round fake model of one group worker:
// round 0 proposes a read_file call for the configured workspace file, round 1
// reads the paired synthetic tool result and answers with the file content.
type readFileModel struct {
	file string

	mu    sync.Mutex
	calls int
}

var _ runflow.Model = (*readFileModel)(nil)

func newReadFileModel(file string) *readFileModel {
	return &readFileModel{file: file}
}

func (m *readFileModel) Generate(ctx context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()
	select {
	case <-ctx.Done():
		return runflow.GenerateResult{}, ctx.Err()
	case <-req.Stop:
		return runflow.GenerateResult{}, runflow.ErrStopRequested
	default:
	}
	if req.Round == 0 {
		arguments, err := json.Marshal(map[string]string{"path": m.file})
		if err != nil {
			return runflow.GenerateResult{}, err
		}
		return runflow.GenerateResult{ToolCalls: []runflow.ToolCall{{
			ToolCallID: "call-read-1",
			Tool:       "read_file",
			Arguments:  arguments,
		}}}, nil
	}
	text, err := pairedReadContent(req)
	if err != nil {
		return runflow.GenerateResult{}, err
	}
	if err := emit(text); err != nil {
		return runflow.GenerateResult{}, err
	}
	return runflow.GenerateResult{Text: text}, nil
}

func (m *readFileModel) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// pairedReadContent decodes the read_file output the run paired with the model's
// first-round proposal.
func pairedReadContent(req runflow.GenerateRequest) (string, error) {
	if len(req.ToolBatches) == 0 || len(req.ToolBatches[len(req.ToolBatches)-1].Results) == 0 {
		return "", fmt.Errorf("fake model: no paired read_file result in round %d", req.Round)
	}
	output := req.ToolBatches[len(req.ToolBatches)-1].Results[0].Output
	var read struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(output, &read); err != nil {
		return "", fmt.Errorf("fake model: decode read_file output: %w", err)
	}
	return read.Content, nil
}

// failingModel is the deterministic fake model that fails before proposing any
// tool: the worker turn terminates failed and the worker reports ErrWorkerFailed.
type failingModel struct{}

func (m failingModel) Generate(context.Context, runflow.GenerateRequest, func(string) error) (runflow.GenerateResult, error) {
	return runflow.GenerateResult{}, runflow.NewModelFailure("group_test_model_failed", nil)
}

// parkedModel is the deterministic fake model of a hanging worker: it signals
// once when a worker turn starts and then blocks until the worker context is
// cancelled or the run is stopped. It is the real-worker fixture of the
// timeout/cancellation tests: the worker really runs (real runflow service, real
// step append) and only the join window/ctx ends the turn.
type parkedModel struct {
	started chan struct{}
	once    sync.Once
}

func newParkedModel() *parkedModel {
	return &parkedModel{started: make(chan struct{})}
}

var _ runflow.Model = (*parkedModel)(nil)

func (m *parkedModel) Generate(ctx context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.once.Do(func() { close(m.started) })
	select {
	case <-ctx.Done():
		return runflow.GenerateResult{}, ctx.Err()
	case <-req.Stop:
		return runflow.GenerateResult{}, runflow.ErrStopRequested
	}
}

// suiteEnv is the shared fixture of the caller suite: one workspace with two
// files, the caller-supplied trace/parent identities and the recording seams.
type suiteEnv struct {
	t       *testing.T
	dir     string
	files   [2]string
	texts   [2]string
	roster  []group.Member
	trace   string
	parent  string
	project string
	sink    *recordingSink
	exec    *fakeExecStore
}

// newSuiteEnv builds the shared fixture. Two differently named files with
// different body text prove the aggregate is a real join and not one result
// echoed twice.
func newSuiteEnv(t *testing.T) *suiteEnv {
	t.Helper()
	dir := t.TempDir()
	env := &suiteEnv{
		t:       t,
		dir:     dir,
		files:   [2]string{"alpha.txt", "beta.txt"},
		texts:   [2]string{"alpha group file\n", "beta group file\n"},
		trace:   newUUID(t),
		parent:  newUUID(t),
		project: newUUID(t),
		sink:    &recordingSink{},
		exec:    newFakeExecStore(),
	}
	for index, file := range env.files {
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, []byte(env.texts[index]), 0o600); err != nil {
			t.Fatalf("write workspace file %s: %v", file, err)
		}
		env.roster = append(env.roster, group.Member{ID: fmt.Sprintf("worker-%d", index+1), File: file})
	}
	return env
}

// newWorkerExec builds the fake exec store and one plan for the worker unit
// tests: a worker appends its own step into an existing plan.
func newWorkerExec(t *testing.T) (*fakeExecStore, string) {
	t.Helper()
	store := newFakeExecStore()
	plan, err := store.CreatePlan(context.Background(), execstore.CreatePlanParams{
		ProjectID:      newUUID(t),
		OwnerSubjectID: "worker-test",
		Goal:           "worker test goal",
	})
	if err != nil {
		t.Fatalf("create worker test plan: %v", err)
	}
	return store, plan.PlanID
}

// configOf builds the group.Config under test. The comm is injected, so the
// runner does not build one; the runner consumes (closes) it on every Run path.
func (e *suiteEnv) configOf(comm group.CloserComm, timeout time.Duration) group.Config {
	return group.Config{
		Comm:           comm,
		Roster:         e.roster,
		Signals:        e.sink,
		Exec:           e.exec,
		Scope:          testScope,
		WorkspaceRoot:  e.dir,
		WorkerTimeout:  timeout,
		ProjectID:      e.project,
		OwnerSubjectID: "group-supervisor-test",
	}
}
