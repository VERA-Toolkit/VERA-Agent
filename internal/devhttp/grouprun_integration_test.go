// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/group"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runsignals"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// This file is the S2 (#389) PostgreSQL end-to-end proof of ADR-053 stage 3: one
// real HTTP POST /group/runs drives the real group entry (deterministic
// supervisor, two runflow-backed read-only workers), the real append-only
// signal_log writer and the real PostgreSQL exec store, and the test then reads
// the trace subtree and the exec rows directly back from the database. Without
// VERA_TEST_PG_DSN it skips explicitly: an in-memory run proves nothing about the
// real chain, partition, payload guard or exec schema.

// groupIntegrationGoal is the goal the caller supplies. It must never appear in
// a signal payload.
const groupIntegrationGoal = "read both group files and report their contents"

// groupIntegrationProjectID is the bootstrap placeholder plan project identity.
const groupIntegrationProjectID = "00000000-0000-4000-8000-000000000389"

// groupIntegrationOwnerSubjectID is the plan owner identity of this test. The
// exec row counts are narrowed to it: the PG-gated suites share one database and
// `go test ./...` runs packages concurrently, so a whole-table delta would be
// perturbed by internal/pgstore/exec_integration_test.go (spec-2 of #389).
const groupIntegrationOwnerSubjectID = "group-integration-supervisor"

// newGroupRunner assembles the production group entry over the real PostgreSQL
// exec store and the real signal writer, with deterministic fake-model workers
// over the real read-only tool table.
func newGroupRunner(t *testing.T, workspaceRoot string, sink *GroupSignalSink, store *pgstore.Store) *group.Runner {
	t.Helper()
	roster := []group.Member{
		{ID: "worker-1", File: "a.txt"},
		{ID: "worker-2", File: "b.txt"},
	}
	factory := func(member group.Member) (group.Worker, error) {
		return group.NewRunflowWorker(groupReadModel{file: member.File}, testScope, workspaceRoot, store,
			&fixtureCapabilityAuthorizer{}, testTrustedCaller())
	}
	runner, err := group.NewRunner(group.Config{
		Roster:         roster,
		NewWorker:      factory,
		Signals:        sink,
		Exec:           store,
		Scope:          testScope,
		WorkspaceRoot:  workspaceRoot,
		WorkerTimeout:  30 * time.Second,
		ProjectID:      groupIntegrationProjectID,
		OwnerSubjectID: groupIntegrationOwnerSubjectID,
	})
	if err != nil {
		t.Fatalf("group.NewRunner: %v", err)
	}
	return runner
}

// groupIntegrationHandler assembles the development host with only the group
// surface enabled over the production group entry.
func groupIntegrationHandler(t *testing.T, runner GroupRunner, sink *GroupSignalSink) http.Handler {
	t.Helper()
	handler, err := NewHandler(Config{
		Enabled:       true,
		Gate:          &fakeGate{},
		Group:         &GroupHostConfig{Runner: runner, Signals: sink},
		InstanceID:    testInstance,
		HostAllowlist: []string{testHost},
		Access:        NewAccessFile(writeAccessFile(t, testScope, time.Now().Add(time.Hour))),
		SchemaVersion: testSchemaVersion,
		Source:        pgstore.SourceLabel,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return handler
}

// TestGroupRunPostgresEndToEnd is AC1/AC2/AC3's real proof: one group run over the
// real HTTP route, the real writer and the real PostgreSQL exec store.
func TestGroupRunPostgresEndToEnd(t *testing.T) {
	writerPool, reader := newSignalChainDatabase(t)
	root := e2eToolRoot(t)
	sink := NewGroupSignalSink(runsignals.New(signallog.NewWriter(writerPool)))
	runner := newGroupRunner(t, root, sink, writerPool.NewStore())
	handler := groupIntegrationHandler(t, runner, sink)

	traceID := newPGTestUUID(t)
	plansBefore, stepsBefore := execCounts(t, reader)
	rec := do(t, handler, http.MethodPost, "/group/runs",
		fmt.Sprintf(`{"trace_id":%q,"goal":%q}`, traceID, groupIntegrationGoal))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /group/runs = %d (%s); want 200", rec.Code, rec.Body)
	}
	plansAfter, stepsAfter := execCounts(t, reader)
	if plansAfter-plansBefore != 1 {
		t.Fatalf("exec.task_plans delta = %d; want exactly 1", plansAfter-plansBefore)
	}
	if stepsAfter-stepsBefore != 2 {
		t.Fatalf("exec.task_steps delta = %d; want exactly 2", stepsAfter-stepsBefore)
	}
	body := decodeBody(t, rec)
	if body["outcome"] != "completed" || body["trace_id"] != traceID {
		t.Fatalf("group response = %v; want a completed run on the caller trace", body)
	}
	planID, _ := body["plan_id"].(string)
	stepIDs := stringSliceOf(t, body["step_ids"])
	workerRuns := stringSliceOf(t, body["worker_run_ids"])
	if planID == "" || len(stepIDs) != 2 || len(workerRuns) != 2 {
		t.Fatalf("response facts = plan %q steps %v runs %v; want one plan, two steps and two worker runs", planID, stepIDs, workerRuns)
	}
	aggregate, _ := body["aggregate"].(string)
	for _, want := range []string{"alpha hello", "beta hello"} {
		if !strings.Contains(aggregate, want) {
			t.Fatalf("aggregate = %q; want both worker answers (%q)", aggregate, want)
		}
	}

	trace := mustSignallogUUID(t, traceID)
	signals := readTraceSignals(t, reader, trace)
	assertGroupTraceSubtree(t, signals)
	assertSignalPayloads(t, signals, []string{groupIntegrationGoal, "alpha hello", "beta hello", "answer-from-the-model"})
	assertPGExecRows(t, reader, planID, stepIDs)
}

// TestGroupRunFailurePostgresClosesTheOrphanTrace is the failure-path half of
// #398 over the real append-only writer: a scripted runner fails before writing
// any group message, so the trace must hold the external request root plus one
// bounded terminal parented on it, and exactly one NULL root. Without the host
// closure the trace would end at the request signal and a second run on the same
// trace would add another NULL root.
func TestGroupRunFailurePostgresClosesTheOrphanTrace(t *testing.T) {
	writerPool, reader := newSignalChainDatabase(t)
	sink := NewGroupSignalSink(runsignals.New(signallog.NewWriter(writerPool)))
	handler := groupIntegrationHandler(t, &fakeGroupRunner{err: errors.New("injected early plan failure")}, sink)

	traceID := newPGTestUUID(t)
	rec := do(t, handler, http.MethodPost, "/group/runs",
		fmt.Sprintf(`{"trace_id":%q,"goal":%q}`, traceID, groupIntegrationGoal))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /group/runs = %d (%s); want 503 for a technical group failure", rec.Code, rec.Body)
	}

	trace := mustSignallogUUID(t, traceID)
	signals := readTraceSignals(t, reader, trace)
	if len(signals) != 2 {
		t.Fatalf("trace has %d signals; want the request root and one terminal closure", len(signals))
	}
	external, terminal := signals[0], signals[1]
	externalPayload := tracePayload(t, external)
	if external.traceSeq != 1 || external.parent != nil {
		t.Fatalf("external request seq/parent = %d/%v; want 1/NULL", external.traceSeq, external.parent)
	}
	if externalPayload["event"] != runflow.SignalEventClientInputAccepted || external.source != "client" {
		t.Fatalf("external request = %+v payload %v; want client_input_accepted/client", external, externalPayload)
	}
	if terminal.traceSeq != 2 || terminal.parent == nil || *terminal.parent != external.signalID {
		t.Fatalf("terminal seq/parent = %d/%v; want 2 and the external request %s",
			terminal.traceSeq, terminal.parent, external.signalID)
	}
	terminalPayload := tracePayload(t, terminal)
	if terminalPayload["event"] != groupRunFailureEvent ||
		terminalPayload["status"] != runflow.SignalStatusFailed ||
		terminalPayload["reason"] != groupRunFailureReason {
		t.Fatalf("terminal payload = %v; want %s/%s/%s",
			terminalPayload, groupRunFailureEvent, runflow.SignalStatusFailed, groupRunFailureReason)
	}
	nullRoots := 0
	for _, signal := range signals {
		if signal.parent == nil {
			nullRoots++
		}
	}
	if nullRoots != 1 {
		t.Fatalf("NULL-parent roots = %d; want exactly 1 (the external request)", nullRoots)
	}
	assertSignalPayloads(t, signals, []string{groupIntegrationGoal})
}

// assertGroupTraceSubtree proves AC2: one trace subtree under the external
// request signal, contiguous seq, the ADR-053 §五 parent shape and the bounded
// group event vocabulary.
func assertGroupTraceSubtree(t *testing.T, signals []storedTraceSignal) {
	t.Helper()
	if len(signals) != 7 {
		t.Fatalf("trace has %d signals; want 7 (external request + 2 dispatch + 2 progress + 2 collect)", len(signals))
	}
	for index, signal := range signals {
		if signal.traceSeq != int32(index+1) {
			t.Fatalf("signal %d trace_seq = %d; want %d (no gap, no duplicate)", index, signal.traceSeq, index+1)
		}
		if signal.channelType != "agent" {
			t.Fatalf("signal %d channel = %q; want agent", index, signal.channelType)
		}
	}
	external := signals[0]
	externalPayload := tracePayload(t, external)
	if external.parent != nil {
		t.Fatalf("external request signal parent = %v; want NULL (trace root)", external.parent)
	}
	if externalPayload["event"] != "client_input_accepted" || external.source != "client" || external.topic != "input" {
		t.Fatalf("external request signal = %+v payload %v; want client_input_accepted/client/input", external, externalPayload)
	}
	dispatch := [2]storedTraceSignal{signals[1], signals[3]}
	for index, signal := range dispatch {
		payload := tracePayload(t, signal)
		if payload["event"] != group.SignalEventTaskDispatched || payload["status"] != group.SignalStatusDispatched {
			t.Fatalf("dispatch %d payload = %v; want task_dispatched/dispatched", index, payload)
		}
		if signal.parent == nil || *signal.parent != external.signalID {
			t.Fatalf("dispatch %d parent = %v; want the external request signal %s", index, signal.parent, external.signalID)
		}
	}
	for index, position := range []int{2, 4} {
		progress := signals[position]
		payload := tracePayload(t, progress)
		if payload["event"] != group.SignalEventTaskProgress || payload["status"] != group.SignalStatusInProgress {
			t.Fatalf("progress %d payload = %v; want task_progress/in_progress", index, payload)
		}
		if progress.parent == nil || *progress.parent != dispatch[index].signalID {
			t.Fatalf("progress %d parent = %v; want its dispatch %s", index, progress.parent, dispatch[index].signalID)
		}
	}
	parents := map[signallog.UUID]bool{}
	for _, signal := range signals[5:] {
		payload := tracePayload(t, signal)
		if payload["event"] != group.SignalEventTaskCollected || payload["status"] != "completed" {
			t.Fatalf("collect payload = %v; want task_collected/completed", payload)
		}
		if signal.parent == nil {
			t.Fatal("collect signal has no parent")
		}
		parents[*signal.parent] = true
		if digest, _ := payload["content_sha256"].(string); !strings.HasPrefix(digest, "sha256:") {
			t.Fatalf("collect payload digest = %q; want a sha256 content digest, never body text", digest)
		}
	}
	if !parents[dispatch[0].signalID] || !parents[dispatch[1].signalID] || len(parents) != 2 {
		t.Fatalf("collect parents = %v; want exactly the two dispatch signal ids", parents)
	}
}

// tracePayload decodes one stored signal payload.
func tracePayload(t *testing.T, signal storedTraceSignal) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(signal.payload, &payload); err != nil {
		t.Fatalf("decode signal payload: %v", err)
	}
	return payload
}

// execCounts returns the current exec row counts of this test's plans, so the
// test asserts the delta of one run instead of assuming it is the only run on the
// database. The count is narrowed by the plan owner subject: the PG-gated package
// suites share the database and run concurrently, and a whole-table count would
// be perturbed by plans/steps written by internal/pgstore/exec_integration_test.go.
func execCounts(t *testing.T, reader *pgxpool.Pool) (plans, steps int) {
	t.Helper()
	ctx := context.Background()
	if err := reader.QueryRow(ctx, `SELECT count(*) FROM exec.task_plans WHERE owner_subject_id = $1`,
		groupIntegrationOwnerSubjectID).Scan(&plans); err != nil {
		t.Fatalf("count plans: %v", err)
	}
	if err := reader.QueryRow(ctx, `SELECT count(*)
		FROM exec.task_steps AS step
		JOIN exec.task_plans AS plan ON plan.plan_id = step.plan_id
		WHERE plan.owner_subject_id = $1`, groupIntegrationOwnerSubjectID).Scan(&steps); err != nil {
		t.Fatalf("count steps: %v", err)
	}
	return plans, steps
}

// assertPGExecRows proves AC3/T5 through the real exec tables: one plan row with
// the terminal completed status and two append-only steps with seq 1,2 whose
// bounded JSON results carry the content digest, never body text.
func assertPGExecRows(t *testing.T, reader *pgxpool.Pool, planID string, stepIDs []string) {
	t.Helper()
	ctx := context.Background()
	var planCount int
	if err := reader.QueryRow(ctx, `SELECT count(*) FROM exec.task_plans WHERE plan_id = $1`, planID).Scan(&planCount); err != nil {
		t.Fatalf("count plan %s: %v", planID, err)
	}
	if planCount != 1 {
		t.Fatalf("exec.task_plans rows for the run plan = %d; want 1", planCount)
	}
	var status, goal string
	if err := reader.QueryRow(ctx, `SELECT status, goal FROM exec.task_plans WHERE plan_id = $1`, planID).
		Scan(&status, &goal); err != nil {
		t.Fatalf("read plan %s: %v", planID, err)
	}
	if status != "completed" || goal != groupIntegrationGoal {
		t.Fatalf("plan status/goal = %q/%q; want completed with the caller goal", status, goal)
	}
	rows, err := reader.Query(ctx, `SELECT step_id::text, seq, status, COALESCE(result::text, '')
		FROM exec.task_steps WHERE plan_id = $1 ORDER BY seq ASC`, planID)
	if err != nil {
		t.Fatalf("read steps: %v", err)
	}
	defer rows.Close()
	readStepIDs := make(map[string]bool, 2)
	index := 0
	for rows.Next() {
		var stepID, stepStatus, result string
		var seq int
		if err := rows.Scan(&stepID, &seq, &stepStatus, &result); err != nil {
			t.Fatalf("scan step: %v", err)
		}
		if seq != index+1 {
			t.Fatalf("step %d seq = %d; want contiguous %d", index, seq, index+1)
		}
		if stepStatus != "done" {
			t.Fatalf("step %d status = %q; want done", index, stepStatus)
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(result), &decoded); err != nil {
			t.Fatalf("step %d result is not JSON: %v", index, err)
		}
		if decoded["outcome"] != "completed" {
			t.Fatalf("step %d result outcome = %v; want completed", index, decoded["outcome"])
		}
		if digest, _ := decoded["content_sha256"].(string); !strings.HasPrefix(digest, "sha256:") {
			t.Fatalf("step %d result digest = %q; want a sha256 digest", index, digest)
		}
		readStepIDs[stepID] = true
		index++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate steps: %v", err)
	}
	if index != 2 {
		t.Fatalf("exec.task_steps rows = %d; want 2", index)
	}
	for _, stepID := range stepIDs {
		if !readStepIDs[stepID] {
			t.Fatalf("response step id %q is not in exec.task_steps", stepID)
		}
	}
}

// groupReadModel is the deterministic two-round model of one group worker: round
// 0 proposes read_file for the member's workspace file, round 1 answers with the
// paired synthetic tool result.
type groupReadModel struct{ file string }

func (m groupReadModel) Generate(_ context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	if req.Round == 0 {
		arguments, err := json.Marshal(map[string]string{"path": m.file})
		if err != nil {
			return runflow.GenerateResult{}, err
		}
		return runflow.GenerateResult{ToolCalls: []runflow.ToolCall{{
			ToolCallID: "call-read-1", Tool: "read_file", Arguments: arguments,
		}}}, nil
	}
	if len(req.ToolBatches) == 0 || len(req.ToolBatches[len(req.ToolBatches)-1].Results) == 0 {
		return runflow.GenerateResult{}, runflow.NewModelFailure("group_test_no_tool_result", nil)
	}
	var read struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(req.ToolBatches[len(req.ToolBatches)-1].Results[0].Output, &read); err != nil {
		return runflow.GenerateResult{}, runflow.NewModelFailure("group_test_bad_tool_result", err)
	}
	if err := emit(read.Content); err != nil {
		return runflow.GenerateResult{}, err
	}
	return runflow.GenerateResult{Text: read.Content}, nil
}

// newPGTestUUID returns one fresh canonical UUID for the caller trace id.
func newPGTestUUID(t *testing.T) string {
	t.Helper()
	raw, err := signallog.NewUUID()
	if err != nil {
		t.Fatalf("new uuid: %v", err)
	}
	return raw.String()
}

// mustSignallogUUID parses one canonical UUID for the signal_log query.
func mustSignallogUUID(t *testing.T, value string) signallog.UUID {
	t.Helper()
	parsed, err := signallog.ParseUUID(value)
	if err != nil {
		t.Fatalf("parse uuid %q: %v", value, err)
	}
	return parsed
}

// stringSliceOf decodes one JSON array of strings.
func stringSliceOf(t *testing.T, value any) []string {
	t.Helper()
	raw, ok := value.([]any)
	if !ok {
		t.Fatalf("%v is not a JSON array", value)
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("%v is not a JSON array of strings", value)
		}
		out = append(out, text)
	}
	return out
}
