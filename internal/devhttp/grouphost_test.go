// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/group"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// The group host tests pin the development-only /group/runs surface without a
// database: the group entry is a scripted runner and the audit seam is a
// recording sink. The real PostgreSQL end-to-end proof lives in
// grouprun_integration_test.go; these tests prove the host wiring contract.

// recordingGroupSink implements runflow.SignalSink and records the drafts.
type recordingGroupSink struct {
	mu        sync.Mutex
	drafts    []runflow.SignalDraft
	next      int
	fail      error
	failAfter int // when > 0, every append after this many successful appends fails
}

func (s *recordingGroupSink) Emit(_ context.Context, draft runflow.SignalDraft) (runflow.SignalID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return "", s.fail
	}
	if s.failAfter > 0 && s.next >= s.failAfter {
		return "", errors.New("injected sink failure after the request root")
	}
	s.next++
	s.drafts = append(s.drafts, draft)
	return runflow.SignalID(fmt.Sprintf("signal-%d", s.next)), nil
}

func (s *recordingGroupSink) recorded() []runflow.SignalDraft {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]runflow.SignalDraft(nil), s.drafts...)
}

// fakeGroupRunner is a scripted group entry: it records the request and returns
// the configured result/error.
type fakeGroupRunner struct {
	mu     sync.Mutex
	reqs   []group.RunRequest
	result group.RunResult
	err    error
	delay  time.Duration
}

func (f *fakeGroupRunner) Run(ctx context.Context, req group.RunRequest) (group.RunResult, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	result, runErr, delay := f.result, f.err, f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return group.RunResult{}, ctx.Err()
		}
	}
	return result, runErr
}

func (f *fakeGroupRunner) requests() []group.RunRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]group.RunRequest(nil), f.reqs...)
}

// newGroupHostHandler assembles a valid development host with the group surface
// enabled over the scripted runner and recording sink.
func newGroupHostHandler(t *testing.T, runner GroupRunner, sink runflow.SignalSink) http.Handler {
	t.Helper()
	return newGroupHostHandlerWithSignals(t, runner, NewGroupSignalSink(sink))
}

// newGroupHostHandlerWithSignals assembles the host over one explicit counting
// wrapper, so a test can hand the same wrapper to a runner that writes group
// messages.
func newGroupHostHandlerWithSignals(t *testing.T, runner GroupRunner, groupSignals *GroupSignalSink) http.Handler {
	t.Helper()
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Group = &GroupHostConfig{Runner: runner, Signals: groupSignals}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return handler
}

// groupTestTrace is one canonical caller trace id.
const groupTestTrace = "11111111-2222-4333-8444-555555555555"

// TestGroupRunSurfaceNotConfigured proves the disabled surface is an explicit
// 503 not_configured instead of a 404 or a silent success.
func TestGroupRunSurfaceNotConfigured(t *testing.T) {
	handler := newTestHandler(t, &fakeGate{})
	rec := do(t, handler, http.MethodPost, "/group/runs", `{"trace_id":"`+groupTestTrace+`","goal":"g"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /group/runs = %d; want 503", rec.Code)
	}
	body := decodeBody(t, rec)
	refusal, _ := body["refusal"].(map[string]any)
	if refusal["reason"] != "group_not_configured" {
		t.Fatalf("refusal = %v; want group_not_configured", body)
	}
}

// TestGroupRunWritesExternalRequestSignal proves the host writes the stage-2
// shaped external request signal under the caller trace id, then hands its
// assigned id to the group entry as the parent.
func TestGroupRunWritesExternalRequestSignal(t *testing.T) {
	sink := &recordingGroupSink{}
	runner := &fakeGroupRunner{result: group.RunResult{
		TraceID:         groupTestTrace,
		RequestSignalID: "signal-1",
		PlanID:          "22222222-3333-4444-8555-666666666666",
		StepIDs:         []string{"s1", "s2"},
		Aggregate:       "worker-1: alpha\nworker-2: beta\n",
		Outcomes: []group.Outcome{
			{TaskID: "worker-1", Status: group.OutcomeCompleted, RunID: "run-1", ContentSHA256: "sha256:aa"},
			{TaskID: "worker-2", Status: group.OutcomeCompleted, RunID: "run-2", ContentSHA256: "sha256:bb"},
		},
	}}
	handler := newGroupHostHandler(t, runner, sink)

	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"read both files"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /group/runs = %d (%s); want 200", rec.Code, rec.Body)
	}
	body := decodeBody(t, rec)
	if body["outcome"] != "completed" || body["trace_id"] != groupTestTrace ||
		body["plan_id"] != runner.result.PlanID {
		t.Fatalf("response = %v; want the completed run facts", body)
	}
	if steps, _ := body["step_ids"].([]any); len(steps) != 2 {
		t.Fatalf("step_ids = %v; want two", body["step_ids"])
	}
	if runs, _ := body["worker_run_ids"].([]any); len(runs) != 2 {
		t.Fatalf("worker_run_ids = %v; want two", body["worker_run_ids"])
	}
	if body["aggregate"] != runner.result.Aggregate {
		t.Fatalf("aggregate = %v; want the group aggregate", body["aggregate"])
	}

	drafts := sink.recorded()
	if len(drafts) != 1 {
		t.Fatalf("external request signal drafts = %d; want 1", len(drafts))
	}
	draft := drafts[0]
	if string(draft.TraceID) != groupTestTrace || draft.ParentSignalID != "" {
		t.Fatalf("request signal trace/parent = %q/%q; want the caller trace and NULL parent", draft.TraceID, draft.ParentSignalID)
	}
	if draft.ChannelType != runflow.SignalChannelAgent || draft.Source != runflow.SignalSourceClient ||
		draft.Destination != runflow.SignalDestinationAgent || draft.Topic != runflow.SignalTopicInput ||
		draft.Priority != runflow.SignalPriorityP1 {
		t.Fatalf("request signal envelope = %+v; want the stage-2 client-input shape", draft)
	}
	if draft.Payload["event"] != runflow.SignalEventClientInputAccepted ||
		draft.Payload["status"] != runflow.SignalStatusAccepted || draft.Payload["kind"] != "body" {
		t.Fatalf("request signal payload = %v; want client_input_accepted/accepted", draft.Payload)
	}
	if draft.Payload["content_length"] != len("read both files") {
		t.Fatalf("request signal content_length = %v; want the goal length", draft.Payload["content_length"])
	}
	for _, key := range []string{"goal", "content", "text", "task_id", "plan_id"} {
		if _, present := draft.Payload[key]; present {
			t.Fatalf("request signal payload carries %q: %v", key, draft.Payload)
		}
	}

	requests := runner.requests()
	if len(requests) != 1 {
		t.Fatalf("group Run calls = %d; want 1", len(requests))
	}
	if requests[0].TraceID != groupTestTrace || requests[0].ParentSignalID != "signal-1" ||
		requests[0].Goal != "read both files" {
		t.Fatalf("group request = %+v; want the caller trace, the assigned signal id and the goal", requests[0])
	}
}

// TestGroupRunRejectsMalformedRequest proves the host refuses a malformed trace
// id or an empty goal before writing any audit signal.
func TestGroupRunRejectsMalformedRequest(t *testing.T) {
	sink := &recordingGroupSink{}
	runner := &fakeGroupRunner{}
	handler := newGroupHostHandler(t, runner, sink)
	cases := []struct {
		name string
		body string
	}{
		{name: "missing trace", body: `{"goal":"g"}`},
		{name: "malformed trace", body: `{"trace_id":"not-a-uuid","goal":"g"}`},
		{name: "empty goal", body: `{"trace_id":"` + groupTestTrace + `","goal":"  "}`},
		{name: "unknown field", body: `{"trace_id":"` + groupTestTrace + `","goal":"g","workspace":"C:/Windows"}`},
	}
	for _, testCase := range cases {
		rec := do(t, handler, http.MethodPost, "/group/runs", testCase.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d; want 400", testCase.name, rec.Code)
		}
	}
	if len(sink.recorded()) != 0 {
		t.Fatal("a malformed request wrote an external request signal")
	}
	if len(runner.requests()) != 0 {
		t.Fatal("a malformed request reached the group runner")
	}
}

// TestGroupRunRefusesAuditWriteFailure proves a failed external-request-signal
// write refuses the run instead of running unaudited.
func TestGroupRunRefusesAuditWriteFailure(t *testing.T) {
	sink := &recordingGroupSink{fail: errors.New("writer unavailable")}
	runner := &fakeGroupRunner{}
	handler := newGroupHostHandler(t, runner, sink)
	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"g"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d; want 503", rec.Code)
	}
	body := decodeBody(t, rec)
	refusal, _ := body["refusal"].(map[string]any)
	if refusal["reason"] != "group_request_signal_failed" {
		t.Fatalf("refusal = %v; want group_request_signal_failed", body)
	}
	if len(runner.requests()) != 0 {
		t.Fatal("the group ran without its external request signal")
	}
}

// TestGroupRunFailureOutcome proves a worker failure is a 200 failed result with
// the durable run facts, not a fake success and not a bare 500.
func TestGroupRunFailureOutcome(t *testing.T) {
	runner := &fakeGroupRunner{
		result: group.RunResult{TraceID: groupTestTrace, PlanID: "plan-1", StepIDs: []string{"s1", "s2"}},
		err:    errors.Join(group.ErrWorkerFailed, errors.New("injected")),
	}
	handler := newGroupHostHandler(t, runner, &recordingGroupSink{})
	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"g"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200", rec.Code)
	}
	body := decodeBody(t, rec)
	if body["outcome"] != "failed" || body["reason"] != "worker_failed" {
		t.Fatalf("body = %v; want outcome failed / worker_failed", body)
	}
	if body["plan_id"] != "plan-1" {
		t.Fatalf("failure response lost the run facts: %v", body)
	}
}

// TestGroupHostConfigIsValidatedAtStartup proves a half-configured group surface
// is rejected by NewHandler instead of serving a broken route.
func TestGroupHostConfigIsValidatedAtStartup(t *testing.T) {
	cases := map[string]*GroupHostConfig{
		"no runner":  {Signals: NewGroupSignalSink(&recordingGroupSink{})},
		"no signals": {Runner: &fakeGroupRunner{}},
		"nil inner":  {Runner: &fakeGroupRunner{}, Signals: NewGroupSignalSink(nil)},
	}
	for name, groupConfig := range cases {
		cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
		cfg.Group = groupConfig
		if _, err := NewHandler(cfg); err == nil {
			t.Fatalf("%s: NewHandler accepted an incomplete group config", name)
		}
	}
}

// TestGroupRunResponseJSONIsBounded proves the response shape does not leak the
// caller goal as a body and carries the documented fields.
func TestGroupRunResponseJSONIsBounded(t *testing.T) {
	runner := &fakeGroupRunner{result: group.RunResult{
		TraceID: groupTestTrace, RequestSignalID: "signal-1", PlanID: "plan-1",
		StepIDs: []string{"s1", "s2"}, Aggregate: "worker-1: alpha\n",
	}}
	handler := newGroupHostHandler(t, runner, &recordingGroupSink{})
	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"secret goal text"}`)
	body := decodeBody(t, rec)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	// The aggregate is the only text field the group returns; the goal itself is
	// not echoed into the response body.
	if _, present := body["goal"]; present {
		t.Fatalf("response echoes the caller goal: %s", raw)
	}
	if _, present := body["request_signal_id"]; !present {
		t.Fatalf("response lacks request_signal_id: %s", raw)
	}
}

// TestGroupRunFailureClosesTheOrphanRoot proves #398's failure-path closure: a
// scripted runner fails before writing any group message, so the host appends
// one bounded terminal parented on the external request signal. The trace has
// exactly one NULL root and is reconstructable instead of ending at the request
// signal.
func TestGroupRunFailureClosesTheOrphanRoot(t *testing.T) {
	sink := &recordingGroupSink{}
	runner := &fakeGroupRunner{err: errors.New("injected early plan failure")}
	handler := newGroupHostHandler(t, runner, sink)

	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"read both files"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d (%s); want 503 for a technical group failure", rec.Code, rec.Body)
	}
	body := decodeBody(t, rec)
	refusal, _ := body["refusal"].(map[string]any)
	if refusal["reason"] != "group_run_failed" {
		t.Fatalf("refusal = %v; want group_run_failed", body)
	}

	drafts := sink.recorded()
	if len(drafts) != 2 {
		t.Fatalf("signal drafts = %d; want the request root and one terminal closure", len(drafts))
	}
	root, terminal := drafts[0], drafts[1]
	if root.TraceID != groupTestTrace || root.ParentSignalID != "" {
		t.Fatalf("request signal trace/parent = %q/%q; want the caller trace and NULL parent", root.TraceID, root.ParentSignalID)
	}
	if terminal.TraceID != root.TraceID || terminal.ParentSignalID != "signal-1" {
		t.Fatalf("failure signal trace/parent = %q/%q; want %q/signal-1",
			terminal.TraceID, terminal.ParentSignalID, root.TraceID)
	}
	if terminal.ChannelType != runflow.SignalChannelAgent || terminal.Source != runflow.SignalSourceAgent ||
		terminal.Destination != runflow.SignalDestinationAgent || terminal.Topic != group.SignalTopicGroup ||
		terminal.Priority != runflow.SignalPriorityP1 {
		t.Fatalf("failure signal envelope = %+v; want the bounded group envelope", terminal)
	}
	wantPayload := map[string]any{
		"event":  groupRunFailureEvent,
		"status": runflow.SignalStatusFailed,
		"reason": groupRunFailureReason,
	}
	if len(terminal.Payload) != len(wantPayload) {
		t.Fatalf("failure payload = %v; want exactly event/status/reason", terminal.Payload)
	}
	for key, want := range wantPayload {
		if terminal.Payload[key] != want {
			t.Fatalf("failure payload[%q] = %v; want %v", key, terminal.Payload[key], want)
		}
	}
	nullRoots := 0
	for _, draft := range drafts {
		if draft.ParentSignalID == "" {
			nullRoots++
		}
	}
	if nullRoots != 1 {
		t.Fatalf("NULL-parent roots = %d; want exactly 1 (the external request)", nullRoots)
	}
}

// groupMessageWritingRunner writes one group message through the shared sink and
// then fails, standing in for a dispatch failure after the first message landed.
type groupMessageWritingRunner struct {
	sink *GroupSignalSink
}

func (r *groupMessageWritingRunner) Run(ctx context.Context, req group.RunRequest) (group.RunResult, error) {
	if _, err := r.sink.Emit(ctx, runflow.SignalDraft{
		TraceID:        runflow.TraceID(req.TraceID),
		ParentSignalID: runflow.SignalID(req.ParentSignalID),
		ChannelType:    runflow.SignalChannelAgent,
		Source:         runflow.SignalSourceAgent,
		Destination:    runflow.SignalDestinationAgent,
		Topic:          group.SignalTopicGroup,
		Priority:       runflow.SignalPriorityP1,
		Payload: map[string]any{
			"event":  group.SignalEventTaskDispatched,
			"status": group.SignalStatusDispatched,
		},
	}); err != nil {
		return group.RunResult{}, err
	}
	return group.RunResult{TraceID: req.TraceID, RequestSignalID: req.ParentSignalID},
		errors.New("injected dispatch failure")
}

// TestGroupRunFailureAfterGroupMessageIsNotClosedAgain proves the closure is
// conditional: when the run already wrote a group message, the host adds no
// terminal and does not fabricate a second close.
func TestGroupRunFailureAfterGroupMessageIsNotClosedAgain(t *testing.T) {
	recording := &recordingGroupSink{}
	groupSignals := NewGroupSignalSink(recording)
	handler := newGroupHostHandlerWithSignals(t, &groupMessageWritingRunner{sink: groupSignals}, groupSignals)

	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"g"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d; want 503 for a technical group failure", rec.Code)
	}
	drafts := recording.recorded()
	if len(drafts) != 2 {
		t.Fatalf("signal drafts = %d; want the request root and the group message only", len(drafts))
	}
	for _, draft := range drafts {
		if draft.Payload["event"] == groupRunFailureEvent {
			t.Fatalf("host closed a trace that already had a group message: %v", draft.Payload)
		}
	}
}

// TestGroupRunFailureTerminalWriteFailureKeepsTheRefusal proves the closure
// write is best-effort audit, not a success path: when the append of the
// terminal fails the host still returns the technical refusal and never claims
// the run completed.
func TestGroupRunFailureTerminalWriteFailureKeepsTheRefusal(t *testing.T) {
	sink := &recordingGroupSink{failAfter: 1}
	runner := &fakeGroupRunner{err: errors.New("injected early plan failure")}
	handler := newGroupHostHandler(t, runner, sink)

	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"g"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d (%s); want the 503 technical refusal", rec.Code, rec.Body)
	}
	body := decodeBody(t, rec)
	refusal, _ := body["refusal"].(map[string]any)
	if refusal["reason"] != "group_run_failed" {
		t.Fatalf("refusal = %v; want group_run_failed", body)
	}
	if drafts := sink.recorded(); len(drafts) != 1 {
		t.Fatalf("signal drafts = %d; want only the request root (the terminal append failed)", len(drafts))
	}
}

// TestGroupRunReusedTraceResetsTheCount proves ResetTrace is what keeps a
// reused caller trace safe: a stale count from an earlier run must not make the
// new run look as if it already wrote a group message and skip the closure.
func TestGroupRunReusedTraceResetsTheCount(t *testing.T) {
	recording := &recordingGroupSink{}
	groupSignals := NewGroupSignalSink(recording)
	if _, err := groupSignals.Emit(context.Background(), runflow.SignalDraft{
		TraceID: groupTestTrace,
		Payload: map[string]any{"event": "stale"},
	}); err != nil {
		t.Fatalf("seed a stale trace count: %v", err)
	}
	handler := newGroupHostHandlerWithSignals(t, &fakeGroupRunner{err: errors.New("injected early plan failure")}, groupSignals)

	rec := do(t, handler, http.MethodPost, "/group/runs",
		`{"trace_id":"`+groupTestTrace+`","goal":"g"}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d; want the 503 technical refusal", rec.Code)
	}
	drafts := recording.recorded()
	if len(drafts) != 3 {
		t.Fatalf("signal drafts = %d; want stale + request + terminal", len(drafts))
	}
	terminal := drafts[2]
	if terminal.Payload["event"] != groupRunFailureEvent {
		t.Fatalf("terminal event = %v; want %q after the count reset", terminal.Payload["event"], groupRunFailureEvent)
	}
	if terminal.ParentSignalID != "signal-2" {
		t.Fatalf("terminal parent = %q; want the new run's request root signal-2", terminal.ParentSignalID)
	}
	if got := groupSignals.SignalCount(runflow.TraceID(groupTestTrace)); got != 0 {
		t.Fatalf("trace count after the run = %d; want the deferred reset to clear it", got)
	}
}

// TestGroupRunSlowRunnerOutlivesWorkerTimeout is the scaled behavioural half of
// the #398 timeout contract: the dev host runs a group synchronously, so its
// write deadline must sit above the run duration. A scripted run that lasts
// 1.5x the worker budget still returns its 200 result when the write deadline is
// above the run; the real 90s/150s derivation is pinned by the dev-server
// assembly test in cmd/vera-agent-dev.
func TestGroupRunSlowRunnerOutlivesWorkerTimeout(t *testing.T) {
	const (
		workerBudget  = 80 * time.Millisecond
		writeDeadline = 600 * time.Millisecond
	)
	runner := &fakeGroupRunner{
		delay: workerBudget * 3 / 2,
		result: group.RunResult{
			TraceID: groupTestTrace, RequestSignalID: "signal-1", PlanID: "plan-1",
			StepIDs: []string{"s1", "s2"},
		},
	}
	handler := newGroupHostHandler(t, runner, &recordingGroupSink{})
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.WriteTimeout = writeDeadline
	srv.Start()
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/group/runs",
		strings.NewReader(`{"trace_id":"`+groupTestTrace+`","goal":"g"}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Host = testHost
	req.Header.Set(InstanceHeader, testInstance)
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("slow group run was cut by the write deadline: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d; want 200 after a run longer than the worker budget", resp.StatusCode)
	}
	if elapsed := time.Since(start); elapsed < runner.delay {
		t.Fatalf("request returned in %s; want at least the scripted run duration %s", elapsed, runner.delay)
	}
}
