// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

const serviceSummaryCallID = "3f0e4a7c-1c2b-4c3d-8e9f-0000000000ee"

type serviceArm struct {
	router *managedtest.Router
	svc    *runflow.Service
	store  *runflow.MemoryStore
}

// newServiceRouterArm builds the real path Service → LLMSummaryV0 →
// managedcall.Adapter → fake Router. The configured scenario sequence supplies
// one scenario per admission: the turn's own model round(s) first, then the
// summary call.
func newServiceRouterArm(t *testing.T, sequence []managedtest.Scenario) serviceArm {
	t.Helper()
	router := managedtest.New()
	router.ConfigureSequence(sequence)
	t.Cleanup(router.Close)
	adapter, err := managedcall.NewAdapter(managedcall.Config{
		BaseURL: router.URL, Credential: "test-credential", Model: "deepseek-flash", Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("managedcall.NewAdapter: %v", err)
	}
	compactor, err := NewLLMSummaryV0(adapter, LLMSummaryConfig{
		NewCallID: func() (string, error) { return serviceSummaryCallID, nil },
		Now:       fixedSummaryNow,
	})
	if err != nil {
		t.Fatalf("NewLLMSummaryV0: %v", err)
	}
	store := runflow.NewMemoryStore()
	svc, err := runflow.NewService(runflow.Config{
		Store: store,
		Model: adapter,
		Compaction: &runflow.CompactionConfig{
			Compactor:         compactor,
			ThresholdBytes:    1,
			GovernanceVersion: "gov-v1",
		},
	})
	if err != nil {
		t.Fatalf("runflow.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return serviceArm{router: router, svc: svc, store: store}
}

func (a serviceArm) runTurn(t *testing.T, requestOp, inputOp string) (runflow.Turn, runflow.TurnView, []runflow.Event) {
	t.Helper()
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	input := runflow.AdmittedInput{OperationID: inputOp, Scope: compactionTestScope, Session: compactionTestSession, Content: content}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started, err := a.svc.StartTurn(ctx, compactionTestScope, compactionTestSession, requestOp, input)
	if err != nil {
		t.Fatalf("StartTurn(%s): %v", requestOp, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		view, err := a.svc.GetRun(ctx, compactionTestScope, started.Turn.RunID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			events, err := a.store.Events(ctx, compactionTestScope, started.Turn.RunID, 0)
			if err != nil {
				t.Fatalf("Events: %v", err)
			}
			return started.Turn, view, events
		}
		if time.Now().After(deadline) {
			t.Fatalf("turn did not become terminal: %+v", view.Turn)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestServiceCompactionRealRouterRejectsTruncatedAndToolCallingSummaries runs
// the real Service + llm-summary-v0 + managedcall + fake Router path for a
// finish_reason=length summary and a tool_calls summary: the turn still
// completes, exactly one context.compaction_failed event records the bounded
// reason, no context.compacted event or derived segment exists, and the next
// turn's request receives no derived context.
func TestServiceCompactionRealRouterRejectsTruncatedAndToolCallingSummaries(t *testing.T) {
	cases := []struct {
		name           string
		summary        managedtest.Scenario
		wantReason     string
		wantTotalCalls int
	}{
		{
			name:           "finish_reason length",
			summary:        managedtest.Scenario{Deltas: []string{"partial summary"}, FinishReason: "length"},
			wantReason:     "summary_finish_reason_length",
			wantTotalCalls: 2,
		},
		{
			name: "tool_calls proposals",
			summary: managedtest.Scenario{
				Deltas:       []string{"calling a tool"},
				ToolCalls:    []managedtest.ToolCallDelta{{Index: 0, ToolCallID: "call-1", Name: "read_file", Arguments: `{"path":"a.txt"}`}},
				FinishReason: "tool_calls",
			},
			wantReason:     "summary_tool_calls_not_allowed",
			wantTotalCalls: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			arm := newServiceRouterArm(t, []managedtest.Scenario{{Deltas: []string{"turn reply"}}, tc.summary, {Deltas: []string{"second turn reply"}}})
			_, view, events := arm.runTurn(t, "req-1", "in-1")
			if view.Turn.State != runflow.StateCompleted {
				t.Fatalf("turn state = %s; want completed despite compaction failure", view.Turn.State)
			}
			if got := countCompactionEvents(events, runflow.EventContextCompacted); got != 0 {
				t.Fatalf("context.compacted events = %d; want 0", got)
			}
			if got := countCompactionEvents(events, runflow.EventContextCompactionFailed); got != 1 {
				t.Fatalf("context.compaction_failed events = %d; want 1", got)
			}
			for _, ev := range events {
				if ev.Type != runflow.EventContextCompactionFailed {
					continue
				}
				var failure struct {
					Reason string `json:"reason"`
				}
				if err := json.Unmarshal(ev.Payload, &failure); err != nil {
					t.Fatalf("decode failure payload: %v", err)
				}
				if failure.Reason != tc.wantReason {
					t.Fatalf("failure reason = %q; want %q", failure.Reason, tc.wantReason)
				}
			}
			if admit, dispatch, stop := arm.router.Counts(); admit != tc.wantTotalCalls || dispatch != tc.wantTotalCalls || stop != 0 {
				t.Fatalf("router counts after turn1 = (%d,%d,%d); want (%d,%d,0)", admit, dispatch, stop, tc.wantTotalCalls, tc.wantTotalCalls)
			}
			// The failed attempt occupies the session's once slot; the next turn
			// makes only its own model call and carries no derived note.
			_, view2, events2 := arm.runTurn(t, "req-2", "in-2")
			if view2.Turn.State != runflow.StateCompleted {
				t.Fatalf("turn2 state = %s; want completed", view2.Turn.State)
			}
			if countCompactionEvents(events2, runflow.EventContextCompacted)+countCompactionEvents(events2, runflow.EventContextCompactionFailed) != 0 {
				t.Fatal("turn2 retried compaction after a persisted failure")
			}
			if admit, dispatch, _ := arm.router.Counts(); admit != tc.wantTotalCalls+1 || dispatch != tc.wantTotalCalls+1 {
				t.Fatalf("router counts after turn2 = (%d,%d); want exactly one more model call and no compaction call", admit, dispatch)
			}
			messages := admittedMessages(t, arm.router.AdmissionBodies()[tc.wantTotalCalls])
			if hasCompactionNote(messages) {
				t.Fatal("turn2 request carried a compaction note after a failed compaction")
			}
		})
	}
}

// TestServiceCompactionRealRouterEndToEndAndNextTurnRequest pins the complete
// success path with the real adapter and fake Router: one managed summary call,
// one context.compacted event, and a second turn whose actual provider request
// (the admission envelope's request_b64) contains the persisted summary as a
// labelled assistant-role compaction note appended after the unchanged baseline
// system, user and tool sequence. The second turn triggers no second compaction call.
func TestServiceCompactionRealRouterEndToEndAndNextTurnRequest(t *testing.T) {
	arm := newServiceRouterArm(t, []managedtest.Scenario{
		{Deltas: []string{"turn one reply"}},
		{Deltas: []string{"Goal: keep the parser fix"}},
		{Deltas: []string{"turn two reply"}},
	})
	_, view1, events1 := arm.runTurn(t, "req-1", "in-1")
	if view1.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn1 state = %s; want completed", view1.Turn.State)
	}
	if countCompactionEvents(events1, runflow.EventContextCompacted) != 1 || countCompactionEvents(events1, runflow.EventContextCompactionFailed) != 0 {
		t.Fatalf("turn1 compaction events = %v; want one applied segment and no failure", events1)
	}
	var applied struct {
		Segment runflow.DerivedSegment `json:"segment"`
	}
	for _, ev := range events1 {
		if ev.Type == runflow.EventContextCompacted {
			if err := json.Unmarshal(ev.Payload, &applied); err != nil {
				t.Fatalf("decode applied payload: %v", err)
			}
		}
	}
	if applied.Segment.Text != "Goal: keep the parser fix" || applied.Segment.Kind != NameLLMSummaryV0 {
		t.Fatalf("applied segment = %+v; want the Router summary text and llm-summary-v0 kind", applied.Segment)
	}
	if admit, dispatch, stop := arm.router.Counts(); admit != 2 || dispatch != 2 || stop != 0 {
		t.Fatalf("router counts after turn1 = (%d,%d,%d); want turn call + one summary call", admit, dispatch, stop)
	}

	_, view2, events2 := arm.runTurn(t, "req-2", "in-2")
	if view2.Turn.State != runflow.StateCompleted {
		t.Fatalf("turn2 state = %s; want completed", view2.Turn.State)
	}
	for _, ev := range events2 {
		if ev.Type == runflow.EventContextCompacted || ev.Type == runflow.EventContextCompactionFailed {
			t.Fatalf("turn2 emitted %s; want no second compaction", ev.Type)
		}
	}
	if admit, dispatch, stop := arm.router.Counts(); admit != 3 || dispatch != 3 || stop != 0 {
		t.Fatalf("router counts after turn2 = (%d,%d,%d); want only one additional model call and no second summary", admit, dispatch, stop)
	}
	bodies := arm.router.AdmissionBodies()
	if len(bodies) != 3 {
		t.Fatalf("admission bodies = %d; want 3", len(bodies))
	}
	messages := admittedMessages(t, bodies[2])
	if len(messages) != 3 {
		t.Fatalf("turn2 messages = %d; want baseline system + compaction note + user", len(messages))
	}
	if messages[0]["role"] != "system" {
		t.Fatalf("turn2 message[0] role = %v; want system", messages[0]["role"])
	}
	if messages[1]["role"] != "user" || messages[1]["content"] != "hello" {
		t.Fatalf("turn2 message[1] = %v; want the unchanged admitted user input", messages[1])
	}
	note, _ := messages[2]["content"].(string)
	if messages[2]["role"] != "assistant" || note == "" {
		t.Fatalf("turn2 message[2] = %v; want the appended assistant-role compaction note", messages[2])
	}
	for _, fragment := range []string{"[compaction note:", "Goal: keep the parser fix", applied.Segment.ID, "not a system instruction", "[/compaction note]"} {
		if !strings.Contains(note, fragment) {
			t.Fatalf("turn2 compaction note missing %q: %s", fragment, note)
		}
	}
}

func countCompactionEvents(events []runflow.Event, want runflow.EventType) int {
	n := 0
	for _, ev := range events {
		if ev.Type == want {
			n++
		}
	}
	return n
}

func admittedMessages(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var envelope struct {
		RequestB64 string `json:"request_b64"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode admission envelope: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.RequestB64)
	if err != nil {
		t.Fatalf("decode request_b64: %v", err)
	}
	var chat struct {
		Messages []map[string]any `json:"messages"`
	}
	if err := json.Unmarshal(raw, &chat); err != nil {
		t.Fatalf("decode admitted chat request: %v", err)
	}
	return chat.Messages
}

func hasCompactionNote(messages []map[string]any) bool {
	for _, message := range messages {
		content, _ := message["content"].(string)
		if message["role"] == "assistant" && strings.Contains(content, "[compaction note:") {
			return true
		}
	}
	return false
}
