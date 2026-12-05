// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"net/http"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
)

// newManagedEnvAdapter wires the real managed-call adapter over a fake Router
// for the development HTTP host. The host, the runflow service, the adapter and
// the fake Router are all real code paths; only the Router process and the
// provider credential are substituted.
func newManagedEnvAdapter(t *testing.T, scenario managedtest.Scenario) (*runFlowEnv, *managedtest.Router) {
	t.Helper()
	router := managedtest.New()
	router.Configure(scenario)
	t.Cleanup(router.Close)
	adapter, err := managedcall.NewAdapter(managedcall.Config{
		BaseURL:    router.URL,
		Credential: "test-credential",
		Model:      "deepseek-flash",
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("managedcall.NewAdapter: %v", err)
	}
	return newRunFlowEnv(t, adapter, 0), router
}

// TestManagedTurnOverHTTPEndToEnd drives one turn through the development HTTP
// seam: admitted input read-back -> turn start -> managed call -> SSE events ->
// durable turn/message facts.
func TestManagedTurnOverHTTPEndToEnd(t *testing.T) {
	env, router := newManagedEnvAdapter(t, managedtest.Scenario{Deltas: []string{"Hel", "lo"}})
	runID := env.startTurn("input-1")

	found := env.waitState(runID, "completed")
	messages := found["messages"].([]any)
	if len(messages) != 1 {
		t.Fatalf("messages = %d; want 1", len(messages))
	}
	msg := messages[0].(map[string]any)
	if msg["state"] != "completed" || msg["text"] != "Hello" {
		t.Fatalf("message = %v; want the projected final text", msg)
	}

	resp := env.request(http.MethodGet, "/runs/"+runID+"/events", "")
	events := readSSE(t, resp)
	if !hasSSEType(events, "turn.completed") {
		t.Fatalf("event types = %v; want turn.completed", events)
	}
	if hasSSEType(events, "turn.failed") || hasSSEType(events, "turn.unknown") {
		t.Fatalf("completed turn carries a failure/unknown terminal: %v", events)
	}

	if admit, dispatch, stop := router.Counts(); admit != 1 || dispatch != 1 || stop != 0 {
		t.Fatalf("router counts = %d/%d/%d; want one admission and one dispatch", admit, dispatch, stop)
	}
	if !router.SameEnvelope() {
		t.Fatal("dispatch did not re-submit the exact admitted envelope bytes")
	}
}

// TestManagedTurnStopOverHTTP checks that the HTTP Stop route reaches the
// in-flight Router stop and the run ends stopped, not completed.
func TestManagedTurnStopOverHTTP(t *testing.T) {
	env, router := newManagedEnvAdapter(t, managedtest.Scenario{
		Deltas:     []string{"one", "two", "three"},
		DeltaDelay: 40 * time.Millisecond,
	})
	runID := env.startTurn("input-1")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, dispatch, _ := router.Counts(); dispatch >= 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	status, body := env.call(http.MethodPost, "/runs/"+runID+"/stop", `{"operation_id":"stop-1"}`)
	if status != http.StatusAccepted || body["outcome"] != "stop-requested" {
		t.Fatalf("stop = %d %v; want 202 stop-requested", status, body)
	}
	found := env.waitState(runID, "stopped")
	if object(t, found, "turn")["state"] != "stopped" {
		t.Fatalf("turn state = %v; want stopped", object(t, found, "turn")["state"])
	}
	if admit, dispatch, stop := router.Counts(); admit != 1 || dispatch != 1 || stop != 1 {
		t.Fatalf("router counts = %d/%d/%d; want 1/1/1", admit, dispatch, stop)
	}
}
