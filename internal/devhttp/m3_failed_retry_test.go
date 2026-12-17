// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

func refusedReasonOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var doc struct {
		Outcome string `json:"outcome"`
		Refusal struct {
			Code   string `json:"code"`
			Reason string `json:"reason"`
		} `json:"refusal"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode refusal: %v (%s)", err, rec.Body.String())
	}
	if doc.Outcome != "refused" {
		t.Fatalf("outcome = %q; want refused (%s)", doc.Outcome, rec.Body.String())
	}
	return doc.Refusal.Reason
}

// TestM3ContinuePreconditionsFailedGateMatrix pins the M3-handler admission
// invariant for failed predecessors: latest run + gate run_failed; running gate
// is a bounded run_in_progress conflict (never an implicit EndRun or auto
// continue); any other terminal gate is not_continuable; non-latest is
// not_latest_run. The old unknown(interrupted) gate behaviour is unchanged.
func TestM3ContinuePreconditionsFailedGateMatrix(t *testing.T) {
	base := controlledchange.Task{TaskID: "task-1", LatestRunID: "run-old", LatestOperationID: "turn-op"}
	cases := []struct {
		name       string
		state      runflow.State
		gate       controlledchange.GateStatus
		latest     string
		latestOp   string
		wantAllow  bool
		wantStatus int
		wantReason string
	}{
		{"failed + run_failed allowed", runflow.StateFailed, controlledchange.GateRunFailed, "run-old", "turn-op", true, 0, ""},
		{"failed + running refused in progress", runflow.StateFailed, controlledchange.GateRunning, "run-old", "turn-op", false, http.StatusConflict, "run_in_progress"},
		{"failed + running other operation refused", runflow.StateFailed, controlledchange.GateRunning, "run-old", "another-op", false, http.StatusConflict, "run_in_progress"},
		{"failed + awaiting_review refused", runflow.StateFailed, controlledchange.GateAwaitingReview, "run-old", "turn-op", false, http.StatusConflict, "not_continuable"},
		{"failed + run_unknown refused", runflow.StateFailed, controlledchange.GateRunUnknown, "run-old", "turn-op", false, http.StatusConflict, "not_continuable"},
		{"failed + run_stopped refused", runflow.StateFailed, controlledchange.GateRunStopped, "run-old", "turn-op", false, http.StatusConflict, "not_continuable"},
		{"failed + zero gate refused", runflow.StateFailed, "", "run-old", "turn-op", false, http.StatusConflict, "not_continuable"},
		{"failed not latest refused", runflow.StateFailed, controlledchange.GateRunFailed, "run-newer", "turn-op-2", false, http.StatusConflict, "not_latest_run"},
		{"unknown interrupted + run_unknown allowed", runflow.StateUnknown, controlledchange.GateRunUnknown, "run-old", "turn-op", true, 0, ""},
		{"unknown interrupted + running different op refused", runflow.StateUnknown, controlledchange.GateRunning, "run-old", "another-op", false, http.StatusConflict, "run_in_progress"},
		{"completed + awaiting_review passes handler to kernel", runflow.StateCompleted, controlledchange.GateAwaitingReview, "run-old", "turn-op", true, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task := base
			task.LatestRunID = tc.latest
			task.LatestOperationID = tc.latestOp
			task.Gate = controlledchange.Gate{Status: tc.gate}
			rec := httptest.NewRecorder()
			ok := m3ContinuePreconditions(rec, task, "run-old", "continue-op", tc.state)
			if ok != tc.wantAllow {
				t.Fatalf("m3ContinuePreconditions() = %v; want %v (status %d body %s)", ok, tc.wantAllow, rec.Code, rec.Body.String())
			}
			if tc.wantAllow {
				return
			}
			if rec.Code != tc.wantStatus {
				t.Fatalf("refusal status = %d; want %d", rec.Code, tc.wantStatus)
			}
			if got := refusedReasonOf(t, rec); got != tc.wantReason {
				t.Fatalf("refusal reason = %q; want %q", got, tc.wantReason)
			}
		})
	}
}
