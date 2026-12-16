// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
)

// normalised fills the verification dimension of every present gate so the
// persisted value and the rendered wire never disagree about a missing key.
func (g Gate) normalised() Gate {
	if g.Status == "" {
		return Gate{}
	}
	if g.Verification == "" {
		g.Verification = VerificationNotRun
	}
	return g
}

// valid reports whether g is the zero gate or one of the compiled statuses.
func (g Gate) valid() bool {
	switch g.Status {
	case "", GateRunning, GatePrecheckFailed, GatePrecheckError, GateAwaitingReview,
		GateVerificationError, GateRunStopped, GateRunFailed, GateRunUnknown:
		return true
	default:
		return false
	}
}

// terminal reports whether g belongs to a finished gate. A terminal gate never
// changes again for the same run.
func (g Gate) terminal() bool {
	return g.Status != "" && g.Status != GateRunning
}

func runningGate() Gate {
	return Gate{Status: GateRunning, Verification: VerificationNotRun}
}

func terminalGate(status GateStatus, reason, verification string) Gate {
	return Gate{Status: status, Reason: reason, Verification: verification}.normalised()
}

// gateForRunEnd maps a non-completed run end onto the closed gate vocabulary.
// Completed runs never pass through here; they enter the precheck -> verify
// pipeline.
func gateForRunEnd(kind RunEndKind) (Gate, bool) {
	switch kind {
	case RunEndStopped:
		return terminalGate(GateRunStopped, "", VerificationNotRun), true
	case RunEndFailed:
		return terminalGate(GateRunFailed, "", VerificationNotRun), true
	case RunEndUnknown:
		return terminalGate(GateRunUnknown, "", VerificationNotRun), true
	case RunEndNotTerminal:
		return terminalGate(GateRunUnknown, "run_not_terminal", VerificationNotRun), true
	case RunEndReadFailed:
		return terminalGate(GatePrecheckError, "run_read_failed", VerificationNotRun), true
	default:
		return Gate{}, false
	}
}

// validateGateTransition is the single gate state-machine rule shared by live
// transitions and journal replay. A running event starts a new run from either
// the zero gate or a terminal gate and must use a fresh run id. A terminal event
// requires the current gate to be running for the same latest run and turn; a
// terminal gate is therefore final for that run and cannot be overwritten.
func validateGateTransition(task Task, event gateChangedEvent) error {
	if event.RunID == "" {
		return fmt.Errorf("gate transition has no run id")
	}
	if event.Gate.Status == GateRunning {
		if task.Gate.Status == GateRunning {
			return fmt.Errorf("running gate already present for run %q", task.LatestRunID)
		}
		if event.RunID == task.LatestRunID {
			return fmt.Errorf("run id %q was already used by the task", event.RunID)
		}
		if event.OperationID == "" {
			return fmt.Errorf("running gate transition has no operation id")
		}
		return nil
	}
	if event.Gate.Status == "" || !event.Gate.valid() {
		return fmt.Errorf("gate transition carries an invalid status %q", event.Gate.Status)
	}
	if task.Gate.Status != GateRunning {
		return fmt.Errorf("terminal gate transition without a running gate")
	}
	if event.RunID != task.LatestRunID {
		return fmt.Errorf("gate transition for run %q does not match the running run %q", event.RunID, task.LatestRunID)
	}
	if event.OperationID != "" && task.LatestOperationID != "" && event.OperationID != task.LatestOperationID {
		return fmt.Errorf("gate transition operation does not match the running turn")
	}
	return nil
}

// VerificationOf maps one recorded fixed-verification result to the gate's
// verification dimension. Every non-passing outcome (failed, cancelled, timed
// out) maps to failed: the gate distinguishes "verification ran and the
// candidate did not pass" from not_run and error; evidence keeps the exact
// outcome.
func VerificationOf(result *m3verify.Result) string {
	if result == nil {
		return VerificationError
	}
	if result.Passed() {
		return string(m3verify.OutcomePassed)
	}
	return string(m3verify.OutcomeFailed)
}

// PrecheckFailedReason maps one non-passed precheck result onto the closed gate
// reason vocabulary. Failed checklist ids and semantic detail are deliberately
// not forwarded: the gate stays a bounded machine-readable code.
func PrecheckFailedReason(result *m3precheck.Result) string {
	switch {
	case result == nil:
		return PrecheckReasonFailed
	case result.Outcome == m3precheck.OutcomeNeedsHuman:
		return PrecheckReasonNeedsHuman
	case result.Outcome == m3precheck.OutcomeUnknown:
		return PrecheckReasonUnknown
	default:
		return PrecheckReasonFailed
	}
}

// AutoAttemptID is the host-assigned attempt id of the automatic verification.
// It is derived from the run identity and is a valid m3verify attempt token.
func AutoAttemptID(runID string) string {
	compact := strings.ReplaceAll(runID, "-", "")
	if len(compact) > 12 {
		compact = compact[:12]
	}
	return "run-" + compact
}
