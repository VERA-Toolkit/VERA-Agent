// SPDX-License-Identifier: Apache-2.0

package group

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
)

// This file holds the bounded exec-step rendering shared by the two writers of a
// group step: the worker appends its own step when it delivers an outcome
// (ADR-053 §六: the executing agent only appends step rows), and the supervisor
// appends the honest failed step of a worker that has no step row of its own.
// Neither path ever rewrites a committed step.

// stepOutcome is the bounded JSON result of one exec step. It never carries file
// body text or the model completion.
type stepOutcome struct {
	Outcome       string `json:"outcome"`
	Reason        string `json:"reason,omitempty"`
	ContentLength int    `json:"content_length,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	RunID         string `json:"run_id,omitempty"`
}

// newStepOutcome derives one bounded step outcome from a worker result.
func newStepOutcome(result Result) stepOutcome {
	outcome := stepOutcome{Outcome: OutcomeCompleted, RunID: result.RunID}
	if result.Err != nil {
		outcome.Outcome = classifyWorkerError(result.Err)
		outcome.Reason = outcome.Outcome
	}
	if result.Text != "" {
		outcome.ContentLength = len(result.Text)
		outcome.ContentSHA256 = runflow.DigestText(result.Text)
	}
	return outcome
}

// marshal renders the step result as the store's JSON bytes. A true encoding
// failure can only come from the bounded struct above, so the empty result is
// returned instead of an unbounded error path; the store also validates JSON.
func (o stepOutcome) marshal() []byte {
	raw, err := json.Marshal(o)
	if err != nil {
		return nil
	}
	return raw
}

// stepDescription renders the bounded description of one subtask step.
func stepDescription(task Task, status string) string {
	switch status {
	case OutcomeCompleted:
		return fmt.Sprintf("%s read %s", task.ID, task.File)
	case OutcomeTimedOut:
		return fmt.Sprintf("%s timed out reading %s", task.ID, task.File)
	default:
		return fmt.Sprintf("%s failed reading %s", task.ID, task.File)
	}
}

// stepStatus maps a bounded subtask outcome onto the frozen step vocabulary.
func stepStatus(status string) execstore.StepStatus {
	if status == OutcomeCompleted {
		return execstore.StepDone
	}
	return execstore.StepFailed
}

// appendWorkerStep appends the step row of one delivered worker result. It is the
// worker path of the exec layer: a step only ever appends, never updates.
func (w *runflowWorker) appendWorkerStep(ctx context.Context, task Task, result Result) (string, error) {
	if w.exec == nil {
		return "", fmt.Errorf("%w: the worker has no exec store", ErrInvalid)
	}
	outcome := newStepOutcome(result)
	step, err := w.exec.AppendStep(ctx, execstore.AppendStepParams{
		PlanID:      task.PlanID,
		Description: stepDescription(task, outcome.Outcome),
		Status:      stepStatus(outcome.Outcome),
		Result:      outcome.marshal(),
	})
	if err != nil {
		return "", fmt.Errorf("%w: append the worker step: %v", ErrStore, err)
	}
	return step.StepID, nil
}
