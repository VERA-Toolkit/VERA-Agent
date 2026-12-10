// SPDX-License-Identifier: Apache-2.0

package execstore

import (
	"encoding/json"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// Validate checks the structurally invalid request classes before any database
// work, so a caller gets ErrInvalid instead of a driver error.
func (p CreatePlanParams) Validate() error {
	if err := requireUUID("project id", p.ProjectID); err != nil {
		return err
	}
	if err := optionalUUID("project task id", p.ProjectTaskID); err != nil {
		return err
	}
	if p.OwnerSubjectID == "" {
		return fmt.Errorf("%w: owner subject id is empty", ErrInvalid)
	}
	if err := optionalUUID("assignee id", p.AssigneeID); err != nil {
		return err
	}
	if p.Goal == "" {
		return fmt.Errorf("%w: goal is empty", ErrInvalid)
	}
	return nil
}

// Validate checks AppendStepParams before any database work.
func (p AppendStepParams) Validate() error {
	if err := requireUUID("plan id", p.PlanID); err != nil {
		return err
	}
	if p.Description == "" {
		return fmt.Errorf("%w: description is empty", ErrInvalid)
	}
	if p.Status != "" && !p.Status.Valid() {
		return fmt.Errorf("%w: step status %q is not one of pending/in_progress/done/failed/skipped", ErrInvalid, p.Status)
	}
	if p.Result != nil && !json.Valid(p.Result) {
		return fmt.Errorf("%w: result is not valid JSON", ErrInvalid)
	}
	return nil
}

// ValidateUpdatePlanStatus checks the single plan write path: a UUID plan id and
// a known status value.
func ValidateUpdatePlanStatus(planID string, status PlanStatus) error {
	if err := requireUUID("plan id", planID); err != nil {
		return err
	}
	if !status.Valid() {
		return fmt.Errorf("%w: plan status %q is not one of draft/approved/in_progress/completed/failed/cancelled", ErrInvalid, status)
	}
	return nil
}

// ValidateListStepsPlanID checks the ListSteps precondition.
func ValidateListStepsPlanID(planID string) error {
	return requireUUID("plan id", planID)
}

// requireUUID rejects an empty or malformed UUID identity.
func requireUUID(name, value string) error {
	if value == "" {
		return fmt.Errorf("%w: %s is empty", ErrInvalid, name)
	}
	return malformedUUID(name, value)
}

// optionalUUID accepts an empty identity and rejects a malformed non-empty one.
func optionalUUID(name, value string) error {
	if value == "" {
		return nil
	}
	return malformedUUID(name, value)
}

func malformedUUID(name, value string) error {
	if _, err := storeid.ParseUUID(value); err != nil {
		return fmt.Errorf("%w: %s is not a uuid", ErrInvalid, name)
	}
	return nil
}
