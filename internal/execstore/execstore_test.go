// SPDX-License-Identifier: Apache-2.0

package execstore

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const (
	planUUID   = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	planUUID2  = "f47ac10b-58cc-4372-a567-0e02b2c3d480"
	stepUUID   = "9b2f8c1e-4d3a-4b6e-8f01-2c3d4e5f6a7b"
	missingID  = ""
	badUUIDStr = "not-a-uuid"
)

func TestPlanStatusVocabulary(t *testing.T) {
	valid := []PlanStatus{PlanDraft, PlanApproved, PlanInProgress, PlanCompleted, PlanFailed, PlanCancelled}
	for _, status := range valid {
		if !status.Valid() {
			t.Fatalf("PlanStatus(%q).Valid() = false; want true", status)
		}
	}
	for _, status := range []PlanStatus{"", "DRAFT", "done", "unknown"} {
		if status.Valid() {
			t.Fatalf("PlanStatus(%q).Valid() = true; want false", status)
		}
	}
}

func TestStepStatusVocabulary(t *testing.T) {
	valid := []StepStatus{StepPending, StepInProgress, StepDone, StepFailed, StepSkipped}
	for _, status := range valid {
		if !status.Valid() {
			t.Fatalf("StepStatus(%q).Valid() = false; want true", status)
		}
	}
	for _, status := range []StepStatus{"", "PENDING", "completed", "unknown"} {
		if status.Valid() {
			t.Fatalf("StepStatus(%q).Valid() = true; want false", status)
		}
	}
}

func TestCreatePlanParamsValidate(t *testing.T) {
	base := CreatePlanParams{
		ProjectID:      planUUID,
		OwnerSubjectID: "bootstrap-supervisor",
		Goal:           "read two workspace files and aggregate",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid CreatePlanParams = %v; want nil", err)
	}

	cases := []struct {
		name   string
		mutate func(*CreatePlanParams)
	}{
		{"missing project id", func(p *CreatePlanParams) { p.ProjectID = missingID }},
		{"malformed project id", func(p *CreatePlanParams) { p.ProjectID = badUUIDStr }},
		{"malformed project task id", func(p *CreatePlanParams) { p.ProjectTaskID = badUUIDStr }},
		{"missing owner subject", func(p *CreatePlanParams) { p.OwnerSubjectID = "" }},
		{"malformed assignee id", func(p *CreatePlanParams) { p.AssigneeID = badUUIDStr }},
		{"empty goal", func(p *CreatePlanParams) { p.Goal = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := base
			tc.mutate(&params)
			if err := params.Validate(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate() = %v; want ErrInvalid", err)
			}
		})
	}
}

func TestAppendStepParamsValidate(t *testing.T) {
	base := AppendStepParams{
		PlanID:      planUUID,
		Description: "read workspace/A.md",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid AppendStepParams = %v; want nil", err)
	}
	withResult := base
	withResult.Result = []byte(`{"path":"A.md","ok":true}`)
	if err := withResult.Validate(); err != nil {
		t.Fatalf("AppendStepParams with JSON result = %v; want nil", err)
	}

	cases := []struct {
		name   string
		mutate func(*AppendStepParams)
	}{
		{"missing plan id", func(p *AppendStepParams) { p.PlanID = missingID }},
		{"malformed plan id", func(p *AppendStepParams) { p.PlanID = badUUIDStr }},
		{"empty description", func(p *AppendStepParams) { p.Description = "" }},
		{"unknown status", func(p *AppendStepParams) { p.Status = "unknown" }},
		{"invalid result json", func(p *AppendStepParams) { p.Result = []byte(`{`) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := base
			tc.mutate(&params)
			if err := params.Validate(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate() = %v; want ErrInvalid", err)
			}
		})
	}
}

// TestValidateUpdatePlanStatus pins the plan write seam: only a known status
// vocabulary value and a UUID plan id are accepted.
func TestValidateUpdatePlanStatus(t *testing.T) {
	if err := ValidateUpdatePlanStatus(planUUID, PlanInProgress); err != nil {
		t.Fatalf("valid update = %v; want nil", err)
	}
	if err := ValidateUpdatePlanStatus(planUUID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty status = %v; want ErrInvalid", err)
	}
	if err := ValidateUpdatePlanStatus(badUUIDStr, PlanInProgress); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed plan id = %v; want ErrInvalid", err)
	}
}

// ValidateListStepsPlanID is the read-side precondition: a UUID plan id.
func TestValidateListStepsPlanID(t *testing.T) {
	if err := ValidateListStepsPlanID(planUUID); err != nil {
		t.Fatalf("valid plan id = %v; want nil", err)
	}
	if err := ValidateListStepsPlanID(badUUIDStr); !errors.Is(err, ErrInvalid) {
		t.Fatalf("malformed plan id = %v; want ErrInvalid", err)
	}
}

// TestUnsupportedFailsExplicitly proves the bootstrap path never silently
// succeeds: every exec-store operation on a backend without the exec layer
// returns ErrUnsupported and names the refused operation.
func TestUnsupportedFailsExplicitly(t *testing.T) {
	ctx := context.Background()
	store := Unsupported{Backend: "agent-sqlite-bootstrap"}

	if _, err := store.CreatePlan(ctx, CreatePlanParams{ProjectID: planUUID, OwnerSubjectID: "s", Goal: "g"}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("CreatePlan = %v; want ErrUnsupported", err)
	}
	if _, err := store.UpdatePlanStatus(ctx, planUUID, PlanInProgress); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("UpdatePlanStatus = %v; want ErrUnsupported", err)
	}
	if _, err := store.AppendStep(ctx, AppendStepParams{PlanID: planUUID, Description: "d"}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("AppendStep = %v; want ErrUnsupported", err)
	}
	_, err := store.ListSteps(ctx, planUUID)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ListSteps = %v; want ErrUnsupported", err)
	}
	if !strings.Contains(err.Error(), "agent-sqlite-bootstrap") {
		t.Fatalf("refusal %q does not name the backend", err)
	}
}
