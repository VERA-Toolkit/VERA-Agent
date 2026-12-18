// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall/managedtest"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

func TestProjectionDiagnosticsReachRunflowModelError(t *testing.T) {
	shaA, shaB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{
		Terminal: "failed", FailureCode: "unsupported_response_field",
		Diagnostics: []managedtest.ScenarioDiagnostic{
			{Path: "$.future_field", Length: 16, SHA256: shaA},
			{Path: "$.choices[0].message.server_tool_calls", Length: 12, SHA256: shaB},
		},
	})
	_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, enabledSnapshot(runflow.ReasoningEffortLow)))
	if err == nil {
		t.Fatal("unsupported response field was accepted silently")
	}
	if got := runflow.ModelErrorReason(err); got != "unsupported_response_field" {
		t.Fatalf("reason = %q; want unsupported_response_field", got)
	}
	if err.Error() != "unsupported_response_field" {
		t.Fatalf("Error() = %q; want only the bounded reason", err.Error())
	}
	want := []runflow.ModelDiagnostic{
		{Path: "$.future_field", Length: 16, SHA256: shaA},
		{Path: "$.choices[0].message.server_tool_calls", Length: 12, SHA256: shaB},
	}
	if got := runflow.ModelErrorDiagnostics(err); !reflect.DeepEqual(got, want) {
		t.Fatalf("runflow diagnostics = %+v; want %+v", got, want)
	}
	var diagErr *ProjectionDiagnosticError
	if !errors.As(err, &diagErr) || len(diagErr.Diagnostics) != 2 {
		t.Fatalf("ProjectionDiagnosticError cause chain = %v; want two diagnostics", err)
	}
	if !errors.Is(err, runflow.ErrModelFailure) || !errors.Is(err, diagErr) {
		t.Fatalf("error chain lost classification or cause: %v", err)
	}
	for _, forbidden := range []string{"fake provider failure detail", "$.future_field", shaA, "server_tool_calls"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("Error() leaked %q: %v", forbidden, err)
		}
	}
}

func TestInterruptedDiagnosticsReachRunflowModelError(t *testing.T) {
	sha := strings.Repeat("c", 64)
	router := managedtest.New()
	defer router.Close()
	router.Configure(managedtest.Scenario{
		Terminal: "interrupted", InterruptReason: "stream_truncated",
		Diagnostics: []managedtest.ScenarioDiagnostic{{Path: "$.future_field", Length: 3, SHA256: sha}},
	})
	_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, runflow.ThinkingSnapshot{}))
	if err == nil || runflow.ModelErrorReason(err) != "stream_truncated" {
		t.Fatalf("interrupted diagnostics err = %v; want stream_truncated", err)
	}
	want := []runflow.ModelDiagnostic{{Path: "$.future_field", Length: 3, SHA256: sha}}
	if got := runflow.ModelErrorDiagnostics(err); !reflect.DeepEqual(got, want) {
		t.Fatalf("runflow diagnostics = %+v; want %+v", got, want)
	}
}

func TestNonDiagnosticFailuresCarryNoDiagnostics(t *testing.T) {
	cases := []struct {
		name       string
		scenario   managedtest.Scenario
		wantReason string
		wantIs     error
	}{
		{
			"failed-provider-error", managedtest.Scenario{
				Terminal: "failed", FailureCode: "provider_error",
			}, "provider_error", runflow.ErrModelFailure,
		},
		{
			"interrupted-without-diagnostics", managedtest.Scenario{
				Terminal: "interrupted", InterruptReason: "stream_truncated",
			}, "stream_truncated", runflow.ErrModelFailure,
		},
		{
			"unknown-stream-lost", managedtest.Scenario{DropAfterDeltas: true},
			"stream_lost", runflow.ErrModelUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := managedtest.New()
			defer router.Close()
			router.Configure(tc.scenario)
			_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, runflow.ThinkingSnapshot{}))
			if err == nil || runflow.ModelErrorReason(err) != tc.wantReason || !errors.Is(err, tc.wantIs) {
				t.Fatalf("err = %v; want reason %q", err, tc.wantReason)
			}
			if got := runflow.ModelErrorDiagnostics(err); len(got) != 0 {
				t.Fatalf("diagnostics = %+v; want none", got)
			}
			var diagErr *ProjectionDiagnosticError
			if errors.As(err, &diagErr) {
				t.Fatalf("non-diagnostic failure carries ProjectionDiagnosticError: %v", err)
			}
			if strings.Contains(err.Error(), "fake provider failure detail") {
				t.Fatalf("error leaked provider detail: %v", err)
			}
		})
	}
}

func TestMalformedDiagnosticsFailClosedWithoutAttachingMetadata(t *testing.T) {
	sha := strings.Repeat("a", 64)
	tooMany := make([]managedtest.ScenarioDiagnostic, 0, 17)
	for i := 0; i < 17; i++ {
		tooMany = append(tooMany, managedtest.ScenarioDiagnostic{Path: "$.future_field", Length: 1, SHA256: sha})
	}
	cases := []struct {
		name string
		diag []managedtest.ScenarioDiagnostic
	}{
		{"over-bound", tooMany},
		{"empty-path", []managedtest.ScenarioDiagnostic{{Path: "", Length: 1, SHA256: sha}}},
		{"path-too-long", []managedtest.ScenarioDiagnostic{{Path: strings.Repeat("$", 257), Length: 1, SHA256: sha}}},
		{"negative-length", []managedtest.ScenarioDiagnostic{{Path: "$.x", Length: -1, SHA256: sha}}},
		{"uppercase-sha", []managedtest.ScenarioDiagnostic{{Path: "$.x", Length: 1, SHA256: strings.Repeat("A", 64)}}},
		{"short-sha", []managedtest.ScenarioDiagnostic{{Path: "$.x", Length: 1, SHA256: strings.Repeat("a", 63)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := managedtest.New()
			defer router.Close()
			router.Configure(managedtest.Scenario{
				Terminal: "failed", FailureCode: "unsupported_response_field",
				Diagnostics: tc.diag,
			})
			_, err, _ := runAdapter(t, router, thinkingRequest(testRunID, runflow.ThinkingSnapshot{}))
			if err == nil || runflow.ModelErrorReason(err) != "protocol_error" {
				t.Fatalf("err = %v; want protocol_error", err)
			}
			if got := runflow.ModelErrorDiagnostics(err); len(got) != 0 {
				t.Fatalf("malformed diagnostics were attached: %+v", got)
			}
			var diagErr *ProjectionDiagnosticError
			if errors.As(err, &diagErr) {
				t.Fatalf("malformed diagnostics reached the cause chain: %v", err)
			}
			if strings.Contains(err.Error(), "fake provider failure detail") || strings.Contains(err.Error(), sha) {
				t.Fatalf("protocol error leaked diagnostic/provider detail: %v", err)
			}
		})
	}
}
