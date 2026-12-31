// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRequireStdoutIsHostPinnedAndFailClosed(t *testing.T) {
	cases := []struct {
		name     string
		mode     string
		require  []string
		status   EntryStatus
		reason   string
		outcome  Outcome
		exitSeen bool
	}{
		{name: "empty requirement keeps exit-code pass", mode: "exit0", status: EntryPassed, outcome: OutcomePassed, exitSeen: true},
		{name: "present stdout marker passes exit zero", mode: "exit0", require: []string{"helper stdout ok"}, status: EntryPassed, outcome: OutcomePassed, exitSeen: true},
		{name: "missing marker fails even at exit zero", mode: "exit0", require: []string{"helper stdout ok", "marker never printed"}, status: EntryFailed, reason: "required_stdout_missing", outcome: OutcomeFailed, exitSeen: true},
		{name: "marker cannot override nonzero exit", mode: "exit3", require: []string{"helper stderr failure"}, status: EntryFailed, reason: "exit_nonzero", outcome: OutcomeFailed, exitSeen: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task, candidate := candidateFixture(t)
			entry := helperEntry(t, "check", EntryKindCheckScript, tc.mode, 30*time.Second)
			entry.RequireStdout = append([]string(nil), tc.require...)
			result := runVerification(t, New(nil), Request{
				Task: task, Candidate: candidate, Manifest: Manifest{Entries: []Entry{entry}},
				AttemptID: "attempt-1", Owner: "agent-host",
			})
			if result.Outcome != tc.outcome {
				t.Fatalf("outcome = %s; want %s (reasons=%v)", result.Outcome, tc.outcome, result.Reasons)
			}
			if result.Passed() != (tc.outcome == OutcomePassed) {
				t.Fatalf("Passed() = %t; outcome=%s", result.Passed(), result.Outcome)
			}
			got := result.Entries[0]
			if got.Status != tc.status || got.Reason != tc.reason {
				t.Fatalf("entry status/reason = %s/%q; want %s/%q", got.Status, got.Reason, tc.status, tc.reason)
			}
			if tc.exitSeen && (got.ExitCode == nil || *got.ExitCode != map[string]int{"exit0": 0, "exit3": 3}[tc.mode]) {
				t.Fatalf("entry exit code = %v; want the real process exit code", got.ExitCode)
			}
			if tc.outcome == OutcomeFailed && len(result.Unresolved) != 0 {
				t.Fatalf("failed marker requirement must not be an unresolved host error: %v", result.Unresolved)
			}
			if tc.outcome == OutcomeFailed && !strings.Contains(strings.Join(result.Reasons, ","), "check:failed") {
				t.Fatalf("failed result reasons = %v; want check:failed", result.Reasons)
			}
		})
	}
}

func TestRequireStdoutManifestValidation(t *testing.T) {
	valid := validManifest(t)
	valid.Entries[0].RequireStdout = []string{"--- PASS: Target ("}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid require_stdout manifest: %v", err)
	}
	if valid.Digest() == validManifest(t).Digest() {
		t.Fatal("manifest digest did not bind the host-pinned require_stdout markers")
	}
	atBound16 := make([]string, 16)
	for i := range atBound16 {
		atBound16[i] = strings.Repeat(string(rune('a'+i)), 512)
	}
	atBound := map[string][]string{
		"one marker at 512 bytes":           {strings.Repeat("a", 512)},
		"sixteen markers of 512 bytes each": atBound16,
		"valid multibyte utf8 marker":       {"héllo ✓"},
	}
	for name, markers := range atBound {
		t.Run("accepted/"+name, func(t *testing.T) {
			manifest := validManifest(t)
			manifest.Entries[0].RequireStdout = markers
			if err := manifest.Validate(); err != nil {
				t.Fatalf("Validate(at-bound markers) = %v; want nil", err)
			}
		})
	}
	cases := map[string][]string{
		"empty marker":        {""},
		"nul byte marker":     {"ok\x00not-a-valid-marker"},
		"invalid utf8 marker": {"ok \xff not valid utf8"},
		"overlong marker":     {strings.Repeat("a", 513)},
		"too many markers":    {strings.Repeat("x", 1), strings.Repeat("x", 2), strings.Repeat("x", 3), strings.Repeat("x", 4), strings.Repeat("x", 5), strings.Repeat("x", 6), strings.Repeat("x", 7), strings.Repeat("x", 8), strings.Repeat("x", 9), strings.Repeat("x", 10), strings.Repeat("x", 11), strings.Repeat("x", 12), strings.Repeat("x", 13), strings.Repeat("x", 14), strings.Repeat("x", 15), strings.Repeat("x", 16), strings.Repeat("x", 17)},
	}
	for name, markers := range cases {
		t.Run(name, func(t *testing.T) {
			manifest := validManifest(t)
			manifest.Entries[0].RequireStdout = markers
			if err := manifest.Validate(); !errors.Is(err, ErrManifestInvalid) {
				t.Fatalf("Validate error = %v; want ErrManifestInvalid", err)
			}
		})
	}
}
