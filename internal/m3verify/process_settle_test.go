// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// stubOwnedProcess is a deterministic ownedProcess for the settleProcess unit
// tests. The real process paths are covered by the OS-specific integration tests.
type stubOwnedProcess struct {
	facts                ownershipFacts
	active               int
	activeAfterTerminate *int
	activeErr            error
	terminateErr         error
	releaseErr           error
	terminateCalls       int
	releaseCalls         int
}

func (p *stubOwnedProcess) wait() (int, error) { return 0, nil }

func (p *stubOwnedProcess) stdout() outputSnapshot { return outputSnapshot{} }

func (p *stubOwnedProcess) stderr() outputSnapshot { return outputSnapshot{} }

func (p *stubOwnedProcess) terminate() error {
	p.terminateCalls++
	return p.terminateErr
}

func (p *stubOwnedProcess) activeProcesses() (int, error) {
	if p.activeErr != nil {
		return -1, p.activeErr
	}
	if p.terminateCalls > 0 && p.activeAfterTerminate != nil {
		return *p.activeAfterTerminate, nil
	}
	return p.active, nil
}

func (p *stubOwnedProcess) release() error {
	p.releaseCalls++
	return p.releaseErr
}

func (p *stubOwnedProcess) ownership() ownershipFacts { return p.facts }

// newSettleVerifier returns a verifier with a short cleanup wait so the settled
// evidence branches fail fast.
func newSettleVerifier() *Verifier {
	verifier := New(nil)
	verifier.cleanupWait = 20 * time.Millisecond
	return verifier
}

// requireCompleteTerminationNote fails when the unknown evidence drops a fact.
func requireCompleteTerminationNote(t *testing.T, evidence Termination, wants ...string) {
	t.Helper()
	notes := terminationNotes(evidence)
	if len(notes) < 2 {
		t.Fatalf("termination evidence notes = %v, want the complete fact set", notes)
	}
	joined := strings.Join(notes, " ")
	for _, want := range wants {
		if !strings.Contains(joined, want) {
			t.Fatalf("termination evidence %q is missing %q", joined, want)
		}
	}
	for _, note := range notes {
		if len(note) > maxUnresolvedNoteBytes {
			t.Fatalf("termination evidence note is not bounded: %d bytes", len(note))
		}
	}
}

// TestSettleProcessRecordsLiveProcessesAsUnknown proves the close-as-final-kill
// case: release is attempted after zero live processes were not observed, and the
// result is unknown with the complete evidence rather than a passed cleanup.
func TestSettleProcessRecordsLiveProcessesAsUnknown(t *testing.T) {
	process := &stubOwnedProcess{
		facts:  ownershipFacts{Kind: "windows_job_object", Created: true, KillOnClose: true},
		active: 1,
	}
	evidence, reason := newSettleVerifier().settleProcess(process, "timeout", false, -1, false)
	if reason != "live_processes_after_termination" {
		t.Fatalf("unknown reason = %q", reason)
	}
	if !evidence.Terminated || evidence.ZeroObserved || !evidence.ReleaseAttempted || !evidence.Released {
		t.Fatalf("termination evidence = %+v", evidence)
	}
	if process.terminateCalls != 1 || process.releaseCalls != 1 {
		t.Fatalf("calls = terminate:%d release:%d", process.terminateCalls, process.releaseCalls)
	}
	requireCompleteTerminationNote(t, evidence, "terminated=true", "zero_observed=false", "release_attempted=true", "released=true", "job_created=true", "kill_on_close=true")
}

// TestSettleProcessRecordsQueryFailureAsUnknown proves a failed process-tree
// query is unknown, still attempts release and keeps the failed observation in the
// evidence.
func TestSettleProcessRecordsQueryFailureAsUnknown(t *testing.T) {
	process := &stubOwnedProcess{
		facts:     ownershipFacts{Kind: "unix_process_group", Created: true},
		activeErr: errors.New("query failed"),
	}
	evidence, reason := newSettleVerifier().settleProcess(process, "timeout", false, -1, false)
	if reason != "process_tree_query_failed" {
		t.Fatalf("unknown reason = %q", reason)
	}
	if evidence.ActiveAfter != -1 || evidence.ZeroObserved || !evidence.ReleaseAttempted {
		t.Fatalf("termination evidence = %+v", evidence)
	}
	requireCompleteTerminationNote(t, evidence, "active_after=-1", "zero_observed=false", "release_attempted=true")
}

// TestSettleProcessRecordsReleaseFailureAsUnknown proves a failed release is
// unknown even when zero live processes were observed.
func TestSettleProcessRecordsReleaseFailureAsUnknown(t *testing.T) {
	process := &stubOwnedProcess{
		facts:      ownershipFacts{Kind: "windows_job_object", Created: true, KillOnClose: true},
		active:     0,
		releaseErr: errors.New("close failed"),
	}
	evidence, reason := newSettleVerifier().settleProcess(process, "exited", true, -1, false)
	if reason != "job_release_failed" {
		t.Fatalf("unknown reason = %q", reason)
	}
	if evidence.Released || !evidence.ZeroObserved || !evidence.ReleaseAttempted {
		t.Fatalf("termination evidence = %+v", evidence)
	}
	requireCompleteTerminationNote(t, evidence, "zero_observed=true", "release_attempted=true", "released=false")
}

// TestSettleProcessDetectsOrphanedChildrenAfterNaturalExit proves the D6 rule that
// a naturally exited root is not trusted while the owned tree still has processes:
// the host terminates the tree, observes zero and records the orphaned-children
// fact before release.
func TestSettleProcessDetectsOrphanedChildrenAfterNaturalExit(t *testing.T) {
	zero := 0
	process := &stubOwnedProcess{
		facts:                ownershipFacts{Kind: "windows_job_object", Created: true, KillOnClose: true},
		active:               2,
		activeAfterTerminate: &zero,
	}
	evidence, reason := newSettleVerifier().settleProcess(process, "exited", true, -1, false)
	if reason != "" {
		t.Fatalf("unknown reason = %q, want a proven cleanup", reason)
	}
	if !evidence.Terminated || !evidence.OrphanedChildren || !evidence.ZeroObserved || !evidence.Released {
		t.Fatalf("termination evidence = %+v", evidence)
	}
	if evidence.ActiveBefore != 2 || evidence.ActiveAfter != 0 {
		t.Fatalf("active process counts = %+v", evidence)
	}
	if process.terminateCalls != 1 {
		t.Fatalf("terminate calls = %d", process.terminateCalls)
	}
}
