// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"errors"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// candidateKeyFixture returns one deterministic non-zero candidate key.
func candidateKeyFixture(label string) m3workspace.CandidateKey {
	return m3workspace.CandidateKey{
		TaskID:         "task-1",
		BaselineCommit: label + "000000000000000000000000000000000000000",
		RepoRef:        "VERA-Agent",
		WriteSetDigest: "sha256:" + label,
		DiffSHA256:     "sha256:" + label,
		ManifestSHA256: "sha256:" + label,
	}
}

// openFixture opens one unresolved responsibility object.
func openFixture(t *testing.T, registry *Registry, candidate m3workspace.CandidateKey) Unresolved {
	t.Helper()
	object, err := registry.Open(OpenRequest{
		TaskID:    "task-1",
		Candidate: candidate,
		AttemptID: "attempt-1",
		Entry:     "check",
		Reason:    "job_release_failed",
		Owner:     "agent-host",
		Deadline:  time.Now().Add(10 * time.Minute),
		Evidence:  []string{"kind=windows_job_object released=false"},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return object
}

func TestRegistryOpenAndGet(t *testing.T) {
	registry := NewRegistry()
	candidate := candidateKeyFixture("a")
	object := openFixture(t, registry, candidate)
	if object.Status != UnresolvedOpen || object.Cleanup != CleanupPending {
		t.Fatalf("object = %+v", object)
	}
	if object.Owner != "agent-host" || object.Deadline == "" || object.CreatedAt == "" {
		t.Fatalf("object responsibility fields = %+v", object)
	}
	stored, ok := registry.Get(object.ID)
	if !ok || stored.ID != object.ID || stored.Candidate != candidate || stored.AttemptID != "attempt-1" {
		t.Fatalf("Get = %+v, %v", stored, ok)
	}
	if _, ok := registry.Get("unresolved-9999"); ok {
		t.Fatal("unknown id was found")
	}
	if _, err := registry.Open(OpenRequest{TaskID: "task-1", AttemptID: "bad attempt", Reason: "x", Owner: "agent-host", Deadline: time.Now()}); !errors.Is(err, ErrUnresolvedInvalid) {
		t.Fatalf("open with a malformed attempt id error = %v", err)
	}
	if _, err := registry.Open(OpenRequest{TaskID: "task-1", Candidate: candidate, AttemptID: "attempt-1", Reason: "x", Deadline: time.Now()}); !errors.Is(err, ErrUnresolvedInvalid) {
		t.Fatalf("open without owner error = %v", err)
	}
}

func TestRegistryListFilters(t *testing.T) {
	registry := NewRegistry()
	candidateA := candidateKeyFixture("a")
	candidateB := candidateKeyFixture("b")
	first := openFixture(t, registry, candidateA)
	second := openFixture(t, registry, candidateA)
	if first.ID == second.ID {
		t.Fatal("ids are not unique")
	}
	third := openFixture(t, registry, candidateB)
	if len(registry.List(Filter{})) != 3 {
		t.Fatalf("all objects = %d", len(registry.List(Filter{})))
	}
	if objects := registry.List(Filter{Candidate: &candidateA}); len(objects) != 2 {
		t.Fatalf("candidate filter = %d", len(objects))
	}
	if objects := registry.List(Filter{Candidate: &candidateB, Status: UnresolvedOpen}); len(objects) != 1 || objects[0].ID != third.ID {
		t.Fatalf("candidate/status filter = %+v", objects)
	}
	if objects := registry.List(Filter{TaskID: "task-1", AttemptID: "attempt-1"}); len(objects) != 3 {
		t.Fatalf("task/attempt filter = %d", len(objects))
	}
	if objects := registry.List(Filter{Status: UnresolvedResolved}); len(objects) != 0 {
		t.Fatalf("resolved filter = %d", len(objects))
	}
}

func TestRegistryLateResultStaysWithOriginalAssociation(t *testing.T) {
	registry := NewRegistry()
	original := candidateKeyFixture("a")
	object := openFixture(t, registry, original)
	// A newer candidate exists; its late result must not attach to the original
	// object, and the original result must not become a fact of the new candidate.
	newer := candidateKeyFixture("b")

	if _, err := registry.AttachLateResult(object.ID, LateResult{
		Candidate: newer,
		AttemptID: "attempt-1",
		Status:    "passed",
	}); !errors.Is(err, ErrLateResultForeign) {
		t.Fatalf("foreign late result error = %v", err)
	}
	updated, err := registry.AttachLateResult(object.ID, LateResult{
		Candidate:    original,
		AttemptID:    "attempt-1",
		Entry:        "check",
		Status:       "passed",
		StdoutSHA256: "sha256:late",
		Note:         "late termination confirmed",
	})
	if err != nil {
		t.Fatalf("AttachLateResult: %v", err)
	}
	if len(updated.Late) != 1 || updated.Late[0].Candidate != original || updated.Late[0].At == "" {
		t.Fatalf("late results = %+v", updated.Late)
	}
	if len(registry.List(Filter{Candidate: &newer})) != 0 {
		t.Fatal("late result polluted the newer candidate")
	}
	objects := registry.List(Filter{Candidate: &original})
	if len(objects) != 1 || len(objects[0].Late) != 1 {
		t.Fatalf("original association = %+v", objects)
	}
	if _, err := registry.AttachLateResult("unresolved-9999", LateResult{Candidate: original, AttemptID: "attempt-1", Status: "passed"}); !errors.Is(err, ErrUnresolvedNotFound) {
		t.Fatalf("unknown object error = %v", err)
	}
}

func TestRegistryResolveRequiresCleanupEvidence(t *testing.T) {
	registry := NewRegistry()
	object := openFixture(t, registry, candidateKeyFixture("a"))
	if _, err := registry.Resolve(object.ID, CleanupEvidence{TerminationRecorded: true, NoLiveProcesses: true}); !errors.Is(err, ErrCleanupUnproven) {
		t.Fatalf("partial cleanup error = %v", err)
	}
	stored, ok := registry.Get(object.ID)
	if !ok || stored.Status != UnresolvedOpen {
		t.Fatalf("object changed without proof: %+v", stored)
	}
	resolved, err := registry.Resolve(object.ID, CleanupEvidence{
		TerminationRecorded: true,
		NoLiveProcesses:     true,
		ReleaseConfirmed:    true,
		Note:                "job released",
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.Status != UnresolvedResolved || resolved.Cleanup != CleanupReleased {
		t.Fatalf("resolved object = %+v", resolved)
	}
	if len(registry.List(Filter{Status: UnresolvedOpen})) != 0 {
		t.Fatal("resolved object still listed as open")
	}
}

func TestRegistryMarkCleanup(t *testing.T) {
	registry := NewRegistry()
	object := openFixture(t, registry, candidateKeyFixture("a"))
	updated, err := registry.MarkCleanup(object.ID, CleanupFailed, "release retry exhausted")
	if err != nil {
		t.Fatalf("MarkCleanup: %v", err)
	}
	if updated.Cleanup != CleanupFailed || updated.Status != UnresolvedCleanupPending {
		t.Fatalf("updated object = %+v", updated)
	}
	if _, err := registry.MarkCleanup(object.ID, CleanupReleased, "not allowed"); !errors.Is(err, ErrUnresolvedInvalid) {
		t.Fatalf("invalid cleanup transition error = %v", err)
	}
}

// TestRegistryAcceptsMixedCaseTaskID proves the verification layer uses the
// workspace host's one TaskID lexicon: a mixed-case TaskID registers an
// unresolved responsibility, lists by TaskID, late-matches its original
// association and resolves with cleanup proof.
func TestRegistryAcceptsMixedCaseTaskID(t *testing.T) {
	registry := NewRegistry()
	candidate := candidateKeyFixture("a")
	candidate.TaskID = "Task-Mixed_1.2"
	object, err := registry.Open(OpenRequest{
		TaskID:    "Task-Mixed_1.2",
		Candidate: candidate,
		AttemptID: "attempt-1",
		Entry:     "check",
		Reason:    "job_release_failed",
		Owner:     "agent-host",
		Deadline:  time.Now().Add(10 * time.Minute),
		Evidence:  []string{"kind=windows_job_object released=false"},
	})
	if err != nil {
		t.Fatalf("Open with a mixed-case task id: %v", err)
	}
	if object.TaskID != "Task-Mixed_1.2" {
		t.Fatalf("object task id = %q", object.TaskID)
	}
	if objects := registry.List(Filter{TaskID: "Task-Mixed_1.2", Status: UnresolvedOpen}); len(objects) != 1 || objects[0].ID != object.ID {
		t.Fatalf("mixed-case task filter = %+v", objects)
	}
	updated, err := registry.AttachLateResult(object.ID, LateResult{
		Candidate: candidate,
		AttemptID: "attempt-1",
		Status:    "passed",
	})
	if err != nil || len(updated.Late) != 1 {
		t.Fatalf("late result for a mixed-case task id = %+v, %v", updated.Late, err)
	}
	foreign := candidateKeyFixture("b")
	foreign.TaskID = "Task-Mixed_1.2"
	if _, err := registry.AttachLateResult(object.ID, LateResult{Candidate: foreign, AttemptID: "attempt-1", Status: "passed"}); !errors.Is(err, ErrLateResultForeign) {
		t.Fatalf("foreign late result error = %v", err)
	}
	resolved, err := registry.Resolve(object.ID, CleanupEvidence{
		TerminationRecorded: true,
		NoLiveProcesses:     true,
		ReleaseConfirmed:    true,
		Note:                "late cleanup confirmed",
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.Status != UnresolvedResolved || resolved.Cleanup != CleanupReleased {
		t.Fatalf("resolved object = %+v", resolved)
	}
	// The same one rule still refuses a path-like TaskID.
	if _, err := registry.Open(OpenRequest{TaskID: "task/1", AttemptID: "attempt-1", Reason: "x", Owner: "agent-host", Deadline: time.Now()}); !errors.Is(err, ErrUnresolvedInvalid) {
		t.Fatalf("path-like task id error = %v", err)
	}
}
