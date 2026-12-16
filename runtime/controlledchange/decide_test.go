// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
)

func TestDecideBindsModuleEvidence(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	candidate := f.workspace.candidate
	manifest := append([]byte(nil), candidate.ManifestJSON...)
	key := candidate.Key()
	accept := DecideRequest{
		Scope: testScope, OperationID: "op-accept", CandidateManifest: manifest,
		Decision: m3review.DecisionAccept, Reason: "reviewed", Actor: "dev:local",
	}
	if _, err := f.service.Decide(ctx, accept); !errors.Is(err, ErrEvidenceNotCurrent) {
		t.Fatalf("accept before evidence = %v; want ErrEvidenceNotCurrent", err)
	}
	if f.reviews.calls != 0 {
		t.Fatalf("review store calls = %d; a refused decision must not write", f.reviews.calls)
	}
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-1", "agent-host"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	result, err := f.service.Decide(ctx, accept)
	if err != nil || !result.Bound || result.EvidenceSource != "module" || result.Replayed || len(result.Record.Evidence) != 5 {
		t.Fatalf("accept = %+v, %v", result, err)
	}
	for _, ref := range result.Record.Evidence {
		if !strings.HasPrefix(ref.Ref, "controlledchange/evidence/task-1/") ||
			!strings.Contains(ref.Content, `"evidence_sha256":"sha256:`) {
			t.Fatalf("bound evidence ref = %+v", ref)
		}
	}
	bindings := f.service.ReviewBindings("task-1")
	if len(bindings) != 1 || !bindings[0].Bound || bindings[0].Candidate != key ||
		bindings[0].DecisionID != result.Record.DecisionID || bindings[0].RecordSHA256 != result.Record.RecordSHA256 ||
		!strings.HasPrefix(bindings[0].EvidenceSHA256, "sha256:") {
		t.Fatalf("review bindings = %+v", bindings)
	}
	replay, err := f.service.Decide(ctx, accept)
	if err != nil || !replay.Replayed || replay.Record.DecisionID != result.Record.DecisionID {
		t.Fatalf("replayed accept = %+v, %v", replay, err)
	}
	if len(f.service.ReviewBindings("task-1")) != 1 {
		t.Fatalf("replay duplicated the review binding")
	}
	callsBeforeForge := f.reviews.calls
	forged := accept
	forged.OperationID = "op-forged"
	forged.Evidence = fiveReviewEvidence()
	if _, err := f.service.Decide(ctx, forged); !errors.Is(err, ErrEvidenceNotCurrent) {
		t.Fatalf("forged evidence = %v; want ErrEvidenceNotCurrent", err)
	}
	if f.reviews.calls != callsBeforeForge {
		t.Fatalf("forged evidence reached the review store")
	}
	scope := accept
	scope.OperationID = "op-scope"
	scope.Scope = "scope-b"
	if _, err := f.service.Decide(ctx, scope); !errors.Is(err, ErrScopeMismatch) {
		t.Fatalf("scope mismatch = %v; want ErrScopeMismatch", err)
	}
	resupplied := accept
	resupplied.OperationID = "op-resupply"
	resupplied.Evidence = result.Record.Evidence
	if resuppliedResult, err := f.service.Decide(ctx, resupplied); err != nil || !resuppliedResult.Bound {
		t.Fatalf("module packet resupplied = %+v, %v", resuppliedResult, err)
	}
	f.workspace.candidate = testCandidate("task-1", "diff-two\n")
	stale := accept
	stale.OperationID = "op-stale"
	stale.CandidateManifest = f.workspace.candidate.ManifestJSON
	if _, err := f.service.Decide(ctx, stale); !errors.Is(err, ErrEvidenceNotCurrent) {
		t.Fatalf("accept of an unchecked candidate = %v; want ErrEvidenceNotCurrent", err)
	}
}

func TestReviewBindingSurvivesReplay(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-1", "agent-host"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	request := DecideRequest{
		Scope: testScope, OperationID: "op-accept", CandidateManifest: f.workspace.candidate.ManifestJSON,
		Decision: m3review.DecisionAccept, Reason: "reviewed", Actor: "dev:local",
	}
	first, err := f.service.Decide(ctx, request)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	replayed := f.newService(t)
	before := replayed.ReviewBindings("task-1")
	if len(before) != 1 || before[0].DecisionID != first.Record.DecisionID {
		t.Fatalf("replayed bindings = %+v", before)
	}
	again, err := replayed.Decide(ctx, request)
	if err != nil || !again.Replayed || again.Record.DecisionID != first.Record.DecisionID {
		t.Fatalf("replayed Decide = %+v, %v", again, err)
	}
	if len(replayed.ReviewBindings("task-1")) != 1 {
		t.Fatalf("replayed Decide duplicated the binding")
	}
}

func TestLegacyReviewDecisionStillUsesCallerEvidence(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	manifest := testCandidate("legacy-task", "legacy diff\n").ManifestJSON
	result, err := f.service.Decide(ctx, DecideRequest{
		Scope: testScope, OperationID: "op-legacy", CandidateManifest: manifest,
		Evidence: fiveReviewEvidence(), Decision: m3review.DecisionAccept, Reason: "legacy", Actor: "dev:local",
	})
	if err != nil || result.Bound || result.EvidenceSource != "caller" || len(result.Record.Evidence) != 5 {
		t.Fatalf("legacy decision = %+v, %v", result, err)
	}
	if len(f.service.ReviewBindings("legacy-task")) != 0 {
		t.Fatalf("legacy decision was bound to a controlled-change task")
	}
}

func TestRejectWithoutEvidenceBindsTaskWithoutEvidenceDigest(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	result, err := f.service.Decide(ctx, DecideRequest{
		Scope: testScope, OperationID: "op-reject", CandidateManifest: f.workspace.candidate.ManifestJSON,
		Decision: m3review.DecisionReject, Reason: "human rejected before checks", Actor: "dev:local",
	})
	if err != nil || !result.Bound || result.EvidenceSource != "none" || len(result.Record.Evidence) != 0 {
		t.Fatalf("early reject = %+v, %v", result, err)
	}
	bindings := f.service.ReviewBindings("task-1")
	if len(bindings) != 1 || bindings[0].EvidenceSHA256 != "" || bindings[0].Decision != m3review.DecisionReject {
		t.Fatalf("reject binding = %+v", bindings)
	}
}

// TestRejectWithoutEvidenceStillBindsLiveCandidate pins M3: a rejection may omit
// the evidence packet, but it must still name the live candidate manifest. A
// hand-written manifest for a different candidate is refused and never stored.
func TestRejectWithoutEvidenceStillBindsLiveCandidate(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	openTestTask(t, f.service)
	liveManifest := append([]byte(nil), f.workspace.candidate.ManifestJSON...)
	otherManifest := testCandidate("task-1", "a different diff\n").ManifestJSON
	if string(liveManifest) == string(otherManifest) {
		t.Fatal("fixture manifests unexpectedly equal")
	}
	forged := DecideRequest{
		Scope: testScope, OperationID: "op-reject-other", CandidateManifest: otherManifest,
		Decision: m3review.DecisionReject, Reason: "reject a manifest nobody produced", Actor: "dev:local",
	}
	if _, err := f.service.Decide(ctx, forged); !errors.Is(err, ErrEvidenceNotCurrent) {
		t.Fatalf("reject with non-live candidate = %v; want ErrEvidenceNotCurrent", err)
	}
	if f.reviews.calls != 0 || len(f.service.ReviewBindings("task-1")) != 0 {
		t.Fatalf("refused reject reached store/binding: calls=%d bindings=%d",
			f.reviews.calls, len(f.service.ReviewBindings("task-1")))
	}
	live := forged
	live.OperationID = "op-reject-live"
	live.CandidateManifest = liveManifest
	result, err := f.service.Decide(ctx, live)
	if err != nil || !result.Bound || result.EvidenceSource != "none" || len(result.Record.Evidence) != 0 {
		t.Fatalf("reject with live candidate = %+v, %v", result, err)
	}
}
