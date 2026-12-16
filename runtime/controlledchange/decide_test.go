// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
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
	if binding, ok := f.service.ReviewBindingFor(result.Record.DecisionID); !ok ||
		binding.RecordSHA256 != result.Record.RecordSHA256 || binding.EvidenceSHA256 == "" {
		t.Fatalf("ReviewBindingFor = %+v, %t", binding, ok)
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
	binding, ok := f.service.ReviewBindingFor(result.Record.DecisionID)
	if !ok || binding.Decision != m3review.DecisionReject || binding.EvidenceSHA256 != "" {
		t.Fatalf("reject binding = %+v, %t", binding, ok)
	}
}

// forgedModuleEvidence mimics the shape of a module packet with caller-chosen
// content, including a fake evidence_sha256, to prove provenance is not inferred
// from caller evidence.
func forgedModuleEvidence(key CandidateKey) []m3review.EvidenceRef {
	refs := make([]m3review.EvidenceRef, 0, len(m3review.EvidenceKinds()))
	for _, kind := range m3review.EvidenceKinds() {
		content, err := json.Marshal(reviewClassPacket{
			Class: string(kind), Status: EvidenceStatusPresent,
			Digest: "sha256:" + strings.Repeat("ff", 32), Candidate: key,
			EvidenceSHA256: "sha256:" + strings.Repeat("ee", 32),
		})
		if err != nil {
			panic(err)
		}
		refs = append(refs, m3review.EvidenceRef{Kind: kind, Ref: "caller/" + string(kind), Content: string(content)})
	}
	return refs
}

// N1: a legacy free-standing caller-evidence acceptance must never be laundered
// into a module binding when the same task id/candidate/operation later opens.
func TestLegacyCallerAcceptCannotBeLaunderedIntoModuleBinding(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	manifest := append([]byte(nil), f.workspace.candidate.ManifestJSON...)
	key := f.workspace.candidate.Key()
	legacy := DecideRequest{
		Scope: testScope, OperationID: "op-laundry", CandidateManifest: manifest,
		Evidence: forgedModuleEvidence(key), Decision: m3review.DecisionAccept,
		Reason: "legacy caller evidence", Actor: "dev:local",
	}
	first, err := f.service.Decide(ctx, legacy)
	if err != nil || first.Bound || first.EvidenceSource != "caller" || len(first.Record.Evidence) != 5 {
		t.Fatalf("legacy accept = %+v, %v; want unbound caller decision", first, err)
	}
	openTestTask(t, f.service)
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-1", "agent-host"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	beforeIntents := countJournalEvents(t, f.store, EventReviewPrepared)
	retry := legacy
	retry.Evidence = nil // module-built packet differs from the legacy caller packet
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := f.service.Decide(ctx, retry); !errors.Is(err, ErrReviewOriginUnproven) {
			t.Fatalf("laundering retry %d = %v; want ErrReviewOriginUnproven", attempt, err)
		}
	}
	if bindings := f.service.ReviewBindings("task-1"); len(bindings) != 0 {
		t.Fatalf("legacy caller decision was bound: %+v", bindings)
	}
	if _, ok := f.service.ReviewBindingFor(first.Record.DecisionID); ok {
		t.Fatal("ReviewBindingFor reports a binding for the legacy decision")
	}
	if got := countJournalEvents(t, f.store, EventReviewPrepared); got != beforeIntents {
		t.Fatalf("refused legacy retries appended review.prepared intents: %d -> %d", beforeIntents, got)
	}
}

// N1: even a legacy free-standing reject with no evidence has an identical
// request fingerprint; replaying it after the task opens must not bind it.
func TestLegacyNoEvidenceRejectCannotBeLaunderedIntoModuleBinding(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	manifest := append([]byte(nil), f.workspace.candidate.ManifestJSON...)
	reject := DecideRequest{
		Scope: testScope, OperationID: "op-laundry-reject", CandidateManifest: manifest,
		Decision: m3review.DecisionReject, Reason: "legacy reject before task existed", Actor: "dev:local",
	}
	first, err := f.service.Decide(ctx, reject)
	if err != nil || first.Bound || first.EvidenceSource != "caller" {
		t.Fatalf("legacy reject = %+v, %v; want unbound caller decision", first, err)
	}
	openTestTask(t, f.service)
	beforeIntents := countJournalEvents(t, f.store, EventReviewPrepared)
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := f.service.Decide(ctx, reject); !errors.Is(err, ErrReviewOriginUnproven) {
			t.Fatalf("legacy reject replay %d after open = %v; want ErrReviewOriginUnproven", attempt, err)
		}
	}
	if bindings := f.service.ReviewBindings("task-1"); len(bindings) != 0 {
		t.Fatalf("legacy no-evidence reject was bound: %+v", bindings)
	}
	if _, ok := f.service.ReviewBindingFor(first.Record.DecisionID); ok {
		t.Fatal("legacy reject acquired a module binding")
	}
	if got := countJournalEvents(t, f.store, EventReviewPrepared); got != beforeIntents {
		t.Fatalf("refused legacy reject replays appended review.prepared intents: %d -> %d", beforeIntents, got)
	}
}

// Required: an already bound accept replays the same decision after evidence
// advances, with no packet equality requirement and no new intent/binding.
func TestBoundAcceptReplaysAfterEvidenceAdvances(t *testing.T) {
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
		Scope: testScope, OperationID: "op-bound-replay", CandidateManifest: f.workspace.candidate.ManifestJSON,
		Decision: m3review.DecisionAccept, Reason: "reviewed", Actor: "dev:local",
	}
	first, err := f.service.Decide(ctx, request)
	if err != nil || first.Replayed || !first.Bound || first.EvidenceSource != "module" {
		t.Fatalf("first Decide = %+v, %v", first, err)
	}
	if got := countJournalEvents(t, f.store, EventReviewPrepared); got != 1 {
		t.Fatalf("review.prepared intents after first Decide = %d; want 1", got)
	}
	// Evidence advances after the decision was bound.
	f.prechecker.result = &m3precheck.Result{
		Outcome: m3precheck.OutcomePassed, ResultSHA256: "sha256:" + strings.Repeat("33", 32),
	}
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("second Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-2", "agent-host"); err != nil {
		t.Fatalf("second Verify: %v", err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		replay, err := f.service.Decide(ctx, request)
		if err != nil || !replay.Replayed || !replay.Bound || replay.EvidenceSource != "module" ||
			replay.Record.DecisionID != first.Record.DecisionID {
			t.Fatalf("advanced-evidence replay %d = %+v, %v", attempt, replay, err)
		}
	}
	if bindings := f.service.ReviewBindings("task-1"); len(bindings) != 1 ||
		bindings[0].DecisionID != first.Record.DecisionID {
		t.Fatalf("bindings after replay = %+v; want the original single binding", bindings)
	}
	if got := countJournalEvents(t, f.store, EventReviewPrepared); got != 1 {
		t.Fatalf("replays appended review.prepared intents: got %d; want 1", got)
	}
	_ = f.newService(t)
}
