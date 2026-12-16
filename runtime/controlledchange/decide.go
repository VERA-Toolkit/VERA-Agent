// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// reviewClassPacket is the bounded server-produced content of one review
// evidence class. It is deliberately a summary: the full class document stays
// on the /evidence read face; the human decision binds its exact snapshot
// digest, the recorded document digest, the class status and the candidate key.
type reviewClassPacket struct {
	Class          string       `json:"class"`
	Status         string       `json:"status"`
	Digest         string       `json:"digest,omitempty"`
	Candidate      CandidateKey `json:"candidate"`
	EvidenceSHA256 string       `json:"evidence_sha256"`
}

// Decide records one human review decision. For a controlled-change task it
// derives the five-class evidence packet from the module's own evidence read
// for the submitted candidate key: a caller-supplied packet can never replace
// it, and stale or incomplete evidence refuses the decision. A task that is not
// open falls back to the legacy free-standing review seam and its caller-supplied
// evidence, so existing behaviour stays compatible.
func (s *Service) Decide(ctx context.Context, request DecideRequest) (DecideResult, error) {
	if s.cfg.Reviews == nil {
		return DecideResult{}, ErrReviewStoreUnavailable
	}
	candidate, key, ok := candidateForTaskLookup(request.CandidateManifest)
	task, taskFound, err := s.lookupTask(candidate.TaskID, ok)
	if err != nil {
		return DecideResult{}, err
	}
	if !taskFound {
		return s.decideFreeStanding(ctx, request)
	}
	if task.Scope != "" && request.Scope != task.Scope {
		return DecideResult{}, ErrScopeMismatch
	}
	// An already bound decision is idempotent even if evidence moved on: replay
	// it from the durable binding without requiring the current packet to equal
	// the stored one, and without writing another review.prepared intent.
	if result, handled, replayErr := s.replayBoundOperation(ctx, task, request, key); handled || replayErr != nil {
		return result, replayErr
	}
	view, viewErr := s.evidenceForTask(ctx, task)
	if viewErr != nil {
		return DecideResult{}, viewErr
	}
	// Both accept and reject bind to the live candidate: a rejection may omit
	// the evidence packet, but it may not name a different manifest.
	if view.Candidate != key {
		return DecideResult{}, ErrEvidenceNotCurrent
	}
	evidence := request.Evidence
	evidenceDigest := ""
	evidenceSource := "none"
	var expectedPacket []m3review.EvidenceRef
	needPacket := request.Decision == m3review.DecisionAccept || len(request.Evidence) > 0
	if needPacket {
		packet, digest, packetErr := buildReviewPacket(view)
		if packetErr != nil {
			return DecideResult{}, packetErr
		}
		if len(request.Evidence) > 0 && !sameEvidencePacket(request.Evidence, packet) {
			return DecideResult{}, ErrEvidenceNotCurrent
		}
		expectedPacket = packet
		evidence = packet
		evidenceDigest = digest
		evidenceSource = "module"
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID:       request.OperationID,
		CandidateManifest: request.CandidateManifest,
		Evidence:          evidence,
		Decision:          request.Decision,
		Reason:            request.Reason,
		Actor:             request.Actor,
	}, s.now())
	if err != nil {
		return DecideResult{}, err
	}
	// Serialize the two durable writes against task close/reopen and evidence
	// changes: re-check the current generation, latest evidence records and live
	// candidate key under the module lock before either store is written.
	s.mu.Lock()
	defer s.mu.Unlock()
	current, recheckErr := s.recheckDecisionContextLocked(ctx, task.TaskID, task.Generation, key, view)
	if recheckErr != nil {
		return DecideResult{}, recheckErr
	}
	return s.commitReviewDecisionLocked(ctx, current, request, record, key, evidenceDigest, expectedPacket, needPacket, evidenceSource)
}

// commitReviewDecisionLocked runs under s.mu after the generation/evidence/live
// candidate recheck: it journals the module provenance intent, writes the review
// store, verifies the resulting record is proven module-produced for this exact
// generation/packet, and journals the binding.
func (s *Service) commitReviewDecisionLocked(ctx context.Context, current Task, request DecideRequest, record m3review.Record, key CandidateKey, evidenceDigest string, expectedPacket []m3review.EvidenceRef, needPacket bool, evidenceSource string) (DecideResult, error) {
	existing, found, err := s.existingDecisionForOperation(ctx, request.Scope, current.TaskID, key, request.OperationID)
	if err != nil {
		return DecideResult{}, err
	}
	if committer, ok := s.cfg.Store.(ReviewCommitter); ok {
		return s.commitReviewDecisionAtomicLocked(ctx, committer, current, request, existing, found, record, key, evidenceDigest, expectedPacket, evidenceSource)
	}
	if found {
		return s.replayOrRepairExistingLocked(ctx, current, request, existing, key, evidenceDigest, expectedPacket, needPacket, evidenceSource)
	}
	intent := reviewIntent{
		SchemaVersion: SchemaVersion, TaskID: current.TaskID, Generation: current.Generation,
		OperationID: record.OperationID, DecisionID: record.DecisionID, RecordSHA256: record.RecordSHA256,
		Candidate: record.Candidate, EvidenceSHA256: evidenceDigest, At: s.stamp(),
	}
	if _, err := s.appendEventLocked(ctx, EventReviewPrepared, intent); err != nil {
		return DecideResult{}, err
	}
	s.reviewIntents[intent.DecisionID] = intent
	stored, replayed, err := s.cfg.Reviews.CreateDecision(ctx, request.Scope, record)
	if err != nil {
		if errors.Is(err, m3review.ErrConflict) {
			return s.repairConflictLocked(ctx, current, request, key, expectedPacket, evidenceDigest)
		}
		return DecideResult{}, err
	}
	if !s.reviewDecisionProvenLocked(stored, current.TaskID, current.Generation, key, evidenceDigest, expectedPacket, needPacket) {
		return DecideResult{}, ErrReviewOriginUnproven
	}
	if err := s.bindReviewDecisionLocked(ctx, current.TaskID, current.Generation, stored, evidenceDigest); err != nil {
		return DecideResult{}, err
	}
	return DecideResult{Record: stored, Replayed: replayed, Bound: true, EvidenceSource: evidenceSource}, nil
}

// commitReviewDecisionAtomicLocked is the journal-backed (PostgreSQL) review
// path: the review decision row, its binding row and the review.decided case
// fact commit in ONE database transaction through the store's ReviewCommitter
// seam. There is no separate intent row and no repair window: either all three
// commit or none does. A replay returns the stored binding so the in-memory read
// face stays rebuilt from committed facts.
func (s *Service) commitReviewDecisionAtomicLocked(ctx context.Context, committer ReviewCommitter, current Task,
	request DecideRequest, existing m3review.Record, found bool, record m3review.Record, key CandidateKey,
	evidenceDigest string, expectedPacket []m3review.EvidenceRef, evidenceSource string,
) (DecideResult, error) {
	committed := record
	if found {
		if !sameStoredDecision(existing, request, key) {
			return DecideResult{}, m3review.ErrConflict
		}
		if len(request.Evidence) > 0 && !sameEvidencePacket(request.Evidence, existing.Evidence) {
			return DecideResult{}, ErrEvidenceNotCurrent
		}
		committed = existing
	}
	binding := ReviewBinding{
		SchemaVersion: SchemaVersion, TaskID: current.TaskID, Generation: current.Generation,
		OperationID: committed.OperationID, DecisionID: committed.DecisionID, Candidate: committed.Candidate,
		Decision: committed.Decision, RecordSHA256: committed.RecordSHA256,
		EvidenceSHA256: evidenceDigest, Bound: true, RecordedAt: committed.DecidedAt,
		EvidenceRefs: reviewBindingEvidenceRefs(expectedPacket, key),
	}
	stored, storedBinding, replayed, err := committer.CommitReviewDecision(ctx, request.Scope, committed, binding)
	if err != nil {
		return DecideResult{}, err
	}
	if stored.DecisionID == "" || stored.RecordSHA256 == "" || storedBinding.DecisionID != stored.DecisionID ||
		storedBinding.RecordSHA256 != stored.RecordSHA256 || !storedBinding.Bound ||
		storedBinding.TaskID != current.TaskID || storedBinding.Generation != current.Generation ||
		storedBinding.Candidate != stored.Candidate {
		return DecideResult{}, ErrReviewOriginUnproven
	}
	s.rememberBindingLocked(storedBinding)
	return DecideResult{Record: stored, Replayed: replayed, Bound: true, EvidenceSource: sourceFromBinding(storedBinding)}, nil
}

// reviewBindingEvidenceRefs builds the opaque evidence references of a
// review.decided fact: the accept packet class refs, or the candidate manifest
// ref for a task-bound rejection without a packet. Content never leaves the
// review record: only the ref and the content digest travel as evidence refs.
func reviewBindingEvidenceRefs(packet []m3review.EvidenceRef, key CandidateKey) []journal.EvidenceRef {
	if len(packet) == 0 {
		return []journal.EvidenceRef{{
			Kind: contracts.EvidenceCandidateBaselineDiff,
			Ref:  "controlledchange/candidate/" + key.TaskID + "/" + key.ManifestSHA256, SHA256: key.ManifestSHA256,
		}}
	}
	refs := make([]journal.EvidenceRef, 0, len(packet))
	for _, ref := range packet {
		sum := sha256.Sum256([]byte(ref.Content))
		refs = append(refs, journal.EvidenceRef{
			Kind: contracts.EvidenceKind(ref.Kind), Ref: ref.Ref, SHA256: hex.EncodeToString(sum[:]),
		})
	}
	return refs
}

// rememberBindingLocked records a committed review binding in the in-memory read
// face once (idempotent).
func (s *Service) rememberBindingLocked(binding ReviewBinding) {
	if _, ok := s.bindingsByID[binding.DecisionID]; !ok {
		s.bindings = append(s.bindings, binding)
	}
	s.boundDecisions[binding.DecisionID] = true
	s.bindingsByID[binding.DecisionID] = binding
}

func sourceFromBinding(binding ReviewBinding) string {
	if binding.EvidenceSHA256 != "" {
		return "module"
	}
	return "none"
}

// boundDecisionForOperation finds a durable binding for this exact task
// generation, candidate and operation id.
func (s *Service) boundDecisionForOperation(task Task, request DecideRequest, key CandidateKey) (ReviewBinding, bool) {
	operationID := strings.TrimSpace(request.OperationID)
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[task.TaskID]
	if state == nil || state.workspaceClosed || state.task.Generation != task.Generation {
		return ReviewBinding{}, false
	}
	for _, binding := range s.bindingsByID {
		if binding.Bound && binding.OperationID == operationID && binding.TaskID == task.TaskID &&
			binding.Generation == task.Generation && binding.Candidate == key {
			return binding, true
		}
	}
	return ReviewBinding{}, false
}

// fetchDecisionByID loads the stored review record named by a durable binding.
func (s *Service) fetchDecisionByID(ctx context.Context, scope sessioninput.Scope, taskID string, key CandidateKey, decisionID string) (m3review.Record, bool, error) {
	if record, found, err := s.cfg.Reviews.LatestDecisionByCandidate(ctx, scope, taskID, key.ManifestSHA256); err != nil {
		return m3review.Record{}, false, err
	} else if found && record.DecisionID == decisionID {
		return record, true, nil
	}
	records, err := s.cfg.Reviews.ListDecisionsByTask(ctx, scope, taskID, m3review.MaxDecisionListLimit)
	if err != nil {
		return m3review.Record{}, false, err
	}
	for _, record := range records {
		if record.DecisionID == decisionID {
			return record, true, nil
		}
	}
	return m3review.Record{}, false, nil
}

// replayBoundOperation returns the already bound decision for this operation
// without consulting current evidence or appending any journal event.
func (s *Service) replayBoundOperation(ctx context.Context, task Task, request DecideRequest, key CandidateKey) (DecideResult, bool, error) {
	binding, ok := s.boundDecisionForOperation(task, request, key)
	if !ok {
		return DecideResult{}, false, nil
	}
	existing, found, err := s.fetchDecisionByID(ctx, request.Scope, task.TaskID, key, binding.DecisionID)
	if err != nil {
		return DecideResult{}, true, err
	}
	if !found || existing.RecordSHA256 != binding.RecordSHA256 || !sameStoredDecision(existing, request, key) {
		return DecideResult{}, true, m3review.ErrConflict
	}
	if len(request.Evidence) > 0 && !sameEvidencePacket(request.Evidence, existing.Evidence) {
		return DecideResult{}, true, ErrEvidenceNotCurrent
	}
	return DecideResult{Record: existing, Replayed: true, Bound: true, EvidenceSource: sourceFromBinding(binding)}, true, nil
}

// existingDecisionForOperation finds any already stored decision of this
// operation id under the task scope, so unbound replay/repair/refusal never
// appends a useless review.prepared intent.
func (s *Service) existingDecisionForOperation(ctx context.Context, scope sessioninput.Scope, taskID string, key CandidateKey, operationID string) (m3review.Record, bool, error) {
	op := strings.TrimSpace(operationID)
	if record, found, err := s.cfg.Reviews.LatestDecisionByCandidate(ctx, scope, taskID, key.ManifestSHA256); err != nil {
		return m3review.Record{}, false, err
	} else if found && record.OperationID == op {
		return record, true, nil
	}
	records, err := s.cfg.Reviews.ListDecisionsByTask(ctx, scope, taskID, m3review.MaxDecisionListLimit)
	if err != nil {
		return m3review.Record{}, false, err
	}
	for _, record := range records {
		if record.OperationID == op {
			return record, true, nil
		}
	}
	return m3review.Record{}, false, nil
}

// replayOrRepairExistingLocked handles an already stored record for this
// operation while holding s.mu. An already bound matching decision replays
// without comparing the current packet; an unbound record is bound only when
// its packet equals the current module packet and durable intent/binding proves
// module provenance for this generation.
func (s *Service) replayOrRepairExistingLocked(ctx context.Context, current Task, request DecideRequest, existing m3review.Record, key CandidateKey, evidenceDigest string, expectedPacket []m3review.EvidenceRef, needPacket bool, evidenceSource string) (DecideResult, error) {
	if !sameStoredDecision(existing, request, key) {
		return DecideResult{}, m3review.ErrConflict
	}
	if binding, ok := s.bindingsByID[existing.DecisionID]; ok &&
		binding.RecordSHA256 == existing.RecordSHA256 && binding.TaskID == current.TaskID &&
		binding.Generation == current.Generation && binding.Candidate == existing.Candidate {
		if len(request.Evidence) > 0 && !sameEvidencePacket(request.Evidence, existing.Evidence) {
			return DecideResult{}, ErrEvidenceNotCurrent
		}
		return DecideResult{Record: existing, Replayed: true, Bound: true, EvidenceSource: sourceFromBinding(binding)}, nil
	}
	if needPacket {
		if len(expectedPacket) == 0 || !sameEvidencePacket(existing.Evidence, expectedPacket) {
			return DecideResult{}, ErrReviewOriginUnproven
		}
	} else if len(existing.Evidence) != 0 {
		return DecideResult{}, ErrReviewOriginUnproven
	}
	if !s.reviewDecisionProvenLocked(existing, current.TaskID, current.Generation, key, evidenceDigest, expectedPacket, needPacket) {
		return DecideResult{}, ErrReviewOriginUnproven
	}
	if err := s.bindReviewDecisionLocked(ctx, current.TaskID, current.Generation, existing, evidenceDigest); err != nil {
		return DecideResult{}, err
	}
	return DecideResult{Record: existing, Replayed: true, Bound: true, EvidenceSource: evidenceSource}, nil
}

// decideFreeStanding keeps the legacy review-decision seam for a task id that
// is not an open controlled-change task: caller evidence is only structurally
// validated, nothing is bound into the module journal, and provenance is
// reported as bound=false/evidence_source=caller.
func (s *Service) decideFreeStanding(ctx context.Context, request DecideRequest) (DecideResult, error) {
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID:       request.OperationID,
		CandidateManifest: request.CandidateManifest,
		Evidence:          request.Evidence,
		Decision:          request.Decision,
		Reason:            request.Reason,
		Actor:             request.Actor,
	}, s.now())
	if err != nil {
		return DecideResult{}, err
	}
	stored, replayed, err := s.cfg.Reviews.CreateDecision(ctx, request.Scope, record)
	if err != nil {
		return DecideResult{}, err
	}
	return DecideResult{Record: stored, Replayed: replayed, Bound: false, EvidenceSource: "caller"}, nil
}

// recheckDecisionContextLocked runs under s.mu immediately before the review
// store write. It refuses if the task generation/workspace changed, if the
// latest append-only evidence records no longer match the view the packet was
// built from, or if the live candidate key changed.
func (s *Service) recheckDecisionContextLocked(ctx context.Context, taskID string, generation int64, key CandidateKey, view EvidenceView) (Task, error) {
	state := s.tasks[taskID]
	if state == nil || state.workspaceClosed || state.task.Generation != generation {
		return Task{}, ErrEvidenceNotCurrent
	}
	latest := s.latest[evidenceKey{taskID: taskID, generation: generation}]
	precheck, hasPrecheck := latest[EvidencePrecheck]
	verify, hasVerify := latest[EvidenceVerification]
	if !viewMatchesLatestEvidence(view, precheck, hasPrecheck, verify, hasVerify) {
		return Task{}, ErrEvidenceNotCurrent
	}
	live, err := s.cfg.Workspace.Candidate(ctx, taskID)
	if err != nil || live == nil || live.Key() != key {
		return Task{}, ErrEvidenceNotCurrent
	}
	return cloneTask(state.task), nil
}

// viewMatchesLatestEvidence checks that the evidence view a packet was built
// from still describes the latest append-only records of the generation.
func viewMatchesLatestEvidence(view EvidenceView, precheck EvidenceRecord, hasPrecheck bool, verify EvidenceRecord, hasVerify bool) bool {
	return evidenceClassMatchesRecord(view, string(m3review.EvidencePrecheck), precheck, hasPrecheck) &&
		evidenceClassMatchesRecord(view, string(m3review.EvidenceVerification), verify, hasVerify)
}

func evidenceClassMatchesRecord(view EvidenceView, kind string, record EvidenceRecord, present bool) bool {
	class, ok := view.Classes[kind]
	if !present {
		return ok && class.Status == EvidenceStatusMissing
	}
	return ok && class.Status != EvidenceStatusMissing && class.Digest == record.Digest
}

// repairConflictLocked handles the two-store failure window: the review record
// was already persisted by a previous module attempt but its journal binding
// failed. Repair is allowed only when the existing record's evidence packet is
// byte-for-byte the current module-built packet AND the durable review.prepared
// intent proves this module produced that record for this task generation. A
// legacy caller evidence record, or a record whose evidence moved on, is never
// laundered into a module binding.
func (s *Service) repairConflictLocked(ctx context.Context, current Task, request DecideRequest, key CandidateKey, expectedPacket []m3review.EvidenceRef, expectedDigest string) (DecideResult, error) {
	if len(expectedPacket) == 0 {
		return DecideResult{}, ErrReviewOriginUnproven
	}
	existing, found, err := s.cfg.Reviews.LatestDecisionByCandidate(ctx, request.Scope, key.TaskID, key.ManifestSHA256)
	if err != nil {
		return DecideResult{}, err
	}
	if !found || !sameStoredDecision(existing, request, key) {
		return DecideResult{}, m3review.ErrConflict
	}
	if !sameEvidencePacket(existing.Evidence, expectedPacket) {
		return DecideResult{}, ErrReviewOriginUnproven
	}
	if !s.reviewDecisionProvenLocked(existing, current.TaskID, current.Generation, key, expectedDigest, expectedPacket, true) {
		return DecideResult{}, ErrReviewOriginUnproven
	}
	if err := s.bindReviewDecisionLocked(ctx, current.TaskID, current.Generation, existing, expectedDigest); err != nil {
		return DecideResult{}, err
	}
	return DecideResult{Record: existing, Replayed: true, Bound: true, EvidenceSource: "module"}, nil
}

// sameStoredDecision reports whether an existing review record matches the
// stable request facts of this operation (module-built evidence may differ
// when the retry recomputes it after a partial failure).
func sameStoredDecision(existing m3review.Record, request DecideRequest, key CandidateKey) bool {
	return existing.OperationID == strings.TrimSpace(request.OperationID) &&
		existing.Candidate == key &&
		existing.Decision == request.Decision &&
		existing.Reason == request.Reason &&
		existing.Actor == strings.TrimSpace(request.Actor)
}

// reviewDecisionProvenLocked reports whether record can be bound as a
// module-produced decision for this exact task generation and evidence
// snapshot. The stored evidence must equal the current module-built packet (or
// be absent for a task-bound rejection), and either an existing binding or a
// matching durable review.prepared intent must prove module provenance.
func (s *Service) reviewDecisionProvenLocked(record m3review.Record, taskID string, generation int64, key CandidateKey, evidenceDigest string, expectedPacket []m3review.EvidenceRef, needPacket bool) bool {
	if record.Candidate != key || record.DecisionID == "" || record.RecordSHA256 == "" {
		return false
	}
	if needPacket {
		if len(expectedPacket) == 0 || !sameEvidencePacket(record.Evidence, expectedPacket) {
			return false
		}
	} else if len(record.Evidence) != 0 {
		return false
	}
	if binding, ok := s.bindingsByID[record.DecisionID]; ok &&
		binding.RecordSHA256 == record.RecordSHA256 && binding.TaskID == taskID &&
		binding.Generation == generation && binding.Candidate == record.Candidate &&
		binding.EvidenceSHA256 == evidenceDigest {
		return true
	}
	intent, ok := s.reviewIntents[record.DecisionID]
	if !ok {
		return false
	}
	return intent.RecordSHA256 == record.RecordSHA256 && intent.TaskID == taskID &&
		intent.Generation == generation && intent.OperationID == record.OperationID &&
		intent.Candidate == record.Candidate && intent.EvidenceSHA256 == evidenceDigest
}

// evidenceForTask reads the module evidence view of task and maps a task that
// disappeared concurrently onto the stale-evidence refusal.
func (s *Service) evidenceForTask(ctx context.Context, task Task) (EvidenceView, error) {
	view, err := s.Evidence(ctx, task.TaskID)
	if err != nil {
		if errors.Is(err, ErrTaskNotFound) {
			return EvidenceView{}, ErrEvidenceNotCurrent
		}
		return EvidenceView{}, err
	}
	return view, nil
}

// lookupTask resolves the task by candidate task id. A malformed manifest is
// not a task lookup error: it falls through to m3review.NewRecord, which owns
// the structural refusal.
func (s *Service) lookupTask(taskID string, decoded bool) (Task, bool, error) {
	if !decoded || taskID == "" {
		return Task{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.tasks[taskID]
	if state == nil {
		return Task{}, false, nil
	}
	return cloneTask(state.task), true, nil
}

// candidateForTaskLookup decodes a candidate manifest only to find the task it
// names and to build the matching candidate key. It refuses anything
// m3review.NewRecord would refuse as structural, leaving that refusal to
// NewRecord with the caller's original bytes.
func candidateForTaskLookup(raw []byte) (m3workspace.Candidate, CandidateKey, bool) {
	var zero CandidateKey
	if len(raw) == 0 {
		return m3workspace.Candidate{}, zero, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var manifest m3workspace.CandidateManifest
	if err := decoder.Decode(&manifest); err != nil {
		return m3workspace.Candidate{}, zero, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return m3workspace.Candidate{}, zero, false
	}
	if !manifest.SingleRepo || manifest.GitlinkBumpIncluded || manifest.RepoRef == "" ||
		manifest.WriteSetDigest == "" || manifest.TaskID == "" || manifest.BaselineCommit == "" ||
		!isLowerHexSHA256(manifest.DiffSHA256) {
		return m3workspace.Candidate{}, zero, false
	}
	canonical, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return m3workspace.Candidate{}, zero, false
	}
	candidate := m3workspace.Candidate{
		TaskID:         manifest.TaskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   canonical,
	}
	key := candidate.Key()
	if key.Zero() || key.ManifestSHA256 == "" {
		return m3workspace.Candidate{}, zero, false
	}
	return candidate, key, true
}

// isLowerHexSHA256 reports whether value is one lowercase 64-hex-digit digest.
func isLowerHexSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// reviewPacket builds the canonical evidence packet for task at the submitted
// candidate key. The live evidence read must be bound to exactly that key and
// every mandatory class must be present.
func (s *Service) reviewPacket(ctx context.Context, task Task, key CandidateKey) ([]m3review.EvidenceRef, string, error) {
	view, err := s.evidenceForTask(ctx, task)
	if err != nil {
		return nil, "", err
	}
	if view.Candidate != key {
		return nil, "", ErrEvidenceNotCurrent
	}
	return buildReviewPacket(view)
}

// buildReviewPacket renders the five mandatory classes from one module evidence
// snapshot. Each class content is a small canonical summary carrying the
// snapshot digest and the recorded document digest; the full documents stay on
// the /evidence read face.
func buildReviewPacket(view EvidenceView) ([]m3review.EvidenceRef, string, error) {
	digest, err := evidenceSnapshotDigest(view)
	if err != nil {
		return nil, "", err
	}
	kinds := m3review.EvidenceKinds()
	packet := make([]m3review.EvidenceRef, 0, len(kinds))
	total := 0
	for _, kind := range kinds {
		class, present := view.Classes[string(kind)]
		if !present || class.Status != EvidenceStatusPresent {
			return nil, "", ErrEvidenceNotCurrent
		}
		classDigest := class.Digest
		if classDigest == "" {
			classDigest = digest
		}
		content, err := json.Marshal(reviewClassPacket{
			Class:          string(kind),
			Status:         class.Status,
			Digest:         classDigest,
			Candidate:      view.Candidate,
			EvidenceSHA256: digest,
		})
		if err != nil {
			return nil, "", fmt.Errorf("controlledchange: encode review packet: %w", err)
		}
		if len(content) > m3review.MaxEvidenceContentBytes || total+len(content) > m3review.MaxEvidenceContentTotalBytes {
			return nil, "", fmt.Errorf("%w: review packet exceeds the review content bounds", ErrInvalid)
		}
		total += len(content)
		packet = append(packet, m3review.EvidenceRef{
			Kind:    kind,
			Ref:     "controlledchange/evidence/" + view.TaskID + "/" + string(kind) + "/" + classDigest,
			Content: string(content),
		})
	}
	return packet, digest, nil
}

// evidenceSnapshotDigest is the canonical digest of the complete five-class
// evidence view.
func evidenceSnapshotDigest(view EvidenceView) (string, error) {
	body, err := json.Marshal(view)
	if err != nil {
		return "", fmt.Errorf("controlledchange: encode evidence snapshot: %w", err)
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// sameEvidencePacket reports whether the caller-supplied packet is exactly the
// module-built packet (one entry per class, same ref and content).
func sameEvidencePacket(supplied, expected []m3review.EvidenceRef) bool {
	if len(supplied) != len(expected) {
		return false
	}
	byKind := make(map[m3review.EvidenceKind]m3review.EvidenceRef, len(expected))
	for _, ref := range expected {
		byKind[ref.Kind] = ref
	}
	seen := make(map[m3review.EvidenceKind]bool, len(supplied))
	for _, ref := range supplied {
		want, ok := byKind[ref.Kind]
		if !ok || seen[ref.Kind] || ref.Ref != want.Ref || ref.Content != want.Content {
			return false
		}
		seen[ref.Kind] = true
	}
	return len(seen) == len(expected)
}

// bindReviewDecisionLocked journals the review.bound fact once per decision id.
// It is idempotent so a replay or repair of the same decision after a partial
// failure does not duplicate the binding. The caller holds s.mu and the append
// runs on a detached bounded context so a cancelled request cannot drop the
// binding fact.
func (s *Service) bindReviewDecisionLocked(ctx context.Context, taskID string, generation int64, record m3review.Record, evidenceDigest string) error {
	if s.boundDecisions[record.DecisionID] {
		return nil
	}
	binding := ReviewBinding{
		SchemaVersion:  SchemaVersion,
		TaskID:         taskID,
		Generation:     generation,
		OperationID:    record.OperationID,
		DecisionID:     record.DecisionID,
		Candidate:      record.Candidate,
		Decision:       record.Decision,
		RecordSHA256:   record.RecordSHA256,
		EvidenceSHA256: evidenceDigest,
		Bound:          true,
		RecordedAt:     s.stamp(),
	}
	bindCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), evidenceWriteTimeout)
	_, err := s.appendEventLocked(bindCtx, EventReviewBound, binding)
	cancel()
	if err != nil {
		return err
	}
	s.rememberBindingLocked(binding)
	return nil
}

// ReviewBindingFor returns the durable module review binding of one decision
// id, if the decision was bound to a controlled-change task generation.
func (s *Service) ReviewBindingFor(decisionID string) (ReviewBinding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	binding, ok := s.bindingsByID[decisionID]
	return binding, ok
}

// ReviewBindings returns the journaled review bindings of one task id (all
// generations) in append order.
func (s *Service) ReviewBindings(taskID string) []ReviewBinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ReviewBinding, 0)
	for _, binding := range s.bindings {
		if binding.TaskID == taskID {
			out = append(out, binding)
		}
	}
	return out
}
