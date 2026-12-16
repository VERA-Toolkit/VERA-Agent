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

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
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
	evidence := request.Evidence
	evidenceDigest := ""
	bound := false
	if taskFound {
		if task.Scope != "" && request.Scope != task.Scope {
			return DecideResult{}, ErrScopeMismatch
		}
		bound = true
		needPacket := request.Decision == m3review.DecisionAccept || len(request.Evidence) > 0
		if needPacket {
			packet, digest, packetErr := s.reviewPacket(ctx, task, key)
			if packetErr != nil {
				return DecideResult{}, packetErr
			}
			if len(request.Evidence) > 0 && !sameEvidencePacket(request.Evidence, packet) {
				return DecideResult{}, ErrEvidenceNotCurrent
			}
			evidence = packet
			evidenceDigest = digest
		}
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
	stored, replayed, err := s.cfg.Reviews.CreateDecision(ctx, request.Scope, record)
	if err != nil {
		return DecideResult{}, err
	}
	result := DecideResult{Record: stored, Replayed: replayed, Bound: bound}
	if !bound {
		return result, nil
	}
	if err := s.bindReviewDecision(ctx, task, stored, evidenceDigest); err != nil {
		return DecideResult{}, err
	}
	return result, nil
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
	view, err := s.Evidence(ctx, task.TaskID)
	if err != nil {
		if errors.Is(err, ErrTaskNotFound) {
			return nil, "", ErrEvidenceNotCurrent
		}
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

// bindReviewDecision journals the review.bound fact once per decision id. It is
// idempotent so a replay of the same decision after a partial failure does not
// duplicate the binding.
func (s *Service) bindReviewDecision(ctx context.Context, task Task, record m3review.Record, evidenceDigest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.boundDecisions[record.DecisionID] {
		return nil
	}
	binding := ReviewBinding{
		SchemaVersion:  SchemaVersion,
		TaskID:         task.TaskID,
		Generation:     task.Generation,
		OperationID:    record.OperationID,
		DecisionID:     record.DecisionID,
		Candidate:      record.Candidate,
		Decision:       record.Decision,
		RecordSHA256:   record.RecordSHA256,
		EvidenceSHA256: evidenceDigest,
		Bound:          true,
		RecordedAt:     s.stamp(),
	}
	if _, err := s.appendEventLocked(ctx, EventReviewBound, binding); err != nil {
		return err
	}
	s.bindings = append(s.bindings, binding)
	s.boundDecisions[record.DecisionID] = true
	return nil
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
