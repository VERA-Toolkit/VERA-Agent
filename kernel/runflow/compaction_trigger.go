// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

// validateCompactionConfig copies an opted-in compaction configuration and
// rejects an incomplete one. A nil configuration is the default: off.
func validateCompactionConfig(cfg *CompactionConfig) (*CompactionConfig, error) {
	if cfg == nil {
		return nil, nil
	}
	if cfg.Compactor == nil {
		return nil, fmt.Errorf("%w: compaction needs a compactor", ErrInvalid)
	}
	if cfg.ThresholdBytes <= 0 {
		return nil, fmt.Errorf("%w: compaction threshold must be positive", ErrInvalid)
	}
	if strings.TrimSpace(cfg.GovernanceVersion) == "" {
		return nil, fmt.Errorf("%w: compaction needs a governance version", ErrInvalid)
	}
	copied := *cfg
	return &copied, nil
}

// maybeCompact is the whole kernel-side trigger gate: a configured compactor,
// a snapshot whose canonical size exceeds the configured threshold, and a
// persistent per-session check against the Store's context.compacted /
// context.compaction_failed events. The zero (nil) configuration returns before
// any work, so the default assembly performs zero compaction calls.
func (s *Service) maybeCompact(ctx context.Context, turn Turn, live *liveRun, chain *signalChain, input AdmittedInput, batches []ToolBatchSummary) {
	if s.compaction == nil {
		return
	}
	// C10: an enabled-thinking chain is never compacted, summarized, dropped or
	// rewritten here. Any reasoning-bearing batch is also ineligible even if a
	// loose model result reached the run, so the guarded path fails closed for
	// reasoning content regardless of how it arrived.
	if s.thinking.Enabled() {
		return
	}
	for _, batch := range batches {
		if batch.ReasoningPresent || batch.ReasoningContent != "" || batch.ReasoningProvenance != "" {
			return
		}
	}
	snapshot, err := NewContextSnapshot(s.compaction.GovernanceVersion, turn.Scope, turn.SessionID, input.Content.Text, batches)
	if err != nil {
		s.recordCompactionFailure(ctx, turn, live, chain, CompactionReasonInvalidSnapshot, 0)
		return
	}
	if snapshot.SizeBytes <= s.compaction.ThresholdBytes {
		return
	}
	// Serialize the check → compact → append step inside this process. The
	// persistent Store facts (not this mutex) are the authority: a new Service
	// over the same Store, or a process restart, still sees the session's
	// already-persisted compaction attempt.
	s.compactionMu.Lock()
	defer s.compactionMu.Unlock()
	_, attempted, err := s.sessionCompactionFacts(ctx, turn.Scope, turn.SessionID)
	if err != nil {
		log.Printf("runflow: cannot read session compaction facts; skipping compaction (class=storage)")
		return
	}
	if attempted {
		return
	}
	startedAt := time.Now()
	segment, err := s.compaction.Compactor.Compact(ctx, snapshot)
	if err != nil {
		s.recordCompactionFailure(ctx, turn, live, chain, compactionFailureReason(err), time.Since(startedAt))
		return
	}
	if segment == nil {
		// A no-op compactor derives nothing: no derived segment is appended and
		// no failure is invented.
		return
	}
	if err := VerifyDerivedSegment(snapshot, *segment); err != nil {
		s.recordCompactionFailure(ctx, turn, live, chain, CompactionReasonInvalidSegment, time.Since(startedAt))
		return
	}
	record := compactionAppliedRecord{
		Outcome:       "compacted",
		PrefixHash:    snapshot.PrefixHash,
		SnapshotBytes: snapshot.SizeBytes,
		Segment:       *segment,
		DurationMS:    time.Since(startedAt).Milliseconds(),
	}
	at := s.now()
	if _, err := s.appendAndPublish(turn, live, EventDraft{Type: EventContextCompacted, At: at, Payload: record}, nil); err != nil {
		log.Printf("runflow: cannot persist the derived context segment (class=storage)")
		s.recordCompactionFailure(ctx, turn, live, chain, CompactionReasonRecordStorage, time.Since(startedAt))
		return
	}
	if err := chain.compactionApplied(ctx, at, turn, *segment, time.Since(startedAt)); err != nil {
		// The derived segment is already durable; an audit-chain gap is logged
		// honestly instead of rewriting the compaction result.
		log.Printf("runflow: cannot append the context_compacted signal; audit chain has a gap (class=signal)")
	}
}

// recordCompactionFailure appends the failure event (never a derived segment)
// and logs a content-free audit line. If the event cannot be persisted, the
// gap is logged; the turn outcome is not rewritten into a compaction success.
func (s *Service) recordCompactionFailure(ctx context.Context, turn Turn, live *liveRun, chain *signalChain, reason string, took time.Duration) {
	if reason == "" {
		reason = CompactionReasonFailed
	}
	at := s.now()
	draft := EventDraft{
		Type:    EventContextCompactionFailed,
		At:      at,
		Payload: compactionFailedRecord{Outcome: "failed", Reason: reason, DurationMS: took.Milliseconds()},
	}
	if _, err := s.appendAndPublish(turn, live, draft, nil); err != nil {
		log.Printf("runflow: cannot persist the compaction failure record (class=storage)")
	} else if err := chain.compactionFailed(ctx, at, turn, reason, took); err != nil {
		log.Printf("runflow: cannot append the context_compaction_failed signal; audit chain has a gap (class=signal)")
	}
}

// compactionFailureReason maps a compactor error to a bounded reason code. A
// classified model failure/unknown keeps its code; anything else becomes the
// generic compaction_failed class. Provider text is never carried into the
// event payload.
func compactionFailureReason(err error) string {
	var modelErr *ModelError
	if errors.As(err, &modelErr) {
		return modelErr.Reason()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	return CompactionReasonFailed
}
