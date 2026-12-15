// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// sessionCompactionFacts reads the durable compaction facts of one session by
// walking its turns and events in history order. The Store is the authority:
// any persisted context.compacted or context.compaction_failed event means the
// session already had its one compaction attempt (so a new Service over the
// same Store must not trigger again), and every persisted context.compacted
// segment is returned in order for the model-visible surface of later turns.
//
// The walk pages ListTurns with the (CreatedAt, TurnID) cursor and never keeps
// an in-memory set of sessions, so no FIFO eviction or restart can forget a
// triggered session. A corrupt applied payload still counts as an attempt; it
// simply contributes no derived segment to the model surface.
func (s *Service) sessionCompactionFacts(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef) (derived []DerivedSegment, attempted bool, err error) {
	var after *Cursor
	for {
		page, hasMore, listErr := s.cfg.Store.ListTurns(ctx, scope, session, after, MaxPageLimit)
		if listErr != nil {
			return nil, false, listErr
		}
		for _, view := range page {
			events, eventsErr := s.cfg.Store.Events(ctx, scope, view.Turn.RunID, 0)
			if eventsErr != nil {
				return nil, false, eventsErr
			}
			for _, event := range events {
				switch event.Type {
				case EventContextCompacted:
					attempted = true
					if segment, ok := appliedSegmentFromEvent(event); ok {
						derived = append(derived, segment)
					}
				case EventContextCompactionFailed:
					attempted = true
				}
			}
		}
		if !hasMore || len(page) == 0 {
			return derived, attempted, nil
		}
		last := page[len(page)-1].Turn
		next := Cursor{CreatedAt: last.CreatedAt, TurnID: last.TurnID}
		after = &next
	}
}

// appliedSegmentFromEvent decodes the derived segment of one context.compacted
// event. A structurally unusable payload is ignored for the model surface (the
// event still counts as an attempt).
func appliedSegmentFromEvent(event Event) (DerivedSegment, bool) {
	var record compactionAppliedRecord
	if err := json.Unmarshal(event.Payload, &record); err != nil {
		return DerivedSegment{}, false
	}
	segment := record.Segment
	if strings.TrimSpace(segment.ID) == "" || strings.TrimSpace(segment.Kind) == "" ||
		strings.TrimSpace(segment.Text) == "" {
		return DerivedSegment{}, false
	}
	return segment, true
}

// restoreDerivedSegments returns the session's persisted derived segments for
// the next model request. A read failure is returned to the caller so the run
// can fail closed instead of silently dropping already-applied compaction facts.
func (s *Service) restoreDerivedSegments(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef) ([]DerivedSegment, error) {
	derived, _, err := s.sessionCompactionFacts(ctx, scope, session)
	return derived, err
}
