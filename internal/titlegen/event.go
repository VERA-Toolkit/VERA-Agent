// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// SessionCompacted is the event a compaction implementation publishes after it
// has compacted one session. The Agent has no compaction implementation yet
// (ADR-081 only defines the legal position), so nothing publishes this event
// today; the type is the seam a later compaction step calls after its summary is
// durable.
//
// Summary is the compaction summary or the recent user intent. It is the only
// content a title refresh is allowed to read: the observer never reads the full
// session history. CompactedAt is when the compaction landed, for auditing.
type SessionCompacted struct {
	Scope       sessioninput.Scope
	Session     sessioninput.SessionRef
	Summary     string
	CompactedAt time.Time
}

// CompactionObserver is the observer interface a compaction implementation calls
// after a compaction lands. OnSessionCompacted must return promptly and must
// never block the compaction; *Service schedules its refresh and returns.
//
// A compaction source that does not need title generation simply does not
// register the observer. No fake event is ever emitted by this repository.
type CompactionObserver interface {
	OnSessionCompacted(ctx context.Context, ev SessionCompacted)
}

var _ CompactionObserver = (*Service)(nil)
