// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// Store is the persistence contract for turn/run facts and run events.
//
// Transaction ownership: each method is one atomic durable step. In particular
// CreateTurn persists a turn, its 1:1 run and its turn.started event together,
// and AppendEvent persists the event and its optional state transition together.
// A backend must not require the caller to open a transaction.
//
// Restart: history reads (GetTurn, ListTurns) return only committed durable
// facts, so they must be readable by a new process over the same database.
// Live event delivery is a service-layer concern; this interface only persists.
type Store interface {
	// CreateTurn idempotently persists turn, its 1:1 run, and the turn.started
	// event (seq 1). The event draft must have type turn.started.
	//
	// Idempotency keys: at most one turn may exist for a (scope, session,
	// input operation). A replay of that input returns the original turn with
	// replayed=true and the original event. If the turn-start operation was
	// already used for a different input, it returns ErrConflict.
	CreateTurn(ctx context.Context, turn Turn, started EventDraft) (Turn, Event, bool, error)

	// GetTurn reads one turn by its run id within scope. found=false when no
	// durable turn is visible; another scope's turn is reported the same way.
	GetTurn(ctx context.Context, scope sessioninput.Scope, runID RunID) (TurnView, bool, error)

	// ListTurns reads one bounded page in the (CreatedAt ASC, TurnID ASC)
	// order. after is nil for the first page.
	ListTurns(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, after *Cursor, limit int) ([]TurnView, bool, error)

	// AppendEvent assigns the next per-run seq, persists the event and applies
	// transition in the same commit. It returns ErrNotFound when the run is not
	// visible in scope.
	AppendEvent(ctx context.Context, scope sessioninput.Scope, runID RunID, draft EventDraft, transition *Transition) (Event, error)

	// Events reads the persisted events of a run with seq > afterSeq, in seq
	// order. It never synthesizes an event.
	Events(ctx context.Context, scope sessioninput.Scope, runID RunID, afterSeq int64) ([]Event, error)

	// RecordStop implements one idempotent Stop operation. It persists the stop
	// fact and, when the request is newly accepted, moves an active run to
	// stopping and appends turn.stopping in the same commit. It returns the
	// newly appended event (nil when no event was appended) and replayed=true
	// when this operation id already had a recorded outcome.
	RecordStop(ctx context.Context, scope sessioninput.Scope, runID RunID, operationID string, at time.Time) (StopReceipt, *Event, bool, error)

	// RecoverOpenRuns marks non-terminal runs in scope as unknown and appends
	// turn.unknown to each. It returns the appended events. It is called once
	// at startup so a process restart cannot leave a run silently "streaming".
	RecoverOpenRuns(ctx context.Context, scope sessioninput.Scope, at time.Time) ([]Event, error)
}
