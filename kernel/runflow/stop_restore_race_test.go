// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// restoreBlockingStore parks the derived-context restore read (the first
// ListTurns call) until the test releases it or its context is cancelled. It
// reproduces the window where an accepted Stop cancels the run-lifetime
// context while execute is still reading the session's persisted compaction
// facts.
type restoreBlockingStore struct {
	*MemoryStore
	entered  chan struct{}
	release  chan struct{}
	canceled chan struct{}
	once     sync.Once
}

func newRestoreBlockingStore() *restoreBlockingStore {
	return &restoreBlockingStore{
		MemoryStore: NewMemoryStore(),
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
		canceled:    make(chan struct{}),
	}
}

func (s *restoreBlockingStore) ListTurns(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, after *Cursor, limit int) ([]TurnView, bool, error) {
	var ctxErr error
	s.once.Do(func() {
		close(s.entered)
		select {
		case <-s.release:
		case <-ctx.Done():
			close(s.canceled)
			ctxErr = ctx.Err()
		}
	})
	if ctxErr != nil {
		return nil, false, ctxErr
	}
	return s.MemoryStore.ListTurns(ctx, scope, session, after, limit)
}

// TestStopDuringDerivedContextRestoreEndsStopped pins the interleaving where an
// accepted Stop cancels the run context while execute is still restoring the
// session's persisted derived segments. The restore read is a store read, not
// tool work: Stop must not turn it into a storage failure.
func TestStopDuringDerivedContextRestoreEndsStopped(t *testing.T) {
	store := newRestoreBlockingStore()
	h := newHarnessWithStore(t, store, NewFakeModel(), 0)

	turn := h.start(t, testSession, "request-1", "input-1")
	select {
	case <-store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("restore read did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	receipt, err := h.svc.Stop(ctx, testScope, turn.RunID, "stop-1")
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if receipt.Outcome != StopRequested {
		t.Fatalf("stop outcome = %s; want stop-requested", receipt.Outcome)
	}

	// With the fix the restore read waits on the shared service context, so the
	// run stays non-terminal until the read is released. Cancelling the read
	// would fail the turn immediately as a storage error.
	select {
	case <-store.canceled:
		t.Fatal("Stop cancelled the derived-context restore read")
	case <-time.After(100 * time.Millisecond):
	}
	close(store.release)

	view := h.waitTerminal(t, turn.RunID)
	if view.Turn.State != StateStopped {
		t.Fatalf("state = %s; want stopped", view.Turn.State)
	}
}
