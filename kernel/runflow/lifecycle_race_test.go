// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"bytes"
	"context"
	"errors"
	"log"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// lockedBuffer is a concurrency-safe log sink for asserting the failure-class
// lines runflow writes when a terminal commit fails.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureRunflowLog(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return buf
}

func liveRunCount(s *Service) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.live)
}

func waitClosed(t *testing.T, s *Service) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !s.isClosed() {
		if time.Now().After(deadline) {
			t.Fatal("Close did not mark the service closed")
		}
		runtime.Gosched()
	}
}

func newJournalTestService(t *testing.T, j interface {
	journalRunBackend
	TurnReader
}, model Model, mutate func(*Config)) *Service {
	t.Helper()
	cfg := Config{Journal: j, Fence: testFence(), Reader: j, Model: model}
	if mutate != nil {
		mutate(&cfg)
	}
	return mustNewJournalService(t, cfg)
}

// TestStartTurnAfterCloseIsRefused pins that Close is terminal for starting
// work on both write paths: a later StartTurn, ContinueTurn and
// ActivateContinuedRun return ErrClosed before any durable write or model call.
func TestStartTurnAfterCloseIsRefused(t *testing.T) {
	t.Run("legacy store", func(t *testing.T) {
		store := NewMemoryStore()
		h := newHarnessWithStore(t, store, NewFakeModel(), 0)
		h.svc.Close()

		_, err := h.svc.StartTurn(context.Background(), testScope, testSession,
			"request-after-close", testAdmittedInput("input-after-close"))
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("StartTurn after Close error = %v; want ErrClosed", err)
		}
		if h.modelCalls.Load() != 0 {
			t.Fatalf("model calls after Close = %d; want 0", h.modelCalls.Load())
		}
		if liveRunCount(h.svc) != 0 {
			t.Fatalf("live runs after refused StartTurn = %d; want 0", liveRunCount(h.svc))
		}
		turns, _, lerr := store.ListTurns(context.Background(), testScope, testSession, nil, 10)
		if lerr != nil {
			t.Fatalf("ListTurns: %v", lerr)
		}
		if len(turns) != 0 {
			t.Fatalf("persisted turns after refused StartTurn = %d; want 0", len(turns))
		}
	})

	t.Run("journal", func(t *testing.T) {
		fence := testFence()
		mj := newMemoryJournal(fence)
		model := NewFakeModel()
		svc := mustNewJournalService(t, Config{Journal: mj, Fence: fence, Reader: mj, Model: model})
		svc.Close()

		_, err := svc.StartTurn(context.Background(), testScope, testSession,
			"request-after-close", testAdmittedInput("input-after-close"))
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("StartTurn after Close error = %v; want ErrClosed", err)
		}
		if model.Calls() != 0 {
			t.Fatalf("model calls after Close = %d; want 0", model.Calls())
		}
		if liveRunCount(svc) != 0 {
			t.Fatalf("live runs after refused StartTurn = %d; want 0", liveRunCount(svc))
		}
		mj.mu.Lock()
		streams := len(mj.streams)
		mj.mu.Unlock()
		if streams != 0 {
			t.Fatalf("journal streams after refused StartTurn = %d; want 0", streams)
		}

		if _, err := svc.ContinueTurn(context.Background(), testScope, testSession,
			"request-continue", "input-continue", RunID("run-predecessor")); !errors.Is(err, ErrClosed) {
			t.Fatalf("ContinueTurn after Close error = %v; want ErrClosed", err)
		}
		if _, err := svc.ActivateContinuedRun(context.Background(), testScope, RunID("run-successor")); !errors.Is(err, ErrClosed) {
			t.Fatalf("ActivateContinuedRun after Close error = %v; want ErrClosed", err)
		}
	})
}

// blockingStartJournal parks the first journal Start call until released,
// ignoring ctx in the way a test seam needs to prove the service waits on its
// registered slot rather than on the backend's cancellation behavior.
type blockingStartJournal struct {
	*memoryJournal
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingStartJournal) Start(ctx context.Context, spec journal.StartSpec) (journal.StartResult, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.memoryJournal.Start(ctx, spec)
}

// TestCloseWaitsForInFlightLaunchAndRefusesNewTurns reproduces the Close /
// StartTurn race deterministically: StartTurn is parked inside the journal
// Start write when Close is called. Close must wait for the registered launch
// (no wg.Add after Close's wait begins, no goroutine started after Close
// returns), and a turn requested after Close must be refused.
func TestCloseWaitsForInFlightLaunchAndRefusesNewTurns(t *testing.T) {
	fence := testFence()
	bj := &blockingStartJournal{
		memoryJournal: newMemoryJournal(fence),
		entered:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	model := NewFakeModel()
	svc := newJournalTestService(t, bj, model, nil)

	type startOutcome struct {
		result StartResult
		err    error
	}
	startCh := make(chan startOutcome, 1)
	go func() {
		res, err := svc.StartTurn(context.Background(), testScope, testSession,
			"request-in-flight", testAdmittedInput("input-in-flight"))
		startCh <- startOutcome{result: res, err: err}
	}()
	select {
	case <-bj.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("StartTurn did not reach the journal Start write")
	}

	closeDone := make(chan struct{})
	go func() {
		svc.Close()
		close(closeDone)
	}()
	waitClosed(t, svc)
	select {
	case <-closeDone:
		t.Fatal("Close returned while a launch registered before Close was still in flight")
	default:
	}

	close(bj.release)
	var outcome startOutcome
	select {
	case outcome = <-startCh:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight StartTurn did not return after its launch was released")
	}
	if outcome.err != nil {
		t.Fatalf("in-flight StartTurn: %v", outcome.err)
	}
	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the in-flight run finished")
	}
	if liveRunCount(svc) != 0 {
		t.Fatalf("live runs after Close = %d; want 0", liveRunCount(svc))
	}
	if model.Calls() != 1 {
		t.Fatalf("model calls = %d; want 1", model.Calls())
	}
	if _, err := svc.StartTurn(context.Background(), testScope, testSession,
		"request-after", testAdmittedInput("input-after")); !errors.Is(err, ErrClosed) {
		t.Fatalf("StartTurn after Close error = %v; want ErrClosed", err)
	}
}

// activeCountingModel tracks how many Generate calls are executing at once so
// a concurrent Close/StartTurn race can prove no run goroutine survives Close.
type activeCountingModel struct {
	*FakeModel
	active atomic.Int64
}

func (m *activeCountingModel) Generate(ctx context.Context, req GenerateRequest, emit func(string) error) (GenerateResult, error) {
	m.active.Add(1)
	defer m.active.Add(-1)
	return m.FakeModel.Generate(ctx, req, emit)
}

// TestCloseConcurrentStartTurnRaceNoPanicNoLeak runs Close concurrently with
// many StartTurn callers. Every accepted turn must be waited for by Close, no
// goroutine may outlive Close, and every later StartTurn must be refused.
func TestCloseConcurrentStartTurnRaceNoPanicNoLeak(t *testing.T) {
	for iter := 0; iter < 30; iter++ {
		fence := testFence()
		mj := newMemoryJournal(fence)
		model := &activeCountingModel{FakeModel: NewFakeModel()}
		svc := mustNewJournalService(t, Config{Journal: mj, Fence: fence, Reader: mj, Model: model})

		const callers = 8
		errs := make(chan error, callers)
		var wg sync.WaitGroup
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				prefix := string(rune('a' + i))
				_, err := svc.StartTurn(context.Background(), testScope, testSession,
					"request-"+prefix, testAdmittedInput("input-"+prefix))
				errs <- err
			}(i)
		}
		runtime.Gosched()
		svc.Close()
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil && !errors.Is(err, ErrClosed) {
				t.Fatalf("concurrent StartTurn error = %v; want nil or ErrClosed", err)
			}
		}
		if liveRunCount(svc) != 0 {
			t.Fatalf("iter %d: live runs after Close = %d; want 0", iter, liveRunCount(svc))
		}
		if active := model.active.Load(); active != 0 {
			t.Fatalf("iter %d: model calls still active after Close = %d; want 0", iter, active)
		}
		if _, err := svc.StartTurn(context.Background(), testScope, testSession,
			"request-late", testAdmittedInput("input-late")); !errors.Is(err, ErrClosed) {
			t.Fatalf("iter %d: StartTurn after Close error = %v; want ErrClosed", iter, err)
		}
	}
}

// finishScriptJournal delegates to memoryJournal except for Finish and
// FinishUnknown, which run an injected script.
type finishScriptJournal struct {
	*memoryJournal
	mu    sync.Mutex
	calls int
	// script is called for each terminal commit. ctx is the service's bounded
	// finish context; the script records whether it carried a deadline.
	script func(ctx context.Context, out journal.Outcome) error
}

func (f *finishScriptJournal) Finish(ctx context.Context, fence journal.OwnerFence, ref journal.StreamRef, out journal.Outcome) (journal.FinishResult, error) {
	if err := f.record(ctx, out); err != nil {
		return journal.FinishResult{}, err
	}
	return f.memoryJournal.Finish(ctx, fence, ref, out)
}

func (f *finishScriptJournal) FinishUnknown(ctx context.Context, fence journal.OwnerFence, ref journal.StreamRef, out journal.Outcome) (journal.FinishResult, error) {
	if err := f.record(ctx, out); err != nil {
		return journal.FinishResult{}, err
	}
	return f.memoryJournal.FinishUnknown(ctx, fence, ref, out)
}

func (f *finishScriptJournal) record(ctx context.Context, out journal.Outcome) error {
	f.mu.Lock()
	f.calls++
	script := f.script
	f.mu.Unlock()
	if script == nil {
		return errors.New("simulated terminal commit failure")
	}
	return script(ctx, out)
}

func (f *finishScriptJournal) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// TestTerminalFinishFailureIsLoggedAndReleased pins that a storage failure of
// the journal terminal commit is not silently dropped: it is logged with its
// class, leaves the stream non-terminal (recoverable as unknown), and the run
// goroutine still exits and releases its live run.
func TestTerminalFinishFailureIsLoggedAndReleased(t *testing.T) {
	logBuf := captureRunflowLog(t)
	fence := testFence()
	fj := &finishScriptJournal{memoryJournal: newMemoryJournal(fence)}
	model := NewFakeModel()
	svc := mustNewJournalService(t, Config{Journal: fj, Fence: fence, Reader: fj, Model: model})
	turn := mustStartTurn(t, svc, "request-finish-fail", "input-finish-fail")
	svc.Close()

	if fj.callCount() == 0 {
		t.Fatal("terminal Finish was never attempted")
	}
	if got := logBuf.String(); !strings.Contains(got, "cannot commit the terminal run fact; the stream stays non-terminal (class=storage)") {
		t.Fatalf("terminal failure not logged with its class; log = %q", got)
	}
	view, err := svc.GetRun(context.Background(), testScope, turn.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if view.Turn.State.Terminal() {
		t.Fatalf("run state = %s; want non-terminal after failed terminal commit", view.Turn.State)
	}
	if liveRunCount(svc) != 0 {
		t.Fatalf("live runs after Close = %d; want 0", liveRunCount(svc))
	}
}

// TestTerminalFinishTimeoutIsLoggedAndReleased pins the finish timeout: a
// terminal commit that never returns is bounded (the backend sees a deadline),
// the timeout is logged as class=storage and leaves the stream non-terminal,
// and the run's resources are released.
func TestTerminalFinishTimeoutIsLoggedAndReleased(t *testing.T) {
	logBuf := captureRunflowLog(t)
	fence := testFence()
	finishEntered := make(chan struct{})
	finishReturned := make(chan error, 1)
	var deadlineSeen atomic.Bool
	fj := &finishScriptJournal{memoryJournal: newMemoryJournal(fence)}
	fj.script = func(ctx context.Context, _ journal.Outcome) error {
		if _, ok := ctx.Deadline(); ok {
			deadlineSeen.Store(true)
		}
		close(finishEntered)
		<-ctx.Done()
		err := ctx.Err()
		finishReturned <- err
		return err
	}
	model := NewFakeModel()
	svc := mustNewJournalService(t, Config{
		Journal: fj, Fence: fence, Reader: fj, Model: model,
		FinishTimeout: 20 * time.Millisecond,
	})
	turn := mustStartTurn(t, svc, "request-finish-timeout", "input-finish-timeout")
	select {
	case <-finishEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal Finish was not attempted")
	}
	select {
	case <-finishReturned:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal Finish was not bounded by the finish timeout")
	}
	svc.Close()

	if !deadlineSeen.Load() {
		t.Fatal("terminal Finish context carried no deadline")
	}
	if got := logBuf.String(); !strings.Contains(got, "before the finish timeout; the stream stays non-terminal (class=storage)") {
		t.Fatalf("finish timeout not logged with its class; log = %q", got)
	}
	view, err := svc.GetRun(context.Background(), testScope, turn.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if view.Turn.State.Terminal() {
		t.Fatalf("run state = %s; want non-terminal after finish timeout", view.Turn.State)
	}
	if liveRunCount(svc) != 0 {
		t.Fatalf("live runs after Close = %d; want 0", liveRunCount(svc))
	}
}

// TestCloseBoundsBlockedTerminalFinish pins that Close cancels an in-flight
// terminal commit and returns once the run goroutine unwinds: a blocked Finish
// cannot make Close wait without bound, and its cancellation is logged.
func TestCloseBoundsBlockedTerminalFinish(t *testing.T) {
	logBuf := captureRunflowLog(t)
	fence := testFence()
	finishEntered := make(chan struct{})
	fj := &finishScriptJournal{memoryJournal: newMemoryJournal(fence)}
	fj.script = func(ctx context.Context, _ journal.Outcome) error {
		close(finishEntered)
		<-ctx.Done()
		return ctx.Err()
	}
	model := NewFakeModel()
	svc := mustNewJournalService(t, Config{
		Journal: fj, Fence: fence, Reader: fj, Model: model,
		FinishTimeout: 5 * time.Second,
	})
	turn := mustStartTurn(t, svc, "request-finish-blocked", "input-finish-blocked")
	select {
	case <-finishEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal Finish was not attempted")
	}
	closeDone := make(chan struct{})
	go func() {
		svc.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked on an in-flight terminal Finish")
	}
	if got := logBuf.String(); !strings.Contains(got, "cannot commit the terminal run fact; the stream stays non-terminal (class=storage)") {
		t.Fatalf("cancelled terminal commit not logged with its class; log = %q", got)
	}
	view, err := svc.GetRun(context.Background(), testScope, turn.RunID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if view.Turn.State.Terminal() {
		t.Fatalf("run state = %s; want non-terminal after cancelled terminal commit", view.Turn.State)
	}
	if liveRunCount(svc) != 0 {
		t.Fatalf("live runs after Close = %d; want 0", liveRunCount(svc))
	}
}

func mustStartTurn(t *testing.T, svc *Service, requestOp, inputOp string) Turn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := svc.StartTurn(ctx, testScope, testSession, requestOp, testAdmittedInput(inputOp))
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	return result.Turn
}

func TestNegativeFinishTimeoutIsInvalid(t *testing.T) {
	_, err := NewService(Config{
		Store: NewMemoryStore(), Model: NewFakeModel(), FinishTimeout: -time.Second,
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("negative FinishTimeout error = %v; want ErrInvalid", err)
	}
}
