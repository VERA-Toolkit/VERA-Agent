// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// scheduledTitle is one recorded call of the fake title seam.
type scheduledTitle struct {
	Scope   sessioninput.Scope
	Session sessioninput.SessionRef
	Text    string
}

// fakeTitleScheduler records scheduling calls and can block to prove the host
// never waits for it.
type fakeTitleScheduler struct {
	mu       sync.Mutex
	calls    []scheduledTitle
	block    <-chan struct{}
	notified chan struct{}
}

func newFakeTitleScheduler() *fakeTitleScheduler {
	return &fakeTitleScheduler{notified: make(chan struct{}, 1)}
}

func (f *fakeTitleScheduler) ScheduleTitle(scope sessioninput.Scope, session sessioninput.SessionRef, text string) {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	f.calls = append(f.calls, scheduledTitle{Scope: scope, Session: session, Text: text})
	f.mu.Unlock()
	select {
	case f.notified <- struct{}{}:
	default:
	}
}

func (f *fakeTitleScheduler) Calls() []scheduledTitle {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]scheduledTitle(nil), f.calls...)
}

// waitForCalls waits for at least n recorded calls.
func (f *fakeTitleScheduler) waitForCalls(t *testing.T, n int) []scheduledTitle {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		if calls := f.Calls(); len(calls) >= n {
			return calls
		}
		select {
		case <-f.notified:
		case <-deadline:
			t.Fatalf("title scheduler recorded %d calls; want %d", len(f.Calls()), n)
		}
	}
}

// assertNoCall fails when a scheduling call arrives within a short observation
// window.
func (f *fakeTitleScheduler) assertNoCall(t *testing.T) {
	t.Helper()
	select {
	case <-f.notified:
		t.Fatalf("title scheduler was called: %+v", f.Calls())
	case <-time.After(100 * time.Millisecond):
	}
}

// handlerWithTitles builds the handler with the title seam injected.
func handlerWithTitles(t *testing.T, gate Gate, titles TitleScheduler) http.Handler {
	t.Helper()
	cfg := validConfig(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Titles = titles
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h
}

const newSessionInputBody = `{"contract_version":"agent-session-input-v1","operation_id":"op-1",` +
	`"target":{"mode":"new"},"premise_basis":"basis-1","content_text":"hello"}`

const existingSessionInputBody = `{"contract_version":"agent-session-input-v1","operation_id":"op-1",` +
	`"premise_basis":"basis-1","content_text":"hello"}`

// TestFirstInputSchedulesTitle pins that a freshly created session schedules
// exactly one asynchronous title with the trusted scope, the committed session
// and the admitted body.
func TestFirstInputSchedulesTitle(t *testing.T) {
	sched := newFakeTitleScheduler()
	gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
		return sessioninput.Accepted{Receipt: testNewSessionReceipt(t)}, nil
	}}
	rec := do(t, handlerWithTitles(t, gate, sched), http.MethodPost, "/sessions/inputs", newSessionInputBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("first input = %d; want 200", rec.Code)
	}
	calls := sched.waitForCalls(t, 1)
	if len(calls) != 1 || calls[0].Scope != testScope || calls[0].Session != testSession || calls[0].Text != "hello" {
		t.Fatalf("scheduled title = %+v; want one call with the trusted scope/session/text", calls)
	}
}

// TestFreshAcceptanceIsTheOnlyTitleTrigger pins that a replay and an
// existing-session input never schedule a title.
func TestFreshAcceptanceIsTheOnlyTitleTrigger(t *testing.T) {
	t.Run("replay", func(t *testing.T) {
		sched := newFakeTitleScheduler()
		gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Accepted{Receipt: testNewSessionReceipt(t), Replayed: true}, nil
		}}
		rec := do(t, handlerWithTitles(t, gate, sched), http.MethodPost, "/sessions/inputs", newSessionInputBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("replay = %d; want 200", rec.Code)
		}
		sched.assertNoCall(t)
	})

	t.Run("existing session input", func(t *testing.T) {
		sched := newFakeTitleScheduler()
		gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
			return sessioninput.Accepted{Receipt: testReceipt(t)}, nil
		}}
		rec := do(t, handlerWithTitles(t, gate, sched), http.MethodPost, "/sessions/"+string(testSession)+"/inputs", existingSessionInputBody)
		if rec.Code != http.StatusOK {
			t.Fatalf("existing-session input = %d; want 200", rec.Code)
		}
		sched.assertNoCall(t)
	})
}

// TestAcceptanceDoesNotWaitForTitle proves the response is not held by a slow
// scheduler: the fake blocks until after the response is observed.
func TestAcceptanceDoesNotWaitForTitle(t *testing.T) {
	block := make(chan struct{})
	sched := newFakeTitleScheduler()
	sched.block = block
	gate := &fakeGate{admitFn: func(context.Context, sessioninput.Access, sessioninput.Request) (sessioninput.AdmitResult, error) {
		return sessioninput.Accepted{Receipt: testNewSessionReceipt(t)}, nil
	}}
	h := handlerWithTitles(t, gate, sched)

	start := time.Now()
	rec := do(t, h, http.MethodPost, "/sessions/inputs", newSessionInputBody)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("acceptance took %v while the title scheduler was blocked", elapsed)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("first input = %d; want 200", rec.Code)
	}
	if calls := sched.Calls(); len(calls) != 0 {
		t.Fatalf("scheduler recorded a call while blocked: %+v", calls)
	}
	close(block)
	sched.waitForCalls(t, 1)
}
