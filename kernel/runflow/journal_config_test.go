// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// stubJournal implements the runflow-facing journal adapter without I/O. It
// counts calls so a rejected request can prove it never reached the journal.
type stubJournal struct {
	calls int
}

func (j *stubJournal) Start(context.Context, journal.StartSpec) (journal.StartResult, error) {
	j.calls++
	return journal.StartResult{}, errors.New("stub Start")
}
func (j *stubJournal) OpenCase(context.Context, journal.CaseSpec) (journal.OpenResult, error) {
	j.calls++
	return journal.OpenResult{}, errors.New("stub OpenCase")
}
func (j *stubJournal) Record(context.Context, journal.OwnerFence, journal.StreamRef, journal.OpKey, ...journal.FactDraft) (journal.CommitResult, error) {
	j.calls++
	return journal.CommitResult{}, errors.New("stub Record")
}
func (j *stubJournal) Finish(context.Context, journal.OwnerFence, journal.StreamRef, journal.Outcome) (journal.FinishResult, error) {
	j.calls++
	return journal.FinishResult{}, errors.New("stub Finish")
}
func (j *stubJournal) FinishUnknown(context.Context, journal.OwnerFence, journal.StreamRef, journal.Outcome) (journal.FinishResult, error) {
	j.calls++
	return journal.FinishResult{}, errors.New("stub FinishUnknown")
}
func (j *stubJournal) RequestStop(context.Context, journal.OwnerFence, journal.StreamRef, string) (journal.StopReceipt, error) {
	j.calls++
	return journal.StopReceipt{}, errors.New("stub RequestStop")
}
func (j *stubJournal) AcquireOwner(context.Context, string) (journal.OwnerFence, error) {
	return journal.OwnerFence{}, errors.New("stub AcquireOwner")
}
func (j *stubJournal) RecoverOpen(context.Context, journal.OwnerFence, time.Time) (int, error) {
	j.calls++
	return 0, errors.New("stub RecoverOpen")
}
func (j *stubJournal) Get(context.Context, journal.StreamRef) (journal.StreamView, error) {
	return journal.StreamView{}, journal.ErrNotFound
}
func (j *stubJournal) List(context.Context, string, string, journal.Cursor, int) ([]journal.StreamView, error) {
	return nil, nil
}
func (j *stubJournal) Facts(context.Context, journal.StreamRef, int64) ([]journal.Fact, error) {
	return nil, nil
}
func (j *stubJournal) Evidence(context.Context, journal.StreamRef) ([]journal.EvidenceRef, error) {
	return nil, nil
}
func (j *stubJournal) RunStream(context.Context, sessioninput.Scope, RunID) (journal.StreamRef, error) {
	j.calls++
	return journal.StreamRef{}, journal.ErrNotFound
}

type stubReader struct{}

func (stubReader) GetTurn(context.Context, sessioninput.Scope, RunID) (TurnView, bool, error) {
	return TurnView{}, false, nil
}
func (stubReader) ListTurns(context.Context, sessioninput.Scope, sessioninput.SessionRef, *Cursor, int) ([]TurnView, bool, error) {
	return nil, false, nil
}
func (stubReader) Events(context.Context, sessioninput.Scope, RunID, int64) ([]Event, error) {
	return nil, nil
}

func TestNewServiceRequiresExactlyOneWritePath(t *testing.T) {
	validFence := journal.OwnerFence{Scope: "scope-a", Epoch: 1, Holder: "holder"}
	model := NewFakeModel()
	mem := NewMemoryStore()
	js := &stubJournal{}
	reader := stubReader{}

	if _, err := NewService(Config{Model: model}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(no store, no journal) = %v; want ErrInvalid", err)
	}
	if _, err := NewService(Config{Store: mem, Journal: js, Fence: validFence, Reader: reader, Model: model}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(store + journal) = %v; want ErrInvalid", err)
	}
	if _, err := NewService(Config{Journal: js, Fence: validFence, Reader: reader, Model: model, Signals: &fakeSignalSink{}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(journal + legacy Signals) = %v; want ErrInvalid", err)
	}
	if _, err := NewService(Config{Journal: js, Fence: validFence, Model: model}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(journal without reader) = %v; want ErrInvalid", err)
	}
	if _, err := NewService(Config{Journal: js, Reader: reader, Model: model}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(journal without fence) = %v; want ErrInvalid", err)
	}
	if _, err := NewService(Config{Journal: js, Fence: journal.OwnerFence{Scope: "scope-a", Holder: "h", Epoch: 0}, Reader: reader, Model: model}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(journal with zero epoch) = %v; want ErrInvalid", err)
	}
	// An adapter without the runflow operations cannot back the service.
	plain := &plainOnlyJournal{}
	if _, err := NewService(Config{Journal: plain, Fence: validFence, Reader: reader, Model: model}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewService(plain journal) = %v; want ErrInvalid", err)
	}
	// A valid journal-backed service is accepted.
	svc, err := NewService(Config{Journal: js, Fence: validFence, Reader: reader, Model: model})
	if err != nil {
		t.Fatalf("NewService(valid journal) = %v; want ok", err)
	}
	t.Cleanup(svc.Close)
	if !svc.journalBacked() {
		t.Fatal("valid journal service did not select the journal-backed write path")
	}

	// A foreign scope is refused before any journal write.
	content, _ := sessioninput.BodyContent("hello")
	input := AdmittedInput{OperationID: "input-1", Scope: "scope-other", Session: testSession, Content: content}
	before := js.calls
	if _, err := svc.StartTurn(context.Background(), "scope-other", testSession, "req-1", input); !errors.Is(err, ErrInvalid) {
		t.Fatalf("StartTurn(foreign scope) = %v; want ErrInvalid", err)
	}
	if js.calls != before {
		t.Fatalf("foreign-scope StartTurn reached the journal %d times; want 0", js.calls-before)
	}
	if _, err := svc.Stop(context.Background(), "scope-other", "00000000-0000-4000-8000-000000000001", "op"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Stop(foreign scope) = %v; want ErrInvalid", err)
	}
	if js.calls != before {
		t.Fatalf("foreign-scope Stop reached the journal %d times; want 0", js.calls-before)
	}
}

// plainOnlyJournal implements journal.Journal but not the runflow adapter
// extension (RunStream / FinishUnknown).
type plainOnlyJournal struct{}

func (plainOnlyJournal) Start(context.Context, journal.StartSpec) (journal.StartResult, error) {
	return journal.StartResult{}, errors.New("stub")
}
func (plainOnlyJournal) OpenCase(context.Context, journal.CaseSpec) (journal.OpenResult, error) {
	return journal.OpenResult{}, errors.New("stub")
}
func (plainOnlyJournal) Record(context.Context, journal.OwnerFence, journal.StreamRef, journal.OpKey, ...journal.FactDraft) (journal.CommitResult, error) {
	return journal.CommitResult{}, errors.New("stub")
}
func (plainOnlyJournal) Finish(context.Context, journal.OwnerFence, journal.StreamRef, journal.Outcome) (journal.FinishResult, error) {
	return journal.FinishResult{}, errors.New("stub")
}
func (plainOnlyJournal) RequestStop(context.Context, journal.OwnerFence, journal.StreamRef, string) (journal.StopReceipt, error) {
	return journal.StopReceipt{}, errors.New("stub")
}
func (plainOnlyJournal) AcquireOwner(context.Context, string) (journal.OwnerFence, error) {
	return journal.OwnerFence{}, errors.New("stub")
}
func (plainOnlyJournal) RecoverOpen(context.Context, journal.OwnerFence, time.Time) (int, error) {
	return 0, errors.New("stub")
}
func (plainOnlyJournal) Get(context.Context, journal.StreamRef) (journal.StreamView, error) {
	return journal.StreamView{}, journal.ErrNotFound
}
func (plainOnlyJournal) List(context.Context, string, string, journal.Cursor, int) ([]journal.StreamView, error) {
	return nil, nil
}
func (plainOnlyJournal) Facts(context.Context, journal.StreamRef, int64) ([]journal.Fact, error) {
	return nil, nil
}
func (plainOnlyJournal) Evidence(context.Context, journal.StreamRef) ([]journal.EvidenceRef, error) {
	return nil, nil
}
