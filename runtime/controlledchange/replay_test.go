// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"errors"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

type replayProbeEvent struct {
	kind    EventKind
	payload any
}

func probeTask() Task {
	writeSet := m3workspace.WriteSet{Allow: []string{"readme.txt"}}
	return Task{
		SchemaVersion:  SchemaVersion,
		TaskID:         "task-1",
		Generation:     1,
		Scope:          testScope,
		TargetRepo:     `C:\work\target-repo`,
		RepoRef:        "target-repo",
		BaselineCommit: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
		WriteSet:       writeSet,
		WriteSetDigest: writeSet.Digest(),
		Tiers:          "read-only,none,shared-host",
		State:          TaskStateOpen,
		OpenedAt:       "2026-12-16T09:00:00Z",
	}
}

func probeGateEvent(runID, operationID string, gate Gate) gateChangedEvent {
	return gateChangedEvent{
		TaskID: "task-1", Generation: 1, RunID: runID, OperationID: operationID, Gate: gate,
		At: "2026-12-16T09:00:01Z",
	}
}

// replayProbeStore writes hash-valid journal records directly, bypassing the
// live Service, so replay must enforce the state machine on its own.
func replayProbeStore(t *testing.T, events []replayProbeEvent) Store {
	t.Helper()
	store := NewMemoryStore()
	previous := ""
	for index, event := range events {
		record, err := newJournalRecord(int64(index+1), previous, event.kind, event.payload)
		if err != nil {
			t.Fatalf("probe newJournalRecord: %v", err)
		}
		if err := store.Append(context.Background(), record); err != nil {
			t.Fatalf("probe append: %v", err)
		}
		previous = record.RecordSHA256
	}
	return store
}

func newReplayService(store Store) (*Service, error) {
	f := &fixture{
		store:      store,
		workspace:  newFakeWorkspace("task-1"),
		prechecker: &fakePrechecker{},
		verifier:   &fakeVerifier{},
		reviews:    newMemoryReviewStore(),
	}
	return NewService(f.config())
}

func TestReplayRejectsGateStateMachineViolations(t *testing.T) {
	opened := replayProbeEvent{EventTaskOpened, probeTask()}
	running1 := replayProbeEvent{EventGateChanged, probeGateEvent("run-1", "op-1", runningGate())}
	awaiting1 := replayProbeEvent{EventGateChanged, probeGateEvent("run-1", "op-1", terminalGate(GateAwaitingReview, "", "passed"))}
	cases := []struct {
		name   string
		events []replayProbeEvent
	}{
		{
			name: "double terminal for one run",
			events: []replayProbeEvent{opened, running1, awaiting1,
				{EventGateChanged, probeGateEvent("run-1", "op-1", terminalGate(GateRunFailed, "", VerificationNotRun))}},
		},
		{
			name: "run-2 overwrites running run-1",
			events: []replayProbeEvent{opened, running1,
				{EventGateChanged, probeGateEvent("run-2", "op-2", runningGate())}},
		},
		{
			name: "terminal for a non-running run",
			events: []replayProbeEvent{opened, running1,
				{EventGateChanged, probeGateEvent("run-2", "op-1", terminalGate(GateRunStopped, "", VerificationNotRun))}},
		},
		{
			name: "new running reuses a consumed run id",
			events: []replayProbeEvent{opened, running1, awaiting1,
				{EventGateChanged, probeGateEvent("run-1", "op-2", runningGate())}},
		},
		{
			name: "terminal without a running gate",
			events: []replayProbeEvent{opened,
				{EventGateChanged, probeGateEvent("run-1", "op-1", terminalGate(GateRunStopped, "", VerificationNotRun))}},
		},
		{
			name: "running event without an operation id",
			events: []replayProbeEvent{opened,
				{EventGateChanged, probeGateEvent("run-1", "", runningGate())}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newReplayService(replayProbeStore(t, tc.events)); !errors.Is(err, ErrStoreCorrupt) {
				t.Fatalf("NewService replay = %v; want ErrStoreCorrupt", err)
			}
		})
	}
}

func TestReplayAcceptsLegalTwoRunGateHistory(t *testing.T) {
	events := []replayProbeEvent{
		{EventTaskOpened, probeTask()},
		{EventGateChanged, probeGateEvent("run-1", "op-1", runningGate())},
		{EventGateChanged, probeGateEvent("run-1", "op-1", terminalGate(GateAwaitingReview, "", "passed"))},
		{EventGateChanged, probeGateEvent("run-2", "op-2", runningGate())},
		{EventGateChanged, probeGateEvent("run-2", "op-2", terminalGate(GateRunStopped, "", VerificationNotRun))},
	}
	service, err := newReplayService(replayProbeStore(t, events))
	if err != nil {
		t.Fatalf("NewService replay: %v", err)
	}
	task, err := service.Get(context.Background(), "task-1")
	if err != nil || task.LatestRunID != "run-2" || task.Gate.Status != GateRunStopped {
		t.Fatalf("replayed task = %+v, %v", task, err)
	}
}
