// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// MemoryStore is the process-local Store implementation. It exists for the
// development host's fake-model path and for tests; it is not durable across a
// process restart and is never an acceptance anchor. PostgreSQL is the durable
// authority (internal/pgstore implements Store for production facts).
//
// One mutex serializes every method so the store behaves like a single durable
// writer, which is the property the state-machine tests rely on.
type MemoryStore struct {
	mu        sync.Mutex
	turns     map[RunID]*Turn
	messages  map[RunID][]Message
	events    map[RunID][]Event
	stops     map[RunID]map[string]StopReceipt
	byInput   map[string]RunID
	byRequest map[string]RunID
}

// NewMemoryStore returns an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		turns:     make(map[RunID]*Turn),
		messages:  make(map[RunID][]Message),
		events:    make(map[RunID][]Event),
		stops:     make(map[RunID]map[string]StopReceipt),
		byInput:   make(map[string]RunID),
		byRequest: make(map[string]RunID),
	}
}

var _ Store = (*MemoryStore)(nil)

func inputKey(scope sessioninput.Scope, session sessioninput.SessionRef, operationID string) string {
	return string(scope) + "\x00" + string(session) + "\x00" + operationID
}

func requestKey(scope sessioninput.Scope, operationID string) string {
	return string(scope) + "\x00" + operationID
}

// CreateTurn implements Store.
func (m *MemoryStore) CreateTurn(ctx context.Context, turn Turn, started EventDraft) (Turn, Event, bool, error) {
	if err := ctx.Err(); err != nil {
		return Turn{}, Event{}, false, err
	}
	if turn.RunID == "" || turn.TurnID == "" || turn.SessionID == "" || turn.Scope == "" ||
		turn.InputOperationID == "" || turn.RequestOperationID == "" {
		return Turn{}, Event{}, false, fmt.Errorf("%w: turn identity is incomplete", ErrInvalid)
	}
	if started.Type != EventTurnStarted {
		return Turn{}, Event{}, false, fmt.Errorf("%w: first event must be %s", ErrInvalid, EventTurnStarted)
	}
	payload, err := MarshalPayload(started.Payload)
	if err != nil {
		return Turn{}, Event{}, false, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if runID, ok := m.byInput[inputKey(turn.Scope, turn.SessionID, turn.InputOperationID)]; ok {
		existing := *m.turns[runID]
		return existing, Event{}, true, nil
	}
	if runID, ok := m.byRequest[requestKey(turn.Scope, turn.RequestOperationID)]; ok {
		existing := *m.turns[runID]
		if existing.InputOperationID != turn.InputOperationID {
			return Turn{}, Event{}, false, fmt.Errorf("%w: turn-start operation already used for another input", ErrConflict)
		}
		return existing, Event{}, true, nil
	}
	if turn.State == "" {
		turn.State = StateTurnStarted
	}
	if !turn.State.Active() {
		return Turn{}, Event{}, false, fmt.Errorf("%w: a new run must start active", ErrInvalid)
	}

	stored := turn
	m.turns[turn.RunID] = &stored
	m.byInput[inputKey(turn.Scope, turn.SessionID, turn.InputOperationID)] = turn.RunID
	m.byRequest[requestKey(turn.Scope, turn.RequestOperationID)] = turn.RunID

	event := Event{
		RunID:   turn.RunID,
		TurnID:  turn.TurnID,
		Seq:     1,
		EventID: NewEventID(turn.RunID, 1),
		Type:    started.Type,
		At:      started.At,
		Payload: payload,
	}
	m.events[turn.RunID] = []Event{event}
	return stored, event, false, nil
}

// GetTurn implements Store.
func (m *MemoryStore) GetTurn(ctx context.Context, scope sessioninput.Scope, runID RunID) (TurnView, bool, error) {
	if err := ctx.Err(); err != nil {
		return TurnView{}, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	turn, ok := m.turns[runID]
	if !ok || turn.Scope != scope {
		return TurnView{}, false, nil
	}
	return m.viewLocked(runID), true, nil
}

// ListTurns implements Store.
func (m *MemoryStore) ListTurns(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, after *Cursor, limit int) ([]TurnView, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if limit < 1 || limit > MaxPageLimit {
		return nil, false, fmt.Errorf("%w: page limit %d is out of range", ErrInvalid, limit)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	matches := make([]*Turn, 0)
	for _, turn := range m.turns {
		if turn.Scope != scope || turn.SessionID != session {
			continue
		}
		if after != nil && !turnAfter(*turn, *after) {
			continue
		}
		matches = append(matches, turn)
	}
	sort.Slice(matches, func(i, j int) bool { return turnLess(*matches[i], *matches[j]) })

	hasMore := len(matches) > limit
	if hasMore {
		matches = matches[:limit]
	}
	views := make([]TurnView, 0, len(matches))
	for _, turn := range matches {
		views = append(views, m.viewLocked(turn.RunID))
	}
	return views, hasMore, nil
}

// AppendEvent implements Store.
func (m *MemoryStore) AppendEvent(ctx context.Context, scope sessioninput.Scope, runID RunID, draft EventDraft, transition *Transition) (Event, error) {
	if err := ctx.Err(); err != nil {
		return Event{}, err
	}
	if !draft.Type.Valid() {
		return Event{}, fmt.Errorf("%w: unknown event type %q", ErrInvalid, draft.Type)
	}
	if transition != nil && transition.State != "" && !transition.State.Valid() {
		return Event{}, fmt.Errorf("%w: unknown run state %q", ErrInvalid, transition.State)
	}
	payload, err := MarshalPayload(draft.Payload)
	if err != nil {
		return Event{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	turn, ok := m.turns[runID]
	if !ok || turn.Scope != scope {
		return Event{}, fmt.Errorf("%w: run %s", ErrNotFound, runID)
	}
	if turn.State.Terminal() {
		return Event{}, fmt.Errorf("%w: run %s is already terminal", ErrConflict, runID)
	}
	seq := int64(len(m.events[runID]) + 1)
	event := Event{
		RunID:   runID,
		TurnID:  turn.TurnID,
		Seq:     seq,
		EventID: NewEventID(runID, seq),
		Type:    draft.Type,
		At:      draft.At,
		Payload: payload,
	}
	m.events[runID] = append(m.events[runID], event)
	if transition != nil {
		m.applyLocked(turn, transition)
	}
	return event, nil
}

// Events implements Store.
func (m *MemoryStore) Events(ctx context.Context, scope sessioninput.Scope, runID RunID, afterSeq int64) ([]Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	turn, ok := m.turns[runID]
	if !ok || turn.Scope != scope {
		return nil, fmt.Errorf("%w: run %s", ErrNotFound, runID)
	}
	out := make([]Event, 0)
	for _, ev := range m.events[runID] {
		if ev.Seq > afterSeq {
			out = append(out, ev)
		}
	}
	return out, nil
}

// RecordStop implements Store.
func (m *MemoryStore) RecordStop(ctx context.Context, scope sessioninput.Scope, runID RunID, operationID string, at time.Time) (StopReceipt, *Event, bool, error) {
	if err := ctx.Err(); err != nil {
		return StopReceipt{}, nil, false, err
	}
	if operationID == "" {
		return StopReceipt{}, nil, false, fmt.Errorf("%w: stop operation id is required", ErrInvalid)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	turn, ok := m.turns[runID]
	if !ok || turn.Scope != scope {
		return StopReceipt{}, nil, false, fmt.Errorf("%w: run %s", ErrNotFound, runID)
	}
	if recorded, ok := m.stops[runID][operationID]; ok {
		return recorded, nil, true, nil
	}

	receipt := StopReceipt{RunID: runID, OperationID: operationID, RequestedAt: at}
	var appended *Event
	switch {
	case turn.State == StateStopped:
		receipt.Outcome = StopStopped
	case turn.State.Terminal():
		// completed, failed and unknown are terminal; history is not rewritten.
		if turn.State == StateUnknown {
			receipt.Outcome = StopUnknown
		} else {
			receipt.Outcome = StopAlreadyFinished
		}
	default:
		receipt.Outcome = StopRequested
		if turn.State != StateStopping {
			turn.State = StateStopping
			payload, _ := MarshalPayload(map[string]string{"outcome": "stopping"})
			seq := int64(len(m.events[runID]) + 1)
			ev := Event{
				RunID:   runID,
				TurnID:  turn.TurnID,
				Seq:     seq,
				EventID: NewEventID(runID, seq),
				Type:    EventTurnStopping,
				At:      at,
				Payload: payload,
			}
			m.events[runID] = append(m.events[runID], ev)
			appended = &ev
		}
	}
	if m.stops[runID] == nil {
		m.stops[runID] = make(map[string]StopReceipt)
	}
	m.stops[runID][operationID] = receipt
	return receipt, appended, false, nil
}

// RecoverOpenRuns implements Store.
func (m *MemoryStore) RecoverOpenRuns(ctx context.Context, scope sessioninput.Scope, at time.Time) ([]Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	events := make([]Event, 0)
	runIDs := make([]RunID, 0, len(m.turns))
	for runID := range m.turns {
		runIDs = append(runIDs, runID)
	}
	sort.Slice(runIDs, func(i, j int) bool { return runIDs[i] < runIDs[j] })
	for _, runID := range runIDs {
		turn := m.turns[runID]
		if turn.Scope != scope || turn.State.Terminal() {
			continue
		}
		payload, _ := MarshalPayload(map[string]string{"outcome": "unknown", "reason": "interrupted"})
		seq := int64(len(m.events[runID]) + 1)
		ev := Event{
			RunID:   runID,
			TurnID:  turn.TurnID,
			Seq:     seq,
			EventID: NewEventID(runID, seq),
			Type:    EventTurnUnknown,
			At:      at,
			Payload: payload,
		}
		m.events[runID] = append(m.events[runID], ev)
		m.applyLocked(turn, &Transition{State: StateUnknown, EndedAt: at})
		events = append(events, ev)
	}
	return events, nil
}

// viewLocked builds a turn view. The caller holds m.mu.
func (m *MemoryStore) viewLocked(runID RunID) TurnView {
	turn := *m.turns[runID]
	messages := append([]Message(nil), m.messages[runID]...)
	return TurnView{Turn: turn, Messages: messages}
}

// applyLocked applies a transition. The caller holds m.mu and has already
// checked that the current state is not terminal.
func (m *MemoryStore) applyLocked(turn *Turn, transition *Transition) {
	if transition.State != "" {
		turn.State = transition.State
	}
	if transition.Summary != "" {
		turn.Summary = transition.Summary
	}
	if !transition.EndedAt.IsZero() {
		turn.EndedAt = transition.EndedAt
	}
	if transition.Message == nil {
		return
	}
	msg := *transition.Message
	if msg.Role == "" {
		msg.Role = MessageRoleAssistant
	}
	for i := range m.messages[turn.RunID] {
		if m.messages[turn.RunID][i].MessageID == msg.MessageID {
			m.messages[turn.RunID][i] = msg
			return
		}
	}
	m.messages[turn.RunID] = append(m.messages[turn.RunID], msg)
}

// turnLess orders history chronologically: (CreatedAt ASC, TurnID ASC).
func turnLess(a, b Turn) bool {
	if a.CreatedAt.Equal(b.CreatedAt) {
		return a.TurnID < b.TurnID
	}
	return a.CreatedAt.Before(b.CreatedAt)
}

// turnAfter reports whether turn sorts strictly after after.
func turnAfter(turn Turn, after Cursor) bool {
	if turn.CreatedAt.Equal(after.CreatedAt) {
		return turn.TurnID > after.TurnID
	}
	return turn.CreatedAt.After(after.CreatedAt)
}
