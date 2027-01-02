// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// successorActivation is the pure-read plan of one committed but not yet
// launched successor turn.
type successorActivation struct {
	turn     Turn
	input    AdmittedInput
	resume   *resumeState
	streamID string
}

// ActivateContinuedRun starts the execution loop of a committed successor run
// created by ContinueTurn, after the host has bound the task gate. It is
// idempotent: a run already live in this process is a no-op, and a run that is
// no longer in turn-started (it already executed or was closed terminal) is a
// no-op. The activation plan is rebuilt purely from the successor's committed
// facts and its predecessor lineage; nothing is replayed twice.
func (s *Service) ActivateContinuedRun(ctx context.Context, scope sessioninput.Scope, runID RunID) (bool, error) {
	if !s.journalBacked() {
		return false, fmt.Errorf("%w: continue requires the journal-backed path", ErrInvalid)
	}
	if scope == "" || runID == "" {
		return false, fmt.Errorf("%w: scope and run id are required", ErrInvalid)
	}
	if err := s.beginRun(); err != nil {
		return false, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			s.wg.Done()
		}
	}()
	if err := s.checkJournalScope(scope); err != nil {
		return false, err
	}
	s.mu.Lock()
	_, liveExists := s.live[runID]
	s.mu.Unlock()
	if liveExists {
		return false, nil
	}
	activation, err := s.resolveSuccessorActivation(ctx, scope, runID)
	if err != nil || activation == nil {
		return false, err
	}
	live := newLiveRun(s.replayLimit)
	live.ctx, live.cancelRun = context.WithCancel(s.ctx)
	live.scope, live.session, live.inputOperationID = activation.turn.Scope, activation.turn.SessionID, activation.turn.InputOperationID
	s.mu.Lock()
	if _, exists := s.live[runID]; exists {
		s.mu.Unlock()
		live.cancelRun()
		return false, nil
	}
	s.live[runID] = live
	s.mu.Unlock()
	live.setJournalStreamID(activation.streamID)
	live.prime(Event{
		RunID: activation.turn.RunID, TurnID: activation.turn.TurnID, Seq: 1,
		EventID: NewEventID(activation.turn.RunID, 1), Type: EventTurnStarted, At: activation.turn.CreatedAt,
		Payload: mustMarshalEventPayload(map[string]string{
			"turn_id": string(activation.turn.TurnID), "run_id": string(activation.turn.RunID),
			"session_id": string(activation.turn.SessionID), "input_operation_id": activation.turn.InputOperationID,
		}),
	})
	go func() {
		defer s.wg.Done()
		s.execute(activation.turn, live, activation.input, nil, activation.resume)
	}()
	handedOff = true
	return true, nil
}

// resolveSuccessorActivation rebuilds the activation plan of a turn-started
// successor from its committed Start facts and recomputed predecessor history.
// A missing or non-turn-started stream yields (nil, nil): nothing to launch.
func (s *Service) resolveSuccessorActivation(ctx context.Context, scope sessioninput.Scope, runID RunID) (*successorActivation, error) {
	ref, err := s.journal.RunStream(ctx, scope, runID)
	if err != nil {
		if errors.Is(err, journal.ErrNotFound) {
			return nil, nil
		}
		return nil, mapJournalError(err)
	}
	view, err := s.journal.Get(ctx, ref)
	if err != nil {
		if errors.Is(err, journal.ErrNotFound) {
			return nil, nil
		}
		return nil, mapJournalError(err)
	}
	if view.Kind != journal.KindRun || view.Scope != string(scope) || view.State != journal.StateTurnStarted {
		return nil, nil
	}
	if view.SessionID == "" || view.TurnID == "" || view.MessageID == "" || view.InputOperationID == "" || view.RequestOperationID == "" {
		return nil, fmt.Errorf("%w: successor stream identity is incomplete", ErrInvalid)
	}
	facts, _, err := s.readFactsPage(ctx, ref, 0, 4, 1<<20)
	if err != nil {
		return nil, err
	}
	if len(facts) < 3 {
		return nil, continueError(ErrLineageMismatch, "successor stream is missing its opening facts")
	}
	successorText, successorBinding, err := decodeControlledInput(facts[0].Payload)
	if err != nil {
		return nil, err
	}
	if successorBinding != s.binding {
		return nil, continueError(ErrBindingMismatch, "successor input binding does not match the current host binding")
	}
	resumed, err := parseRunResumed(facts)
	if err != nil {
		return nil, err
	}
	if resumed == nil {
		return nil, continueError(ErrLineageMismatch, "successor stream has no run.resumed lineage fact")
	}
	session := sessioninput.SessionRef(view.SessionID)
	segments, err := s.loadLineage(ctx, scope, session, RunID(resumed.FromRunID))
	if err != nil {
		return nil, err
	}
	rootText, totalRounds, batches, executed, refused, err := s.validateLineage(segments)
	if err != nil {
		return nil, err
	}
	if err := verifySuccessorLineage(resumed, segments, rootText, successorText, totalRounds, s.binding.Digest()); err != nil {
		return nil, err
	}
	content, err := sessioninput.BodyContent(successorText)
	if err != nil {
		return nil, continueError(ErrLineageMismatch, "successor input text is not admissible: %v", err)
	}
	input := AdmittedInput{OperationID: view.InputOperationID, Scope: scope, Session: session, Content: content}
	if err := validateStartInput(scope, session, view.RequestOperationID, input); err != nil {
		return nil, err
	}
	turn := Turn{
		TurnID: TurnID(view.TurnID), RunID: RunID(view.RunID), SessionID: session, Scope: scope,
		InputOperationID: view.InputOperationID, RequestOperationID: view.RequestOperationID,
		State: StateTurnStarted, MessageID: MessageID(view.MessageID),
		CreatedAt: view.CreatedAt, StartedAt: view.StartedAt,
	}
	return &successorActivation{
		turn: turn, input: input, streamID: view.ID,
		resume: &resumeState{roundBase: totalRounds, toolBatches: batches, executedRounds: executed, refusedRounds: refused},
	}, nil
}

// verifySuccessorLineage rechecks the successor Start against the recomputed
// predecessor prefix before any execution is launched.
func verifySuccessorLineage(resumed *runResumedPayload, segments []*lineageSegment, rootText, successorText string, totalRounds int, bindingDigest string) error {
	if len(segments) >= maxLineageDepth {
		return continueError(ErrRecoveryBound, "run lineage is already at the depth bound")
	}
	tip := segments[len(segments)-1]
	if successorText != rootText {
		return continueError(ErrLineageMismatch, "successor input text differs from the predecessor input")
	}
	if resumed.FromRunID != tip.view.RunID || resumed.FromStreamID != tip.view.ID ||
		resumed.FromTerminalSeq != tip.view.TerminalSeq || resumed.FromRounds != totalRounds {
		return continueError(ErrLineageMismatch, "successor run.resumed does not match the recomputed predecessor tip")
	}
	if resumed.RootRunID != "" && resumed.RootRunID != segments[0].view.RunID {
		return continueError(ErrLineageMismatch, "successor run.resumed root_run_id does not match the root run")
	}
	if resumed.BindingDigest != bindingDigest {
		return continueError(ErrBindingMismatch, "successor run.resumed binding digest does not match the current binding")
	}
	tipReason, err := terminalResumeReason(tip)
	if err != nil {
		return err
	}
	reason := resumed.ResumeReason
	if reason == "" {
		reason = resumeReasonInterrupted
	}
	if reason != tipReason {
		return continueError(ErrLineageMismatch, "successor run.resumed resume_reason does not match the predecessor terminal")
	}
	if resumed.LineageAttempt != 0 && resumed.LineageAttempt != len(segments)+1 {
		return continueError(ErrLineageMismatch, "successor run.resumed lineage_attempt does not match the lineage position")
	}
	if resumed.CheckpointDigest != lineageCheckpointDigest(segments) {
		return continueError(ErrLineageMismatch, "successor run.resumed checkpoint digest does not match the recomputed history")
	}
	return nil
}
