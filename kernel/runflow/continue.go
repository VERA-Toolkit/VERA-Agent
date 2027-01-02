// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// validateContinueRequest checks the required identities of an explicit
// successor-run request before any read or write.
func validateContinueRequest(scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID, inputOperationID string, fromRunID RunID) error {
	if scope == "" || session == "" || requestOperationID == "" || inputOperationID == "" || fromRunID == "" {
		return fmt.Errorf("%w: scope, session, both operation ids and predecessor run id are required", ErrInvalid)
	}
	if _, err := storeid.ParseSessionID(session); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return nil
}

// ContinueTurn creates an explicit successor run of the logical run that ends
// at fromRunID. It is the only write path that starts from recovered history:
//
//   - the predecessor chain must consist of terminal unknown(interrupted) run
//     streams of older owner epochs, at a clean checkpoint, with complete
//     controlled history and the same input and binding as this service;
//   - the successor is a NEW run stream of the current fence epoch with new
//     run/turn/message ids, the same session and input text, carrying the
//     run.resumed lineage fact in the same Start transaction as input.accepted
//     and run.started;
//   - the next model request carries every accumulated predecessor tool batch
//     (assistant content, provider reasoning_content and paired tool results)
//     and continues the round numbering and tool-round budget;
//   - no settled tool call and no completed model dispatch is replayed.
//
// The same operation ids replay the existing successor; any other reuse is a
// conflict. The predecessor stream is never rewritten.
func (s *Service) ContinueTurn(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID, inputOperationID string, fromRunID RunID) (StartResult, error) {
	if !s.journalBacked() {
		return StartResult{}, fmt.Errorf("%w: continue requires the journal-backed path", ErrInvalid)
	}
	if err := validateContinueRequest(scope, session, requestOperationID, inputOperationID, fromRunID); err != nil {
		return StartResult{}, err
	}
	if s.isClosed() {
		return StartResult{}, ErrClosed
	}
	if err := s.checkJournalScope(scope); err != nil {
		return StartResult{}, err
	}
	unlock := s.lockContinuation(fromRunID)
	defer unlock()
	if replayed, found, err := s.continueReplay(ctx, scope, session, requestOperationID, inputOperationID, fromRunID); err != nil || found {
		return replayed, err
	}
	segments, err := s.loadLineage(ctx, scope, session, fromRunID)
	if err != nil {
		return StartResult{}, err
	}
	text, totalRounds, batches, executed, refused, err := s.validateLineage(segments)
	if err != nil {
		return StartResult{}, err
	}
	// C12/MF-2: an existing chain at the depth bound must be refused BEFORE any
	// successor fact is planned or written. A 15-stream chain may become the
	// 16th; a 16-stream chain may never create a 17th.
	if len(segments) >= maxLineageDepth {
		return StartResult{}, continueError(ErrRecoveryBound, "run lineage is already at the depth bound")
	}
	content, err := sessioninput.BodyContent(text)
	if err != nil {
		return StartResult{}, continueError(ErrLineageMismatch, "persisted input text is not admissible: %v", err)
	}
	input := AdmittedInput{OperationID: inputOperationID, Scope: scope, Session: session, Content: content}
	if err := validateStartInput(scope, session, requestOperationID, input); err != nil {
		return StartResult{}, err
	}
	return s.startSuccessor(ctx, successorPlan{
		scope: scope, session: session,
		requestOperationID: requestOperationID, inputOperationID: inputOperationID,
		fromRunID: fromRunID, segments: segments, input: input,
		totalRounds: totalRounds, batches: batches, executed: executed, refused: refused,
		checkpointDigest: lineageCheckpointDigest(segments),
	})
}

// lockContinuation serializes continues of one predecessor in this process.
// The journal Start transaction additionally enforces at most one successor
// durably (advisory lock + committed run.resumed check). Concurrent callers
// wait for the first to finish and then re-run the replay lookup: the same
// operation replays, any other operation conflicts.
func (s *Service) lockContinuation(fromRunID RunID) func() {
	key := string(fromRunID)
	s.continueMu.Lock()
	if s.continueLocks == nil {
		s.continueLocks = make(map[string]*sync.Mutex)
	}
	lock := s.continueLocks[key]
	if lock == nil {
		lock = &sync.Mutex{}
		s.continueLocks[key] = lock
	}
	s.continueMu.Unlock()
	lock.Lock()
	return lock.Unlock
}

// LookupContinueReplay resolves an existing successor created by the exact
// same continue request parameters. The dev host uses it before applying the
// "predecessor must still be LatestRunID" fresh-turn precondition, so a retry
// of the same operation after its successor was already bound replays it.
func (s *Service) LookupContinueReplay(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID, inputOperationID string, fromRunID RunID) (StartResult, bool, error) {
	if !s.journalBacked() {
		return StartResult{}, false, fmt.Errorf("%w: continue requires the journal-backed path", ErrInvalid)
	}
	if err := validateContinueRequest(scope, session, requestOperationID, inputOperationID, fromRunID); err != nil {
		return StartResult{}, false, err
	}
	if err := s.checkJournalScope(scope); err != nil {
		return StartResult{}, false, err
	}
	return s.continueReplay(ctx, scope, session, requestOperationID, inputOperationID, fromRunID)
}

// successorPlan is the validated input of one successor Start.
type successorPlan struct {
	scope              sessioninput.Scope
	session            sessioninput.SessionRef
	requestOperationID string
	inputOperationID   string
	fromRunID          RunID
	segments           []*lineageSegment
	input              AdmittedInput
	totalRounds        int
	batches            []ToolBatchSummary
	executed           int
	refused            int
	checkpointDigest   string
}

// continueReplay resolves an idempotent retry of an explicit continue through
// the read model. A found turn counts as a replay only when it is a successor
// whose committed run.resumed points at fromRunID; any other reuse conflicts.
func (s *Service) continueReplay(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID, inputOperationID string, fromRunID RunID) (StartResult, bool, error) {
	lookup, ok := s.reader().(TurnLookup)
	if !ok {
		return StartResult{}, false, nil
	}
	byRequest, foundRequest, err := lookup.FindTurnByRequest(ctx, scope, requestOperationID)
	if err != nil {
		return StartResult{}, false, err
	}
	byInput, foundInput, err := lookup.FindTurnByInput(ctx, scope, session, inputOperationID)
	if err != nil {
		return StartResult{}, false, err
	}
	if foundRequest && foundInput && byRequest.Turn.RunID != byInput.Turn.RunID {
		return StartResult{}, false, fmt.Errorf("%w: continue operation ids resolve to different runs", ErrConflict)
	}
	view := byRequest
	if !foundRequest {
		view = byInput
	}
	if !foundRequest && !foundInput {
		return StartResult{}, false, nil
	}
	if view.Turn.SessionID != session || view.Turn.InputOperationID != inputOperationID ||
		view.Turn.RequestOperationID != requestOperationID || view.Turn.Scope != scope {
		return StartResult{}, false, fmt.Errorf("%w: continue replay parameters differ from the committed successor", ErrConflict)
	}
	resumed, err := s.turnResumedFrom(ctx, scope, view.Turn.RunID, fromRunID)
	if err != nil {
		return StartResult{}, false, err
	}
	if !resumed {
		return StartResult{}, false, fmt.Errorf("%w: continue operation is already used by a run that is not a successor of the predecessor", ErrConflict)
	}
	return StartResult{Turn: view.Turn, Replayed: true}, true, nil
}

// turnResumedFrom reports whether runID's committed facts carry a run.resumed
// lineage fact whose predecessor is fromRunID.
func (s *Service) turnResumedFrom(ctx context.Context, scope sessioninput.Scope, runID RunID, fromRunID RunID) (bool, error) {
	ref, err := s.journal.RunStream(ctx, scope, runID)
	if err != nil {
		if errors.Is(err, journal.ErrNotFound) {
			return false, nil
		}
		return false, mapJournalError(err)
	}
	facts, _, err := s.readFactsPage(ctx, ref, 0, 3, 1<<20)
	if err != nil {
		if errors.Is(err, journal.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	for _, fact := range facts {
		if fact.Kind != journal.FactRunResumed {
			continue
		}
		var payload runResumedPayload
		if err := json.Unmarshal(fact.Payload, &payload); err != nil {
			return false, nil
		}
		return payload.FromRunID == string(fromRunID), nil
	}
	return false, nil
}

// validateLineage checks the whole predecessor chain against the current host
// binding, the committed lineage facts and the clean-checkpoint rules. It
// returns the persisted input text, the accumulated round count, the complete
// predecessor ToolBatches and the tool-round budget already consumed.
func (s *Service) validateLineage(segments []*lineageSegment) (string, int, []ToolBatchSummary, int, int, error) {
	if len(segments) == 0 {
		return "", 0, nil, 0, 0, continueError(ErrLineageMismatch, "empty run lineage")
	}
	root := segments[0]
	if root.resumed != nil {
		return "", 0, nil, 0, 0, continueError(ErrLineageMismatch, "root run carries a run.resumed fact")
	}
	totalRounds := 0
	var batches []ToolBatchSummary
	seenBatchIDs := make(map[string]bool)
	for i, segment := range segments {
		if segment.text != root.text {
			return "", 0, nil, 0, 0, continueError(ErrLineageMismatch, "admitted input text differs along the lineage")
		}
		if segment.binding != s.binding {
			return "", 0, nil, 0, 0, continueError(ErrBindingMismatch, "persisted run binding does not match the current model binding")
		}
		failed := segment.view.State == journal.StateFailed
		if failed {
			// C7: a retryable failed segment of the current owner epoch may be
			// explicitly continued (same-epoch chain); an older epoch is also
			// legal. Only unknown(interrupted) segments must be strictly older.
			if segment.view.OwnerEpoch > s.cfg.Fence.Epoch {
				return "", 0, nil, 0, 0, continueError(ErrNotContinuable, "predecessor stream is not from a current or older owner epoch")
			}
		} else if segment.view.OwnerEpoch >= s.cfg.Fence.Epoch {
			return "", 0, nil, 0, 0, continueError(ErrNotContinuable, "predecessor stream is not from an older owner epoch")
		}
		if err := validateLineageLink(segments, i, totalRounds, s.binding.Digest()); err != nil {
			return "", 0, nil, 0, 0, err
		}
		accepted, segmentBatches, err := s.validateSegmentHistory(segment, failed, totalRounds)
		if err != nil {
			return "", 0, nil, 0, 0, err
		}
		for _, batch := range segmentBatches {
			if batch.BatchID == "" || seenBatchIDs[batch.BatchID] {
				return "", 0, nil, 0, 0, continueError(ErrUncleanCheckpoint, "tool batch id is missing or repeats across the lineage")
			}
			seenBatchIDs[batch.BatchID] = true
		}
		batches = append(batches, segmentBatches...)
		totalRounds += accepted
		if totalRounds > maxLineageRounds {
			return "", 0, nil, 0, 0, continueError(ErrRecoveryBound, "run lineage exceeds the round bound")
		}
	}
	executed, refused := lineageToolRoundCounts(batches)
	return root.text, totalRounds, batches, executed, refused, nil
}

// validateSegmentHistory validates one lineage segment and returns its count
// of accepted rounds and its complete settled tool batches. A failed segment
// contributes only its accepted prefix; the failed attempt tail is diagnostic
// and never enters the successor history.
func (s *Service) validateSegmentHistory(segment *lineageSegment, failed bool, acceptedBase int) (int, []ToolBatchSummary, error) {
	if failed {
		acceptedRounds, batches, err := validateFailedCheckpoint(segment, acceptedBase, s.binding)
		if err != nil {
			return 0, nil, err
		}
		return len(acceptedRounds), batches, nil
	}
	if err := validateCleanCheckpoint(segment); err != nil {
		return 0, nil, err
	}
	accepted := len(segment.history.Rounds)
	if accepted == 0 {
		return 0, nil, nil
	}
	if err := segment.history.VerifyBinding(s.binding); err != nil {
		if errors.Is(err, ErrModelHistoryUnavailable) {
			return 0, nil, continueError(ErrLegacyHistoryUnavailable, "%v", err)
		}
		return 0, nil, continueError(ErrLineageMismatch, "controlled history is unusable: %v", err)
	}
	segmentBatches, err := segment.history.ToolBatches()
	if err != nil {
		return 0, nil, continueError(ErrLegacyHistoryUnavailable, "predecessor tool history is unavailable: %v", err)
	}
	return accepted, segmentBatches, nil
}

// validateLineageLink checks one segment's run.resumed fact against the
// immediately preceding segment and the recomputed prefix checkpoint digest.
func validateLineageLink(segments []*lineageSegment, index, roundsBefore int, bindingDigest string) error {
	segment := segments[index]
	if index == 0 {
		if segment.resumed != nil {
			return continueError(ErrLineageMismatch, "root run carries run.resumed")
		}
		return nil
	}
	previous := segments[index-1]
	resumed := segment.resumed
	if resumed == nil {
		return continueError(ErrLineageMismatch, "successor run has no run.resumed lineage fact")
	}
	if resumed.FromRunID != previous.view.RunID || resumed.FromStreamID != previous.view.ID ||
		resumed.FromTerminalSeq != previous.view.TerminalSeq || resumed.FromRounds != roundsBefore {
		return continueError(ErrLineageMismatch, "run.resumed does not match the immediately preceding stream")
	}
	if resumed.RootRunID != "" && resumed.RootRunID != segments[0].view.RunID {
		return continueError(ErrLineageMismatch, "run.resumed root_run_id does not match the root run")
	}
	if resumed.BindingDigest != bindingDigest {
		return continueError(ErrBindingMismatch, "run.resumed binding digest does not match the current binding")
	}
	if err := validateResumedLinkSemantics(resumed, previous, index); err != nil {
		return err
	}
	if resumed.CheckpointDigest != lineageCheckpointDigest(segments[:index]) {
		return continueError(ErrLineageMismatch, "run.resumed checkpoint digest does not match the recomputed predecessor prefix")
	}
	return nil
}

// validateResumedLinkSemantics checks the normalized resume_reason against the
// predecessor terminal (legacy facts missing the key count as interrupted) and
// the optional lineage_attempt against its 1-based position in the lineage.
func validateResumedLinkSemantics(resumed *runResumedPayload, previous *lineageSegment, index int) error {
	previousReason, err := terminalResumeReason(previous)
	if err != nil {
		return err
	}
	reason := resumed.ResumeReason
	if reason == "" {
		reason = resumeReasonInterrupted
	}
	if reason != previousReason {
		return continueError(ErrLineageMismatch, "run.resumed resume_reason does not match the predecessor terminal")
	}
	if resumed.LineageAttempt != 0 && resumed.LineageAttempt != index+1 {
		return continueError(ErrLineageMismatch, "run.resumed lineage_attempt does not match its lineage position")
	}
	return nil
}

// lineageToolRoundCounts classifies the reconstructed tool batches with the
// same all-refused rule the live budget uses, so a successor continues the
// already consumed executed/refused round counts.
func lineageToolRoundCounts(batches []ToolBatchSummary) (executedRounds, refusedRounds int) {
	for _, batch := range batches {
		stats := toolRoundStats{Calls: len(batch.Calls)}
		for _, result := range batch.Results {
			switch {
			case result.ToolDisposition == ToolExecuted:
				stats.Executed++
			case refused(result.ToolDisposition):
				stats.Refused++
			}
		}
		if stats.allRefused() {
			refusedRounds++
		} else {
			executedRounds++
		}
	}
	return executedRounds, refusedRounds
}

type checkpointBatch struct {
	BatchID      string         `json:"batch_id"`
	Round        int            `json:"round"`
	Calls        int            `json:"calls"`
	Executed     int            `json:"executed"`
	Partial      bool           `json:"partial"`
	Dispositions map[string]int `json:"dispositions"`
}

type checkpointScan struct {
	dispatched   int
	replied      int
	sawStopping  bool
	intents      map[string]int
	settled      map[string]int
	settledFacts int
	batches      map[string]checkpointBatch
}

// scanCheckpointFacts walks the committed facts of one predecessor stream and
// collects the settlement state of its model dispatches, tool intents and tool
// batches. The caller validates the collected state against the reconstructed
// controlled rounds.
func scanCheckpointFacts(facts []journal.Fact) (*checkpointScan, error) {
	return scanModelFacts(facts, true)
}

// scanAcceptedPrefixFacts scans only the facts before a failed attempt's last
// dispatch. Unlike the unknown(interrupted) checkpoint scanner it accepts no
// terminal fact at all, so a failed prefix can never hide an earlier terminal.
func scanAcceptedPrefixFacts(facts []journal.Fact) (*checkpointScan, error) {
	return scanModelFacts(facts, false)
}

// scanModelFacts walks one stream's model/tool facts and collects settlement
// state. finalUnknown permits run.unknown only as the very last fact (the C4
// interrupted checkpoint); a failed prefix passes false.
func scanModelFacts(facts []journal.Fact, finalUnknown bool) (*checkpointScan, error) {
	scan := &checkpointScan{
		intents: make(map[string]int), settled: make(map[string]int),
		batches: make(map[string]checkpointBatch),
	}
	for i, fact := range facts {
		switch fact.Kind {
		case journal.FactModelDispatched:
			if scan.dispatched != scan.replied {
				return nil, continueError(ErrUncleanCheckpoint, "model dispatch has no committed reply")
			}
			scan.dispatched++
		case journal.FactModelReplied:
			if scan.replied >= scan.dispatched {
				return nil, continueError(ErrUncleanCheckpoint, "model reply has no dispatch")
			}
			scan.replied++
		case journal.FactToolCallIntent:
			var intent struct {
				ToolCallID string `json:"tool_call_id"`
			}
			if json.Unmarshal(fact.Payload, &intent) != nil || intent.ToolCallID == "" {
				return nil, continueError(ErrUncleanCheckpoint, "malformed tool_call.intent fact")
			}
			scan.intents[intent.ToolCallID]++
		case journal.FactToolCallSettled:
			var settled struct {
				ToolCallID string `json:"tool_call_id"`
				BatchID    string `json:"batch_id"`
			}
			if json.Unmarshal(fact.Payload, &settled) != nil || settled.ToolCallID == "" || settled.BatchID == "" {
				return nil, continueError(ErrUncleanCheckpoint, "malformed tool_call.settled fact")
			}
			scan.settled[settled.ToolCallID]++
			scan.settledFacts++
		case journal.FactToolBatchSettled:
			var batch checkpointBatch
			if json.Unmarshal(fact.Payload, &batch) != nil || batch.BatchID == "" || batch.Round < 1 || batch.Calls < 1 {
				return nil, continueError(ErrUncleanCheckpoint, "malformed tool_batch.settled fact")
			}
			if _, duplicate := scan.batches[batch.BatchID]; duplicate {
				return nil, continueError(ErrUncleanCheckpoint, "duplicate tool_batch.settled fact")
			}
			scan.batches[batch.BatchID] = batch
		case journal.FactRunStopping:
			scan.sawStopping = true
		case journal.FactRunCompleted, journal.FactRunStopped, journal.FactRunFailed:
			return nil, continueError(ErrUncleanCheckpoint, "stream carries a non-unknown terminal before the end")
		case journal.FactRunUnknown:
			if !finalUnknown || i != len(facts)-1 {
				return nil, continueError(ErrUncleanCheckpoint, "terminal run.unknown is not allowed here")
			}
		}
	}
	return scan, nil
}

// validateCleanCheckpoint enforces that the predecessor stream's last committed
// boundary is a place where no model dispatch or tool side effect can be in
// flight: either no model.dispatched ever happened, or every model round ended
// with its complete tool batch fully settled and nothing else was dispatched.
func validateCleanCheckpoint(segment *lineageSegment) error {
	view, facts := segment.view, segment.facts
	if view.State != journal.StateUnknown {
		return continueError(ErrNotContinuable, "predecessor state is %s, not terminal unknown", view.State)
	}
	if len(facts) == 0 {
		return continueError(ErrUncleanCheckpoint, "predecessor stream has no facts")
	}
	last := facts[len(facts)-1]
	if last.Kind != journal.FactRunUnknown {
		return continueError(ErrNotContinuable, "predecessor does not end in run.unknown")
	}
	var terminal struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(last.Payload, &terminal) != nil || terminal.Reason != "interrupted" {
		return continueError(ErrNotContinuable, "run.unknown reason is not interrupted")
	}
	if view.TerminalSeq != last.Seq {
		return continueError(ErrUncleanCheckpoint, "terminal sequence does not match the terminal fact")
	}
	scan, err := scanCheckpointFacts(facts)
	if err != nil {
		return err
	}
	if scan.sawStopping {
		return continueError(ErrUncleanCheckpoint, "predecessor recorded run.stopping")
	}
	if scan.dispatched != scan.replied {
		return continueError(ErrUncleanCheckpoint, "model dispatch has no committed reply")
	}
	for id, count := range scan.intents {
		if scan.settled[id] < count {
			return continueError(ErrUncleanCheckpoint, "tool intent has no settled record")
		}
	}
	rounds := segment.history.Rounds
	if len(rounds) == 0 {
		if !zeroRoundPreDispatch(facts) {
			return continueError(ErrUncleanCheckpoint, "zero-round checkpoint carries unexpected facts")
		}
		return nil
	}
	if scan.dispatched != len(rounds) {
		return continueError(ErrUncleanCheckpoint, "model dispatch count does not match controlled rounds")
	}
	if len(scan.batches) != len(rounds) {
		return continueError(ErrUncleanCheckpoint, "tool batch facts do not match controlled rounds")
	}
	totalCalls := 0
	for index, round := range rounds {
		if err := validateCleanRound(index, round, scan.batches); err != nil {
			return err
		}
		totalCalls += len(round.ToolCalls)
	}
	if scan.settledFacts != totalCalls {
		return continueError(ErrUncleanCheckpoint, "settled tool call count does not match the proposed calls")
	}
	return nil
}

// validateCleanRound checks one reconstructed model round at a clean boundary:
// it is a complete received reply whose tool calls each have one paired settled
// result and whose batch fact matches the round.
func validateCleanRound(index int, round ModelRound, batches map[string]checkpointBatch) error {
	if round.Status != SignalStatusReceived {
		return continueError(ErrUncleanCheckpoint, "model round %d is not a complete received reply", index)
	}
	if len(round.ToolCalls) == 0 {
		return continueError(ErrUncleanCheckpoint, "model round %d has no tool calls and is not a continuation boundary", index)
	}
	if round.BatchID == "" || len(round.ToolResults) != len(round.ToolCalls) {
		return continueError(ErrUncleanCheckpoint, "model round %d has no complete settled tool batch", index)
	}
	batch, ok := batches[round.BatchID]
	if !ok || batch.Round != round.Attempt || batch.Calls != len(round.ToolCalls) {
		return continueError(ErrUncleanCheckpoint, "model round %d tool batch fact does not match", index)
	}
	for i := range round.ToolCalls {
		if round.ToolResults[i].ToolCallID != round.ToolCalls[i].ToolCallID {
			return continueError(ErrUncleanCheckpoint, "model round %d tool result is not paired with its call", index)
		}
	}
	return nil
}

// startSuccessor commits the successor Start (input.accepted + run.started +
// run.resumed in one transaction). It does NOT launch execution: the host must
// first bind the task gate (BeginTurn / LatestRunID) and then call
// ActivateContinuedRun. A successor whose gate binding never happened stays a
// committed turn-started stream and can be replayed, orphan-reconciled or
// activated later without any model call having been issued.
func (s *Service) startSuccessor(ctx context.Context, plan successorPlan) (StartResult, error) {
	if err := s.beginRun(); err != nil {
		return StartResult{}, err
	}
	defer s.wg.Done()
	if len(plan.segments) >= maxLineageDepth {
		return StartResult{}, continueError(ErrRecoveryBound, "run lineage is already at the depth bound")
	}
	tip, root := plan.segments[len(plan.segments)-1], plan.segments[0]
	tipReason, err := terminalResumeReason(tip)
	if err != nil {
		return StartResult{}, err
	}
	turnID, runID, messageID, err := newTurnIDs()
	if err != nil {
		return StartResult{}, err
	}
	now := s.nextTurnStart()
	turn := Turn{
		TurnID: turnID, RunID: runID, SessionID: plan.session, Scope: plan.scope,
		InputOperationID: plan.inputOperationID, RequestOperationID: plan.requestOperationID,
		State: StateTurnStarted, MessageID: messageID, CreatedAt: now, StartedAt: now,
	}
	resumed := map[string]any{
		"from_run_id": tip.view.RunID, "from_stream_id": tip.view.ID,
		"from_terminal_seq": tip.view.TerminalSeq, "from_rounds": plan.totalRounds,
		"checkpoint_digest": plan.checkpointDigest, "binding_digest": s.binding.Digest(),
		"root_run_id":   root.view.RunID,
		"resume_reason": tipReason, "lineage_attempt": len(plan.segments) + 1,
	}
	res, err := s.journal.Start(ctx, journal.StartSpec{
		Fence: s.cfg.Fence, Scope: string(plan.scope), SessionID: string(plan.session),
		TurnID: string(turnID), RunID: string(runID), MessageID: string(messageID),
		RequestOperationID: plan.requestOperationID, InputOperationID: plan.inputOperationID,
		Trace: journal.TraceSpec{ID: s.cfg.TraceID},
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: now, Payload: journalInputPayload(plan.input.Content, s.binding)},
			{Kind: journal.FactRunStarted, At: now},
			{Kind: journal.FactRunResumed, At: now, Payload: resumed},
		},
	})
	if err == nil && res.Replayed {
		err = fmt.Errorf("%w: successor start replayed without a readable successor", journal.ErrConflict)
	}
	if err != nil {
		if replayed, found, rerr := s.continueReplay(ctx, plan.scope, plan.session, plan.requestOperationID, plan.inputOperationID, plan.fromRunID); rerr == nil && found {
			return replayed, nil
		}
		return StartResult{}, mapJournalError(err)
	}
	return StartResult{Turn: turn}, nil
}
