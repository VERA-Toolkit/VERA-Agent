// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// TurnReader is the read-only side of the durable turn/run facts a
// journal-backed Service reads. During the EJ-2 compatibility window the
// PostgreSQL adapter mirrors every journal commit into the legacy
// agent.turns/messages/run_events tables in the same transaction, so the legacy
// store is the read model (and the M1/M2 wire fixtures stay byte-compatible).
type TurnReader interface {
	GetTurn(ctx context.Context, scope sessioninput.Scope, runID RunID) (TurnView, bool, error)
	ListTurns(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, after *Cursor, limit int) ([]TurnView, bool, error)
	Events(ctx context.Context, scope sessioninput.Scope, runID RunID, afterSeq int64) ([]Event, error)
}

// TurnLookup is the optional idempotency lookup of the read model. A journal
// Start request carries server-generated turn/run/message ids and a fresh fact
// timestamp, so a retry of the same client operation is resolved to the
// original turn through these lookups before (and after a race with) the
// journal's own canonical-digest replay.
type TurnLookup interface {
	FindTurnByInput(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, inputOperationID string) (TurnView, bool, error)
	FindTurnByRequest(ctx context.Context, scope sessioninput.Scope, requestOperationID string) (TurnView, bool, error)
}

// journalRunBackend is journal.Journal plus the two PostgreSQL adapter
// operations the runflow execution loop needs. They are deliberately adapter
// extensions rather than additions to the frozen journal.Journal seam:
//
//   - RunStream resolves the journal stream of a run id for Stop/RequestStop;
//   - FinishUnknown (D10/errata) lets the current fence owner close only its
//     own active streaming/stopping stream as the honest terminal run.unknown,
//     preserving the existing M1 ErrModelUnknown outcome contract. It is not
//     crash recovery and never overrides a terminal outcome; RecoverOpen
//     remains the only system path that marks an old-epoch or lost-owner
//     stream unknown.
type journalRunBackend interface {
	journal.Journal
	RunStream(ctx context.Context, scope sessioninput.Scope, runID RunID) (journal.StreamRef, error)
	FinishUnknown(ctx context.Context, fence journal.OwnerFence, stream journal.StreamRef, out journal.Outcome) (journal.FinishResult, error)
}

// Bounded failure reasons introduced by the journal-backed M1/M2 path. They
// keep the old wire reason vocabulary shaped like the legacy reasons.
const (
	reasonModelDispatchUnrecorded  = "model_dispatch_unrecorded"
	reasonProviderReplyUnrecorded  = "provider_reply_unrecorded"
	reasonToolIntentUnrecorded     = "tool_intent_unrecorded"
	reasonPolicyDecisionUnrecorded = "policy_decision_unrecorded"
	// reasonReasoningHistoryUnavailable is the bounded fail-closed reason for
	// enabled thinking + tools when an assistant round lacks non-empty
	// provider-provenance reasoning that can legally be replayed.
	reasonReasoningHistoryUnavailable = "reasoning_history_unavailable"
)

var (
	// errPolicyDecisionUnrecorded is returned by a recorded policy decision
	// face when its policy.decision fact could not be committed. The run must
	// fail closed: the decision is not recorded, so no allow may execute and no
	// deny/suspend may be reported as recorded.
	errPolicyDecisionUnrecorded = errors.New("runflow: policy decision fact not recorded")
	// errToolIntentUnrecorded is returned when the pre-action tool intent fact
	// could not be committed; the tool must not execute.
	errToolIntentUnrecorded = errors.New("runflow: tool intent fact not recorded")
)

func (s *Service) journalBacked() bool { return s.journal != nil }

// admissionFailureReason keeps the legacy synchronous-signal reason for the
// legacy path and returns the journal path's bounded admission reason.
func (s *Service) admissionFailureReason(journalReason string) string {
	if s.journalBacked() {
		return journalReason
	}
	return signalReasonAuditWriteFailed
}

// reader returns the read seam of the service. Legacy services read their
// Store; journal-backed services read the configured compatibility mirror.
func (s *Service) reader() TurnReader {
	if s.cfg.Reader != nil {
		return s.cfg.Reader
	}
	return s.cfg.Store
}

// checkJournalScope refuses a request whose trusted scope is not the scope of
// the held owner fence. The journal would refuse the write anyway; checking it
// here keeps the failure explicit and zero-write.
func (s *Service) checkJournalScope(scope sessioninput.Scope) error {
	if string(scope) != s.cfg.Fence.Scope {
		return fmt.Errorf("%w: scope does not match the journal owner fence", ErrInvalid)
	}
	return nil
}

// mapJournalError maps journal identities onto the runflow error vocabulary
// callers already classify with errors.Is.
func mapJournalError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, journal.ErrInvalid):
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	case errors.Is(err, journal.ErrConflict):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	case errors.Is(err, journal.ErrAlreadyContinued):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	case errors.Is(err, journal.ErrNotFound):
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	default:
		return err
	}
}

// journalInputPayload is the fact-plane payload of input.accepted. It carries
// the bounded metadata the legacy signal chain projects (content kind and byte
// length) plus the controlled fact-plane-only input text and model binding
// snapshot that C4 recovery needs. AuditSpec.Keys of input.accepted selects
// only the bounded metadata, so neither the text nor the binding reaches
// signal_log, run_events or the client wire.
func journalInputPayload(content sessioninput.Content, binding ModelBinding) map[string]any {
	payload := map[string]any{"kind": "reference"}
	if content.Kind == sessioninput.ContentKindBody {
		payload["kind"] = "body"
		payload["content_length"] = len(content.Text)
		// Controlled input text (C4): fact-plane only, never audited.
		payload["text"] = content.Text
	}
	// Controlled input binding (C4): the model, protocol, thinking mode/effort,
	// tool-definition digest, prompt version and binding digest the run was
	// opened under. These stay on the fact plane; AuditSpec.Keys of
	// input.accepted is unchanged.
	payload["history_schema"] = ModelHistorySchemaV1
	payload["model"] = binding.RequestedModel
	payload["protocol_version"] = binding.Protocol
	payload["thinking_mode"] = string(binding.ThinkingMode)
	payload["reasoning_effort"] = string(binding.ReasoningEffort)
	payload["tool_defs_digest"] = binding.ToolDefinitionsDigest
	payload["prompt_version"] = binding.PromptVersion
	payload["binding_digest"] = binding.Digest()
	return payload
}

// launchJournalTurn opens the turn's run stream through the journal (one
// transaction: stream + input.accepted + run.started + trace + outbox) and then
// starts the execution goroutine. The legacy Store/SignalSink path is not
// touched: exactly one write path exists for this run.
func (s *Service) launchJournalTurn(ctx context.Context, turn Turn, started EventDraft, input AdmittedInput) (StartResult, error) {
	if err := s.beginRun(); err != nil {
		return StartResult{}, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			s.wg.Done()
		}
	}()
	if replayed, found, rerr := s.lookupExistingJournalTurn(ctx, turn); rerr != nil || found {
		if rerr != nil {
			return StartResult{}, rerr
		}
		return StartResult{Turn: replayed.Turn, Replayed: true}, nil
	}
	live := s.registerLiveRun(turn)
	live.publishMu.Lock()
	res, err := s.journal.Start(s.ctx, journalStartSpec(s.cfg.Fence, s.cfg.TraceID, turn, input, s.binding))
	if err != nil {
		s.discardLiveRun(turn.RunID, live)
		if errors.Is(err, journal.ErrConflict) {
			if replayed, found, rerr := s.lookupExistingJournalTurn(ctx, turn); rerr == nil && found {
				return StartResult{Turn: replayed.Turn, Replayed: true}, nil
			}
		}
		return StartResult{}, mapJournalError(err)
	}
	if res.Replayed {
		s.discardLiveRun(turn.RunID, live)
		return s.readReplayedJournalTurn(turn, res.Stream.RunID)
	}
	s.primeLiveRun(turn, live, started, res.Stream.ID)
	live.publishMu.Unlock()

	go func() {
		defer s.wg.Done()
		s.execute(turn, live, input, nil, nil)
	}()
	handedOff = true
	return StartResult{Turn: turn}, nil
}

// registerLiveRun creates the live run state under the service context and
// publishes it in the live map before the journal start transaction.
func (s *Service) registerLiveRun(turn Turn) *liveRun {
	live := newLiveRun(s.replayLimit)
	live.ctx, live.cancelRun = context.WithCancel(s.ctx)
	live.scope = turn.Scope
	live.session = turn.SessionID
	live.inputOperationID = turn.InputOperationID
	s.mu.Lock()
	s.live[turn.RunID] = live
	s.mu.Unlock()
	return live
}

// discardLiveRun tears down a live run whose journal start did not commit. The
// caller must hold live.publishMu; it is released here in the original order.
func (s *Service) discardLiveRun(runID RunID, live *liveRun) {
	live.publishMu.Unlock()
	live.cancelRun()
	s.removeLive(runID)
}

// readReplayedJournalTurn reads the canonical turn of a replayed journal run
// and fails closed when the read model does not expose it.
func (s *Service) readReplayedJournalTurn(turn Turn, streamRunID string) (StartResult, error) {
	replayed, found, rerr := s.reader().GetTurn(s.ctx, turn.Scope, RunID(streamRunID))
	if rerr != nil {
		return StartResult{}, rerr
	}
	if !found {
		return StartResult{}, fmt.Errorf("%w: replayed run %s is not readable", ErrNotFound, streamRunID)
	}
	return StartResult{Turn: replayed.Turn, Replayed: true}, nil
}

// primeLiveRun binds the committed journal stream and primes the first
// turn.started event. The caller still holds live.publishMu.
func (s *Service) primeLiveRun(turn Turn, live *liveRun, started EventDraft, streamID string) {
	live.setJournalStreamID(streamID)
	live.prime(Event{
		RunID:   turn.RunID,
		TurnID:  turn.TurnID,
		Seq:     1,
		EventID: NewEventID(turn.RunID, 1),
		Type:    EventTurnStarted,
		At:      turn.CreatedAt,
		Payload: mustMarshalEventPayload(started.Payload),
	})
}

// journalStartSpec builds the single journal start transaction spec: stream
// plus input.accepted and run.started facts.
func journalStartSpec(fence journal.OwnerFence, traceID string, turn Turn, input AdmittedInput, binding ModelBinding) journal.StartSpec {
	return journal.StartSpec{
		Fence:              fence,
		Scope:              string(turn.Scope),
		SessionID:          string(turn.SessionID),
		TurnID:             string(turn.TurnID),
		RunID:              string(turn.RunID),
		MessageID:          string(turn.MessageID),
		RequestOperationID: turn.RequestOperationID,
		InputOperationID:   turn.InputOperationID,
		Trace:              journal.TraceSpec{ID: traceID},
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: turn.CreatedAt, Payload: journalInputPayload(input.Content, binding)},
			{Kind: journal.FactRunStarted, At: turn.CreatedAt},
		},
	}
}

// lookupExistingJournalTurn resolves an idempotent turn-start replay through
// the read model: one turn per (session, input operation) wins; a reused
// request operation for a different input is a conflict.
func (s *Service) lookupExistingJournalTurn(ctx context.Context, turn Turn) (TurnView, bool, error) {
	lookup, ok := s.reader().(TurnLookup)
	if !ok {
		return TurnView{}, false, nil
	}
	if view, found, err := lookup.FindTurnByInput(ctx, turn.Scope, turn.SessionID, turn.InputOperationID); err != nil {
		return TurnView{}, false, err
	} else if found {
		return view, true, nil
	}
	view, found, err := lookup.FindTurnByRequest(ctx, turn.Scope, turn.RequestOperationID)
	if err != nil {
		return TurnView{}, false, err
	}
	if found && view.Turn.InputOperationID != turn.InputOperationID {
		return TurnView{}, false, fmt.Errorf("%w: turn-start operation already used for another input", ErrConflict)
	}
	return view, found, nil
}

// mustMarshalEventPayload marshals the already-validated opening event
// payload; the started event payload is a map of strings and cannot fail.
func mustMarshalEventPayload(v any) json.RawMessage {
	raw, err := MarshalPayload(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return raw
}

// streamRef resolves the journal stream reference of a run. The live run
// carries its stream id from Start; anything else (for example a Stop after a
// restart) resolves it through the adapter by run id.
func (s *Service) streamRef(turn Turn, live *liveRun) (journal.StreamRef, error) {
	if live != nil {
		if id := live.journalStream(); id != "" {
			return journal.StreamRef{Kind: journal.KindRun, ID: id}, nil
		}
	}
	return s.journal.RunStream(s.ctx, turn.Scope, turn.RunID)
}

// journalAppendAndPublish commits one wire-visible fact through the journal and
// then reads the new wire event(s) from the legacy mirror (written in the same
// transaction) and publishes them. The caller holds live.publishMu, so the
// published order equals the committed event seq order.
func (s *Service) journalAppendAndPublish(turn Turn, live *liveRun, draft EventDraft, transition *Transition) (Event, error) {
	fact, err := journalFactForEvent(turn, draft, transition)
	if err != nil {
		return Event{}, err
	}
	ref, err := s.streamRef(turn, live)
	if err != nil {
		return Event{}, mapJournalError(err)
	}
	if _, err := s.journal.Record(s.ctx, s.cfg.Fence, ref, "", fact); err != nil {
		return Event{}, mapJournalError(err)
	}
	return s.publishJournalEvents(turn, live)
}

// publishJournalEvents reads the mirror events after the live window's last
// seq and publishes them; it returns the last published event. The caller
// holds live.publishMu when publishing a run that has live state.
func (s *Service) publishJournalEvents(turn Turn, live *liveRun) (Event, error) {
	if live == nil {
		return Event{}, nil
	}
	events, err := s.reader().Events(s.ctx, turn.Scope, turn.RunID, live.currentSeq())
	if err != nil {
		return Event{}, err
	}
	var last Event
	for _, ev := range events {
		live.publish(ev)
		last = ev
	}
	return last, nil
}

// journalFactForEvent maps a runflow wire event + its optional transition onto
// one closed-registry journal fact. The fact-plane payload carries both the
// wire fields and the bounded audit metadata of the registry; new fact kinds
// without a legacy wire event are never produced here.
func journalFactForEvent(turn Turn, draft EventDraft, transition *Transition) (journal.FactDraft, error) {
	fact := journal.FactDraft{At: draft.At}
	switch draft.Type {
	case EventMessageStarted:
		messageID := string(turn.MessageID)
		if transition != nil && transition.Message != nil {
			messageID = string(transition.Message.MessageID)
		}
		fact.Kind = journal.FactMessageStarted
		fact.Payload = map[string]any{"message_id": messageID}
	case EventMessageDelta:
		values, ok := stringMap(draft.Payload)
		if !ok {
			return journal.FactDraft{}, fmt.Errorf("%w: message.delta payload is malformed", ErrInvalid)
		}
		fact.Kind = journal.FactMessageDelta
		fact.Payload = map[string]any{"message_id": values["message_id"], "text": values["text"]}
	case EventMessageCompleted:
		message := Message{}
		if transition != nil && transition.Message != nil {
			message = *transition.Message
		}
		fact.Kind = journal.FactMessageCompleted
		fact.Payload = map[string]any{
			"message_id": string(message.MessageID),
			"digest":     message.Digest,
			"length":     message.Length,
			"text":       message.Text,
		}
	case EventToolCallSettled, EventToolBatchSettled:
		kind := journal.FactToolCallSettled
		if draft.Type == EventToolBatchSettled {
			kind = journal.FactToolBatchSettled
		}
		fact.Kind = kind
		fact.Payload = draft.Payload
	case EventContextCompacted:
		record, ok := draft.Payload.(compactionAppliedRecord)
		if !ok {
			return journal.FactDraft{}, fmt.Errorf("%w: context.compacted payload is malformed", ErrInvalid)
		}
		fact.Kind = journal.FactContextCompacted
		fact.Payload = journalCompactionAppliedPayload(turn, record)
	case EventContextCompactionFailed:
		record, ok := draft.Payload.(compactionFailedRecord)
		if !ok {
			return journal.FactDraft{}, fmt.Errorf("%w: context.compaction_failed payload is malformed", ErrInvalid)
		}
		fact.Kind = journal.FactContextCompactionFailed
		fact.Payload = map[string]any{
			"outcome": record.Outcome, "reason": record.Reason,
			"session_id": string(turn.SessionID), "turn_id": string(turn.TurnID),
			"duration_ms": record.DurationMS,
		}
	default:
		return journal.FactDraft{}, fmt.Errorf("%w: event %s has no journal fact mapping", ErrInvalid, draft.Type)
	}
	return fact, nil
}

// journalCompactionAppliedPayload builds the fact payload of context.compacted:
// the wire read-face record plus the bounded audit metadata the registry
// projects (never the derived summary text in the audit projection).
func journalCompactionAppliedPayload(turn Turn, record compactionAppliedRecord) map[string]any {
	segment := record.Segment
	payload := map[string]any{
		"outcome": record.Outcome, "prefix_hash": record.PrefixHash,
		"snapshot_bytes": record.SnapshotBytes, "segment": segment,
		"session_id": string(turn.SessionID), "turn_id": string(turn.TurnID),
		"kind": segment.Kind, "content_length": len(segment.Text),
		"content_sha256": DigestText(segment.Text),
		"duration_ms":    record.DurationMS,
	}
	if accounting := segment.Accounting; accounting != nil {
		if accounting.Model != "" {
			payload["model"] = accounting.Model
		}
		if usage := accounting.Usage; usage != nil {
			payload["prompt_tokens"] = usage.PromptTokens
			payload["completion_tokens"] = usage.CompletionTokens
			payload["total_tokens"] = usage.TotalTokens
		}
	}
	return payload
}

// stringMap converts the string-only map payloads of the delta events.
func stringMap(v any) (map[string]string, bool) {
	switch typed := v.(type) {
	case map[string]string:
		return typed, true
	case map[string]any:
		out := make(map[string]string, len(typed))
		for key, value := range typed {
			text, ok := value.(string)
			if !ok {
				return nil, false
			}
			out[key] = text
		}
		return out, true
	default:
		return nil, false
	}
}

// recordDispatch commits the model-dispatch admission fact before the model is
// called. On the journal path a failure means the round is not dispatched (the
// run fails closed); on the legacy path it is the synchronous signal write.
func (s *Service) recordDispatch(turn Turn, live *liveRun, chain *signalChain, attempt int) error {
	if !s.journalBacked() {
		return chain.routerDispatch(s.ctx, s.now(), attempt)
	}
	ref, err := s.streamRef(turn, live)
	if err != nil {
		return err
	}
	_, err = s.journal.Record(s.ctx, s.cfg.Fence, ref, "", journal.FactDraft{
		Kind: journal.FactModelDispatched, At: s.now(), Payload: map[string]any{
			"attempt": attempt, "binding": s.binding,
		},
	})
	return err
}

// recordReply commits the provider-reply fact of one model round. It carries
// the same bounded metadata the legacy provider_reply signal had; on the
// journal path the fact and its outbox row are one transaction. Optional
// bounded diagnostics of a classified model failure are attached on the
// non-wire fact plane only (never to the audit projection or client wire).
func (s *Service) recordReply(turn Turn, live *liveRun, chain *signalChain, attempt int, took time.Duration, result GenerateResult, genErr error) error {
	text := result.Text
	if !s.journalBacked() {
		return chain.providerReply(s.ctx, s.now(), attempt, took, text, genErr)
	}
	meta := map[string]any{"attempt": attempt, "duration_ms": took.Milliseconds()}
	status, reason := SignalStatusReceived, ""
	switch {
	case genErr == nil:
	case errors.Is(genErr, ErrStopRequested):
		status, reason = SignalStatusInterrupted, "stopped"
	default:
		status, reason = SignalStatusFailed, ModelErrorReason(genErr)
	}
	if text != "" {
		meta["content_length"] = len(text)
		meta["content_sha256"] = DigestText(text)
	}
	meta["status"] = status
	if reason != "" {
		meta["reason"] = reason
	}
	s.addControlledModelRound(meta, turn, attempt, result, genErr)
	ref, err := s.streamRef(turn, live)
	if err != nil {
		return err
	}
	_, err = s.journal.Record(s.ctx, s.cfg.Fence, ref, "", journal.FactDraft{
		Kind: journal.FactModelReplied, At: s.now(), Payload: meta,
	})
	return err
}

// recordToolIntent commits the tool-call admission fact before an admitted
// call executes (design I6). A failure means the tool is not executed.
func (s *Service) recordToolIntent(turn Turn, live *liveRun, proposal ToolProposal) error {
	ref, err := s.streamRef(turn, live)
	if err != nil {
		return err
	}
	_, err = s.journal.Record(s.ctx, s.cfg.Fence, ref, "", journal.FactDraft{
		Kind: journal.FactToolCallIntent, At: s.now(), Payload: map[string]any{
			"tool_call_id": proposal.ToolCallID, "tool": proposal.Tool,
			"tool_version": proposal.ToolVersion, "fingerprint": proposal.Fingerprint,
			"proposal_version": proposal.Version, "permit_version": proposal.PermitVersion,
		},
	})
	return err
}

// journalTerminate commits the single terminal fact through the journal. The
// terminal fact, state, terminal_seq and outbox row are one transaction; a
// projection failure later only grows the outbox gap and never rewrites this
// outcome. The commit is bounded by finishTimeout: a failure (storage, fencing,
// conflict, timeout or Close cancellation) is logged with its class, never
// silently dropped, and leaves the stream non-terminal (a later fenced recovery
// marks the old epoch unknown). The run's goroutine still exits and finishLive
// still releases its live run and subscribers.
func (s *Service) journalTerminate(turn Turn, live *liveRun, state State, outcome TurnOutcome, reason, summary string) {
	ref, err := s.streamRef(turn, live)
	if err != nil {
		log.Printf("runflow: cannot resolve the journal stream for terminal commit (class=storage)")
		return
	}
	out := journal.Outcome{
		Terminal: string(state), Reason: reason, Summary: summary,
		OpKey: journal.OpKey("runflow:finish:" + string(turn.RunID)),
	}
	live.publishMu.Lock()
	defer live.publishMu.Unlock()
	finishCtx, cancel := context.WithTimeout(s.ctx, s.finishTimeout)
	defer cancel()
	if state == StateUnknown {
		_, err = s.journal.FinishUnknown(finishCtx, s.cfg.Fence, ref, out)
	} else {
		_, err = s.journal.Finish(finishCtx, s.cfg.Fence, ref, out)
	}
	if err != nil {
		if errors.Is(err, journal.ErrAlreadyTerminal) || errors.Is(err, journal.ErrConflict) {
			log.Printf("runflow: terminal run fact was not committed; the stream already has a terminal outcome (class=conflict)")
			return
		}
		if errors.Is(err, journal.ErrFenced) || errors.Is(err, journal.ErrOwnerLost) {
			log.Printf("runflow: terminal run fact refused by owner fencing; the stream stays non-terminal (class=fenced)")
			return
		}
		if errors.Is(finishCtx.Err(), context.DeadlineExceeded) {
			log.Printf("runflow: cannot commit the terminal run fact before the finish timeout; the stream stays non-terminal (class=storage)")
			return
		}
		log.Printf("runflow: cannot commit the terminal run fact; the stream stays non-terminal (class=storage)")
		return
	}
	if _, perr := s.publishJournalEvents(turn, live); perr != nil {
		log.Printf("runflow: terminal fact committed but the live event fan-out failed (class=storage): %v", perr)
	}
}

// journalStop maps Service.Stop onto journal.RequestStop. The per-run publish
// lock is held across the commit and the mirror read so the live order matches
// the committed seq order, just like the legacy path.
func (s *Service) journalStop(ctx context.Context, scope sessioninput.Scope, runID RunID, operationID string) (StopReceipt, error) {
	if err := s.checkJournalScope(scope); err != nil {
		return StopReceipt{}, err
	}
	live := s.liveRun(runID)
	if live != nil {
		live.publishMu.Lock()
	}
	ref, err := s.journal.RunStream(ctx, scope, runID)
	if err != nil {
		if live != nil {
			live.publishMu.Unlock()
		}
		return StopReceipt{}, mapJournalError(err)
	}
	receipt, err := s.journal.RequestStop(ctx, s.cfg.Fence, ref, operationID)
	if err != nil {
		if live != nil {
			live.publishMu.Unlock()
		}
		return StopReceipt{}, mapJournalError(err)
	}
	if live != nil {
		turn := Turn{RunID: runID, Scope: scope}
		if _, perr := s.publishJournalEvents(turn, live); perr != nil {
			log.Printf("runflow: stop fact committed but the live event fan-out failed (class=storage)")
		}
		// Signal the Stop while the per-run publish lock is still held so a run
		// at the turn-start window cannot observe stopRequested=false after the
		// stopping fact committed and then hit the refused message.started path
		// without closing with a terminal state (same TOCTOU fix as the legacy
		// Stop path). signalStop acquires s.mu only, never publishMu.
		if receipt.Outcome == journal.StopRequested {
			s.signalStop(runID)
		}
		live.publishMu.Unlock()
	} else if receipt.Outcome == journal.StopRequested {
		s.signalStop(runID)
	}
	result := StopReceipt{
		RunID: runID, OperationID: operationID,
		Outcome: StopOutcome(receipt.Outcome), RequestedAt: receipt.RequestedAt,
	}
	return result, nil
}

// journalRecover is the fenced startup recovery: only streams whose
// owner_epoch is strictly older than the current fence epoch are marked
// unknown by RecoverOpen.
func (s *Service) journalRecover(ctx context.Context, scope sessioninput.Scope) (int, error) {
	if err := s.checkJournalScope(scope); err != nil {
		return 0, err
	}
	return s.journal.RecoverOpen(ctx, s.cfg.Fence, s.now())
}

// currentSeq returns the last live wire event seq of the run.
func (l *liveRun) currentSeq() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastSeq
}

// setJournalStreamID records the journal stream id of a live run. It is set
// once before the execution goroutine starts.
func (l *liveRun) setJournalStreamID(id string) {
	l.mu.Lock()
	l.journalStreamID = id
	l.mu.Unlock()
}

// journalStream returns the journal stream id of the live run, if known.
func (l *liveRun) journalStream() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.journalStreamID
}
