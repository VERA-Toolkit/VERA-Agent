// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// Explicit-continue failure classes (SL2-a disconnect retry, plan A).
const (
	resumeReasonInterrupted           = "interrupted"
	retryableFailureProviderTransport = "provider_transport_error"
)

// retryableRunFailures is the closed compile-time allowlist of failed-run
// reasons that may be explicitly continued (DR-01). There is no runtime
// configuration and no provider/message input: only the exact structured
// transport classification qualifies. Every other failure reason stays
// read-only.
var retryableRunFailures = map[string]bool{
	retryableFailureProviderTransport: true,
}

func isRetryableRunFailure(reason string) bool { return retryableRunFailures[reason] }

// terminalReasonPayload decodes the bounded reason of a terminal run fact.
type terminalReasonPayload struct {
	Reason string `json:"reason"`
}

// terminalResumeReason returns the normalized resume_reason of one validated
// predecessor segment: "interrupted" for a terminal unknown(interrupted) run
// and the bounded run.failed reason for a failed run.
func terminalResumeReason(segment *lineageSegment) (string, error) {
	if segment == nil || len(segment.facts) == 0 {
		return "", continueError(ErrUncleanCheckpoint, "predecessor stream has no facts")
	}
	last := segment.facts[len(segment.facts)-1]
	switch segment.view.State {
	case journal.StateUnknown:
		if last.Kind != journal.FactRunUnknown {
			return "", continueError(ErrUncleanCheckpoint, "predecessor does not end in run.unknown")
		}
		var payload terminalReasonPayload
		if json.Unmarshal(last.Payload, &payload) != nil || payload.Reason != resumeReasonInterrupted {
			return "", continueError(ErrNotContinuable, "run.unknown reason is not interrupted")
		}
		return resumeReasonInterrupted, nil
	case journal.StateFailed:
		if last.Kind != journal.FactRunFailed {
			return "", continueError(ErrUncleanCheckpoint, "predecessor does not end in run.failed")
		}
		var payload terminalReasonPayload
		if json.Unmarshal(last.Payload, &payload) != nil || payload.Reason == "" {
			return "", continueError(ErrUncleanCheckpoint, "run.failed reason is missing")
		}
		return payload.Reason, nil
	default:
		return "", continueError(ErrNotContinuable, "predecessor state is %s, not a continuable terminal", segment.view.State)
	}
}

// decodeStrictDispatch checks the raw model.dispatched payload of a failed
// stream or its accepted prefix: both attempt and binding must be explicitly
// present, well typed, valid and equal to the expected ones. The lenient
// history decoder skips a missing binding, so this check cannot reuse it.
func decodeStrictDispatch(payload json.RawMessage, expectedAttempt int, binding ModelBinding) error {
	var raw struct {
		Attempt *int          `json:"attempt"`
		Binding *ModelBinding `json:"binding"`
	}
	if err := decodeStrictHistory(payload, &raw); err != nil {
		return continueError(ErrUncleanCheckpoint, "model.dispatched payload is malformed: %v", err)
	}
	if raw.Attempt == nil || *raw.Attempt != expectedAttempt {
		return continueError(ErrUncleanCheckpoint, "model.dispatched attempt is missing or out of sequence")
	}
	if raw.Binding == nil {
		return continueError(ErrUncleanCheckpoint, "model.dispatched has no explicit binding")
	}
	if err := raw.Binding.Validate(); err != nil {
		return continueError(ErrLineageMismatch, "model.dispatched binding is invalid: %v", err)
	}
	if *raw.Binding != binding {
		return continueError(ErrLineageMismatch, "model.dispatched binding differs from the run binding")
	}
	return nil
}

// strictFailedReplyRequired are the raw model.replied keys the current writer
// always persists for a failed transport reply. A missing key is rejected
// instead of being defaulted by the lenient history decoder.
var strictFailedReplyRequired = []string{
	"history_schema", "history_status", "message_id", "round", "attempt",
	"duration_ms", "status", "reason", "content", "finish_reason", "binding",
	"reasoning_state", "usage_status",
}

// decodeStrictFailedReply strictly validates the failed attempt's raw
// model.replied payload (C4/MF-3). It never normalizes a missing
// history_status, never accepts tool calls or a finish reason, and proves the
// round identity, message id, binding, content metadata, reasoning shape and
// usage consistency before the round could be mistaken for accepted history.
func decodeStrictFailedReply(payload json.RawMessage, expectedAttempt int, terminalReason string, segment *lineageSegment, binding ModelBinding) (ModelRound, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied payload is not an object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied payload is malformed")
	}
	if _, present := fields["history_schema"]; !present {
		return ModelRound{}, continueError(ErrLegacyHistoryUnavailable, "failed model.replied has no history_schema")
	}
	for _, key := range strictFailedReplyRequired {
		if _, present := fields[key]; !present {
			return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied is missing %s", key)
		}
	}
	if raw, present := fields["tool_calls"]; present {
		value := bytes.TrimSpace(raw)
		if len(value) == 0 || value[0] != '[' {
			return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied tool_calls is not an array")
		}
	}
	var body replyHistoryPayload
	if err := decodeStrictHistory(payload, &body); err != nil {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied payload is malformed: %v", err)
	}
	if err := validateFailedReplyIdentity(&body, expectedAttempt, terminalReason, segment, binding); err != nil {
		return ModelRound{}, err
	}
	if len(body.ToolCalls) != 0 {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied carries tool calls")
	}
	if body.FinishReason != "" {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied finish_reason is not empty")
	}
	if err := validateFailedReplyContent(fields, &body); err != nil {
		return ModelRound{}, err
	}
	if err := validateFailedReplyUsage(fields, &body); err != nil {
		return ModelRound{}, err
	}
	round := ModelRound{
		Attempt: body.Attempt, Round: *body.Round, MessageID: MessageID(body.MessageID),
		HistoryStatus: HistoryStatusIncomplete, Content: body.Content,
		FinishReason: body.FinishReason, Binding: *body.Binding,
		ServedModel: body.ServedModel, SystemFingerprint: body.SystemFingerprint,
		Status: body.Status, Reason: body.Reason,
	}
	if err := applyRoundReasoning(&round, &body); err != nil {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied reasoning fields are invalid: %v", err)
	}
	if err := applyRoundUsage(&round, &body); err != nil {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied usage fields are invalid: %v", err)
	}
	if err := applyRoundDiagnostics(&round, &body); err != nil {
		return ModelRound{}, continueError(ErrUncleanCheckpoint, "failed model.replied diagnostics are invalid: %v", err)
	}
	return round, nil
}

// validateFailedReplyIdentity checks the required identity and closed state
// fields of a strict failed reply.
func validateFailedReplyIdentity(body *replyHistoryPayload, expectedAttempt int, terminalReason string, segment *lineageSegment, binding ModelBinding) error {
	if body.HistorySchema != ModelHistorySchemaV1 {
		return continueError(ErrUncleanCheckpoint, "failed model.replied history_schema is not %s", ModelHistorySchemaV1)
	}
	if body.HistoryStatus != HistoryStatusIncomplete {
		return continueError(ErrUncleanCheckpoint, "failed model.replied must carry an explicit incomplete history_status")
	}
	if body.Status != SignalStatusFailed {
		return continueError(ErrUncleanCheckpoint, "failed model.replied status is not failed")
	}
	if body.Reason == "" || body.Reason != terminalReason || !isRetryableRunFailure(body.Reason) {
		return continueError(ErrUncleanCheckpoint, "failed model.replied reason does not match the retryable terminal reason")
	}
	if body.Round == nil || *body.Round < 0 || body.Attempt < 1 || *body.Round != body.Attempt-1 || body.Attempt != expectedAttempt {
		return continueError(ErrUncleanCheckpoint, "failed model.replied round/attempt identity is invalid")
	}
	if body.MessageID == "" || body.MessageID != string(segment.view.MessageID) {
		return continueError(ErrUncleanCheckpoint, "failed model.replied message_id does not match the stream message")
	}
	if body.Binding == nil {
		return continueError(ErrUncleanCheckpoint, "failed model.replied has no binding")
	}
	if err := body.Binding.Validate(); err != nil {
		return continueError(ErrLineageMismatch, "failed model.replied binding is invalid: %v", err)
	}
	if *body.Binding != binding || *body.Binding != segment.binding {
		return continueError(ErrLineageMismatch, "failed model.replied binding differs from the predecessor input/current binding")
	}
	return nil
}

// validateFailedReplyContent requires the optional text metadata to be absent
// for an empty partial text and to match the exact partial content otherwise.
func validateFailedReplyContent(fields map[string]json.RawMessage, body *replyHistoryPayload) error {
	_, hasLength := fields["content_length"]
	_, hasDigest := fields["content_sha256"]
	if body.Content == "" {
		if hasLength || hasDigest {
			return continueError(ErrUncleanCheckpoint, "failed model.replied carries content metadata without content")
		}
		return nil
	}
	if !hasLength || !hasDigest {
		return continueError(ErrUncleanCheckpoint, "failed model.replied content metadata is missing")
	}
	if body.ContentLength != int64(len(body.Content)) || body.ContentSHA256 != DigestText(body.Content) {
		return continueError(ErrUncleanCheckpoint, "failed model.replied content metadata does not match its content")
	}
	return nil
}

// validateFailedReplyUsage enforces usage_status/usage consistency: reported
// requires a usage object (checked again by applyRoundUsage), unknown and
// unsettled must not carry one — never a zero-filled or merged usage.
func validateFailedReplyUsage(fields map[string]json.RawMessage, body *replyHistoryPayload) error {
	_, hasUsage := fields["usage"]
	switch body.UsageStatus {
	case UsageStatusReported:
		if !hasUsage || body.Usage == nil {
			return continueError(ErrUncleanCheckpoint, "failed model.replied reported usage has no usage object")
		}
	case UsageStatusUnknown, UsageStatusUnsettled:
		if hasUsage {
			return continueError(ErrUncleanCheckpoint, "failed model.replied carries usage inconsistent with its usage_status")
		}
	default:
		return continueError(ErrUncleanCheckpoint, "failed model.replied has an unknown usage_status")
	}
	return nil
}

// locateFailedTail validates the exact whitelist of the failed attempt from
// the LAST model.dispatched D to the final fact (C4): exactly one D first, one
// model.replied R after optional message.delta facts, an optional single
// message.completed after R and run.failed last. Anything else is refused.
func locateFailedTail(facts []journal.Fact) (dispatchIdx, replyIdx int, err error) {
	dispatchIdx = -1
	for i := len(facts) - 1; i >= 0; i-- {
		if facts[i].Kind == journal.FactModelDispatched {
			dispatchIdx = i
			break
		}
	}
	if dispatchIdx < 0 {
		return 0, 0, continueError(ErrUncleanCheckpoint, "failed stream has no model.dispatched fact")
	}
	seenReplied, seenCompleted := false, false
	last := len(facts) - 1
	for i := dispatchIdx; i < len(facts); i++ {
		kind := facts[i].Kind
		switch {
		case i == dispatchIdx:
			if kind != journal.FactModelDispatched {
				return 0, 0, continueError(ErrUncleanCheckpoint, "failed tail does not start with model.dispatched")
			}
		case kind == journal.FactModelDispatched:
			return 0, 0, continueError(ErrUncleanCheckpoint, "failed tail carries more than one model.dispatched")
		case kind == journal.FactModelReplied:
			if seenReplied || seenCompleted {
				return 0, 0, continueError(ErrUncleanCheckpoint, "failed tail carries an extra or misplaced model.replied")
			}
			seenReplied = true
			replyIdx = i
		case kind == journal.FactMessageDelta:
			if seenReplied {
				return 0, 0, continueError(ErrUncleanCheckpoint, "failed tail carries message.delta after model.replied")
			}
		case kind == journal.FactMessageCompleted:
			if !seenReplied || seenCompleted {
				return 0, 0, continueError(ErrUncleanCheckpoint, "failed tail carries an extra or misplaced message.completed")
			}
			seenCompleted = true
		case kind == journal.FactRunFailed:
			if i != last {
				return 0, 0, continueError(ErrUncleanCheckpoint, "run.failed is not the last fact")
			}
		default:
			return 0, 0, continueError(ErrUncleanCheckpoint, "failed tail carries forbidden fact kind %s", kind)
		}
	}
	if !seenReplied {
		return 0, 0, continueError(ErrUncleanCheckpoint, "failed tail has model.dispatched without model.replied")
	}
	if facts[last].Kind != journal.FactRunFailed {
		return 0, 0, continueError(ErrUncleanCheckpoint, "failed stream does not end in run.failed")
	}
	return dispatchIdx, replyIdx, nil
}

// validateFailedCheckpoint enforces C3/C4/C5 for a terminal failed segment: the
// run.failed reason is in the closed retryable allowlist, the failed attempt
// tail is the strict whitelist with strictly decoded raw payloads, every
// earlier round is an accepted complete settled tool round, and zero accepted
// rounds is legal only with the controlled input binding and no tool facts.
func validateFailedCheckpoint(segment *lineageSegment, acceptedBase int, binding ModelBinding) ([]ModelRound, []ToolBatchSummary, error) {
	view, facts := segment.view, segment.facts
	if view.State != journal.StateFailed {
		return nil, nil, continueError(ErrNotContinuable, "predecessor state is %s, not failed", view.State)
	}
	if len(facts) == 0 {
		return nil, nil, continueError(ErrUncleanCheckpoint, "predecessor stream has no facts")
	}
	last := facts[len(facts)-1]
	if last.Kind != journal.FactRunFailed || view.TerminalSeq != last.Seq {
		return nil, nil, continueError(ErrUncleanCheckpoint, "predecessor does not end in its terminal run.failed fact")
	}
	var terminal terminalReasonPayload
	if json.Unmarshal(last.Payload, &terminal) != nil || terminal.Reason == "" {
		return nil, nil, continueError(ErrUncleanCheckpoint, "run.failed payload has no bounded reason")
	}
	if !isRetryableRunFailure(terminal.Reason) {
		return nil, nil, continueError(ErrNotContinuable, "run.failed reason is not in the retryable allowlist")
	}
	for _, fact := range facts {
		if fact.Kind == journal.FactRunStopping {
			return nil, nil, continueError(ErrUncleanCheckpoint, "predecessor recorded run.stopping")
		}
	}
	dispatchIdx, replyIdx, err := locateFailedTail(facts)
	if err != nil {
		return nil, nil, err
	}
	rounds := segment.history.Rounds
	if len(rounds) == 0 {
		return nil, nil, continueError(ErrUncleanCheckpoint, "failed stream has no reconstructed model reply")
	}
	expectedAttempt := acceptedBase + len(rounds)
	if err := decodeStrictDispatch(facts[dispatchIdx].Payload, expectedAttempt, binding); err != nil {
		return nil, nil, err
	}
	strictRound, err := decodeStrictFailedReply(facts[replyIdx].Payload, expectedAttempt, terminal.Reason, segment, binding)
	if err != nil {
		return nil, nil, err
	}
	if !reflect.DeepEqual(strictRound, rounds[len(rounds)-1]) {
		return nil, nil, continueError(ErrUncleanCheckpoint, "failed model.replied fact disagrees with the reconstructed history")
	}
	accepted := rounds[:len(rounds)-1]
	return validateFailedAcceptedPrefix(segment, facts[:dispatchIdx], accepted, acceptedBase, binding)
}

// validateFailedAcceptedPrefix validates the facts before the failed tail and
// returns the accepted rounds/batches (empty for a zero-accepted run).
func validateFailedAcceptedPrefix(segment *lineageSegment, prefix []journal.Fact, accepted []ModelRound, acceptedBase int, binding ModelBinding) ([]ModelRound, []ToolBatchSummary, error) {
	scan, err := scanAcceptedPrefixFacts(prefix)
	if err != nil {
		return nil, nil, err
	}
	if scan.sawStopping {
		return nil, nil, continueError(ErrUncleanCheckpoint, "predecessor recorded run.stopping")
	}
	if err := validateFailedPrefixEnvelope(segment, prefix); err != nil {
		return nil, nil, err
	}
	if len(accepted) == 0 {
		if scan.dispatched != 0 || scan.replied != 0 || len(scan.intents) != 0 || scan.settledFacts != 0 || len(scan.batches) != 0 {
			return nil, nil, continueError(ErrUncleanCheckpoint, "zero accepted rounds carry model or tool facts")
		}
		return nil, nil, nil
	}
	if scan.dispatched != len(accepted) || scan.replied != len(accepted) || len(scan.batches) != len(accepted) {
		return nil, nil, continueError(ErrUncleanCheckpoint, "accepted prefix dispatch/batch facts do not match its rounds")
	}
	return validateAcceptedPrefixRounds(segment, prefix, accepted, scan, acceptedBase, binding)
}

// validateFailedPrefixEnvelope rejects facts that cannot precede a failed
// attempt: message.completed belongs only after the failed reply, message.started
// precedes every dispatch, and context compaction only follows a completed run.
func validateFailedPrefixEnvelope(segment *lineageSegment, prefix []journal.Fact) error {
	opening := 2
	if segment.resumed != nil {
		opening = 3
	}
	started, dispatched := false, false
	for i := opening; i < len(prefix); i++ {
		switch prefix[i].Kind {
		case journal.FactMessageStarted:
			if started || dispatched {
				return continueError(ErrUncleanCheckpoint, "failed prefix has a misplaced or duplicate message.started")
			}
			started = true
		case journal.FactMessageDelta:
			if !dispatched {
				return continueError(ErrUncleanCheckpoint, "failed prefix has message.delta before a model dispatch")
			}
		case journal.FactMessageCompleted:
			return continueError(ErrUncleanCheckpoint, "failed prefix has message.completed before the failed reply")
		case journal.FactModelDispatched:
			dispatched = true
		case journal.FactModelReplied, journal.FactToolCallIntent, journal.FactToolCallSettled, journal.FactToolBatchSettled:
		case journal.FactContextCompacted, journal.FactContextCompactionFailed:
			return continueError(ErrUncleanCheckpoint, "failed prefix carries a context compaction fact")
		default:
			return continueError(ErrUncleanCheckpoint, "failed prefix carries unexpected fact kind %s", prefix[i].Kind)
		}
	}
	if len(prefix) < opening || prefix[0].Kind != journal.FactInputAccepted || prefix[1].Kind != journal.FactRunStarted {
		return continueError(ErrUncleanCheckpoint, "failed prefix does not open with input.accepted and run.started")
	}
	if segment.resumed != nil && (len(prefix) < 3 || prefix[2].Kind != journal.FactRunResumed) {
		return continueError(ErrUncleanCheckpoint, "failed prefix has a misplaced run.resumed fact")
	}
	return nil
}

// validateAcceptedPrefixRounds checks every accepted round against the clean
// round rules (complete received tool reply, non-empty paired settled batch),
// its consecutive attempt/round identity, unique batch ids, strict dispatch
// payloads, and the complete-history binding/reasoning rules. The failed reply
// is deliberately excluded from the reconstructed history.
func validateAcceptedPrefixRounds(segment *lineageSegment, prefix []journal.Fact, accepted []ModelRound, scan *checkpointScan, acceptedBase int, binding ModelBinding) ([]ModelRound, []ToolBatchSummary, error) {
	totalCalls := 0
	seenBatch := make(map[string]bool, len(accepted))
	for index := range accepted {
		round := accepted[index]
		expectedAttempt := acceptedBase + index + 1
		if round.Attempt != expectedAttempt || round.Round != expectedAttempt-1 {
			return nil, nil, continueError(ErrUncleanCheckpoint, "accepted round %d attempt/round is not consecutive", index)
		}
		if round.HistoryStatus != HistoryStatusComplete || round.Status != SignalStatusReceived || round.Reason != "" {
			return nil, nil, continueError(ErrUncleanCheckpoint, "accepted round %d is not a complete received reply", index)
		}
		if round.FinishReason != "tool_calls" {
			return nil, nil, continueError(ErrUncleanCheckpoint, "accepted round %d is not a tool-call continuation round", index)
		}
		if err := validateCleanRound(index, round, scan.batches); err != nil {
			return nil, nil, err
		}
		if round.BatchID == "" || seenBatch[round.BatchID] {
			return nil, nil, continueError(ErrUncleanCheckpoint, "accepted round %d batch id is missing or repeated", index)
		}
		seenBatch[round.BatchID] = true
		totalCalls += len(round.ToolCalls)
	}
	if scan.settledFacts != totalCalls {
		return nil, nil, continueError(ErrUncleanCheckpoint, "settled tool call count does not match the accepted calls")
	}
	if len(scan.intents) != len(scan.settled) {
		return nil, nil, continueError(ErrUncleanCheckpoint, "tool intents and settled records do not pair one-to-one")
	}
	for id, count := range scan.intents {
		if scan.settled[id] != count {
			return nil, nil, continueError(ErrUncleanCheckpoint, "tool intent %s is not exactly settled", id)
		}
	}
	dispatchIndex := 0
	for _, fact := range prefix {
		if fact.Kind != journal.FactModelDispatched {
			continue
		}
		if err := decodeStrictDispatch(fact.Payload, acceptedBase+dispatchIndex+1, binding); err != nil {
			return nil, nil, err
		}
		dispatchIndex++
	}
	prefixHistory := segment.history
	prefixHistory.Rounds = accepted
	if err := prefixHistory.VerifyBinding(binding); err != nil {
		if errors.Is(err, ErrModelHistoryUnavailable) {
			return nil, nil, continueError(ErrLegacyHistoryUnavailable, "%v", err)
		}
		return nil, nil, continueError(ErrLineageMismatch, "accepted controlled history is unusable: %v", err)
	}
	batches, err := prefixHistory.ToolBatches()
	if err != nil {
		return nil, nil, continueError(ErrLegacyHistoryUnavailable, "accepted tool history is unavailable: %v", err)
	}
	if len(batches) != len(accepted) {
		return nil, nil, continueError(ErrUncleanCheckpoint, "accepted tool batches do not match the accepted rounds")
	}
	return accepted, batches, nil
}
