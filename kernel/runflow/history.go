// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// modelHistoryToolCall is the persisted original tool call of one assistant
// round. Arguments is kept as the exact JSON text the model produced (not a
// re-encoded object) so the replay is byte-for-byte the same tool call.
type modelHistoryToolCall struct {
	ToolCallID string `json:"tool_call_id"`
	Tool       string `json:"tool"`
	Arguments  string `json:"arguments"`
}

func modelHistoryToolCalls(calls []ToolCall) []modelHistoryToolCall {
	out := make([]modelHistoryToolCall, 0, len(calls))
	for _, call := range calls {
		out = append(out, modelHistoryToolCall{
			ToolCallID: call.ToolCallID, Tool: call.Tool, Arguments: string(call.Arguments),
		})
	}
	return out
}

// addControlledModelRound adds the per-round controlled model history to the
// model.replied fact-plane payload. AuditSpec.Keys of that fact selects only
// bounded metadata, so reasoning/content/tool_calls never reach signal_log;
// the fact is non-wire, so they never reach run_events either. Disabled runs
// never persist reasoning even if a model returns it.
func (s *Service) addControlledModelRound(meta map[string]any, turn Turn, attempt int, result GenerateResult, genErr error) {
	if !s.thinking.Enabled() {
		// C8: disabled runs never persist reasoning or its token breakdown,
		// even if a loose model returned reasoning despite the snapshot.
		result.ReasoningContent, result.ReasoningPresent, result.ReasoningProvenance = "", false, ""
		if result.Usage != nil {
			sanitized := cloneTokenUsage(result.Usage)
			sanitized.ReasoningTokens = nil
			result.Usage = sanitized
		}
	}
	meta["history_schema"] = ModelHistorySchemaV1
	// Only a successfully received, complete reply may be replayed later. A
	// failed, interrupted, aborted or finish-less round is recorded for
	// diagnostics but is never usable controlled history. An enabled tool
	// round whose reasoning is absent/empty/unprovenanced is also incomplete:
	// its reply may be present-empty (persisted faithfully) but it cannot be
	// replayed and the run fails before executing tools.
	historyStatus := HistoryStatusIncomplete
	if s.completeHistoryReply(result, genErr) {
		historyStatus = HistoryStatusComplete
	}
	meta["history_status"] = historyStatus
	meta["message_id"] = string(turn.MessageID)
	meta["round"] = attempt - 1
	meta["content"] = result.Text
	meta["finish_reason"] = result.FinishReason
	meta["binding"] = s.binding
	if len(result.ToolCalls) > 0 {
		meta["tool_calls"] = modelHistoryToolCalls(result.ToolCalls)
	}
	if result.ServedModel != "" {
		meta["served_model"] = result.ServedModel
	}
	if result.SystemFingerprint != "" {
		meta["system_fingerprint"] = result.SystemFingerprint
	}
	if s.thinking.Enabled() && providerPresentReasoning(result) {
		meta["reasoning_content"] = result.ReasoningContent
		meta["reasoning_state"] = ReasoningStatePresent
		meta["reasoning_provenance"] = ReasoningProvenanceProvider
	} else if s.thinking.Enabled() {
		meta["reasoning_state"] = ReasoningStateAbsent
	} else {
		meta["reasoning_state"] = ReasoningStateDisabled
	}
	status := normalizedUsageStatus(result, genErr)
	meta["usage_status"] = string(status)
	if status == UsageStatusReported && result.Usage != nil {
		meta["usage"] = cloneTokenUsage(result.Usage)
	}
	// A classified model failure may carry already-validated bounded
	// response-field diagnostics. They stay on the non-wire fact plane:
	// AuditSpec.Keys of model.replied does not select this key.
	if diagnostics := ModelErrorDiagnostics(genErr); len(diagnostics) > 0 {
		meta["diagnostics"] = diagnostics
	}
}

// completeHistoryReply reports whether one model reply is a complete,
// replayable controlled reply: no error, a finish reason matching the
// tool-call shape, and for an enabled tool round a non-empty
// provider-provenance reasoning value. A non-tool final round may be
// present-empty and still complete.
func (s *Service) completeHistoryReply(result GenerateResult, genErr error) bool {
	if genErr != nil || !isCompleteReplyShape(result.FinishReason, len(result.ToolCalls)) {
		return false
	}
	if s.thinking.Enabled() && len(result.ToolCalls) > 0 && !usableProviderReasoning(result) {
		return false
	}
	return true
}

// normalizedUsageStatus keeps reported/unknown/unsettled honest. A missing or
// failed call is never turned into a reported zero.
func normalizedUsageStatus(result GenerateResult, genErr error) UsageStatus {
	switch result.UsageStatus {
	case UsageStatusReported:
		if result.Usage == nil {
			return UsageStatusUnknown
		}
		return UsageStatusReported
	case UsageStatusUnknown, UsageStatusUnsettled:
		return result.UsageStatus
	}
	if result.Usage != nil {
		return UsageStatusReported
	}
	if genErr != nil {
		return UsageStatusUnsettled
	}
	return UsageStatusUnknown
}

// ModelRound is one controlled assistant round restored from the journal
// fact-plane. Legacy is true for an old model.replied fact that predates the
// controlled history schema; such a round is never reused or backfilled.
type ModelRound struct {
	Attempt             int
	Round               int
	MessageID           MessageID
	HistoryStatus       string
	Content             string
	ReasoningContent    string
	ReasoningPresent    bool
	ReasoningState      string
	ReasoningProvenance string
	ToolCalls           []ToolCall
	ToolResults         []ToolCallResult
	BatchID             string
	BatchPartial        bool
	FinishReason        string
	UsageStatus         UsageStatus
	Usage               *TokenUsage
	Binding             ModelBinding
	ServedModel         string
	SystemFingerprint   string
	Status              string
	Reason              string
	// Diagnostics is the optional bounded metadata of rejected Router response
	// fields on a failed/interrupted round. Raw field values are never present.
	Diagnostics []ModelDiagnostic
	Legacy      bool
}

// ModelHistory is the pure-read reconstruction of one run's controlled model
// history from the journal stream and its facts. It is the basis a future
// recovery endpoint can use to rebuild the same-run ToolBatches and request
// binding before continuing; this slice exposes no HTTP recovery surface.
type ModelHistory struct {
	StreamID       string
	RunID          RunID
	TurnID         TurnID
	MessageID      MessageID
	Binding        ModelBinding
	BindingPresent bool
	Legacy         bool
	Rounds         []ModelRound
}

// ReadModelHistory is a pure read of the controlled model history of one run:
// it resolves the run stream and reads its facts; it never writes, dispatches
// a model or executes a tool.
func (s *Service) ReadModelHistory(ctx context.Context, scope sessioninput.Scope, runID RunID) (ModelHistory, error) {
	if !s.journalBacked() {
		return ModelHistory{}, fmt.Errorf("%w: controlled model history requires the journal-backed path", ErrInvalid)
	}
	if err := s.checkJournalScope(scope); err != nil {
		return ModelHistory{}, err
	}
	if runID == "" {
		return ModelHistory{}, fmt.Errorf("%w: run id is required", ErrInvalid)
	}
	ref, err := s.journal.RunStream(ctx, scope, runID)
	if err != nil {
		return ModelHistory{}, mapJournalError(err)
	}
	stream, err := s.journal.Get(ctx, ref)
	if err != nil {
		return ModelHistory{}, mapJournalError(err)
	}
	facts, err := s.journal.Facts(ctx, ref, 0)
	if err != nil {
		return ModelHistory{}, mapJournalError(err)
	}
	history, err := BuildModelHistory(stream, facts)
	if err != nil {
		return ModelHistory{}, err
	}
	return history, nil
}

// dispatchBindingPayload is the controlled binding fragment of model.dispatched.
type dispatchBindingPayload struct {
	Attempt int           `json:"attempt"`
	Binding *ModelBinding `json:"binding"`
}

// replyHistoryPayload is the strict v1 shape of the controlled fields carried
// on model.replied. It includes the pre-existing bounded metadata keys so the
// strict decoder accepts facts written by the current code.
type replyHistoryPayload struct {
	HistorySchema       string                 `json:"history_schema"`
	HistoryStatus       string                 `json:"history_status"`
	MessageID           string                 `json:"message_id"`
	Round               *int                   `json:"round"`
	Attempt             int                    `json:"attempt"`
	DurationMS          int64                  `json:"duration_ms"`
	Status              string                 `json:"status"`
	Reason              string                 `json:"reason"`
	ContentLength       int64                  `json:"content_length"`
	ContentSHA256       string                 `json:"content_sha256"`
	Content             string                 `json:"content"`
	FinishReason        string                 `json:"finish_reason"`
	ToolCalls           []modelHistoryToolCall `json:"tool_calls"`
	ReasoningContent    *string                `json:"reasoning_content"`
	ReasoningState      string                 `json:"reasoning_state"`
	ReasoningProvenance string                 `json:"reasoning_provenance"`
	UsageStatus         UsageStatus            `json:"usage_status"`
	Usage               *TokenUsage            `json:"usage"`
	Binding             *ModelBinding          `json:"binding"`
	ServedModel         string                 `json:"served_model"`
	SystemFingerprint   string                 `json:"system_fingerprint"`
	// Diagnostics is the optional raw JSON of the bounded response-field
	// diagnostics array. It is decoded and validated separately so an explicit
	// null or a non-array is rejected while an absent key stays compatible.
	Diagnostics json.RawMessage `json:"diagnostics"`
}

type replyDiagnosticPayload struct {
	Path   *string `json:"path"`
	Length *int64  `json:"length"`
	SHA256 *string `json:"sha256"`
}

type toolCallSettledHistory struct {
	BatchID string          `json:"batch_id"`
	Result  json.RawMessage `json:"result"`
}

type toolBatchHistory struct {
	BatchID string `json:"batch_id"`
	Round   int    `json:"round"`
	Partial bool   `json:"partial"`
}

// BuildModelHistory is the pure reconstruction function over a run stream and
// its journal facts. It fails closed on schema drift, a binding mismatch or
// malformed controlled fields, and marks old model.replied facts as legacy.
func BuildModelHistory(stream journal.StreamView, facts []journal.Fact) (ModelHistory, error) {
	if stream.Kind != "" && stream.Kind != journal.KindRun {
		return ModelHistory{}, fmt.Errorf("%w: model history requires a run stream", ErrInvalid)
	}
	if len(facts) > maxModelHistoryFacts {
		return ModelHistory{}, fmt.Errorf("%w: %w: model history has too many facts", ErrInvalid, ErrModelHistoryUnavailable)
	}
	totalBytes := 0
	for _, fact := range facts {
		totalBytes += len(fact.Payload)
		if totalBytes > maxModelHistoryBytes {
			return ModelHistory{}, fmt.Errorf("%w: %w: model history exceeds the payload bound", ErrInvalid, ErrModelHistoryUnavailable)
		}
	}
	history := ModelHistory{
		StreamID: stream.ID, RunID: RunID(stream.RunID), TurnID: TurnID(stream.TurnID),
		MessageID: MessageID(stream.MessageID),
	}
	resultsByBatch := make(map[string][]ToolCallResult)
	batchMeta := make(map[int]toolBatchHistory)
	sawMessages := false
	sawToolBatch := false
	for _, fact := range facts {
		switch fact.Kind {
		case journal.FactModelDispatched:
			if err := applyDispatchBinding(&history, fact.Payload); err != nil {
				return ModelHistory{}, err
			}
		case journal.FactModelReplied:
			round, err := decodeModelRound(&history, fact.Payload)
			if err != nil {
				return ModelHistory{}, err
			}
			if len(history.Rounds) >= maxModelHistoryRounds {
				return ModelHistory{}, fmt.Errorf("%w: %w: model history has too many rounds", ErrInvalid, ErrModelHistoryUnavailable)
			}
			history.Rounds = append(history.Rounds, round)
		case journal.FactToolCallSettled:
			var record toolCallSettledHistory
			if err := json.Unmarshal(fact.Payload, &record); err != nil || record.BatchID == "" || len(record.Result) == 0 {
				return ModelHistory{}, fmt.Errorf("%w: malformed tool_call.settled history fact", ErrInvalid)
			}
			var result ToolCallResult
			if err := json.Unmarshal(record.Result, &result); err != nil {
				return ModelHistory{}, fmt.Errorf("%w: malformed settled tool result", ErrInvalid)
			}
			resultsByBatch[record.BatchID] = append(resultsByBatch[record.BatchID], result)
		case journal.FactToolBatchSettled:
			sawToolBatch = true
			var batch toolBatchHistory
			if err := json.Unmarshal(fact.Payload, &batch); err != nil || batch.BatchID == "" || batch.Round < 1 {
				return ModelHistory{}, fmt.Errorf("%w: malformed tool_batch.settled history fact", ErrInvalid)
			}
			if _, duplicate := batchMeta[batch.Round]; duplicate {
				return ModelHistory{}, fmt.Errorf("%w: duplicate tool_batch.settled round %d", ErrInvalid, batch.Round)
			}
			batchMeta[batch.Round] = batch
		case journal.FactMessageDelta, journal.FactMessageCompleted:
			sawMessages = true
		}
	}
	attachToolBatches(&history, batchMeta, resultsByBatch)
	if err := validateHistoryToolPairing(&history, batchMeta, resultsByBatch); err != nil {
		return ModelHistory{}, err
	}
	if len(history.Rounds) == 0 && (sawToolBatch || sawMessages) {
		history.Legacy = true
	}
	return history, nil
}

func applyDispatchBinding(history *ModelHistory, payload json.RawMessage) error {
	var dispatched dispatchBindingPayload
	if err := decodeStrictHistory(payload, &dispatched); err != nil {
		return fmt.Errorf("%w: malformed model.dispatched history fact", ErrInvalid)
	}
	if dispatched.Binding == nil {
		return nil
	}
	if err := dispatched.Binding.Validate(); err != nil {
		return err
	}
	if history.BindingPresent {
		if history.Binding != *dispatched.Binding {
			return fmt.Errorf("%w: %w: model.dispatched binding changed within one run", ErrInvalid, ErrModelHistoryUnavailable)
		}
		return nil
	}
	history.Binding = *dispatched.Binding
	history.BindingPresent = true
	return nil
}

func decodeModelRound(history *ModelHistory, payload json.RawMessage) (ModelRound, error) {
	var head struct {
		HistorySchema string `json:"history_schema"`
		Attempt       int    `json:"attempt"`
		Status        string `json:"status"`
		Reason        string `json:"reason"`
	}
	if err := json.Unmarshal(payload, &head); err != nil {
		return ModelRound{}, fmt.Errorf("%w: malformed model.replied history fact", ErrInvalid)
	}
	if head.HistorySchema == "" {
		history.Legacy = true
		return ModelRound{
			Attempt: head.Attempt, Round: head.Attempt - 1, Legacy: true,
			ReasoningState: ReasoningStateLegacy, Status: head.Status, Reason: head.Reason,
		}, nil
	}
	if head.HistorySchema != ModelHistorySchemaV1 {
		return ModelRound{}, fmt.Errorf("%w: unsupported model history schema %q", ErrInvalid, head.HistorySchema)
	}
	var body replyHistoryPayload
	if err := decodeStrictHistory(payload, &body); err != nil {
		return ModelRound{}, fmt.Errorf("%w: controlled model.replied payload is malformed: %v", ErrInvalid, err)
	}
	round, err := validateHistoryRound(history, &body)
	if err != nil {
		return ModelRound{}, err
	}
	return round, nil
}

func validateHistoryRound(history *ModelHistory, body *replyHistoryPayload) (ModelRound, error) {
	if body.Binding == nil {
		return ModelRound{}, fmt.Errorf("%w: controlled model round has no binding", ErrInvalid)
	}
	if err := body.Binding.Validate(); err != nil {
		return ModelRound{}, err
	}
	if history.BindingPresent && history.Binding != *body.Binding {
		return ModelRound{}, fmt.Errorf("%w: %w: round binding does not match the run binding", ErrInvalid, ErrModelHistoryUnavailable)
	}
	if !history.BindingPresent {
		history.Binding = *body.Binding
		history.BindingPresent = true
	}
	if body.Round == nil || *body.Round < 0 || body.Attempt < 1 || *body.Round != body.Attempt-1 {
		return ModelRound{}, fmt.Errorf("%w: controlled model round identity is invalid", ErrInvalid)
	}
	if body.MessageID == "" {
		return ModelRound{}, fmt.Errorf("%w: controlled model round has no message id", ErrInvalid)
	}
	if history.MessageID == "" {
		history.MessageID = MessageID(body.MessageID)
	} else if string(history.MessageID) != body.MessageID {
		return ModelRound{}, fmt.Errorf("%w: controlled model round message id does not match the run", ErrInvalid)
	}
	round := ModelRound{
		Attempt: body.Attempt, Round: *body.Round, MessageID: MessageID(body.MessageID),
		HistoryStatus: normalizeHistoryStatus(body.HistoryStatus),
		Content:       body.Content, FinishReason: body.FinishReason,
		Binding: *body.Binding, ServedModel: body.ServedModel, SystemFingerprint: body.SystemFingerprint,
		Status: body.Status, Reason: body.Reason,
	}
	if err := applyRoundReasoning(&round, body); err != nil {
		return ModelRound{}, err
	}
	if err := applyRoundUsage(&round, body); err != nil {
		return ModelRound{}, err
	}
	if err := applyRoundDiagnostics(&round, body); err != nil {
		return ModelRound{}, fmt.Errorf("%w: controlled model round diagnostics are invalid: %v", ErrInvalid, err)
	}
	calls, err := historyToolCallsFrom(body.ToolCalls)
	if err != nil {
		return ModelRound{}, err
	}
	round.ToolCalls = calls
	if err := validateHistoryStatus(&round, body); err != nil {
		return ModelRound{}, err
	}
	return round, nil
}

func normalizeHistoryStatus(status string) string {
	if status == "" {
		// A v1 fact written before the completeness marker is treated as
		// incomplete/unavailable rather than implicitly replayable.
		return HistoryStatusIncomplete
	}
	return status
}

func isCompleteReplyShape(finishReason string, callCount int) bool {
	switch finishReason {
	case "stop":
		return callCount == 0
	case "tool_calls":
		return callCount > 0
	default:
		return false
	}
}

func validateHistoryStatus(round *ModelRound, body *replyHistoryPayload) error {
	switch round.HistoryStatus {
	case HistoryStatusComplete:
		if round.Status != SignalStatusReceived || !isCompleteReplyShape(round.FinishReason, len(round.ToolCalls)) || round.Reason != "" {
			return fmt.Errorf("%w: complete model round is not a successful complete reply", ErrInvalid)
		}
		return nil
	case HistoryStatusIncomplete:
		_ = body
		return nil
	default:
		return fmt.Errorf("%w: unknown history status %q", ErrInvalid, round.HistoryStatus)
	}
}

func applyRoundReasoning(round *ModelRound, body *replyHistoryPayload) error {
	switch body.ReasoningState {
	case ReasoningStatePresent:
		// Pointer presence is meaningful: a present empty string ("") is a
		// provider-reported value distinct from an absent key. Whether an
		// empty value is *replayable* is decided separately by
		// requireComplete/VerifyBinding/ToolBatches (enabled tool rounds
		// require non-empty reasoning).
		if body.ReasoningContent == nil || body.ReasoningProvenance != ReasoningProvenanceProvider {
			return fmt.Errorf("%w: present reasoning lacks a content pointer or provider provenance", ErrInvalid)
		}
		if body.Binding.ThinkingMode != ThinkingEnabled {
			return fmt.Errorf("%w: disabled thinking round carries reasoning", ErrInvalid)
		}
		round.ReasoningContent = *body.ReasoningContent
		round.ReasoningPresent = true
		round.ReasoningProvenance = ReasoningProvenanceProvider
	case ReasoningStateAbsent:
		if body.ReasoningContent != nil || body.ReasoningProvenance != "" {
			return fmt.Errorf("%w: absent reasoning carries a reasoning value", ErrInvalid)
		}
		if body.Binding.ThinkingMode != ThinkingEnabled {
			return fmt.Errorf("%w: disabled thinking round has an absent reasoning state", ErrInvalid)
		}
	case ReasoningStateDisabled:
		if body.ReasoningContent != nil || body.ReasoningProvenance != "" {
			return fmt.Errorf("%w: disabled thinking round carries reasoning", ErrInvalid)
		}
		if body.Binding.ThinkingMode != ThinkingDisabled {
			return fmt.Errorf("%w: enabled thinking round has a disabled reasoning state", ErrInvalid)
		}
	case ReasoningStateLegacy, "":
		return fmt.Errorf("%w: controlled model round has no reasoning state", ErrInvalid)
	default:
		return fmt.Errorf("%w: unknown reasoning state %q", ErrInvalid, body.ReasoningState)
	}
	round.ReasoningState = body.ReasoningState
	return nil
}

func applyRoundUsage(round *ModelRound, body *replyHistoryPayload) error {
	switch body.UsageStatus {
	case UsageStatusReported:
		if body.Usage == nil {
			return fmt.Errorf("%w: reported usage status has no usage object", ErrInvalid)
		}
		round.Usage = cloneTokenUsage(body.Usage)
	case UsageStatusUnknown, UsageStatusUnsettled:
		if body.Usage != nil {
			return fmt.Errorf("%w: %s usage status unexpectedly carries usage", ErrInvalid, body.UsageStatus)
		}
	default:
		return fmt.Errorf("%w: unknown usage status %q", ErrInvalid, body.UsageStatus)
	}
	round.UsageStatus = body.UsageStatus
	return nil
}

// applyRoundDiagnostics strictly decodes the optional bounded diagnostics of
// one model.replied payload. An absent key is legal for old facts; when present
// it must be an array of exact {path,length,sha256} objects within the adapter
// bounds. Unknown nested fields, explicit null and malformed types fail closed.
func applyRoundDiagnostics(round *ModelRound, body *replyHistoryPayload) error {
	raw := bytes.TrimSpace(body.Diagnostics)
	if len(raw) == 0 {
		return nil
	}
	if raw[0] != '[' {
		return fmt.Errorf("%w: diagnostics must be an array", ErrInvalid)
	}
	var payload []replyDiagnosticPayload
	if err := decodeStrictHistory(raw, &payload); err != nil {
		return fmt.Errorf("%w: diagnostics payload is malformed: %v", ErrInvalid, err)
	}
	if len(payload) == 0 {
		return nil
	}
	if len(payload) > maxModelDiagnostics {
		return fmt.Errorf("%w: diagnostics count %d exceeds the bound", ErrInvalid, len(payload))
	}
	diagnostics := make([]ModelDiagnostic, 0, len(payload))
	for i, item := range payload {
		if item.Path == nil || item.Length == nil || item.SHA256 == nil {
			return fmt.Errorf("%w: diagnostics[%d] must carry path, length and sha256", ErrInvalid, i)
		}
		diag := ModelDiagnostic{Path: *item.Path, Length: *item.Length, SHA256: *item.SHA256}
		if !validModelDiagnostic(diag) {
			return fmt.Errorf("%w: diagnostics[%d] is out of bounds", ErrInvalid, i)
		}
		diagnostics = append(diagnostics, diag)
	}
	round.Diagnostics = diagnostics
	return nil
}

func historyToolCallsFrom(calls []modelHistoryToolCall) ([]ToolCall, error) {
	if len(calls) == 0 {
		return nil, nil
	}
	out := make([]ToolCall, 0, len(calls))
	seen := make(map[string]bool, len(calls))
	for _, call := range calls {
		if call.ToolCallID == "" || call.Tool == "" {
			return nil, fmt.Errorf("%w: controlled history has an incomplete tool call", ErrInvalid)
		}
		if seen[call.ToolCallID] {
			return nil, fmt.Errorf("%w: controlled history has a duplicate tool call id", ErrInvalid)
		}
		seen[call.ToolCallID] = true
		if call.Arguments != "" && !json.Valid([]byte(call.Arguments)) {
			return nil, fmt.Errorf("%w: controlled history tool call arguments are not valid JSON", ErrInvalid)
		}
		out = append(out, ToolCall{
			ToolCallID: call.ToolCallID, Tool: call.Tool, Arguments: json.RawMessage(call.Arguments),
		})
	}
	return out, nil
}

// validateHistoryToolPairing checks that every settled tool result belongs to
// a recorded tool batch and that every controlled round's calls/results are
// paired one-to-one by exact ToolCallID and Tool (no missing, extra, duplicate
// or reordered/mismatched pairs). Failed/incomplete rounds may carry calls
// without a settled batch, but any present result/batch must still be valid.
func validateHistoryToolPairing(history *ModelHistory, batchMeta map[int]toolBatchHistory, resultsByBatch map[string][]ToolCallResult) error {
	batchByID := make(map[string]bool, len(batchMeta))
	for _, batch := range batchMeta {
		batchByID[batch.BatchID] = true
	}
	for batchID := range resultsByBatch {
		if !batchByID[batchID] {
			return fmt.Errorf("%w: %w: tool results reference an unknown batch %q", ErrInvalid, ErrModelHistoryUnavailable, batchID)
		}
	}
	for i := range history.Rounds {
		round := history.Rounds[i]
		if round.Legacy {
			continue
		}
		if err := validateRoundToolPairing(round, round.HistoryStatus == HistoryStatusComplete); err != nil {
			return err
		}
	}
	return nil
}

func validateRoundToolPairing(round ModelRound, requireComplete bool) error {
	if len(round.ToolCalls) == 0 {
		if round.BatchID != "" || len(round.ToolResults) != 0 {
			return fmt.Errorf("%w: %w: model round %d has tool results without calls", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt)
		}
		return nil
	}
	if len(round.ToolResults) == 0 && round.BatchID == "" && !requireComplete {
		// A failed/incomplete round may have been recorded before its tool
		// batch was settled. It is still not replayable (VerifyBinding and
		// ToolBatches reject it via history_status), but its call ids must be
		// unique and complete.
		return validateUniqueToolCallIDs(round.ToolCalls)
	}
	if round.BatchID == "" {
		return fmt.Errorf("%w: %w: model round %d has no settled tool batch id", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt)
	}
	if len(round.ToolResults) != len(round.ToolCalls) {
		return fmt.Errorf("%w: %w: model round %d has %d calls and %d results", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt, len(round.ToolCalls), len(round.ToolResults))
	}
	if err := validateUniqueToolCallIDs(round.ToolCalls); err != nil {
		return err
	}
	seenResults := make(map[string]bool, len(round.ToolResults))
	for i, call := range round.ToolCalls {
		result := round.ToolResults[i]
		if result.ToolCallID == "" || result.Tool == "" {
			return fmt.Errorf("%w: %w: model round %d result %d is incomplete", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt, i)
		}
		if result.ToolCallID != call.ToolCallID || result.Tool != call.Tool {
			return fmt.Errorf("%w: %w: model round %d result %d does not pair with its call", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt, i)
		}
		if seenResults[result.ToolCallID] {
			return fmt.Errorf("%w: %w: model round %d has a duplicate tool result id", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt)
		}
		seenResults[result.ToolCallID] = true
	}
	return nil
}

func validateUniqueToolCallIDs(calls []ToolCall) error {
	seen := make(map[string]bool, len(calls))
	for _, call := range calls {
		if call.ToolCallID == "" || call.Tool == "" {
			return fmt.Errorf("%w: %w: controlled history has an incomplete tool call", ErrInvalid, ErrModelHistoryUnavailable)
		}
		if seen[call.ToolCallID] {
			return fmt.Errorf("%w: %w: controlled history has a duplicate tool call id", ErrInvalid, ErrModelHistoryUnavailable)
		}
		seen[call.ToolCallID] = true
	}
	return nil
}

func attachToolBatches(history *ModelHistory, batchMeta map[int]toolBatchHistory, resultsByBatch map[string][]ToolCallResult) {
	matched := make(map[string]bool, len(batchMeta))
	for roundIndex := range history.Rounds {
		round := &history.Rounds[roundIndex]
		batch, ok := batchMeta[round.Attempt]
		if !ok {
			continue
		}
		matched[batch.BatchID] = true
		round.BatchID = batch.BatchID
		round.BatchPartial = batch.Partial
		round.ToolResults = append([]ToolCallResult(nil), resultsByBatch[batch.BatchID]...)
	}
	for _, batch := range batchMeta {
		if !matched[batch.BatchID] {
			// A tool batch without a controlled model round is legacy history
			// and cannot be replayed under enabled thinking.
			history.Legacy = true
		}
	}
}

// requireComplete rejects empty, unbound, legacy and non-complete histories.
// It is the fail-closed gate shared by VerifyBinding and ToolBatches.
func (h ModelHistory) requireComplete() error {
	if h.Legacy {
		return fmt.Errorf("%w: %w: history contains legacy/unavailable rounds", ErrInvalid, ErrModelHistoryUnavailable)
	}
	if !h.BindingPresent {
		return fmt.Errorf("%w: %w: history has no controlled binding", ErrInvalid, ErrModelHistoryUnavailable)
	}
	if len(h.Rounds) == 0 {
		return fmt.Errorf("%w: %w: history has no controlled model rounds", ErrInvalid, ErrModelHistoryUnavailable)
	}
	for _, round := range h.Rounds {
		if round.Legacy {
			return fmt.Errorf("%w: %w: legacy model round", ErrInvalid, ErrModelHistoryUnavailable)
		}
		if round.HistoryStatus != HistoryStatusComplete || round.Status != SignalStatusReceived ||
			!isCompleteReplyShape(round.FinishReason, len(round.ToolCalls)) || round.Reason != "" {
			return fmt.Errorf("%w: %w: model round %d is not a complete successful reply", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt)
		}
		if round.Binding != h.Binding {
			return fmt.Errorf("%w: %w: model round %d binding differs from history binding", ErrInvalid, ErrModelHistoryUnavailable, round.Attempt)
		}
		if err := validateRoundToolPairing(round, true); err != nil {
			return err
		}
		if round.Binding.ThinkingMode == ThinkingEnabled && len(round.ToolCalls) > 0 {
			if round.ReasoningState != ReasoningStatePresent || round.ReasoningContent == "" ||
				round.ReasoningProvenance != ReasoningProvenanceProvider {
				return fmt.Errorf("%w: %w: enabled tool round requires non-empty provider reasoning", ErrInvalid, ErrModelHistoryUnavailable)
			}
		}
	}
	return nil
}

// VerifyBinding compares the stored history binding (and every round binding)
// against the reconstructed run's expected binding. Any mismatch, legacy round
// or unusable reasoning under enabled thinking fails closed.
func (h ModelHistory) VerifyBinding(expected ModelBinding) error {
	if err := expected.Validate(); err != nil {
		return err
	}
	if err := h.requireComplete(); err != nil {
		return err
	}
	if h.Binding != expected {
		return fmt.Errorf("%w: %w: model history binding does not match", ErrInvalid, ErrModelHistoryUnavailable)
	}
	for _, round := range h.Rounds {
		if round.Binding != expected {
			return fmt.Errorf("%w: %w: model round binding does not match", ErrInvalid, ErrModelHistoryUnavailable)
		}
		if expected.ThinkingMode == ThinkingEnabled && len(round.ToolCalls) > 0 {
			if round.ReasoningState != ReasoningStatePresent || round.ReasoningContent == "" ||
				round.ReasoningProvenance != ReasoningProvenanceProvider {
				return fmt.Errorf("%w: %w: enabled tool round has no usable provider reasoning", ErrInvalid, ErrModelHistoryUnavailable)
			}
		}
	}
	return nil
}

// ToolBatches rebuilds the in-memory ToolBatchSummary history (assistant text,
// original tool calls, reasoning and paired settled results) from the pure-read
// ModelHistory. Legacy or incomplete rounds fail closed.
func (h ModelHistory) ToolBatches() ([]ToolBatchSummary, error) {
	if err := h.requireComplete(); err != nil {
		return nil, err
	}
	out := make([]ToolBatchSummary, 0, len(h.Rounds))
	for _, round := range h.Rounds {
		if len(round.ToolCalls) == 0 {
			continue
		}
		if err := validateRoundToolPairing(round, true); err != nil {
			return nil, err
		}
		summary := ToolBatchSummary{
			BatchID: round.BatchID, Partial: round.BatchPartial, Text: round.Content,
			Calls: cloneToolCalls(round.ToolCalls), Results: cloneToolResults(round.ToolResults),
		}
		switch {
		case round.ReasoningState == ReasoningStatePresent:
			if round.ReasoningContent == "" || round.ReasoningProvenance != ReasoningProvenanceProvider {
				return nil, fmt.Errorf("%w: %w: round reasoning is unusable", ErrInvalid, ErrModelHistoryUnavailable)
			}
			summary.ReasoningContent = round.ReasoningContent
			summary.ReasoningPresent = true
			summary.ReasoningProvenance = ReasoningProvenanceProvider
		case h.Binding.ThinkingMode == ThinkingEnabled:
			return nil, fmt.Errorf("%w: %w: enabled tool round has no provider reasoning", ErrInvalid, ErrModelHistoryUnavailable)
		}
		out = append(out, summary)
	}
	return out, nil
}

func cloneToolCalls(calls []ToolCall) []ToolCall {
	out := make([]ToolCall, len(calls))
	for i, call := range calls {
		out[i] = ToolCall{ToolCallID: call.ToolCallID, Tool: call.Tool, Arguments: cloneRaw(call.Arguments)}
	}
	return out
}

func cloneToolResults(results []ToolCallResult) []ToolCallResult {
	out := make([]ToolCallResult, len(results))
	for i, result := range results {
		out[i] = cloneToolResult(result)
	}
	return out
}

// decodeStrictHistory decodes one JSON value and rejects unknown fields and
// trailing data, so a controlled payload drift is an explicit error.
func decodeStrictHistory(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
