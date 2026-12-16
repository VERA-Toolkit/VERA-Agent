// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"fmt"
)

// This file wires the M2-B tool lifecycle into the run loop. A model call may
// return a complete set of tool proposals. The run prechecks the whole set
// first, then admits each call at its own action point and closes it with one
// durable record and one paired synthetic result before the model is called
// again with the results.

// pendingToolCall is one prechecked proposal waiting for its action admission
// point. precheck.Admitted=false already carries the final refusal.
type pendingToolCall struct {
	proposal ToolProposal
	precheck ToolPrecheck
}

// executeToolRound runs one model tool round: precheck the complete proposal
// set, serially execute each admitted call at its action point, and persist one
// tool_call.settled record per call plus one tool_batch.settled record. It
// returns the batch summary the next model call receives and the honest round
// stats: a round whose calls were all refused before execution does not consume
// the tool-round budget (ADR-059 Q3 "a refusal does not consume the retry
// budget"), while a round that executed anything — or that contains an expired
// replay, a cancellation or an unconfirmed execution — does. The absolute
// refusal-round bound in the run loop still terminates a refused-call loop.
func (s *Service) executeToolRound(ctx context.Context, turn Turn, live *liveRun, round int, result GenerateResult) ([]ToolBatchSummary, toolRoundStats, error) {
	batchID := fmt.Sprintf("%s:tool:%d", turn.RunID, round+1)
	inputEpoch := live.inputEpochValue()
	pending, err := s.precheckProposedCalls(ctx, turn, live, result.ToolCalls, inputEpoch)
	if err != nil {
		return nil, toolRoundStats{}, err
	}
	records, stats, err := s.settleProposedCalls(ctx, turn, live, batchID, inputEpoch, pending)
	if err != nil {
		return nil, toolRoundStats{}, err
	}
	// partial is a batch-level fact only: a multi-call batch that executed some
	// calls and did not execute others (or could not confirm one) is partial. A
	// single call is never partial, and an all-refused batch is not partial.
	partial := len(records) > 1 && stats.Executed > 0 && stats.Executed < len(records)
	dispositions := make(map[string]int, len(records))
	results := make([]ToolCallResult, 0, len(records))
	for index := range records {
		records[index].Partial = partial
		dispositions[string(records[index].ToolDisposition)]++
		results = append(results, records[index].Result)
	}
	if err := s.persistToolRound(turn, live, round, batchID, records, partial, dispositions); err != nil {
		return nil, toolRoundStats{}, err
	}
	summary := ToolBatchSummary{
		BatchID: batchID, Partial: partial, Text: result.Text,
		Calls: append([]ToolCall(nil), result.ToolCalls...), Results: results,
	}
	s.attachRoundReasoning(&summary, result)
	return []ToolBatchSummary{summary}, stats, nil
}

// precheckProposedCalls validates every proposal of one model round before any
// call reaches its own action admission point.
func (s *Service) precheckProposedCalls(ctx context.Context, turn Turn, live *liveRun, calls []ToolCall, inputEpoch int64) ([]pendingToolCall, error) {
	pending := make([]pendingToolCall, 0, len(calls))
	for index, call := range calls {
		proposal, precheck := precheckToolCall(ctx, call, s.cfg.ToolExecutor, s.permit, turn.Scope, inputEpoch, live.nextProposalVersion(), s.cfg.ToolPolicy, s.capabilityGate())
		if index >= maxToolCallsPerProposal {
			// The bound is a precheck refusal: the call is never executed, but
			// it still gets a record so no proposed call disappears.
			precheck = ToolPrecheck{Disposition: ToolDenied, Reason: ToolReasonTooManyCalls}
		} else if precheck.Admitted && !RangeApproval(proposal).Binds(proposal) {
			// Defensive: the range approval is produced from the same proposal,
			// but a binding check here is what makes "approved=true" impossible
			// to substitute for a proposal-bound decision.
			precheck = ToolPrecheck{Disposition: ToolExpired, Reason: ToolReasonApprovalStale}
		}
		pending = append(pending, pendingToolCall{proposal: proposal, precheck: precheck})
	}
	// A final policy decision that could not be committed is fatal: no other
	// call in the batch may execute and the run must not complete.
	if err := firstFatalPrecheck(pending); err != nil {
		return nil, err
	}
	return pending, nil
}

// settleProposedCalls serially settles every prechecked proposal and returns
// its durable record plus the honest round stats.
func (s *Service) settleProposedCalls(ctx context.Context, turn Turn, live *liveRun, batchID string, inputEpoch int64, pending []pendingToolCall) ([]toolCallRecord, toolRoundStats, error) {
	records := make([]toolCallRecord, 0, len(pending))
	stats := toolRoundStats{Calls: len(pending)}
	for _, call := range pending {
		record, rerr := s.settleToolCall(ctx, turn, live, batchID, inputEpoch, call)
		if rerr != nil {
			return nil, toolRoundStats{}, rerr
		}
		switch {
		case record.ToolDisposition == ToolExecuted:
			stats.Executed++
		case refused(record.ToolDisposition):
			stats.Refused++
		}
		records = append(records, record)
	}
	return records, stats, nil
}

// persistToolRound appends the settled call records and the batch summary with
// partial marked on every call record of a partial batch.
func (s *Service) persistToolRound(turn Turn, live *liveRun, round int, batchID string, records []toolCallRecord, partial bool, dispositions map[string]int) error {
	stats := toolRoundStats{Calls: len(records)}
	for _, record := range records {
		if record.ToolDisposition == ToolExecuted {
			stats.Executed++
		}
	}
	for _, record := range records {
		draft := EventDraft{Type: EventToolCallSettled, At: s.now(), Payload: record}
		if _, err := s.appendAndPublish(turn, live, draft, nil); err != nil {
			return fmt.Errorf("runflow: persist tool call record: %w", err)
		}
	}
	batchRecord := toolBatchRecord{
		BatchID:      batchID,
		Round:        round + 1,
		Calls:        len(records),
		Executed:     stats.Executed,
		Partial:      partial,
		Dispositions: dispositions,
	}
	draft := EventDraft{Type: EventToolBatchSettled, At: s.now(), Payload: batchRecord}
	if _, err := s.appendAndPublish(turn, live, draft, nil); err != nil {
		return fmt.Errorf("runflow: persist tool batch record: %w", err)
	}
	return nil
}

// attachRoundReasoning keeps reasoning only for an enabled run with provider
// provenance; a disabled run discards any stray reasoning even if supplied.
func (s *Service) attachRoundReasoning(summary *ToolBatchSummary, result GenerateResult) {
	if s.thinking.Enabled() && usableProviderReasoning(result) {
		summary.ReasoningContent = result.ReasoningContent
		summary.ReasoningPresent = true
		summary.ReasoningProvenance = result.ReasoningProvenance
	}
}

// firstFatalPrecheck returns the first fatal recorded-policy failure of a
// prechecked proposal batch, if any.
func firstFatalPrecheck(pending []pendingToolCall) error {
	for _, call := range pending {
		if call.precheck.Fatal != nil {
			return fmt.Errorf("%w: %w", errPolicyDecisionUnrecorded, call.precheck.Fatal)
		}
	}
	return nil
}

// toolRoundBudget tracks the two independent tool-round bounds of one run: the
// executed-round budget (MaxToolRounds, a round that executed at least one call,
// or that contained a non-refusal outcome) and the refusal-round budget
// (MaxRefusedToolRounds, a round whose calls were all refused before execution).
// It is a helper so the run loop keeps one readable line per round (doc21 §4.3).
type toolRoundBudget struct {
	executed    int
	refused     int
	maxExecuted int
	maxRefused  int
}

// record consumes one round and reports whether a bound is now exhausted.
func (b *toolRoundBudget) record(stats toolRoundStats) bool {
	if stats.allRefused() {
		b.refused++
	} else {
		b.executed++
	}
	return b.executed >= b.maxExecuted || b.refused >= b.maxRefused
}

// exhausted reports whether the lineage already consumed one of the bounds
// before a resumed round. A successor never resets the budget.
func (b *toolRoundBudget) exhausted() bool {
	return b.executed >= b.maxExecuted || b.refused >= b.maxRefused
}

// settleToolCall closes one prechecked proposal. The order of the checks is the
// action admission ordering point: precheck outcome, Stop, supplementary input,
// replay, then execution. A call that reaches execution is allowed to settle
// honestly; a Stop arriving while it is in flight cancels the run context so a
// cancellation-aware executor can abort it, but the call is never rewritten as
// a pre-action cancellation.
func (s *Service) settleToolCall(ctx context.Context, turn Turn, live *liveRun, batchID string, inputEpoch int64, call pendingToolCall) (toolCallRecord, error) {
	proposal := call.proposal
	var (
		disposition ToolDisposition
		reason      string
		result      ToolCallResult
	)
	recordCapability := call.precheck.Capability
	switch {
	case !call.precheck.Admitted:
		disposition, reason = call.precheck.Disposition, call.precheck.Reason
		result = settlePrecheckRefusal(proposal, call.precheck)
	case s.stopRequested(turn.RunID):
		// Stop won the race to the action admission point: the call never runs.
		disposition, reason = ToolCancelled, ToolReasonStopBeforeAction
		result = SettleRefused(proposal, disposition, reason)
	case live.inputEpochValue() != inputEpoch:
		// A new input arrived after precheck: the old proposal is never
		// admitted, and its old approval/fingerprint no longer binds.
		disposition, reason = ToolExpired, ToolReasonInputSuperseded
		result = SettleRefused(proposal, disposition, reason)
	case !live.markProposalSettled(proposal.Fingerprint):
		disposition, reason = ToolExpired, ToolReasonProposalSettled
		result = SettleRefused(proposal, disposition, reason)
	default:
		var err error
		disposition, reason, result, recordCapability, err = s.settleAdmittedToolCall(ctx, turn, live, proposal)
		if err != nil {
			return toolCallRecord{}, err
		}
	}
	record := toolCallRecord{
		ToolCallID:      proposal.ToolCallID,
		Tool:            proposal.Tool,
		ToolVersion:     proposal.ToolVersion,
		Fingerprint:     proposal.Fingerprint,
		ProposalVersion: proposal.Version,
		PermitVersion:   proposal.PermitVersion,
		ToolDisposition: disposition,
		Reason:          reason,
		Capability:      recordCapability,
		BatchID:         batchID,
		Result:          result,
	}
	if disposition == ToolExecuted && len(result.Output) > 0 {
		record.OutputRef = DigestText(string(result.Output))
		record.OutputBytes = len(result.Output)
	}
	return record, nil
}

// settlePrecheckRefusal maps a non-admitted precheck to its synthetic result
// without ever letting a capability refusal impersonate a policy refusal.
func settlePrecheckRefusal(proposal ToolProposal, precheck ToolPrecheck) ToolCallResult {
	if precheck.Refusal != nil {
		// The host policy decided this call before its action point; the
		// durable record carries the full closed refusal, not just a code.
		return SettlePolicyRefusal(proposal, precheck.Disposition, *precheck.Refusal)
	}
	if precheck.Reason == ToolReasonCapabilityDenied || precheck.Reason == ToolReasonCapabilityUnavailable {
		return SettleCapabilityRefusal(proposal, precheck.Disposition, precheck.Reason)
	}
	return SettleRefused(proposal, precheck.Disposition, precheck.Reason)
}

// settleAdmittedToolCall crosses the action admission point: it re-authorizes
// the exact proposal against current authority state, then records the tool
// intent (journal path), increments the tool counter and executes. A capability
// refusal returns before any of those side effects.
func (s *Service) settleAdmittedToolCall(ctx context.Context, turn Turn, live *liveRun, proposal ToolProposal) (ToolDisposition, string, ToolCallResult, *CapabilityEvidence, error) {
	var (
		disposition ToolDisposition
		reason      string
		result      ToolCallResult
	)
	var recordCapability *CapabilityEvidence
	admitted := true
	if gate := s.capabilityGate(); gate != nil {
		// Action admission point: re-read current authority state with the same
		// exact proposal ref/sub_key. A revoke committed after precheck and
		// before this point refuses the call; an already executing call is
		// never withdrawn.
		outcome := reauthorizeProposal(ctx, *gate, proposal, turn.Scope)
		recordCapability = outcome.Evidence
		if !outcome.Allowed {
			admitted = false
			disposition, reason = outcome.Disposition, outcome.Reason
			result = SettleCapabilityRefusal(proposal, disposition, reason)
		}
	}
	if !admitted {
		return disposition, reason, result, recordCapability, nil
	}
	// The action admission point was crossed: the call runs under the run's
	// cancellation context. A Stop accepted from here on cancels that context
	// so a cancellation-aware executor can abort an in-flight call; the call
	// still settles honestly.
	if s.journalBacked() {
		if err := s.recordToolIntent(turn, live, proposal); err != nil {
			return "", "", ToolCallResult{}, nil, fmt.Errorf("%w: %w", errToolIntentUnrecorded, err)
		}
	}
	s.cfg.Counters.addTool()
	execution := s.executeTool(ctx, proposal.Tool, proposal.Arguments)
	disposition, reason, result = SettleExecution(proposal, execution)
	return disposition, reason, result, recordCapability, nil
}

// executeTool invokes one admitted call through the cancellation-aware seam when
// the injected executor provides it; every existing executor keeps the plain
// Execute path. The decision (tool, arguments) is passed through unchanged, so
// this seam can only abort a decided call, never rewrite it (ADR-059 Q6).
func (s *Service) executeTool(ctx context.Context, tool string, arguments json.RawMessage) ToolExecution {
	if executor, ok := s.cfg.ToolExecutor.(ContextToolExecutor); ok {
		return executor.ExecuteContext(ctx, tool, arguments)
	}
	return s.cfg.ToolExecutor.Execute(tool, arguments)
}
