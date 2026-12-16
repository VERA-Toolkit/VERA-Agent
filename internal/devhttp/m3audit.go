// SPDX-License-Identifier: Apache-2.0

package devhttp

// M3 execution-policy audit wiring (#468). Every deny/suspend/allow decision of
// the task-bound run is written to the append-only signal_log as one flat
// audit-metadata row: the shared fields are event/status/decision/code/axis/
// target/scope/audit_event_id/escalation/enforcement, plus the bounded tool name.
// The audit event id is also the signal id, so a refusal's audit_event_id is a
// direct pointer into the chain. One trace is kept per policy scope (the task
// reference): the task-bound run has no P00-01 trace, and all decisions of one
// task therefore form one per-task chain.
//
// The sink is wired only when the PostgreSQL signal_log writer exists. Without a
// database the M3 host records decisions in the bounded in-memory sink and the
// startup line declares that the policy audit is not durable (partial), instead
// of pretending the signal_log write happened.
//
// The declared execution tiers are audited too: the host startup appends one
// execution_policy_tier_declared row under the bounded host scope, and each task
// open appends one under m3-task/<taskID> before the first decision of that task
// (the same scope key the decisions use, so the task declaration and every
// decision share one trace). Declarations are current-tier audit records only:
// they grant no exemption from a later revocation or tightening, and there is no
// runtime tier-change API or old/new/actor/reason field in this slice.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
)

// policyAuditTopic is the bounded signal_log topic of an execution-policy
// decision row.
const policyAuditTopic = "execution-policy"

// policyAuditEvent is the bounded event name of an execution-policy decision.
const policyAuditEvent = "execution_policy_decision"

// policyTierDeclaredEvent is the bounded event name of a tier declaration row
// (host startup or task open).
const policyTierDeclaredEvent = "execution_policy_tier_declared"

// policyTierDeclaredStatus is the bounded status value of a declaration row.
const policyTierDeclaredStatus = "declared"

// policyTierDeclaredAction is the bounded carrier action of a declaration on
// the shared AuditSink seam. It is never a compiled tool name, so a decision
// and a declaration cannot be confused on the same sink.
const policyTierDeclaredAction = "declare_execution_tiers"

// policyHostScope is the bounded host scope of the startup tier declaration. It
// is a fixed literal, not derived from host paths, flags or a request.
const policyHostScope = M3PolicyHostScope

// M3PolicyHostScope is the fixed journal scope of the host startup tier
// declaration on the ExecutionJournal-backed M3 path (EJ-3). It is exported so
// the composition root acquires the owner fence of this exact scope.
const M3PolicyHostScope = "vera-agent-host"

// NewSignalPolicyAudit returns the durable execution-policy audit sink over the
// append-only signal_log writer. A nil db returns nil: the caller then falls
// back to the bounded in-memory sink and must declare the audit gap.
func NewSignalPolicyAudit(db signallog.DB) execpolicy.AuditSink {
	if db == nil {
		return nil
	}
	return &signalPolicyAudit{writer: signallog.NewWriter(db), traces: make(map[string]signallog.UUID)}
}

// signalPolicyAudit appends one signal_log row per policy decision.
type signalPolicyAudit struct {
	writer *signallog.Writer

	mu     sync.Mutex
	traces map[string]signallog.UUID
}

// Record appends the decision as one signal_log row. A failure is returned to
// the policy, which fails an allow decision closed and reports a deny decision's
// audit gap explicitly.
func (s *signalPolicyAudit) Record(ctx context.Context, event execpolicy.AuditEvent) error {
	if err := event.Validate(); err != nil {
		return err
	}
	if err := event.Tiers.Validate(); err != nil {
		return fmt.Errorf("devhttp: policy audit tiers are outside the closed set: %w", err)
	}
	signalID, err := signallog.ParseUUID(event.EventID)
	if err != nil {
		return fmt.Errorf("devhttp: policy audit event id: %w", err)
	}
	traceID, err := s.traceFor(event.Scope)
	if err != nil {
		return err
	}
	var payload []byte
	if isPolicyTierDeclaration(event) {
		payload, err = json.Marshal(policyTierDeclarationPayload(event))
	} else {
		payload, err = json.Marshal(policyAuditPayload(event))
	}
	if err != nil {
		return fmt.Errorf("devhttp: encode the policy audit payload: %w", err)
	}
	_, err = s.writer.Append(ctx, signallog.Signal{
		SignalID:    signalID,
		TraceID:     traceID,
		ChannelType: "agent",
		Source:      "vera-agent",
		Destination: "vera-agent",
		Topic:       policyAuditTopic,
		Priority:    signallog.PriorityP1,
		Timestamp:   event.At,
		Payload:     payload,
	})
	if err != nil {
		return fmt.Errorf("devhttp: append the policy audit signal: %w", err)
	}
	return nil
}

// traceFor returns the per-scope policy trace, creating it on first use. The
// trace id is a real random UUID; a lost sink recreates it, which is why the
// in-memory fallback is honestly not durable.
func (s *signalPolicyAudit) traceFor(scope string) (signallog.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if trace, ok := s.traces[scope]; ok {
		return trace, nil
	}
	trace, err := signallog.NewUUID()
	if err != nil {
		return signallog.UUID{}, fmt.Errorf("devhttp: generate the policy audit trace: %w", err)
	}
	s.traces[scope] = trace
	return trace, nil
}

// policyAuditPayload maps one decision onto the flat audit-metadata object that
// the signal_log payload guard accepts. Every key is on the guard whitelist and
// every value is a scalar; the payload never carries command output, a model
// body or a credential value.
func policyAuditPayload(event execpolicy.AuditEvent) map[string]any {
	return map[string]any{
		"event":          policyAuditEvent,
		"status":         string(event.Decision),
		"decision":       string(event.Decision),
		"code":           string(event.Code),
		"axis":           string(event.Axis),
		"tool":           event.Action,
		"target":         event.Target,
		"scope":          event.Scope,
		"audit_event_id": event.EventID,
		"escalation":     event.Escalation,
		"enforcement":    event.Enforcement,
		"tiers":          event.Tiers.String(),
	}
}

// isPolicyTierDeclaration reports whether event is the declaration carrier
// rather than a deny/suspend/allow decision. The decision shape always carries
// the compiled tool name as Action, never the bounded declaration action.
func isPolicyTierDeclaration(event execpolicy.AuditEvent) bool {
	return event.Action == policyTierDeclaredAction &&
		event.Decision == execpolicy.DecisionAllow &&
		event.Code == "" && event.Axis == ""
}

// policyTierDeclarationPayload maps one declaration onto flat audit metadata:
// event, status, scope, audit_event_id and tiers. It deliberately carries no
// decision/code/axis/tool/enforcement field: a declaration is not a policy
// decision and never claims enforcement.
func policyTierDeclarationPayload(event execpolicy.AuditEvent) map[string]any {
	return map[string]any{
		"event":          policyTierDeclaredEvent,
		"status":         policyTierDeclaredStatus,
		"scope":          event.Scope,
		"audit_event_id": event.EventID,
		"tiers":          event.Tiers.String(),
	}
}

// recordPolicyTierDeclaration appends one tier declaration row to sink. The
// closed-set check runs before any sink sees the event, so an invalid token is
// refused even by the in-memory sink whose own Validate is not tier-aware. A
// nil sink or a sink write error is returned to the caller, which fails the host
// startup or task open closed.
func recordPolicyTierDeclaration(ctx context.Context, sink execpolicy.AuditSink, scope string, tiers execpolicy.Tiers, at time.Time) error {
	if sink == nil {
		return errors.New("devhttp: a policy audit sink is required for a tier declaration")
	}
	if err := tiers.Validate(); err != nil {
		return fmt.Errorf("devhttp: tier declaration is outside the closed set: %w", err)
	}
	eventID, err := execpolicy.NewEventID()
	if err != nil {
		return fmt.Errorf("devhttp: generate the tier declaration event id: %w", err)
	}
	event := execpolicy.AuditEvent{
		EventID:  eventID,
		Action:   policyTierDeclaredAction,
		Scope:    scope,
		Decision: execpolicy.DecisionAllow,
		Tiers:    tiers,
		At:       at.UTC(),
	}
	if err := sink.Record(ctx, event); err != nil {
		return fmt.Errorf("devhttp: append the tier declaration: %w", err)
	}
	return nil
}

// recordHostTierDeclaration appends the host-scope startup declaration of the
// grant the host starts with.
func (h *handler) recordHostTierDeclaration(ctx context.Context, tiers execpolicy.Tiers, at time.Time) error {
	return recordPolicyTierDeclaration(ctx, h.m3Audit, policyHostScope, tiers, at)
}

// recordTaskTierDeclaration appends the task-scope declaration of the frozen
// open-time snapshot. The scope string is the same m3-task/<taskID> scope the
// task-bound decisions use, so the declaration and every decision share one
// trace; for a fresh task instance the declaration's trace_seq is 1. A task ID
// reused after close keeps the same scope trace (reuse is not prevented in this
// slice).
func (h *handler) recordTaskTierDeclaration(ctx context.Context, state *m3TaskState) error {
	return recordPolicyTierDeclaration(ctx, h.m3Audit, m3RunRootRef(state.task.ID()), state.tiers, h.now())
}

// m3PolicyAuditOrFallback returns the configured policy audit sink or the
// bounded in-memory fallback of an enabled M3 host. The fallback is declared at
// startup as non-durable and is never presented as a signal_log write.
func m3PolicyAuditOrFallback(sink execpolicy.AuditSink) execpolicy.AuditSink {
	if sink != nil {
		return sink
	}
	return execpolicy.NewMemoryAudit(0)
}

// PolicyAuditLine renders the startup audit declaration: a durable signal_log
// sink or the explicit in-memory partial.
func PolicyAuditLine(sink execpolicy.AuditSink) string {
	if sink == nil {
		return "execution policy audit: in-memory only (no PostgreSQL signal_log; deny/suspend/allow decisions and tier declarations are NOT durable)"
	}
	if _, memory := sink.(*execpolicy.MemoryAudit); memory {
		return "execution policy audit: in-memory only (bounded MemoryAudit; deny/suspend/allow decisions and tier declarations are NOT durable)"
	}
	return "execution policy audit: durable (PostgreSQL signal_log; one policy trace per task, plus host and task tier declarations)"
}
