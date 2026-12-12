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

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
)

// policyAuditTopic is the bounded signal_log topic of an execution-policy
// decision row.
const policyAuditTopic = "execution-policy"

// policyAuditEvent is the bounded event name of an execution-policy decision.
const policyAuditEvent = "execution_policy_decision"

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
	signalID, err := signallog.ParseUUID(event.EventID)
	if err != nil {
		return fmt.Errorf("devhttp: policy audit event id: %w", err)
	}
	traceID, err := s.traceFor(event.Scope)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(policyAuditPayload(event))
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
	}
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
		return "execution policy audit: in-memory only (no PostgreSQL signal_log; deny/suspend/allow rows are NOT durable)"
	}
	return "execution policy audit: durable (PostgreSQL signal_log; one policy trace per task)"
}
