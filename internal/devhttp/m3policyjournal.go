// SPDX-License-Identifier: Apache-2.0

package devhttp

// Journal-backed M3 policy face (EJ-3 / D6). The real m3ToolPolicy decision
// logic (tiers, write contract, shell structure/sandbox checks) stays the only
// policy implementation; this adapter replaces the legacy audit sink with the
// journal order:
//
//  1. compute the pure decision (the Decider calls a capturing sink that never
//     fails and never touches the database);
//  2. commit ONE policy.decision fact on the task case stream with the current
//     owner fence — only the journal transaction generates the audit_event_id;
//  3. only after that commit succeeds does an allow return nil (the tool may
//     execute), or a deny/suspend return its refusal with the journal-generated
//     audit_event_id. On a commit failure the call returns a fatal error: the
//     tool never executes and the run fails closed (policy_decision_unrecorded),
//     never completing.
//
// An audit projection gap after the commit is only visible outbox state and
// never changes the committed decision.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// policyDecisionID returns one fresh decision identifier for a policy.decision
// fact (never the audit event id: that one is journal-generated).
func policyDecisionID() (string, error) {
	return newM3JournalToken()
}

// compiledCapabilityRef is the compiled built-in tool identity carried by a
// policy.decision fact until #4 CapabilityAuthority replaces the value source
// (design §5.2). The digest is a stable content identity of the compiled tool
// name, not a secret.
func compiledCapabilityRef(tool string) contracts.CapabilityToolRef {
	sum := sha256.Sum256([]byte("vera-agent:compiled-tool:" + tool))
	return contracts.CapabilityToolRef{
		ServerID: "vera-agent", Version: "1", ToolName: tool,
		Digest: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// policyDecisionFactPayload maps the captured policy audit event onto the
// closed fact-plane payload of policy.decision. audit_event_id is deliberately
// absent: the journal transaction injects it (M1).
func policyDecisionFactPayload(event execpolicy.AuditEvent) (map[string]any, error) {
	decisionID, err := policyDecisionID()
	if err != nil {
		return nil, err
	}
	ref := compiledCapabilityRef(event.Action)
	return map[string]any{
		"decision_id":       decisionID,
		"capability_ref":    ref,
		"capability_digest": ref.Digest,
		"tool":              ref.ToolName,
		"decision":          string(event.Decision),
		"code":              string(event.Code),
		"axis":              string(event.Axis),
		"target":            event.Target,
		"scope":             event.Scope,
		"escalation":        event.Escalation,
		"enforcement":       event.Enforcement,
		"tiers":             event.Tiers.String(),
	}, nil
}

// policyCaptureAudit is the in-memory capturing AuditSink of the journal policy
// face. It accepts everything the pure Decider offers and keeps a copy for the
// journal adapter to turn into a policy.decision fact. It never presents itself
// as durable audit: the durable row is the journal outbox -> signal_log.
type policyCaptureAudit struct {
	mu    sync.Mutex
	event *execpolicy.AuditEvent
}

func (c *policyCaptureAudit) Record(_ context.Context, event execpolicy.AuditEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	copied := event
	c.event = &copied
	return nil
}

func (c *policyCaptureAudit) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.event = nil
}

func (c *policyCaptureAudit) take() (execpolicy.AuditEvent, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.event == nil {
		return execpolicy.AuditEvent{}, false
	}
	return *c.event, true
}

// m3JournalPolicy is the runflow.RecordedToolPolicy of a journal-backed M3 task
// run. It embeds the legacy m3ToolPolicy only for its classification helpers;
// the legacy Decide is never the write path (DecideRecorded is preferred by
// runflow and commits the fact first).
type m3JournalPolicy struct {
	*m3ToolPolicy
	capture *policyCaptureAudit
	journal journal.Journal
	fence   journal.OwnerFence
	caseRef func(context.Context) (journal.StreamRef, error)

	commitMu sync.Mutex
}

var _ runflow.RecordedToolPolicy = (*m3JournalPolicy)(nil)

// newM3JournalToolPolicy builds the journal-backed policy face for one task.
func newM3JournalToolPolicy(tiers execpolicy.Tiers, contract m3WriteContract, scope string,
	shell *shelltool.Tool, reads, writes []string, j journal.Journal, fence journal.OwnerFence,
	caseRef func(context.Context) (journal.StreamRef, error),
) *m3JournalPolicy {
	capture := &policyCaptureAudit{}
	base := newM3ToolPolicy(tiers, contract, scope, capture, shell, reads, writes)
	return &m3JournalPolicy{
		m3ToolPolicy: base, capture: capture, journal: j, fence: fence, caseRef: caseRef,
	}
}

// Decide implements runflow.ToolPolicy for callers that type-assert the plain
// interface. The runflow lifecycle type-asserts RecordedToolPolicy and prefers
// DecideRecorded; this method keeps the same recorded semantics as a fallback.
func (p *m3JournalPolicy) Decide(ctx context.Context, proposal runflow.ToolProposal) *runflow.ToolRefusal {
	refusal, err := p.DecideRecorded(ctx, proposal)
	if err != nil {
		// Fail closed: a caller of the plain ToolPolicy interface must never see
		// a dropped DecideRecorded error as nil (= allow). The decision fact was
		// not committed, so no tool may be admitted.
		scope := ""
		if p.m3ToolPolicy != nil && p.m3ToolPolicy.decider != nil {
			scope = p.m3ToolPolicy.decider.Scope
		}
		return &runflow.ToolRefusal{
			Code: "POLICY_UNAVAILABLE", Axis: "policy", Action: proposal.Tool, Scope: scope,
			Message: "the execution-policy decision could not be committed to the journal",
			Hint:    "do_not_retry_without_review", Escalation: true, AuditEventID: "policy-unavailable",
		}
	}
	return refusal
}

// DecideRecorded computes the pure decision, commits the policy.decision fact
// through the journal and only then returns the effective refusal (or nil for
// an allow). A commit failure returns a non-nil error so the run fails closed
// without executing the tool and without reporting deny/suspend as recorded.
func (p *m3JournalPolicy) DecideRecorded(ctx context.Context, proposal runflow.ToolProposal) (*runflow.ToolRefusal, error) {
	if p.journal == nil || p.caseRef == nil {
		return nil, errors.New("devhttp: journal-backed M3 policy is not configured")
	}
	p.commitMu.Lock()
	defer p.commitMu.Unlock()
	p.capture.reset()
	decision := p.decide(ctx, proposal)
	event, ok := p.capture.take()
	if !ok || decision.AuditErr != nil {
		return nil, fmt.Errorf("devhttp: policy produced no committable decision event (audit_err=%v)", decision.AuditErr)
	}
	if !event.Decision.Valid() || event.At.IsZero() {
		return nil, errors.New("devhttp: policy decision event is not committable")
	}
	ref, err := p.caseRef(ctx)
	if err != nil {
		return nil, fmt.Errorf("devhttp: resolve the task case stream for a policy decision: %w", err)
	}
	payload, err := policyDecisionFactPayload(event)
	if err != nil {
		return nil, err
	}
	result, err := p.journal.Record(ctx, p.fence, ref, "", journal.FactDraft{
		Kind: journal.FactPolicyDecision, At: event.At.UTC(), Payload: payload,
	})
	if err != nil {
		return nil, fmt.Errorf("devhttp: commit policy.decision fact: %w", err)
	}
	if result.AuditEventID == "" {
		return nil, errors.New("devhttp: journal commit returned no policy audit event id")
	}
	if decision.Refusal == nil {
		return nil, nil
	}
	refusal := *decision.Refusal
	refusal.AuditEventID = result.AuditEventID
	return toRunflowRefusal(refusal), nil
}
