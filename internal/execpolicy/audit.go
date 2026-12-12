// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// AuditEvent is the shared deny/suspend/allow event of the execution policy. Its
// fields are the ones the later input/output fences (#93/#94) reuse: code, axis,
// target, scope, decision and the event id, plus the escalation flag and the
// per-axis enforcement statement, so a consumer can see that a partial promise
// was reported instead of consumed as full (ADR-068 §二).
type AuditEvent struct {
	EventID     string
	Code        Code
	Axis        Axis
	Action      string
	Target      string
	Scope       string
	Decision    AuditDecision
	Escalation  bool
	Tiers       Tiers
	Enforcement string
	At          time.Time
}

// Validate checks the closed vocabulary and the bounded fields of one event.
func (e AuditEvent) Validate() error {
	if strings.TrimSpace(e.EventID) == "" {
		return fmt.Errorf("%w: audit event id is empty", ErrTierInvalid)
	}
	if !e.Decision.Valid() {
		return fmt.Errorf("%w: audit decision %q", ErrTierInvalid, e.Decision)
	}
	if e.Decision != DecisionAllow {
		if !e.Code.Valid() {
			return fmt.Errorf("%w: audit refusal code %q", ErrTierInvalid, e.Code)
		}
		if !e.Axis.Valid() {
			return fmt.Errorf("%w: audit refusal axis %q", ErrTierInvalid, e.Axis)
		}
	}
	if strings.TrimSpace(e.Action) == "" {
		return fmt.Errorf("%w: audit action is empty", ErrTierInvalid)
	}
	if strings.TrimSpace(e.Scope) == "" {
		return fmt.Errorf("%w: audit scope is empty", ErrTierInvalid)
	}
	if e.At.IsZero() {
		return fmt.Errorf("%w: audit timestamp is zero", ErrTierInvalid)
	}
	return nil
}

// AuditSink is the append-only audit seam of the policy. A nil sink is the
// unconfigured behavior: the decision still carries an event id but nothing is
// persisted, and the host must declare that audit gap (it is never a silent
// full audit promise). A sink that returns an error makes an allow decision
// fail closed (POLICY_UNAVAILABLE); a deny decision keeps its refusal and
// reports the audit error to the caller for an explicit gap log.
type AuditSink interface {
	Record(ctx context.Context, event AuditEvent) error
}

// DefaultMemoryAuditLimit bounds the in-memory audit ring: an unconfigured
// host keeps the most recent decisions for tests/diagnostics and drops the
// oldest ones, which is honestly partial and never claimed as durable.
const DefaultMemoryAuditLimit = 256

// MemoryAudit is a bounded in-memory AuditSink. It is not durable and must not
// be presented as a signal_log substitute; it exists for the unconfigured
// development path and for tests.
type MemoryAudit struct {
	mu      sync.Mutex
	limit   int
	events  []AuditEvent
	dropped int
}

// NewMemoryAudit returns a bounded in-memory sink. A non-positive limit means
// DefaultMemoryAuditLimit.
func NewMemoryAudit(limit int) *MemoryAudit {
	if limit <= 0 {
		limit = DefaultMemoryAuditLimit
	}
	return &MemoryAudit{limit: limit}
}

// Record appends one event, dropping the oldest event when the ring is full.
func (m *MemoryAudit) Record(_ context.Context, event AuditEvent) error {
	if err := event.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.events) >= m.limit {
		m.events = m.events[1:]
		m.dropped++
	}
	m.events = append(m.events, cloneAuditEvent(event))
	return nil
}

// Stats reports the sink's process-wide retention state, not a per-task count:
// retained is how many events are currently held in the bounded ring, and
// dropped is the total number the ring has discarded since the process started.
// The development host logs this summary when a task closes, so the fallback
// retention has a real consumer and its bounded drop is visible instead of
// silent; a consumer must not read retained as "events of this task".
func (m *MemoryAudit) Stats() (retained, dropped int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events), m.dropped
}

func cloneAuditEvent(event AuditEvent) AuditEvent { return event }

// NewEventID generates one audit event id. It is a UUID so a signal_log adapter
// can use it as the signal id, which makes the refusal's audit_event_id a direct
// pointer into the append-only audit chain.
func NewEventID() (string, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", fmt.Errorf("execpolicy: generate audit event id: %w", err)
	}
	return storeid.FormatUUID(raw), nil
}
