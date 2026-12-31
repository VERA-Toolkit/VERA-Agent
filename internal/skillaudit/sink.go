// SPDX-License-Identifier: Apache-2.0

package skillaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Event and topic vocabulary of the skill audit rows.
const (
	// EventSkillLoad is the event name of one skill load decision.
	EventSkillLoad = "skill_load"
	// EventAssetRefusal is the event name of one asset store refusal.
	EventAssetRefusal = "skill_asset_refusal"
	topicSkillAudit   = "skill_audit"
)

// rejectionAuditTimeout bounds the signal_log append of one asset refusal
// record (the store's RejectionRecorder carries no context).
const rejectionAuditTimeout = 5 * time.Second

// Appender is the narrow append seam of the signal_log writer (a
// *signallog.Writer satisfies it).
type Appender interface {
	Append(ctx context.Context, sig signallog.Signal) (signallog.Stored, error)
}

// Option configures a Sink.
type Option func(*Sink)

// WithClock overrides the audit clock (tests).
func WithClock(now func() time.Time) Option {
	return func(s *Sink) { s.now = now }
}

// Sink implements contracts.AuditSink and skillasset.RejectionRecorder over
// the append-only signal_log writer.
type Sink struct {
	appender Appender
	now      func() time.Time

	mu     sync.Mutex
	traces map[string]signallog.UUID
}

// NewSink returns a sink over the signal_log database handle. A nil db returns
// nil: the caller then has no skill audit sink and must not wire a skill
// loader (the loader requires an audit sink and fails closed without one).
func NewSink(db signallog.DB, opts ...Option) *Sink {
	if db == nil {
		return nil
	}
	sink := &Sink{appender: signallog.NewWriter(db), now: time.Now, traces: make(map[string]signallog.UUID)}
	for _, opt := range opts {
		opt(sink)
	}
	return sink
}

// Emit writes one skill audit event. The payload carries the metadata fields
// required by the skill audit contract (event, outcome, decision, kind/type,
// id, version, digest, caller, actor, reason, scope, target) and never skill
// text.
func (s *Sink) Emit(ctx context.Context, event contracts.AuditEvent) error {
	if s == nil || s.appender == nil {
		return errors.New("skillaudit: sink is not configured")
	}
	if err := validateEvent(event); err != nil {
		return err
	}
	payload, err := encodePayload(skillLoadPayload(event))
	if err != nil {
		return err
	}
	signalID, err := signalIDOf(event.EventID)
	if err != nil {
		return err
	}
	traceID, err := s.traceFor(event.Scope)
	if err != nil {
		return err
	}
	at := event.OccurredAt
	if at.IsZero() {
		at = s.now().UTC()
	}
	_, err = s.appender.Append(ctx, signallog.Signal{
		SignalID:    signalID,
		TraceID:     traceID,
		ChannelType: "agent",
		Source:      "vera-agent",
		Destination: "vera-agent",
		Topic:       topicSkillAudit,
		Priority:    signallog.PriorityP1,
		Timestamp:   at,
		Payload:     payload,
	})
	if err != nil {
		return fmt.Errorf("skillaudit: append %s: %w", event.Event, err)
	}
	return nil
}

// RecordRejection implements skillasset.RejectionRecorder: every asset store
// refusal (digest mismatch, unreachable store, tampered manifest, ...) is
// written as one signal_log row with the stable reason code and the relative
// path or digest only. The recovery path has no request context, so the append
// is bounded by its own timeout.
func (s *Sink) RecordRejection(record skillasset.Rejection) error {
	if s == nil || s.appender == nil {
		return errors.New("skillaudit: sink is not configured")
	}
	payload, err := encodePayload(rejectionPayload(record))
	if err != nil {
		return err
	}
	signalID, err := signallog.NewUUID()
	if err != nil {
		return fmt.Errorf("skillaudit: rejection signal id: %w", err)
	}
	traceID, err := s.traceFor("skill_asset")
	if err != nil {
		return err
	}
	at := record.At
	if at.IsZero() {
		at = s.now().UTC()
	}
	ctx, cancel := context.WithTimeout(context.Background(), rejectionAuditTimeout)
	defer cancel()
	_, err = s.appender.Append(ctx, signallog.Signal{
		SignalID:    signalID,
		TraceID:     traceID,
		ChannelType: "agent",
		Source:      "vera-agent",
		Destination: "vera-agent",
		Topic:       topicSkillAudit,
		Priority:    signallog.PriorityP1,
		Timestamp:   at,
		Payload:     payload,
	})
	if err != nil {
		return fmt.Errorf("skillaudit: append asset refusal: %w", err)
	}
	return nil
}

// validateEvent checks the closed event shape emitted by the skill loader.
func validateEvent(event contracts.AuditEvent) error {
	if strings.TrimSpace(event.Event) == "" {
		return errors.New("skillaudit: audit event name is required")
	}
	if strings.TrimSpace(event.Kind) == "" {
		return errors.New("skillaudit: audit event kind is required")
	}
	switch event.Outcome {
	case "allowed", "refused":
	default:
		return fmt.Errorf("skillaudit: audit outcome %q is outside the closed set", event.Outcome)
	}
	if strings.TrimSpace(event.Reason) == "" {
		return errors.New("skillaudit: audit reason is required")
	}
	if strings.TrimSpace(event.Caller) == "" {
		return errors.New("skillaudit: audit caller is required")
	}
	return nil
}

// decisionOf maps the audit outcome to the allow/deny decision token recorded
// in the signal_log payload.
func decisionOf(outcome string) string {
	if outcome == "allowed" {
		return "allow"
	}
	return "deny"
}

// skillLoadPayload maps one audit event to the closed signal_log payload.
// Only metadata keys exist on the whitelist; nothing here is skill text.
func skillLoadPayload(event contracts.AuditEvent) map[string]any {
	payload := map[string]any{
		"event":    event.Event,
		"outcome":  event.Outcome,
		"decision": decisionOf(event.Outcome),
		"kind":     event.Kind,
		"type":     event.Kind,
		"reason":   event.Reason,
	}
	addIfSet(payload, "id", event.SkillID)
	addIfSet(payload, "version", event.Version)
	addIfSet(payload, "digest", event.Digest)
	addIfSet(payload, "caller", event.Caller)
	addIfSet(payload, "actor", event.Actor)
	addIfSet(payload, "scope", event.Scope)
	addIfSet(payload, "session_id", event.SessionID)
	addIfSet(payload, "turn_id", event.TurnID)
	if event.TargetID != "" {
		payload["target"] = event.TargetKind + ":" + event.TargetID
	}
	if event.ContentLength > 0 {
		payload["content_length"] = event.ContentLength
	}
	return payload
}

// rejectionPayload maps one asset store refusal to the closed payload: the
// operation in status, the relative path or digest in target, the stable
// reason code, never content.
func rejectionPayload(record skillasset.Rejection) map[string]any {
	payload := map[string]any{
		"event":    EventAssetRefusal,
		"outcome":  "refused",
		"decision": "deny",
		"kind":     "skill_asset",
		"type":     "skill_asset",
		"reason":   record.Reason,
	}
	addIfSet(payload, "status", record.Operation)
	addIfSet(payload, "digest", record.Digest)
	if record.Path != "" {
		payload["target"] = "asset_path:" + record.Path
	}
	return payload
}

func addIfSet(payload map[string]any, key, value string) {
	if value != "" {
		payload[key] = value
	}
}

// encodePayload renders the flat payload and checks it against the signal_log
// payload guard before any database work.
func encodePayload(payload map[string]any) ([]byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("skillaudit: encode payload: %w", err)
	}
	if err := signallog.CheckPayload(encoded); err != nil {
		return nil, fmt.Errorf("skillaudit: payload rejected by guard: %w", err)
	}
	return encoded, nil
}

// signalIDOf reuses the outbox event id when present so a retried delivery
// keeps the same signal identity and timestamp.
func signalIDOf(eventID string) (signallog.UUID, error) {
	if eventID != "" {
		parsed, err := signallog.ParseUUID(eventID)
		if err != nil {
			return signallog.UUID{}, fmt.Errorf("skillaudit: event id: %w", err)
		}
		return parsed, nil
	}
	generated, err := signallog.NewUUID()
	if err != nil {
		return signallog.UUID{}, fmt.Errorf("skillaudit: generate signal id: %w", err)
	}
	return generated, nil
}

// traceFor returns the stable trace UUID of one scope (or of the asset store
// refusals when scope is empty), allocating one on first use.
func (s *Sink) traceFor(scope string) (signallog.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if trace, ok := s.traces[scope]; ok {
		return trace, nil
	}
	trace, err := signallog.NewUUID()
	if err != nil {
		return signallog.UUID{}, fmt.Errorf("skillaudit: generate trace id: %w", err)
	}
	s.traces[scope] = trace
	return trace, nil
}
