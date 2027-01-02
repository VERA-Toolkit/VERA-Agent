// SPDX-License-Identifier: Apache-2.0

package mcpaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
)

// Closed MCP audit event vocabulary. The set is package data and pinned by a
// test; adding or renaming an event is a guard change.
const (
	EventDiscoveryStarted   = "mcp_discovery_started"
	EventDiscoveryCompleted = "mcp_discovery_completed"
	EventCallStarted        = "mcp_call_started"
	EventCallResult         = "mcp_call_result"
	EventCallError          = "mcp_call_error"
	EventCallTimeout        = "mcp_call_timeout"
	EventCallCancelled      = "mcp_call_cancelled"
	EventCallDenied         = "mcp_call_denied"
	EventRevokeEffect       = "mcp_revoke_effect"
)

// Events returns the closed MCP event vocabulary in its fixed order.
func Events() []string {
	return []string{
		EventDiscoveryStarted, EventDiscoveryCompleted,
		EventCallStarted, EventCallResult, EventCallError,
		EventCallTimeout, EventCallCancelled, EventCallDenied,
		EventRevokeEffect,
	}
}

// IsKnownEvent reports whether event is in the closed vocabulary.
func IsKnownEvent(event string) bool {
	for _, known := range Events() {
		if event == known {
			return true
		}
	}
	return false
}

// Event is one flat MCP audit event. Every field is scalar metadata from the
// signal_log payload whitelist; none is a request body, result body, server
// instruction or credential value.
type Event struct {
	Event         string
	Status        string
	Reason        string
	Decision      string
	ServerID      string
	ServerVersion string
	Tool          string
	ToolCallID    string
	Caller        string
	Actor         string
	DurationMS    int64
}

func (e Event) validate() error {
	if !IsKnownEvent(e.Event) {
		return errors.New("mcpaudit: unknown event name")
	}
	if e.ServerID == "" || e.ServerVersion == "" {
		return errors.New("mcpaudit: server_id and server_version are required")
	}
	if err := e.validateVocabulary(); err != nil {
		return err
	}
	return nil
}

// validateVocabulary rejects any non-empty status, decision or reason outside
// the closed sets. Empty optional fields stay omitted from the payload.
func (e Event) validateVocabulary() error {
	if e.Status != "" && !IsKnownStatus(e.Status) {
		return fmt.Errorf("mcpaudit: unknown status %q", e.Status)
	}
	if e.Decision != "" && !IsKnownDecision(e.Decision) {
		return fmt.Errorf("mcpaudit: unknown decision %q", e.Decision)
	}
	if e.Reason != "" && !IsKnownReason(e.Reason) {
		return fmt.Errorf("mcpaudit: unknown reason %q", e.Reason)
	}
	return nil
}

func (e Event) payload() map[string]any {
	payload := map[string]any{
		"event":          e.Event,
		"server_id":      e.ServerID,
		"server_version": e.ServerVersion,
		"type":           "mcp",
	}
	addIfSet(payload, "status", e.Status)
	addIfSet(payload, "reason", e.Reason)
	addIfSet(payload, "decision", e.Decision)
	addIfSet(payload, "tool", e.Tool)
	addIfSet(payload, "tool_call_id", e.ToolCallID)
	addIfSet(payload, "caller", e.Caller)
	addIfSet(payload, "actor", e.Actor)
	if e.DurationMS > 0 {
		payload["duration_ms"] = e.DurationMS
	}
	return payload
}

func addIfSet(payload map[string]any, key, value string) {
	if value != "" {
		payload[key] = value
	}
}

func encodePayload(payload map[string]any) ([]byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("mcpaudit: encode payload: %w", err)
	}
	if err := signallog.CheckPayload(encoded); err != nil {
		return nil, fmt.Errorf("mcpaudit: payload rejected by guard: %w", err)
	}
	return encoded, nil
}

// Appender is the narrow append seam of the signal_log writer.
type Appender interface {
	Append(ctx context.Context, sig signallog.Signal) (signallog.Stored, error)
}

// Option configures a Sink.
type Option func(*Sink)

// WithClock overrides the audit clock (tests).
func WithClock(now func() time.Time) Option {
	return func(s *Sink) { s.now = now }
}

// Sink writes MCP audit events over the append-only signal_log writer.
type Sink struct {
	appender Appender
	now      func() time.Time

	mu     sync.Mutex
	traces map[string]signallog.UUID
}

// NewSink returns a sink over the signal_log database handle. A nil db
// returns nil; callers without a sink must not enable MCP audit emission.
func NewSink(db signallog.DB, opts ...Option) *Sink {
	if db == nil {
		return nil
	}
	return NewSinkWithAppender(signallog.NewWriter(db), opts...)
}

// NewSinkWithAppender builds a sink over an explicit append seam (tests).
func NewSinkWithAppender(appender Appender, opts ...Option) *Sink {
	if appender == nil {
		return nil
	}
	sink := &Sink{appender: appender, now: time.Now, traces: make(map[string]signallog.UUID)}
	for _, opt := range opts {
		if opt != nil {
			opt(sink)
		}
	}
	return sink
}

// Emit writes one MCP audit event. The payload is checked against the
// signal_log payload guard before any database work.
func (s *Sink) Emit(ctx context.Context, event Event) error {
	if s == nil || s.appender == nil {
		return errors.New("mcpaudit: sink is not configured")
	}
	if err := event.validate(); err != nil {
		return err
	}
	payload, err := encodePayload(event.payload())
	if err != nil {
		return err
	}
	signalID, err := signallog.NewUUID()
	if err != nil {
		return fmt.Errorf("mcpaudit: generate signal id: %w", err)
	}
	traceID, err := s.traceFor(event.ServerID + "/" + event.ServerVersion)
	if err != nil {
		return err
	}
	// Audit metadata must survive timeout/cancellation of the triggering call:
	// detach from context cancellation while preserving context values and
	// bounding the append with a short timeout. Callers treat audit writes as
	// best-effort; a failed append is returned to the caller (never widened into
	// a data path) so a failure metric can observe it without adding payload keys.
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err = s.appender.Append(emitCtx, signallog.Signal{
		SignalID:    signalID,
		TraceID:     traceID,
		ChannelType: "agent",
		Source:      "vera-agent",
		Destination: "vera-agent",
		Topic:       "mcp_audit",
		Priority:    signallog.PriorityP1,
		Timestamp:   s.now().UTC(),
		Payload:     payload,
	})
	if err != nil {
		return fmt.Errorf("mcpaudit: append %s: %w", event.Event, err)
	}
	return nil
}

func (s *Sink) traceFor(scope string) (signallog.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if trace, ok := s.traces[scope]; ok {
		return trace, nil
	}
	trace, err := signallog.NewUUID()
	if err != nil {
		return signallog.UUID{}, fmt.Errorf("mcpaudit: generate trace id: %w", err)
	}
	s.traces[scope] = trace
	return trace, nil
}
