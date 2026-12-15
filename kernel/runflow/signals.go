// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// TraceID is the canonical lowercase hyphenated UUID of one turn's signal trace
// (ADR-024; doc19 §六 bootstrap signal_log approval). It is generated once when
// a turn starts and every signal of that turn shares it. It is an audit
// identity: it is never added to the P00-01 wire and it is never passed to the
// Router.
type TraceID string

// SignalID is the canonical lowercase hyphenated UUID the sink assigned to one
// appended signal; the next signal's parent link points at it.
type SignalID string

// The bounded signal envelope vocabulary of an agent turn trace. These are
// Go-side literals, not a frozen public wire: the signal_log columns are frozen,
// this module's values for them are the bounded bootstrap vocabulary described
// in doc19 §六.
const (
	// SignalChannelAgent is the only channel type this trace uses.
	SignalChannelAgent = "agent"

	// SignalSourceClient marks the client-originated first signal.
	SignalSourceClient = "client"
	// SignalSourceAgent marks a signal the agent itself produced.
	SignalSourceAgent = "vera-agent"
	// SignalSourceRouter marks the provider reply the Router returned.
	SignalSourceRouter = "vera-router"

	// SignalDestinationAgent marks a signal addressed to the agent.
	SignalDestinationAgent = "vera-agent"
	// SignalDestinationRouter marks a dispatch addressed to the Router.
	SignalDestinationRouter = "vera-router"
	// SignalDestinationClient marks the terminal signal addressed to the client.
	SignalDestinationClient = "vera-client"

	// SignalTopicInput is the session-input stage of the chain.
	SignalTopicInput = "input"
	// SignalTopicTurn is the turn lifecycle stage of the chain.
	SignalTopicTurn = "turn"
	// SignalTopicModel is the model/route stage of the chain.
	SignalTopicModel = "model"
	// SignalTopicContext is the optional context-compaction stage of the chain.
	SignalTopicContext = "context"

	// SignalPriorityP1 is the one priority of this bounded bootstrap chain.
	SignalPriorityP1 = "P1"
)

// Signal event names of the turn trace, in causal order. One started turn
// produces a single linear chain of these signals:
//
//	client_input_accepted -> turn_started ->
//	    {router_dispatch -> provider_reply per model round} ->
//	    turn_completed | turn_failed | turn_interrupted | turn_unknown
const (
	SignalEventClientInputAccepted = "client_input_accepted"
	SignalEventTurnStarted         = "turn_started"
	SignalEventRouterDispatch      = "router_dispatch"
	SignalEventProviderReply       = "provider_reply"
	SignalEventTurnCompleted       = "turn_completed"
	SignalEventTurnFailed          = "turn_failed"
	SignalEventTurnInterrupted     = "turn_interrupted"
	SignalEventTurnUnknown         = "turn_unknown"
	// SignalEventContextCompacted records that one derived context segment was
	// appended for the session (ADR-081: the compaction event is auditable).
	SignalEventContextCompacted = "context_compacted"
	// SignalEventContextCompactionFailed records a failed compaction attempt.
	SignalEventContextCompactionFailed = "context_compaction_failed"
)

// Signal status vocabulary. A status is a small bounded state word; no status is
// ever "passed" (that word is reserved for the M3 verification gate).
const (
	SignalStatusAccepted    = "accepted"
	SignalStatusStarted     = "started"
	SignalStatusDispatched  = "dispatched"
	SignalStatusReceived    = "received"
	SignalStatusCompleted   = "completed"
	SignalStatusFailed      = "failed"
	SignalStatusInterrupted = "interrupted"
	SignalStatusUnknown     = "unknown"
)

// signalReasonAuditWriteFailed is the bounded reason carried by a turn that is
// failed because its audit signal chain could not be written.
const signalReasonAuditWriteFailed = "audit_write_failed"

// SignalDraft is one signal the run asks its sink to append. The run owns the
// trace, the causal parent link and the bounded envelope vocabulary; the sink
// assigns the signal id, the per-trace sequence and the chain hash.
//
// Payload must stay flat audit metadata (event, status, reason, attempt,
// duration_ms, content_length, content_sha256, ...). It must never carry
// prompt/completion/tool body text. The sink is expected to enforce that
// through the append-only writer's closed whitelist, so a non-whitelisted key
// fails the append instead of being written.
type SignalDraft struct {
	TraceID        TraceID
	ParentSignalID SignalID
	ChannelType    string
	Source         string
	Destination    string
	Topic          string
	Priority       string
	At             time.Time
	Payload        map[string]any
}

// SignalSink is the optional append-only audit seam of the run lifecycle. A nil
// sink means the feature is not configured (the SQLite bootstrap path emits no
// signal); a non-nil sink makes every started turn produce one trace.
type SignalSink interface {
	// Emit appends one signal and returns its assigned signal id. An error must
	// be treated as a failed audit write: the run never assumes the signal was
	// recorded.
	Emit(ctx context.Context, draft SignalDraft) (SignalID, error)
}

// signalSpec is the event-specific part of one signal; the chain adds the
// trace, the parent link, the fixed channel and the priority.
type signalSpec struct {
	event       string
	status      string
	reason      string
	source      string
	destination string
	topic       string
	payload     map[string]any
}

// signalChain is the per-turn audit chain state. A nil *signalChain is the
// unconfigured seam: every method is a no-op. The first two signals are emitted
// by StartTurn before the run goroutine exists; every later signal is emitted
// from that single goroutine, so the parent link needs no lock.
type signalChain struct {
	sink      SignalSink
	traceID   TraceID
	parent    SignalID
	startedAt time.Time
}

// newSignalChain allocates one trace id for a turn about to start. It returns
// (nil, nil) when the sink is not configured, so callers never branch on the
// feature themselves.
func newSignalChain(sink SignalSink, startedAt time.Time) (*signalChain, error) {
	if sink == nil {
		return nil, nil
	}
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return nil, fmt.Errorf("runflow: generate trace id: %w", err)
	}
	return &signalChain{sink: sink, traceID: TraceID(storeid.FormatUUID(raw)), startedAt: startedAt}, nil
}

// emit appends one signal of the chain and advances the parent link. It is a
// no-op for a nil chain, so an unconfigured sink costs nothing.
func (c *signalChain) emit(ctx context.Context, at time.Time, spec signalSpec) error {
	if c == nil {
		return nil
	}
	payload := make(map[string]any, len(spec.payload)+3)
	payload["event"] = spec.event
	payload["status"] = spec.status
	if spec.reason != "" {
		payload["reason"] = spec.reason
	}
	for key, value := range spec.payload {
		payload[key] = value
	}
	draft := SignalDraft{
		TraceID:        c.traceID,
		ParentSignalID: c.parent,
		ChannelType:    SignalChannelAgent,
		Source:         spec.source,
		Destination:    spec.destination,
		Topic:          spec.topic,
		Priority:       SignalPriorityP1,
		At:             at,
		Payload:        payload,
	}
	id, err := c.sink.Emit(ctx, draft)
	if err != nil {
		return fmt.Errorf("runflow: append %s signal: %w", spec.event, err)
	}
	c.parent = id
	return nil
}

// clientInputAccepted is the first signal of a turn: the admitted input reached
// the agent and a turn is starting for it. Only content metadata is carried; the
// admitted text itself never enters the audit payload.
func (c *signalChain) clientInputAccepted(ctx context.Context, at time.Time, content sessioninput.Content) error {
	meta := map[string]any{"kind": "reference"}
	if content.Kind == sessioninput.ContentKindBody {
		meta["kind"] = "body"
		meta["content_length"] = len(content.Text)
	}
	return c.emit(ctx, at, signalSpec{
		event:       SignalEventClientInputAccepted,
		status:      SignalStatusAccepted,
		source:      SignalSourceClient,
		destination: SignalDestinationAgent,
		topic:       SignalTopicInput,
		payload:     meta,
	})
}

// turnStarted is the second signal: the run state machine accepted the turn.
func (c *signalChain) turnStarted(ctx context.Context, at time.Time) error {
	return c.emit(ctx, at, signalSpec{
		event:       SignalEventTurnStarted,
		status:      SignalStatusStarted,
		source:      SignalSourceAgent,
		destination: SignalDestinationAgent,
		topic:       SignalTopicTurn,
	})
}

// routerDispatch records that the run is about to hand one model round to the
// model transport (the managed-call adapter over the Router). attempt is the
// one-based model round.
func (c *signalChain) routerDispatch(ctx context.Context, at time.Time, attempt int) error {
	return c.emit(ctx, at, signalSpec{
		event:       SignalEventRouterDispatch,
		status:      SignalStatusDispatched,
		source:      SignalSourceAgent,
		destination: SignalDestinationRouter,
		topic:       SignalTopicModel,
		payload:     map[string]any{"attempt": attempt},
	})
}

// providerReply records the outcome of one model round. It carries the bounded
// reason of a failed round and the digest/length of the produced text, never
// the text itself. A round that was cut short by an accepted Stop is recorded
// as interrupted, not as a failure of the provider.
func (c *signalChain) providerReply(ctx context.Context, at time.Time, attempt int, took time.Duration, text string, err error) error {
	meta := map[string]any{"attempt": attempt, "duration_ms": took.Milliseconds()}
	status := SignalStatusReceived
	reason := ""
	switch {
	case err == nil:
	case errors.Is(err, ErrStopRequested):
		status = SignalStatusInterrupted
		reason = "stopped"
	default:
		status = SignalStatusFailed
		reason = ModelErrorReason(err)
	}
	if text != "" {
		meta["content_length"] = len(text)
		meta["content_sha256"] = DigestText(text)
	}
	return c.emit(ctx, at, signalSpec{
		event:       SignalEventProviderReply,
		status:      status,
		reason:      reason,
		source:      SignalSourceRouter,
		destination: SignalDestinationAgent,
		topic:       SignalTopicModel,
		payload:     meta,
	})
}

// compactionApplied records one appended derived context segment. The payload
// is bounded flat metadata: stable session_id and turn_id association (so the
// audit can answer which turn of which session was compacted), the component
// kind, content digest/length, reported token counts and duration. The derived
// text itself never enters the audit chain. An unknown usage (nil) omits the
// token keys instead of writing zeros; cost stays in the context.compacted
// event, not in this flat audit payload.
func (c *signalChain) compactionApplied(ctx context.Context, at time.Time, turn Turn, segment DerivedSegment, took time.Duration) error {
	meta := map[string]any{
		"session_id":     string(turn.SessionID),
		"turn_id":        string(turn.TurnID),
		"kind":           segment.Kind,
		"duration_ms":    took.Milliseconds(),
		"content_length": len(segment.Text),
		"content_sha256": DigestText(segment.Text),
	}
	if accounting := segment.Accounting; accounting != nil {
		if accounting.Model != "" {
			meta["model"] = accounting.Model
		}
		if usage := accounting.Usage; usage != nil {
			meta["prompt_tokens"] = usage.PromptTokens
			meta["completion_tokens"] = usage.CompletionTokens
			meta["total_tokens"] = usage.TotalTokens
		}
	}
	return c.emit(ctx, at, signalSpec{
		event:       SignalEventContextCompacted,
		status:      SignalStatusCompleted,
		source:      SignalSourceAgent,
		destination: SignalDestinationAgent,
		topic:       SignalTopicContext,
		payload:     meta,
	})
}

// compactionFailed records a failed compaction attempt with its bounded reason
// and the same session_id/turn_id association metadata.
func (c *signalChain) compactionFailed(ctx context.Context, at time.Time, turn Turn, reason string, took time.Duration) error {
	return c.emit(ctx, at, signalSpec{
		event:       SignalEventContextCompactionFailed,
		status:      SignalStatusFailed,
		reason:      reason,
		source:      SignalSourceAgent,
		destination: SignalDestinationAgent,
		topic:       SignalTopicContext,
		payload: map[string]any{
			"session_id":  string(turn.SessionID),
			"turn_id":     string(turn.TurnID),
			"duration_ms": took.Milliseconds(),
		},
	})
}

// terminal writes the one terminal signal of the turn. The event name and
// status are derived from the terminal event type; the content digest is
// carried when the turn has a final assistant text. The signal is written before
// the terminal event is persisted, so a failed completion signal can still fail
// the turn.
func (c *signalChain) terminal(ctx context.Context, at time.Time, eventType EventType, reason, content string) error {
	if c == nil {
		return nil
	}
	event, status := terminalSignal(eventType)
	meta := map[string]any{"duration_ms": at.Sub(c.startedAt).Milliseconds()}
	if content != "" {
		meta["content_length"] = len(content)
		meta["content_sha256"] = DigestText(content)
	}
	return c.emit(ctx, at, signalSpec{
		event:       event,
		status:      status,
		reason:      reason,
		source:      SignalSourceAgent,
		destination: SignalDestinationClient,
		topic:       SignalTopicTurn,
		payload:     meta,
	})
}

// terminalSignal maps the terminal event type onto the bounded event/status
// pair. The default is the failure pair, so an unexpected terminal type can
// never be recorded as a completion.
func terminalSignal(eventType EventType) (event, status string) {
	switch eventType {
	case EventTurnCompleted:
		return SignalEventTurnCompleted, SignalStatusCompleted
	case EventTurnStopped:
		return SignalEventTurnInterrupted, SignalStatusInterrupted
	case EventTurnUnknown:
		return SignalEventTurnUnknown, SignalStatusUnknown
	default:
		return SignalEventTurnFailed, SignalStatusFailed
	}
}
