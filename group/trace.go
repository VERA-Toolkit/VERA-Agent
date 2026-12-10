// SPDX-License-Identifier: Apache-2.0

package group

import (
	"context"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// The bounded signal vocabulary of a group run. A group run never opens a trace
// of its own (ADR-053 §五): the caller supplies the trace id of the external
// request, every group message shares that trace id, and the first group message
// is parented on the caller's external request signal.
//
// The event/status words below are Go-side literals of this module (the
// signal_log columns are frozen, the values are the bounded bootstrap
// vocabulary documented in doc19 §六). They stay within the closed payload
// whitelist of internal/signallog: event, status, reason, attempt, duration_ms,
// content_length, content_sha256. A group message never carries a task, plan or
// step identity in its payload; the sub-task identity is expressed by the
// parent chain plus the exec tables (ADR-053 §五/§六).
const (
	// SignalTopicGroup is the topic of every group-internal message.
	SignalTopicGroup = "group"

	// SignalEventTaskDispatched marks the supervisor handing one subtask to a
	// roster member. Its parent is the external request signal.
	SignalEventTaskDispatched = "task_dispatched"
	// SignalEventTaskProgress marks the in-process fabric accepting the
	// dispatched subtask and the worker starting it. Its parent is the dispatch
	// signal of the same subtask.
	SignalEventTaskProgress = "task_progress"
	// SignalEventTaskCollected marks the supervisor collecting the subtask
	// outcome (a real worker result, a failure or a join timeout). Its parent is
	// the dispatch signal of the same subtask.
	SignalEventTaskCollected = "task_collected"

	// SignalStatusDispatched is the status of task_dispatched.
	SignalStatusDispatched = "dispatched"
	// SignalStatusInProgress is the status of task_progress.
	SignalStatusInProgress = "in_progress"
)

// Bounded collect reasons. A worker error is never forwarded verbatim into the
// append-only chain: an unreviewed error text could carry file content.
const (
	reasonWorkerFailed  = "worker_failed"
	reasonWorkerTimeout = "worker_timeout"
)

// groupSignal is the a-priori part of one group message. The emitter adds the
// trace id, the parent link and the fixed channel/source/destination/topic/
// priority envelope.
type groupSignal struct {
	event  string
	status string
	reason string
	parent runflow.SignalID
	extra  map[string]any
}

// emitGroupSignal appends one group message to the shared trace and returns its
// assigned signal id. A group message must always have a parent: the external
// request signal for the two dispatches, a dispatch signal for the progress and
// collect of the same subtask. A missing parent is a bug, not a second trace
// root, so it fails closed before any append.
func emitGroupSignal(ctx context.Context, sink runflow.SignalSink, traceID runflow.TraceID, at time.Time, spec groupSignal) (runflow.SignalID, error) {
	if sink == nil {
		return "", fmt.Errorf("%w: signal sink is required (ADR-053 §四: every group message is audited)", ErrInvalid)
	}
	if traceID == "" {
		return "", fmt.Errorf("%w: trace id is required", ErrInvalid)
	}
	if spec.parent == "" {
		return "", fmt.Errorf("%w: %s needs a parent signal id", ErrInvalid, spec.event)
	}
	payload := make(map[string]any, len(spec.extra)+3)
	payload["event"] = spec.event
	payload["status"] = spec.status
	if spec.reason != "" {
		payload["reason"] = spec.reason
	}
	for key, value := range spec.extra {
		payload[key] = value
	}
	id, err := sink.Emit(ctx, runflow.SignalDraft{
		TraceID:        traceID,
		ParentSignalID: spec.parent,
		ChannelType:    runflow.SignalChannelAgent,
		Source:         runflow.SignalSourceAgent,
		Destination:    runflow.SignalDestinationAgent,
		Topic:          SignalTopicGroup,
		Priority:       runflow.SignalPriorityP1,
		At:             at,
		Payload:        payload,
	})
	if err != nil {
		return "", fmt.Errorf("group: append %s signal: %w", spec.event, err)
	}
	return id, nil
}

// canonicalUUID validates one caller-supplied UUID and returns its canonical
// lowercase hyphenated spelling. Empty and malformed values are ErrInvalid: the
// group never generates a trace id or a parent link on the caller's behalf
// (ADR-053 §五 / grill D4).
func canonicalUUID(name, value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%w: %s is required", ErrInvalid, name)
	}
	raw, err := storeid.ParseUUID(value)
	if err != nil {
		return "", fmt.Errorf("%w: %s is not a uuid", ErrInvalid, name)
	}
	return storeid.FormatUUID(raw), nil
}
