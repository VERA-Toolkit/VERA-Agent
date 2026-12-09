// SPDX-License-Identifier: Apache-2.0

// Package runsignals adapts the append-only signal.signal_log writer to the run
// lifecycle's optional audit seam (runflow.SignalSink).
//
// It owns no policy of its own: the run supplies the bounded event vocabulary,
// the trace/parent identity and the flat audit-metadata payload, and the
// signallog writer remains the only path to signal.signal_log. That keeps the
// S2 fail-closed guard (closed payload key whitelist plus secret-shaped byte
// scan, ADR-062/ADR-091) authoritative: a non-whitelisted key fails the append,
// which the run turns into a failed audit write instead of a partial row.
package runsignals

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
)

// Sink implements runflow.SignalSink over a signallog writer.
type Sink struct {
	writer *signallog.Writer
}

var _ runflow.SignalSink = (*Sink)(nil)

// New returns a Sink that appends through writer. A nil writer is allowed and
// makes every Emit fail closed with signallog.ErrNotConnected.
func New(writer *signallog.Writer) *Sink { return &Sink{writer: writer} }

// Emit appends one signal of a turn trace and returns the signal id the writer
// assigned. It never retries: a failed append is surfaced to the run, which
// decides whether the turn can still be reported honestly. The writer itself
// refuses a malformed envelope, a non-whitelisted payload key, an obvious
// secret-shaped payload and a missing partition, so no unvalidated byte
// reaches the table through this adapter.
func (s *Sink) Emit(ctx context.Context, draft runflow.SignalDraft) (runflow.SignalID, error) {
	traceID, err := signallog.ParseUUID(string(draft.TraceID))
	if err != nil {
		return "", fmt.Errorf("runsignals: trace id: %w", err)
	}
	var parent *signallog.UUID
	if draft.ParentSignalID != "" {
		parsed, err := signallog.ParseUUID(string(draft.ParentSignalID))
		if err != nil {
			return "", fmt.Errorf("runsignals: parent signal id: %w", err)
		}
		parent = &parsed
	}
	signalID, err := signallog.NewUUID()
	if err != nil {
		return "", fmt.Errorf("runsignals: generate signal id: %w", err)
	}
	payload, err := json.Marshal(draft.Payload)
	if err != nil {
		return "", fmt.Errorf("runsignals: marshal payload: %w", err)
	}
	stored, err := s.writer.Append(ctx, signallog.Signal{
		SignalID:       signalID,
		TraceID:        traceID,
		ParentSignalID: parent,
		ChannelType:    draft.ChannelType,
		Source:         draft.Source,
		Destination:    draft.Destination,
		Topic:          draft.Topic,
		Priority:       draft.Priority,
		Timestamp:      draft.At,
		Payload:        payload,
	})
	if err != nil {
		return "", err
	}
	return runflow.SignalID(stored.SignalID.String()), nil
}
