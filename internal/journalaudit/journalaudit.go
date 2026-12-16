// SPDX-License-Identifier: Apache-2.0

// Package journalaudit adapts the journal outbox to the append-only
// signal.signal_log writer. It is a pure Projector: every field of the
// committed Signal comes from the frozen outbox row (signal id, timestamp,
// parent, envelope and canonical payload), so a redelivery after a crash or an
// ambiguous store error re-encodes the exact same committed signal bytes.
package journalaudit

import (
	"context"
	"errors"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// Projector implements journal.Projector over a signallog writer.
type Projector struct {
	writer *signallog.Writer
}

var _ journal.Projector = (*Projector)(nil)

// New returns a Projector over writer. A nil writer fails closed with
// journal.ErrNotConnected.
func New(writer *signallog.Writer) *Projector { return &Projector{writer: writer} }

// Project re-encodes the committed outbox row and appends it through the
// signallog writer. ErrDuplicateSignal is classified as already delivered via
// journal.ErrDuplicateSignal. Known signallog error identities are wrapped
// together with their journal projection class so dispatcher gap counters stay
// bounded without losing the underlying identity.
func (p *Projector) Project(ctx context.Context, row journal.OutboxRow) error {
	signalID, err := signallog.ParseUUID(row.SignalID)
	if err != nil {
		return fmt.Errorf("%w: signal id: %v", journal.ErrProjectorRejected, err)
	}
	traceID, err := signallog.ParseUUID(row.TraceID)
	if err != nil {
		return fmt.Errorf("%w: trace id: %v", journal.ErrProjectorRejected, err)
	}
	var parent *signallog.UUID
	if row.ParentSignalID != "" {
		parsed, err := signallog.ParseUUID(row.ParentSignalID)
		if err != nil {
			return fmt.Errorf("%w: parent signal id: %v", journal.ErrProjectorRejected, err)
		}
		parent = &parsed
	}
	payload, err := journal.CanonicalPayload(row.Payload)
	if err != nil {
		return fmt.Errorf("%w: canonical audit payload: %v", journal.ErrProjectorRejected, err)
	}
	if p == nil {
		return journal.ErrNotConnected
	}
	_, err = p.writer.Append(ctx, signallog.Signal{
		SignalID: signalID, TraceID: traceID, ParentSignalID: parent,
		ChannelType: row.ChannelType, Source: row.Source, Destination: row.Destination,
		Topic: row.Topic, Priority: row.Priority, Timestamp: row.SignalTS, Payload: payload,
	})
	if err == nil {
		return nil
	}
	return classify(err)
}

// classify maps signallog identities onto journal projection error classes
// while preserving the original error in the chain.
func classify(err error) error {
	switch {
	case errors.Is(err, signallog.ErrDuplicateSignal):
		return fmt.Errorf("%w: %w", journal.ErrDuplicateSignal, err)
	case errors.Is(err, signallog.ErrNotConnected):
		return fmt.Errorf("%w: %w", journal.ErrNotConnected, err)
	case errors.Is(err, signallog.ErrPayloadRejected), errors.Is(err, signallog.ErrInvalidSignal):
		return fmt.Errorf("%w: %w", journal.ErrProjectorRejected, err)
	case errors.Is(err, signallog.ErrNoPartition):
		return fmt.Errorf("%w: %w", journal.ErrNoPartition, err)
	case errors.Is(err, signallog.ErrStore):
		return fmt.Errorf("%w: %w", journal.ErrStore, err)
	default:
		return fmt.Errorf("journalaudit: project signal: %w", err)
	}
}
