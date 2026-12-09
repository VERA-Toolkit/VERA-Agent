// SPDX-License-Identifier: Apache-2.0

package runsignals

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
)

// validDraft is a minimal envelope with a whitelisted payload.
func validDraft() runflow.SignalDraft {
	return runflow.SignalDraft{
		TraceID:     "11111111-1111-4111-8111-111111111111",
		ChannelType: runflow.SignalChannelAgent,
		Source:      runflow.SignalSourceAgent,
		Destination: runflow.SignalDestinationRouter,
		Topic:       runflow.SignalTopicModel,
		Priority:    runflow.SignalPriorityP1,
		At:          time.Now().UTC(),
		Payload:     map[string]any{"event": "router_dispatch", "status": "dispatched"},
	}
}

// TestEmitFailsClosedWithoutAWriter proves the adapter never pretends an append
// happened when the writer is not connected.
func TestEmitFailsClosedWithoutAWriter(t *testing.T) {
	sink := New(signallog.NewWriter(nil))
	_, err := sink.Emit(context.Background(), validDraft())
	if !errors.Is(err, signallog.ErrNotConnected) {
		t.Fatalf("Emit without a writer = %v; want ErrNotConnected", err)
	}
}

// TestEmitKeepsThePayloadGuardAuthoritative proves the run-side adapter cannot
// widen the S2 whitelist: a body key is refused before any database work.
func TestEmitKeepsThePayloadGuardAuthoritative(t *testing.T) {
	sink := New(signallog.NewWriter(nil))
	draft := validDraft()
	draft.Payload["text"] = "prompt body must never be audited"

	_, err := sink.Emit(context.Background(), draft)
	if !errors.Is(err, signallog.ErrPayloadRejected) {
		t.Fatalf("Emit with a body key = %v; want ErrPayloadRejected", err)
	}
	if strings.Contains(err.Error(), "prompt body") {
		t.Fatal("payload rejection echoed the rejected value")
	}
}

// TestEmitRejectsASecretShapedPayload proves the S2 secret scan stays on the
// run path as well.
func TestEmitRejectsASecretShapedPayload(t *testing.T) {
	sink := New(signallog.NewWriter(nil))
	draft := validDraft()
	draft.Payload["reason"] = "sk-0123456789"

	_, err := sink.Emit(context.Background(), draft)
	if !errors.Is(err, signallog.ErrPayloadRejected) {
		t.Fatalf("Emit with a secret-shaped value = %v; want ErrPayloadRejected", err)
	}
}

// TestEmitRejectsMalformedIdentity proves a malformed trace or parent id is
// refused before the writer is asked to encode it.
func TestEmitRejectsMalformedIdentity(t *testing.T) {
	t.Run("trace", func(t *testing.T) {
		draft := validDraft()
		draft.TraceID = "not-a-uuid"
		if _, err := New(nil).Emit(context.Background(), draft); err == nil {
			t.Fatal("Emit with a malformed trace id succeeded")
		}
	})
	t.Run("parent", func(t *testing.T) {
		draft := validDraft()
		draft.ParentSignalID = "not-a-uuid"
		if _, err := New(nil).Emit(context.Background(), draft); err == nil {
			t.Fatal("Emit with a malformed parent id succeeded")
		}
	})
}
