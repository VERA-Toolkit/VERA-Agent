// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"context"
	"errors"
	"testing"
	"time"
)

func validSignal(t *testing.T) Signal {
	t.Helper()
	id, err := NewUUID()
	if err != nil {
		t.Fatalf("NewUUID: %v", err)
	}
	trace, err := NewUUID()
	if err != nil {
		t.Fatalf("NewUUID: %v", err)
	}
	return Signal{
		SignalID:    id,
		TraceID:     trace,
		ChannelType: "agent",
		Source:      "vera-agent",
		Destination: "vera-router",
		Topic:       "turn",
		Priority:    PriorityP1,
		Timestamp:   time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		Payload:     []byte(`{"status":"ok"}`),
	}
}

func TestValidateSignalAcceptsFrozenEnvelope(t *testing.T) {
	if err := validateSignal(validSignal(t)); err != nil {
		t.Fatalf("validateSignal = %v; want nil", err)
	}
}

func TestValidateSignalRejectsMalformedEnvelope(t *testing.T) {
	cases := map[string]func(*Signal){
		"zero signal_id":     func(s *Signal) { s.SignalID = UUID{} },
		"zero trace_id":      func(s *Signal) { s.TraceID = UUID{} },
		"zero parent id":     func(s *Signal) { zero := UUID{}; s.ParentSignalID = &zero },
		"empty channel_type": func(s *Signal) { s.ChannelType = "" },
		"empty source":       func(s *Signal) { s.Source = "" },
		"zero timestamp":     func(s *Signal) { s.Timestamp = time.Time{} },
		"unknown priority":   func(s *Signal) { s.Priority = "P9" },
		"empty priority":     func(s *Signal) { s.Priority = "" },
		"lowercase priority": func(s *Signal) { s.Priority = "p0" },
	}
	for name, mutate := range cases {
		sig := validSignal(t)
		mutate(&sig)
		if err := validateSignal(sig); !errors.Is(err, ErrInvalidSignal) {
			t.Errorf("%s: validateSignal = %v; want ErrInvalidSignal", name, err)
		}
	}
}

func TestAppendGuardsBeforeTouchingTheDatabase(t *testing.T) {
	// A writer with no database must still reject a body payload first: the
	// guard is fail-closed, not best-effort.
	w := NewWriter(nil)
	sig := validSignal(t)
	sig.Payload = []byte(`{"prompt":"say hi"}`)
	if _, err := w.Append(context.Background(), sig); !errors.Is(err, ErrPayloadRejected) {
		t.Fatalf("Append(body payload) = %v; want ErrPayloadRejected", err)
	}

	sig = validSignal(t)
	if _, err := w.Append(context.Background(), sig); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Append(valid payload, no db) = %v; want ErrNotConnected", err)
	}
}

func TestUUIDRoundTrip(t *testing.T) {
	id, err := NewUUID()
	if err != nil {
		t.Fatalf("NewUUID: %v", err)
	}
	text := id.String()
	if len(text) != 36 {
		t.Fatalf("UUID text %q has length %d; want 36", text, len(text))
	}
	parsed, err := ParseUUID(text)
	if err != nil {
		t.Fatalf("ParseUUID(%q): %v", text, err)
	}
	if parsed != id {
		t.Fatalf("ParseUUID round trip = %s; want %s", parsed, id)
	}
	if parsed.IsZero() {
		t.Fatal("random UUID is the zero UUID")
	}

	for _, bad := range []string{"", "not-a-uuid", "00112233", "zz112233445566778899aabbccddeeff"} {
		if _, err := ParseUUID(bad); err == nil {
			t.Fatalf("ParseUUID(%q) succeeded; want error", bad)
		}
	}
}
