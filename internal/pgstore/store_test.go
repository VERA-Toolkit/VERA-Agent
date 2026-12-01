// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

func TestInputRowReceiptRoundTripNewSession(t *testing.T) {
	id := sessioninput.Identity{Version: "agent-session-input-v1", Scope: "scope-a", Kind: "session-input", ID: "op-1"}
	binding := sessioninput.ContentBinding{
		Target:  sessioninput.NewSessionTarget(),
		Premise: sessioninput.Premise{Shape: sessioninput.PremiseShapeFrozenBasis, Basis: "basis-1"},
		Content: sessioninput.Content{Kind: sessioninput.ContentKindBody, Text: "hello"},
	}
	sessionID := "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	raw, err := parseSessionID(sessioninput.SessionRef(sessionID))
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	accepted := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	row := inputRow{
		originalOperationID: encodeIdentity(id),
		intent:              "new_session",
		sessionID:           pgtype.UUID{Bytes: raw, Valid: true},
		premiseShape:        int16(binding.Premise.Shape),
		premiseBasis:        string(binding.Premise.Basis),
		contentKind:         int16(binding.Content.Kind),
		contentText:         pgtype.Text{String: binding.Content.Text, Valid: true},
		acceptedAt:          accepted,
	}

	got, err := row.receipt()
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	want := sessioninput.Receipt{Identity: id, Binding: binding, Session: sessioninput.SessionRef(sessionID), AcceptedAt: accepted}
	if got != want {
		t.Fatalf("receipt mismatch:\n got=%+v\nwant=%+v", got, want)
	}
}

func TestInputRowReceiptRoundTripExistingSession(t *testing.T) {
	id := sessioninput.Identity{Version: "agent-session-input-v1", Scope: "scope-b", Kind: "session-input", ID: "op-2"}
	target, err := sessioninput.ExistingSessionTarget("f47ac10b-58cc-4372-a567-0e02b2c3d479")
	if err != nil {
		t.Fatalf("ExistingSessionTarget: %v", err)
	}
	binding := sessioninput.ContentBinding{
		Target:  target,
		Premise: sessioninput.Premise{Shape: sessioninput.PremiseShapeFrozenBasis, Basis: "basis-2"},
		Content: sessioninput.Content{Kind: sessioninput.ContentKindReference, Ref: "content-9"},
	}
	raw, err := parseSessionID(sessioninput.SessionRef("f47ac10b-58cc-4372-a567-0e02b2c3d479"))
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	accepted := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	row := inputRow{
		originalOperationID: encodeIdentity(id),
		intent:              "existing",
		sessionID:           pgtype.UUID{Bytes: raw, Valid: true},
		premiseShape:        int16(binding.Premise.Shape),
		premiseBasis:        string(binding.Premise.Basis),
		contentKind:         int16(binding.Content.Kind),
		contentRef:          pgtype.Text{String: string(binding.Content.Ref), Valid: true},
		acceptedAt:          accepted,
	}

	got, err := row.receipt()
	if err != nil {
		t.Fatalf("receipt: %v", err)
	}
	want := sessioninput.Receipt{Identity: id, Binding: binding, Session: "f47ac10b-58cc-4372-a567-0e02b2c3d479", AcceptedAt: accepted}
	if got != want {
		t.Fatalf("receipt mismatch:\n got=%+v\nwant=%+v", got, want)
	}
}

func TestInputRowReceiptRejectsCorruptRows(t *testing.T) {
	raw, err := parseSessionID("f47ac10b-58cc-4372-a567-0e02b2c3d479")
	if err != nil {
		t.Fatalf("parseSessionID: %v", err)
	}
	base := inputRow{
		originalOperationID: encodeIdentity(sessioninput.Identity{Version: "v", Scope: "s", Kind: "k", ID: "i"}),
		intent:              "new_session",
		sessionID:           pgtype.UUID{Bytes: raw, Valid: true},
		premiseShape:        int16(sessioninput.PremiseShapeFrozenBasis),
		premiseBasis:        "basis",
		contentKind:         int16(sessioninput.ContentKindBody),
		contentText:         pgtype.Text{String: "hello", Valid: true},
		acceptedAt:          time.Now().UTC(),
	}

	cases := []struct {
		name   string
		mutate func(*inputRow)
	}{
		{"bad identity", func(r *inputRow) { r.originalOperationID = `["only","two"]` }},
		{"bad intent", func(r *inputRow) { r.intent = "nonsense" }},
		{"bad premise shape", func(r *inputRow) { r.premiseShape = 0 }},
		{"empty premise basis", func(r *inputRow) { r.premiseBasis = "" }},
		{"bad content kind", func(r *inputRow) { r.contentKind = 0 }},
		{"body missing text", func(r *inputRow) { r.contentText = pgtype.Text{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := base
			tc.mutate(&row)
			if _, err := row.receipt(); err == nil {
				t.Fatalf("receipt() succeeded; want error")
			}
		})
	}
}

func TestSchemaVersionAndMigrations(t *testing.T) {
	if SchemaVersion != 3 {
		t.Fatalf("SchemaVersion = %d; want 3", SchemaVersion)
	}
	var v2, v3 *migration
	for i := range migrations {
		switch migrations[i].version {
		case 2:
			v2 = &migrations[i]
		case 3:
			v3 = &migrations[i]
		}
	}
	if v2 == nil {
		t.Fatal("v2 migration not found")
	}
	if v3 == nil {
		t.Fatal("v3 migration not found")
	}
	if migrations[len(migrations)-1].version != 3 {
		t.Fatalf("last migration version = %d; want 3", migrations[len(migrations)-1].version)
	}

	joinedV2 := strings.Join(v2.statements, "\n")
	for _, want := range []string{
		"agent.inputs",
		"original_operation_id",
		"intent",
		"session_id",
		"premise_shape",
		"premise_basis",
		"content_kind",
		"content_text",
		"content_ref",
		"accepted_at",
		"new_session",
		"existing",
	} {
		if !strings.Contains(joinedV2, want) {
			t.Fatalf("v2 migration missing %q:\n%s", want, joinedV2)
		}
	}

	joinedV3 := strings.Join(v3.statements, "\n")
	for _, want := range []string{
		"ALTER TABLE agent.sessions ADD COLUMN scope text",
		"agent_sessions_scope_created_idx",
		"created_at DESC",
		"session_id DESC",
		"WHERE scope IS NOT NULL",
	} {
		if !strings.Contains(joinedV3, want) {
			t.Fatalf("v3 migration missing %q:\n%s", want, joinedV3)
		}
	}
	// v3 is append-only: it adds a nullable column and an index; it must not
	// rewrite existing rows or drop/alter existing columns.
	for _, forbidden := range []string{"UPDATE ", "DELETE ", "DROP ", "ALTER COLUMN", "SET NOT NULL", "ADD COLUMN scope text NOT NULL"} {
		if strings.Contains(strings.ToUpper(joinedV3), forbidden) {
			t.Fatalf("v3 migration contains %q:\n%s", forbidden, joinedV3)
		}
	}
}

// Check must stay read-only: startup never creates or mutates schema. This is
// asserted structurally against the only SQL string Check issues.
func TestCheckQueryHasNoDDL(t *testing.T) {
	upper := strings.ToUpper(checkVersionSQL)
	for _, kw := range []string{"CREATE", "ALTER", "DROP", "INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
		if strings.Contains(upper, kw) {
			t.Fatalf("Check query contains %s; startup must have zero DDL: %s", kw, checkVersionSQL)
		}
	}
	if !strings.Contains(upper, "SELECT") {
		t.Fatalf("Check query is not a SELECT: %s", checkVersionSQL)
	}
}
