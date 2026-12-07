// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
)

// newUUIDv4 returns a random RFC 4122 version-4 UUID as its 16 raw bytes.
func newUUIDv4() ([16]byte, error) {
	return storeid.NewUUIDv4()
}

// formatUUID renders 16 raw UUID bytes as the canonical lowercase hyphenated
// text form.
func formatUUID(b [16]byte) string {
	return storeid.FormatUUID(b)
}

// sessionTitle renders the server-generated session title: "Session " plus the
// first eight lowercase hex digits of the session UUID.
func sessionTitle(b [16]byte) string {
	return storeid.SessionTitle(b)
}

// parseSessionID converts a SessionRef back to raw UUID bytes. agent.sessions
// stores session_id as uuid, so every valid session reference is a UUID.
func parseSessionID(s sessioninput.SessionRef) ([16]byte, error) {
	return storeid.ParseSessionID(s)
}

// sessionRefFromUUID converts a scanned uuid back into a SessionRef. It is the
// inverse of parseSessionID for values produced by formatUUID.
func sessionRefFromUUID(u pgtype.UUID) sessioninput.SessionRef {
	if !u.Valid {
		return ""
	}
	return sessioninput.SessionRef(storeid.FormatUUID(u.Bytes))
}
