// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// newUUIDv4 returns a random RFC 4122 version-4 UUID as its 16 raw bytes,
// sourced from crypto/rand. This keeps the Store free of an external UUID
// dependency.
func newUUIDv4() ([16]byte, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return b, err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx
	return b, nil
}

// formatUUID renders 16 raw UUID bytes as the canonical lowercase hyphenated
// text form.
func formatUUID(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// sessionTitle renders the server-generated session title: "Session " plus the
// first eight lowercase hex digits of the session UUID. It is the only title
// generator in this batch; renaming is outside this batch.
func sessionTitle(b [16]byte) string {
	return "Session " + hex.EncodeToString(b[:4])
}

// parseSessionID converts a SessionRef back to raw UUID bytes. agent.sessions
// stores session_id as uuid, so every valid session reference is a UUID.
func parseSessionID(s sessioninput.SessionRef) ([16]byte, error) {
	var b [16]byte
	cleaned := strings.ReplaceAll(string(s), "-", "")
	if len(cleaned) != 32 {
		return b, fmt.Errorf("pgstore: session reference %q is not a uuid", s)
	}
	d, err := hex.DecodeString(cleaned)
	if err != nil {
		return b, fmt.Errorf("pgstore: session reference %q is not a uuid: %w", s, err)
	}
	copy(b[:], d)
	return b, nil
}

// sessionRefFromUUID converts a scanned uuid back into a SessionRef. It is the
// inverse of parseSessionID for values produced by formatUUID.
func sessionRefFromUUID(u pgtype.UUID) sessioninput.SessionRef {
	if !u.Valid {
		return ""
	}
	return sessioninput.SessionRef(formatUUID(u.Bytes))
}
