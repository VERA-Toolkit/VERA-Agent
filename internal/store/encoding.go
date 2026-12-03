// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// EncodeIdentity renders a session-input Identity as one durable text value.
//
// The encoding is a JSON array of the four components in a fixed order:
//
//	["<contract version>", "<trusted scope>", "<operation kind>", "<operation id>"]
//
// JSON is injective over valid UTF-8 strings (string escaping removes any
// delimiter ambiguity), so distinct identities cannot collide, and
// DecodeIdentity is the exact inverse. The value is also directly readable: all
// four identity parts are visible without a decoder.
func EncodeIdentity(id sessioninput.Identity) string {
	b, err := json.Marshal([]string{string(id.Version), string(id.Scope), string(id.Kind), string(id.ID)})
	if err != nil {
		// json.Marshal of a []string cannot fail; this branch is defensive.
		panic(fmt.Sprintf("store: encode identity: %v", err))
	}
	return string(b)
}

// DecodeIdentity is the exact inverse of EncodeIdentity. It rejects values that
// are not a JSON array of exactly four strings.
func DecodeIdentity(s string) (sessioninput.Identity, error) {
	var parts []string
	if err := json.Unmarshal([]byte(s), &parts); err != nil {
		return sessioninput.Identity{}, fmt.Errorf("store: decode identity: %w", err)
	}
	if len(parts) != 4 {
		return sessioninput.Identity{}, fmt.Errorf("store: decode identity: want 4 components, got %d", len(parts))
	}
	return sessioninput.Identity{
		Version: sessioninput.ContractVersion(parts[0]),
		Scope:   sessioninput.Scope(parts[1]),
		Kind:    sessioninput.OperationKind(parts[2]),
		ID:      sessioninput.OperationID(parts[3]),
	}, nil
}

// NewUUIDv4 returns a random RFC 4122 version-4 UUID as its 16 raw bytes.
func NewUUIDv4() ([16]byte, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return b, err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx
	return b, nil
}

// FormatUUID renders 16 raw UUID bytes as the canonical lowercase hyphenated
// text form.
func FormatUUID(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// SessionTitle renders the server-generated session title: "Session " plus the
// first eight lowercase hex digits of the session UUID.
func SessionTitle(b [16]byte) string {
	return "Session " + hex.EncodeToString(b[:4])
}

// ParseSessionID converts a SessionRef back to raw UUID bytes.
func ParseSessionID(s sessioninput.SessionRef) ([16]byte, error) {
	var b [16]byte
	cleaned := strings.ReplaceAll(string(s), "-", "")
	if len(cleaned) != 32 {
		return b, fmt.Errorf("store: session reference %q is not a uuid", s)
	}
	d, err := hex.DecodeString(cleaned)
	if err != nil {
		return b, fmt.Errorf("store: session reference %q is not a uuid: %w", s, err)
	}
	copy(b[:], d)
	return b, nil
}
