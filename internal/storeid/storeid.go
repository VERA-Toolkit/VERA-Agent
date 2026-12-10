// SPDX-License-Identifier: Apache-2.0

// Package storeid holds the identifier and UUID helpers shared by the
// persistence seam and the domain packages that define persistence contracts
// (runflow, m3review). The helpers live in this leaf package so internal/store
// can compose those domain contracts into one Backend without an import cycle
// .
package storeid

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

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

// ParseUUID parses the canonical hyphenated text form (or the 32 hex digit
// form) of a UUID into its raw bytes.
func ParseUUID(s string) ([16]byte, error) {
	var b [16]byte
	cleaned := strings.ReplaceAll(s, "-", "")
	if len(cleaned) != 32 {
		return b, fmt.Errorf("storeid: %q is not a uuid", s)
	}
	d, err := hex.DecodeString(cleaned)
	if err != nil {
		return b, fmt.Errorf("storeid: %q is not a uuid: %w", s, err)
	}
	copy(b[:], d)
	return b, nil
}

// ParseSessionID converts a SessionRef back to raw UUID bytes.
func ParseSessionID(s sessioninput.SessionRef) ([16]byte, error) {
	b, err := ParseUUID(string(s))
	if err != nil {
		return [16]byte{}, fmt.Errorf("storeid: session reference is not a uuid: %w", err)
	}
	return b, nil
}
