// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// hashTimestampLayout is the fixed-width, UTC, microsecond timestamp encoding
// used as the second field of the chain hash input. It is deliberately a
// literal 'Z' layout: the timestamp is always rendered in UTC, so the encoding
// is independent of the process time zone.
const hashTimestampLayout = "2006-01-02T15:04:05.000000Z"

// canonicalTimestamp renders t in the fixed chain encoding.
//
// PostgreSQL timestamptz stores microseconds, so the writer truncates a signal
// timestamp to the microsecond before both storing it and hashing it. That makes
// the hash input reproducible from a row read back from the database.
func canonicalTimestamp(t time.Time) []byte {
	return []byte(t.UTC().Truncate(time.Microsecond).Format(hashTimestampLayout))
}

// ChainHash computes the ADR-019 chain hash:
//
//	sha256(signal_id + timestamp + payload + prev_hash)
//
// The concatenation is literal bytes, in that order, with these encodings:
//
//   - signal_id: the raw 16 UUID bytes (RFC 4122 network order, no hyphens);
//   - timestamp: the signal timestamp in UTC truncated to the microsecond and
//     rendered as the fixed 27-byte layout "2006-01-02T15:04:05.000000Z";
//   - payload: the audit-representation bytes exactly as stored;
//   - prev_hash: the previous link's curr_hash bytes, or empty for the first
//     link of the chain (the column is NULL in that case).
//
// signal_id is fixed width and prev_hash is last, so the concatenation is
// unambiguous without a length prefix. ChainHash is exported so verifiers
// recompute the stored chain with the same encoding; a verifier that changes
// this function must be treated as a chain-format change.
func ChainHash(signalID UUID, timestamp time.Time, payload, prevHash []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(signalID[:])
	h.Write(canonicalTimestamp(timestamp))
	h.Write(payload)
	h.Write(prevHash)
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// formatHash renders a chain hash for diagnostics and tests.
func formatHash(sum [sha256.Size]byte) string {
	return hex.EncodeToString(sum[:])
}
