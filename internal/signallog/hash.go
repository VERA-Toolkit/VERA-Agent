// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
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

// ChainHash computes the ADR-019 chain hash over the four fields in order:
//
//	sha256(len(signal_id) || signal_id ||
//	       len(timestamp)  || timestamp  ||
//	       len(payload)    || payload    ||
//	       len(prev_hash)  || prev_hash)
//
// Every field is preceded by its length as an 8-byte big-endian unsigned
// integer. The field tuple and order are the ADR-019 (signal_id, timestamp,
// payload, prev_hash); the length prefix is the byte-level encoding. It is
// deliberate: payload is variable-length and prev_hash is empty for the genesis
// link or 32 bytes otherwise, so a plain concatenation would let a payload
// ending in 32 bytes alias the same bytes with a shorter payload and that
// suffix as prev_hash. Length prefixes make the encoding injective for every
// field content.
//
// This byte encoding is recorded in doc19 §六 ("bootstrap signal_log 承载批准",
// 2026-12-09); the ADR-019 field tuple and order are unchanged. A verifier that
// changes this function must be treated as a chain-format change. ChainHash is
// exported so verifiers recompute the stored chain with the same encoding.
//
// Field encodings:
//
//   - signal_id: the raw 16 UUID bytes (RFC 4122 network order, no hyphens);
//   - timestamp: the signal timestamp in UTC truncated to the microsecond and
//     rendered as the fixed 27-byte layout "2006-01-02T15:04:05.000000Z";
//   - payload: the audit-representation bytes exactly as stored;
//   - prev_hash: the previous link's curr_hash bytes, or empty for the first
//     link of the chain (the column is NULL in that case).
func ChainHash(signalID UUID, timestamp time.Time, payload, prevHash []byte) [sha256.Size]byte {
	h := sha256.New()
	writeHashField(h, signalID[:])
	writeHashField(h, canonicalTimestamp(timestamp))
	writeHashField(h, payload)
	writeHashField(h, prevHash)
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// writeHashField writes one chain field as an 8-byte big-endian length followed
// by the raw bytes.
func writeHashField(h hash.Hash, field []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(field)))
	h.Write(length[:])
	h.Write(field)
}

// formatHash renders a chain hash for diagnostics and tests.
func formatHash(sum [sha256.Size]byte) string {
	return hex.EncodeToString(sum[:])
}
