// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func fixedSignalID(t *testing.T) UUID {
	t.Helper()
	var id UUID
	raw, err := hex.DecodeString("00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	copy(id[:], raw)
	return id
}

// TestChainHashMatchesDocumentedEncoding recomputes the hash input from the
// documented byte layout independently of ChainHash's implementation, so the
// test fails if the encoding drifts.
func TestChainHashMatchesDocumentedEncoding(t *testing.T) {
	id := fixedSignalID(t)
	timestamp := time.Date(2026, 12, 9, 12, 34, 56, 123456000, time.UTC)
	payload := []byte(`{"status":"ok"}`)
	prev := []byte{0xab, 0xcd}

	var input bytes.Buffer
	input.Write(id[:]) // 16 raw UUID bytes
	input.WriteString("2026-12-09T12:34:56.123456Z")
	input.Write(payload)
	input.Write(prev)
	want := sha256.Sum256(input.Bytes())

	if got := ChainHash(id, timestamp, payload, prev); got != want {
		t.Fatalf("ChainHash = %s; want %s", formatHash(got), formatHash(want))
	}
}

func TestChainHashGenesisUsesEmptyPrev(t *testing.T) {
	id := fixedSignalID(t)
	timestamp := time.Date(2026, 12, 9, 12, 34, 56, 0, time.UTC)
	payload := []byte(`{"status":"ok"}`)

	withNil := ChainHash(id, timestamp, payload, nil)
	withEmpty := ChainHash(id, timestamp, payload, []byte{})
	if withNil != withEmpty {
		t.Fatalf("nil prev_hash and empty prev_hash differ: %s vs %s", formatHash(withNil), formatHash(withEmpty))
	}
	// The genesis link is not the hash of a link with a fabricated prev_hash.
	if ChainHash(id, timestamp, payload, make([]byte, sha256.Size)) == withNil {
		t.Fatal("zero-filled prev_hash produced the genesis hash")
	}
}

func TestChainHashTruncatesToMicroseconds(t *testing.T) {
	id := fixedSignalID(t)
	payload := []byte(`{"status":"ok"}`)
	truncated := time.Date(2026, 12, 9, 12, 34, 56, 123456000, time.UTC)
	withNanos := time.Date(2026, 12, 9, 12, 34, 56, 123456789, time.UTC)
	if ChainHash(id, truncated, payload, nil) != ChainHash(id, withNanos, payload, nil) {
		t.Fatal("sub-microsecond precision changed the hash; the stored timestamptz cannot reproduce it")
	}
}

func TestChainHashDetectsTampering(t *testing.T) {
	id := fixedSignalID(t)
	timestamp := time.Date(2026, 12, 9, 12, 34, 56, 0, time.UTC)
	payload := []byte(`{"status":"ok"}`)
	prev := bytes.Repeat([]byte{0x11}, sha256.Size)
	base := ChainHash(id, timestamp, payload, prev)

	flippedPayload := append([]byte(nil), payload...)
	flippedPayload[0] ^= 0xff
	flippedPrev := append([]byte(nil), prev...)
	flippedPrev[0] ^= 0xff
	var otherID UUID
	copy(otherID[:], id[:])
	otherID[0] ^= 0xff

	cases := map[string][sha256.Size]byte{
		"payload":   ChainHash(id, timestamp, flippedPayload, prev),
		"prev_hash": ChainHash(id, timestamp, payload, flippedPrev),
		"signal_id": ChainHash(otherID, timestamp, payload, prev),
		"timestamp": ChainHash(id, timestamp.Add(time.Microsecond), payload, prev),
	}
	for name, got := range cases {
		if got == base {
			t.Errorf("%s tampering was not detected: hash unchanged", name)
		}
	}
}
