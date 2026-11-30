// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

func TestEncodeDecodeIdentityRoundTrip(t *testing.T) {
	cases := []sessioninput.Identity{
		{Version: "agent-session-input-v1", Scope: "scope-a", Kind: "session-input", ID: "op-1"},
		{Version: "v", Scope: "s", Kind: "k", ID: "i"},
		{Version: `v"quote`, Scope: "s/with/slash", Kind: "k with space", ID: "i\nnewline"},
		{Version: "v\t tab", Scope: "雪", Kind: "k", ID: `i\backslash`},
		{Version: "v", Scope: "s[array]", Kind: "k}", ID: "i,with,commas"},
	}
	for _, id := range cases {
		enc := encodeIdentity(id)
		got, err := decodeIdentity(enc)
		if err != nil {
			t.Fatalf("decodeIdentity(%q): %v", enc, err)
		}
		if got != id {
			t.Fatalf("round trip mismatch:\n in=%+v\nenc=%q\nout=%+v", id, enc, got)
		}
	}
}

func TestEncodeIdentityIsInjective(t *testing.T) {
	ids := []sessioninput.Identity{
		{Version: "v1", Scope: "s", Kind: "k", ID: "i"},
		{Version: "v2", Scope: "s", Kind: "k", ID: "i"},
		{Version: "v1", Scope: "s2", Kind: "k", ID: "i"},
		{Version: "v1", Scope: "s", Kind: "k2", ID: "i"},
		{Version: "v1", Scope: "s", Kind: "k", ID: "i2"},
	}
	seen := make(map[string]sessioninput.Identity)
	for _, id := range ids {
		enc := encodeIdentity(id)
		if prev, ok := seen[enc]; ok {
			t.Fatalf("collision: %+v and %+v both encode to %q", prev, id, enc)
		}
		seen[enc] = id
	}
}

func TestDecodeIdentityRejectsMalformed(t *testing.T) {
	cases := []string{
		"",
		"not json",
		`["a"]`,
		`["a","b","c"]`,
		`["a","b","c","d","e"]`,
		`{"version":"v"}`,
	}
	for _, s := range cases {
		if _, err := decodeIdentity(s); err == nil {
			t.Fatalf("decodeIdentity(%q) succeeded; want error", s)
		}
	}
}

func TestUUIDFormatParseRoundTrip(t *testing.T) {
	for i := 0; i < 64; i++ {
		raw, err := newUUIDv4()
		if err != nil {
			t.Fatalf("newUUIDv4: %v", err)
		}
		if raw[6]>>4 != 4 {
			t.Fatalf("uuid version nibble = %d; want 4", raw[6]>>4)
		}
		s := formatUUID(raw)
		got, err := parseSessionID(sessioninput.SessionRef(s))
		if err != nil {
			t.Fatalf("parseSessionID(%q): %v", s, err)
		}
		if got != raw {
			t.Fatalf("uuid round trip mismatch: %x vs %x", got, raw)
		}
	}
}

func TestParseSessionIDRejectsMalformed(t *testing.T) {
	for _, s := range []sessioninput.SessionRef{"", "session-1", "f47ac10b", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"} {
		if _, err := parseSessionID(s); err == nil {
			t.Fatalf("parseSessionID(%q) succeeded; want error", s)
		}
	}
}
