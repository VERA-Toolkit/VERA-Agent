// SPDX-License-Identifier: Apache-2.0

package mcpwire

import (
	"strings"
	"testing"
)

func TestAliasBuildsDeterministicProviderSafeName(t *testing.T) {
	alias, ok := Alias("search", "search")
	if !ok || alias != "mcp__search__search" {
		t.Fatalf("Alias(search, search) = %q ok=%v", alias, ok)
	}
	// The alias is deterministic and reversible only through an explicit
	// lookup table; the builder never rewrites or truncates the parts.
	again, ok := Alias("search", "search")
	if !ok || again != alias {
		t.Fatalf("Alias is not deterministic: %q vs %q", alias, again)
	}
	if got := Canonical("search", "search"); got != "mcp:search:search" {
		t.Fatalf("Canonical(search, search) = %q", got)
	}
	for _, tc := range []struct{ server, tool, want string }{
		{"calc", "add", "mcp__calc__add"},
		{"Server_1", "tool-2", "mcp__Server_1__tool-2"},
		// Parts may contain "__": the alias is still valid, and the model is
		// only unambiguous through the catalog's explicit alias table.
		{"a", "b__c", "mcp__a__b__c"},
		{"a__b", "c", "mcp__a__b__c"},
	} {
		got, ok := Alias(tc.server, tc.tool)
		if !ok || got != tc.want {
			t.Fatalf("Alias(%q, %q) = %q ok=%v, want %q", tc.server, tc.tool, got, ok, tc.want)
		}
	}
}

func TestAliasRejectsInvalidCharactersAndOverlongWithoutRewriting(t *testing.T) {
	for _, tc := range []struct{ server, tool string }{
		{"search.svc", "search"}, // canonical-legal ".", not provider-safe
		{"search", "search.v1"},
		{"search", "search:v1"},
		{"search name", "search"},
		{"search", ""},
		{"", "search"},
		{"search", "工具"},
	} {
		if alias, ok := Alias(tc.server, tc.tool); ok || alias != "" {
			t.Fatalf("Alias(%q, %q) = %q ok=%v, want rejection", tc.server, tc.tool, alias, ok)
		}
	}

	// Exactly 64 bytes is accepted (7 + server + tool == 64).
	exactServer, exactTool := strings.Repeat("s", 30), strings.Repeat("t", 27)
	exact, ok := Alias(exactServer, exactTool)
	if !ok || len(exact) != MaxBytes {
		t.Fatalf("64-byte alias rejected: %q len=%d ok=%v", exact, len(exact), ok)
	}
	// 65 bytes is rejected, never truncated. The canonical form may still be
	// within its own 64-byte bound: the wire alias bound is independent.
	overServer, overTool := strings.Repeat("s", 30), strings.Repeat("t", 28)
	if got := len(Canonical(overServer, overTool)); got > 64 {
		t.Fatalf("test canonical length = %d, want <= 64", got)
	}
	if alias, ok := Alias(overServer, overTool); ok || alias != "" {
		t.Fatalf("65-byte alias accepted: %q ok=%v", alias, ok)
	}
}

func TestValidChecksCharsetAndByteBound(t *testing.T) {
	if !Valid("mcp__search__search") || !Valid("A-Z_a-z-0-9") {
		t.Fatalf("valid alias rejected")
	}
	if Valid("") || Valid("mcp:search:search") || Valid("mcp__search__search.") || Valid(strings.Repeat("a", MaxBytes+1)) {
		t.Fatalf("invalid alias accepted")
	}
}
