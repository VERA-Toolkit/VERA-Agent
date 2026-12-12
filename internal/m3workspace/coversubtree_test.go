// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"strings"
	"testing"
)

// TestCoversSubtree proves the shell write-domain intersection rule: only an
// explicit directory rule of the task write set may cover a mountable domain.
func TestCoversSubtree(t *testing.T) {
	cases := []struct {
		name    string
		set     WriteSet
		domain  string
		covered bool
	}{
		{"whole tree rule", WriteSet{Allow: []string{"**"}}, ".", true},
		{"whole tree rule covers a subtree", WriteSet{Allow: []string{"**"}}, "src/sub", true},
		{"directory rule covers itself", WriteSet{Allow: []string{"src/"}}, "src", true},
		{"directory rule covers a subtree", WriteSet{Allow: []string{"src/"}}, "src/sub", true},
		{"glob directory rule covers a subtree", WriteSet{Allow: []string{"src/**"}}, "src/sub", true},
		{"exact file rule does not grant a subtree", WriteSet{Allow: []string{"src/a.go"}}, "src", false},
		{"unrelated directory rule", WriteSet{Allow: []string{"docs/"}}, "src", false},
		{"sibling prefix is not a prefix", WriteSet{Allow: []string{"src/"}}, "sri", false},
		{"parent domain is wider than the rule", WriteSet{Allow: []string{"src/sub/"}}, "src", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			covered, reason := tc.set.CoversSubtree(tc.domain)
			if covered != tc.covered {
				t.Fatalf("CoversSubtree(%q) = %v (%s); want %v", tc.domain, covered, reason, tc.covered)
			}
			if !covered && strings.TrimSpace(reason) == "" {
				t.Fatal("a refused domain carries no reason")
			}
		})
	}
}

// TestCoversSubtreeRefusesUnsafeDomain proves an absolute, escaping or Windows
// drive domain is refused before any allow rule is consulted.
func TestCoversSubtreeRefusesUnsafeDomain(t *testing.T) {
	set := WriteSet{Allow: []string{"**"}}
	for _, domain := range []string{"", "/abs", `C:\workspace`, "../escape", "src/../../escape"} {
		if covered, _ := set.CoversSubtree(domain); covered {
			t.Errorf("CoversSubtree(%q) = true; want a fail-closed refusal", domain)
		}
	}
	covered, _ := set.CoversSubtree(`src\sub`)
	if !covered {
		t.Fatal("a backslash relative domain was not normalized")
	}
}
