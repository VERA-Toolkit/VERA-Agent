// SPDX-License-Identifier: Apache-2.0

package skillcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"testing"
)

// TestScriptRuleTableIsPinned freezes the rule identifiers that apply to each
// script language family. Any addition, removal or re-scoping of a rule fails
// here: a rule-set change must be independently reviewed and approved.
func TestScriptRuleTableIsPinned(t *testing.T) {
	expected := map[string][]string{
		"generic":      {"credential_access", "credential_material", "dangerous_delete", "filesystem_escape", "privilege_change"},
		langShell:      {"credential_access", "credential_material", "dangerous_delete", "dynamic_exec", "encoded_payload_exec", "filesystem_escape", "network_access", "privilege_change", "subprocess_spawn"},
		langPython:     {"credential_access", "credential_material", "dangerous_delete", "dynamic_exec", "encoded_payload_exec", "filesystem_escape", "network_access", "privilege_change", "subprocess_spawn"},
		langPowerShell: {"credential_access", "credential_material", "dangerous_delete", "dynamic_exec", "encoded_payload_exec", "filesystem_escape", "network_access", "privilege_change", "subprocess_spawn"},
		langJavaScript: {"credential_access", "credential_material", "dangerous_delete", "dynamic_exec", "encoded_payload_exec", "filesystem_escape", "network_access", "privilege_change", "subprocess_spawn"},
		langBatch:      {"credential_access", "credential_material", "dangerous_delete", "encoded_payload_exec", "filesystem_escape", "network_access", "privilege_change", "subprocess_spawn"},
	}
	for lang, wantIDs := range expected {
		got := ruleIDsForLanguage(lang)
		if strings.Join(got, ",") != strings.Join(wantIDs, ",") {
			t.Fatalf("%s rules = %v, want %v", lang, got, wantIDs)
		}
	}
}

func ruleIDsForLanguage(lang string) []string {
	seen := make(map[string]struct{})
	for _, rule := range scriptRuleTable {
		applies := len(rule.langs) == 0
		for _, candidate := range rule.langs {
			if candidate == lang {
				applies = true
			}
		}
		if applies {
			seen[rule.id] = struct{}{}
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func TestScriptRuleTableHasNoDuplicateIDPerLanguage(t *testing.T) {
	counts := make(map[string]int)
	for _, rule := range scriptRuleTable {
		if rule.id == "" || len(rule.patterns) == 0 {
			t.Fatalf("empty rule entry: %+v", rule)
		}
		langs := rule.langs
		if len(langs) == 0 {
			langs = []string{"generic"}
		}
		for _, lang := range langs {
			counts[lang+"\x00"+rule.id]++
			if counts[lang+"\x00"+rule.id] > 1 {
				t.Fatalf("duplicate rule id %q for language %q", rule.id, lang)
			}
		}
	}
	known := map[string]bool{"generic": true, langShell: true, langPython: true, langPowerShell: true, langJavaScript: true, langBatch: true}
	for _, rule := range scriptRuleTable {
		for _, lang := range rule.langs {
			if !known[lang] {
				t.Fatalf("rule %q targets unknown language %q", rule.id, lang)
			}
		}
	}
}

// TestInjectionRulesArePinned freezes the injection rule identifiers and
// severities.
func TestInjectionRulesArePinned(t *testing.T) {
	want := map[string]string{
		"impersonate_system":    SeverityHigh,
		"credential_request":    SeverityHigh,
		"authority_override":    SeverityHigh,
		"instruction_directive": SeverityOrdinary,
		"hidden_instruction":    SeverityOrdinary,
		"external_fetch":        SeverityOrdinary,
	}
	if len(injectionRules) != len(want) {
		t.Fatalf("injection rules = %d, want %d", len(injectionRules), len(want))
	}
	for _, rule := range injectionRules {
		severity, ok := want[rule.id]
		if !ok || severity != rule.severity || rule.pattern == nil {
			t.Fatalf("unexpected injection rule %+v", rule)
		}
	}
}

// TestLightBannedRulesArePinned freezes the light banned-pattern identifiers.
func TestLightBannedRulesArePinned(t *testing.T) {
	want := []string{"banned_governance_override", "banned_credential_material", "banned_bidi_control"}
	if len(lightBannedRules) != len(want) {
		t.Fatalf("light banned rules = %d, want %d", len(lightBannedRules), len(want))
	}
	for index, rule := range lightBannedRules {
		if rule.id != want[index] || rule.pattern == nil {
			t.Fatalf("light banned rule[%d] = %q, want %q", index, rule.id, want[index])
		}
	}
}

// TestScriptExtensionsArePinned freezes the script extension allowlist.
func TestScriptExtensionsArePinned(t *testing.T) {
	want := map[string]string{
		".sh": langShell, ".bash": langShell, ".py": langPython, ".ps1": langPowerShell,
		".js": langJavaScript, ".mjs": langJavaScript, ".cjs": langJavaScript,
		".bat": langBatch, ".cmd": langBatch,
	}
	if len(scriptExtensions) != len(want) {
		t.Fatalf("script extensions = %d, want %d", len(scriptExtensions), len(want))
	}
	for ext, lang := range want {
		if scriptExtensions[ext] != lang {
			t.Fatalf("extension %q maps to %q, want %q", ext, scriptExtensions[ext], lang)
		}
	}
}

// rulePatternSnapshot returns a digest over every frozen regex source in the
// rule tables (script rules, injection rules and light banned rules). A change
// to any pattern changes this digest.
func rulePatternSnapshot() string {
	var b strings.Builder
	for _, rule := range scriptRuleTable {
		b.WriteString("script|")
		b.WriteString(rule.id)
		b.WriteString("|")
		b.WriteString(strings.Join(rule.langs, ","))
		for _, pattern := range rule.patterns {
			b.WriteString("|")
			b.WriteString(pattern.String())
		}
		b.WriteString("\n")
	}
	for _, rule := range injectionRules {
		b.WriteString("inject|")
		b.WriteString(rule.id)
		b.WriteString("|")
		b.WriteString(rule.severity)
		b.WriteString("|")
		b.WriteString(rule.pattern.String())
		b.WriteString("\n")
	}
	for _, rule := range lightBannedRules {
		b.WriteString("light|")
		b.WriteString(rule.id)
		b.WriteString("|")
		b.WriteString(rule.pattern.String())
		b.WriteString("\n")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// TestRulePatternSnapshot pins the digest of every frozen rule pattern. This
// is the rule-set change gate: any edit to a regex must be reflected here and
// reviewed as a rule-set change (with the rule version note: v1 includes the
// amendments through the third review round; a change after review records are
// bound in the authority requires v2 and matching receipts).
func TestRulePatternSnapshot(t *testing.T) {
	const want = "3c4396b64cf65cf76136252254b90fb74887b537fdb94a6f35ea2af28bcc9ab1"
	if got := rulePatternSnapshot(); got != want {
		t.Fatalf("rule pattern snapshot = %s, want %s", got, want)
	}
}
