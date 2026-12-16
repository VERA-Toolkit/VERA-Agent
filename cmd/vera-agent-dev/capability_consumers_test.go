// SPDX-License-Identifier: Apache-2.0

package main

// TestCapabilityStrictModeConsumers inventories the strict-mode consumer
// surfaces this module owns. The main repository's scripts/acceptance tree is a
// separate write domain and is not part of the vera-agent module checkout; the
// README section "CapabilityAuthority governed tool surfaces" records the
// handoff for those callers.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCapabilityStrictModeConsumers(t *testing.T) {
	root := filepath.Join("..", "..")
	readmeBytes, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBytes)

	// 1) Every README fenced startup command that enables a tool surface must
	// also set the governed mode; a bare flag example would fail at startup.
	blocks := strings.Split(readme, "```")
	toolFlagExamples := 0
	for index := 1; index < len(blocks); index += 2 {
		block := blocks[index]
		hasToolFlag := false
		for _, flag := range []string{"--m3-worktree-base", "--m3-target-repo", "--group-workspace-root", "--workspace-root"} {
			if strings.Contains(block, flag) {
				hasToolFlag = true
				break
			}
		}
		if !hasToolFlag {
			continue
		}
		toolFlagExamples++
		if !strings.Contains(block, capabilityModeEnv) || !strings.Contains(block, capabilityModeRequired) {
			t.Errorf("README tool-surface example lacks %s=%s:\n%s", capabilityModeEnv, capabilityModeRequired, block)
		}
	}
	if toolFlagExamples == 0 {
		t.Fatal("README has no tool-surface startup example to inventory; the consumer check would be vacuous")
	}

	// 2) The README startup contract pins both governed and NOT GOVERNED lines
	// and documents explicit migration/seeding/review/grant operations.
	for _, want := range []string{
		"capability: governed (mode=required, schema=2, releases=7)",
		"capability: NOT GOVERNED (tool surfaces disabled; reason=...)",
		"capability migrate",
		"capability review",
		"capability grant",
		"capability revoke-grant",
		"capability revoke-release",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README does not document %q", want)
		}
	}

	// 3) Cross-package test fixtures that construct tool-enabled services inject
	// an explicit fake/real authority (never production nil gate). Each listed
	// consumer file must carry a Capability or capability wiring token.
	crossPackageConsumers := map[string]string{
		"internal/devhttp/capability_fixture_test.go":      "CapabilityGate",
		"internal/devhttp/capability_pg_test.go":           "Capability",
		"internal/devhttp/capability_journal_pg_test.go":   "Capability",
		"group/capability_fixture_test.go":                 "CapabilityAuthorizer",
		"cmd/vera-agent-dev/capability_fixture_test.go":    "CapabilityAuthorizer",
		"internal/managedcall/multiround_test.go":          "Capability",
		"internal/pgstore/journal_ej2_integration_test.go": "Capability",
		"kernel/runflow/capability_legacy_test.go":         "newLegacyServiceForTest",
	}
	for rel, want := range crossPackageConsumers {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("read consumer %s: %v", rel, err)
			continue
		}
		if !strings.Contains(string(body), want) {
			t.Errorf("consumer %s does not contain expected gate/fixture token %q", rel, want)
		}
	}
	// 4) Legacy nil-gate helper must stay in a _test.go file only.
	if _, err := os.Stat(filepath.Join(root, "kernel", "runflow", "capability_legacy_test.go")); err != nil {
		t.Fatalf("same-package legacy test helper missing: %v", err)
	}
	for _, nonTest := range []string{"kernel/runflow/capability.go", "kernel/runflow/service.go", "kernel/runflow/toolcall.go"} {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(nonTest)))
		if err != nil {
			t.Fatalf("read %s: %v", nonTest, err)
		}
		if strings.Contains(string(body), "func newLegacyServiceForTest") || strings.Contains(string(body), "func legacyPrecheckToolCall") {
			t.Errorf("legacy nil-gate helper leaked into production file %s", nonTest)
		}
	}

	// 5) Main-repository acceptance scripts are outside this module's write
	// domain. Record the explicit handoff when the monorepo tree is absent.
	if _, err := os.Stat(filepath.Join(root, "scripts", "acceptance")); err != nil {
		t.Log("scripts/acceptance is not part of this vera-agent module checkout; strict-mode migration of main-repo harness.py/real_group.py is an explicit cross-repo consumer handoff recorded in README")
	}
}
