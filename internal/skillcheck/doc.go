// SPDX-License-Identifier: Apache-2.0

// Package skillcheck holds the deterministic content rules for skill assets:
// the light review of documentation assets (frontmatter subset, reference
// integrity, banned patterns), the fixed static rule set for scripts/, the
// injection scan for external sources and the combined review receipt.
//
// Everything in this package is a pure function over an in-memory
// skillasset.Bundle: no network, no subprocess, no code evaluation and no
// credential access. Findings are metadata only (rule identifier, file, line);
// matched text is never copied into a finding or a receipt.
//
// Rule-set stability: the tables in this package are frozen. Changing a rule,
// a pattern, the frontmatter subset or an allowlist is a rule-set change that
// requires independent review and explicit approval before it ships; the rule
// version constants below are bound into every receipt and evidence digest.
package skillcheck
