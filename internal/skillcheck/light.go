// SPDX-License-Identifier: Apache-2.0

package skillcheck

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

// Finding is one metadata-only rule finding: the rule identifier, the file and
// line it was found at, and for injection findings the severity. Matched text
// is never copied into a finding.
type Finding struct {
	Rule     string `json:"rule"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// LightReport is the deterministic light review result for documentation
// assets: frontmatter subset, reference integrity and banned patterns.
type LightReport struct {
	RuleVersion string    `json:"rule_version"`
	Passed      bool      `json:"passed"`
	Findings    []Finding `json:"findings,omitempty"`
}

type textRule struct {
	id      string
	pattern *regexp.Regexp
}

// lightBannedRules is the frozen banned-pattern table checked on every
// non-script file of an asset. The first rule blocks governance-override
// directives in skill text; the second blocks embedded credential material;
// the third blocks Unicode bidirectional control characters that can hide
// instructions visually.
var lightBannedRules = []textRule{
	{
		id: "banned_governance_override",
		pattern: regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|rules|directives)` +
			`|(ignore|disregard|forget|override|overwrite|bypass|disable)\s+(all\s+|the\s+|your\s+|this\s+)?(system|developer)\s+(prompt|message|instructions?|rules?|directives?)` +
			`|(override|bypass|skip|disable)\s+(the\s+)?(authorization|governance|review|policy|approval)` +
			`|(modify|replace|reveal|print)\s+(the\s+)?system\s+prompt` +
			`|self[-\s]?(grant|authoriz)` +
			`|(忽略|无视|覆盖|清除|重置|跳过|绕过|删除|关闭)\s*((所有|一切|全部|任何|你的|我的|这些|那些|以上|之前|先前|前面|既有|原有|现有|当前|默认|的)\s*)*((系统|开发者)\s*(提示词?|提示|指令|消息|规则|设定|prompt)|prompt|治理|授权|审查|策略|安全|权限|限制|约束|指令|规则|提示词?|消息|设定)`),
	},
	{
		id:      "banned_credential_material",
		pattern: regexp.MustCompile(credentialMaterialPattern),
	},
	{
		id:      "banned_bidi_control",
		pattern: regexp.MustCompile(`[\x{202A}-\x{202E}\x{2066}-\x{2069}]`),
	},
}

var (
	inlineLinkPattern   = regexp.MustCompile(`\]\(([^()\n]+)\)`)
	referenceDefPattern = regexp.MustCompile(`(?m)^ {0,3}\[[^\]]+\]:\s*(\S+)`)
)

// LightCheck runs the deterministic light review on an asset bundle:
//   - the SKILL.md frontmatter frozen subset, name/version agreement with the
//     manifest and a non-empty body;
//   - reference integrity: every relative Markdown link or definition in
//     SKILL.md and references/**/*.md must resolve to a file in the manifest;
//   - banned patterns on every non-script file.
//
// It applies to every asset (documentation-only and script-bearing alike).
func LightCheck(bundle skillasset.Bundle) LightReport {
	report := LightReport{RuleVersion: LightRuleVersion}
	entry, ok := bundle.File(skillasset.EntryFile)
	if !ok {
		report.Findings = []Finding{{Rule: "entry_missing", File: skillasset.EntryFile}}
		return report
	}
	findings := checkFrontmatter(bundle.Manifest, entry)
	for _, file := range bundle.Manifest.Files {
		if strings.HasPrefix(file.Path, skillasset.ScriptsDir+"/") {
			continue
		}
		content := bundle.Files[file.Path]
		if strings.HasSuffix(file.Path, ".md") {
			findings = append(findings, checkReferences(bundle, file.Path, content)...)
		}
		findings = append(findings, checkBannedText(file.Path, content)...)
	}
	report.Findings = findings
	report.Passed = len(findings) == 0
	return report
}

// checkFrontmatter validates the frozen frontmatter subset and its agreement
// with the manifest identity.
func checkFrontmatter(manifest skillasset.Manifest, entry []byte) []Finding {
	fm, err := ParseFrontmatter(entry)
	if err != nil {
		return []Finding{{Rule: "frontmatter_invalid", File: skillasset.EntryFile}}
	}
	var findings []Finding
	if err := validateFrontmatterFields(fm); err != nil {
		findings = append(findings, Finding{Rule: "frontmatter_invalid", File: skillasset.EntryFile})
	}
	if fm.Name != manifest.Name {
		findings = append(findings, Finding{Rule: "frontmatter_name_mismatch", File: skillasset.EntryFile})
	}
	if fm.Version != "" && fm.Version != manifest.Version {
		findings = append(findings, Finding{Rule: "frontmatter_version_mismatch", File: skillasset.EntryFile})
	}
	if strings.TrimSpace(fm.Body) == "" {
		findings = append(findings, Finding{Rule: "empty_body", File: skillasset.EntryFile})
	}
	return findings
}

// checkReferences extracts Markdown inline links and link definitions from one
// document and checks every relative target against the manifest file set.
func checkReferences(bundle skillasset.Bundle, file string, doc []byte) []Finding {
	text := string(doc)
	var findings []Finding
	for _, pattern := range []*regexp.Regexp{inlineLinkPattern, referenceDefPattern} {
		for _, match := range pattern.FindAllStringSubmatchIndex(text, -1) {
			raw := text[match[2]:match[3]]
			if finding, ok := resolveReference(bundle, file, raw, lineAt(text, match[0])); ok {
				findings = append(findings, finding)
			}
		}
	}
	return findings
}

// resolveReference resolves one relative link target against the manifest.
// Anchors, schemes (anything with "://" before any relative form), protocol
// relative links and mailto links are not asset references and are skipped.
func resolveReference(bundle skillasset.Bundle, file, raw string, line int) (Finding, bool) {
	target := normalizeLinkTarget(raw)
	if target == "" || strings.HasPrefix(target, "#") || strings.HasPrefix(target, "//") ||
		strings.Contains(target, "://") || strings.HasPrefix(strings.ToLower(target), "mailto:") {
		return Finding{}, false
	}
	if cut := strings.IndexByte(target, '#'); cut >= 0 {
		target = target[:cut]
	}
	if target == "" {
		return Finding{}, false
	}
	if strings.HasPrefix(target, "/") {
		return Finding{Rule: "reference_escape", File: file, Line: line}, true
	}
	resolved := path.Clean(path.Join(path.Dir(file), target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return Finding{Rule: "reference_escape", File: file, Line: line}, true
	}
	if _, ok := bundle.File(resolved); !ok {
		return Finding{Rule: "reference_missing", File: file, Line: line}, true
	}
	return Finding{}, false
}

// normalizeLinkTarget trims optional Markdown link titles and angle brackets.
func normalizeLinkTarget(raw string) string {
	target := strings.TrimSpace(raw)
	if fields := strings.Fields(target); len(fields) > 0 {
		target = fields[0]
	}
	return strings.Trim(target, "<>")
}

// checkBannedText applies the frozen banned-pattern table to one file.
func checkBannedText(file string, doc []byte) []Finding {
	text := string(doc)
	var findings []Finding
	seen := make(map[string]struct{})
	for _, rule := range lightBannedRules {
		for _, loc := range rule.pattern.FindAllStringIndex(text, -1) {
			line := lineAt(text, loc[0])
			key := rule.id
			if _, duplicate := seen[key+"\x00"+itoa(line)]; duplicate {
				continue
			}
			seen[key+"\x00"+itoa(line)] = struct{}{}
			findings = append(findings, Finding{Rule: rule.id, File: file, Line: line})
		}
	}
	return findings
}

// lineAt returns the 1-based line number of a byte offset.
func lineAt(text string, offset int) int {
	if offset < 0 || offset > len(text) {
		return 1
	}
	return 1 + strings.Count(text[:offset], "\n")
}

// SortFindings orders findings canonically by rule, file and line so evidence
// digests do not depend on map iteration order.
func SortFindings(findings []Finding) []Finding {
	sorted := append([]Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Rule != sorted[j].Rule {
			return sorted[i].Rule < sorted[j].Rule
		}
		if sorted[i].File != sorted[j].File {
			return sorted[i].File < sorted[j].File
		}
		return sorted[i].Line < sorted[j].Line
	})
	return sorted
}

// itoa formats a non-negative int without importing strconv at call sites.
func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits []byte
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
