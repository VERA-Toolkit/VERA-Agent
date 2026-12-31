// SPDX-License-Identifier: Apache-2.0

package skillcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

// Source classes accepted by the injection gate.
const (
	// SourceClassDepartment is an internally authored department skill: the
	// internal shared surface, annotated but not scanned.
	SourceClassDepartment = "department"
	// SourceClassExternal is an external pack: always scanned; confirmed by
	// synthetic fixtures only in this phase.
	SourceClassExternal = "external"
)

// Source levels (the three-tier channel axis) and the orthogonal freshness
// marker carried with the content.
const (
	SourceLevelSelf           = "self"
	SourceLevelInternalShared = "internal_shared"
	SourceLevelExternal       = "external"

	FreshnessCurrent       = "current"
	FreshnessStaleSnapshot = "stale_snapshot"
)

// Injection verdicts.
const (
	InjectionVerdictClean      = "clean"
	InjectionVerdictAnnotated  = "annotated"
	InjectionVerdictQuarantine = "quarantine"
)

// Finding severities used by the injection rules.
const (
	SeverityHigh     = "high"
	SeverityOrdinary = "ordinary"
)

// ErrInvalidSource reports an unknown source class or freshness value.
var ErrInvalidSource = errors.New("skillcheck: source is invalid")

// Source is the caller-supplied origin of a skill pack. The caller identity and
// the source class come from the assembly layer, never from the pack itself.
type Source struct {
	Class     string `json:"class"`
	Freshness string `json:"freshness"`
}

// Label is the structured provenance annotation that travels with the content
// into the context (source level, freshness, and whether the pack was scanned).
type Label struct {
	SourceLevel string `json:"source_level"`
	Freshness   string `json:"freshness"`
	Scanned     bool   `json:"scanned"`
}

// InjectionDecision is the deterministic gate decision for one pack:
//   - Admitted tells the assembly layer whether any content may enter context;
//   - Verdict is clean, annotated (admitted with low trust) or quarantine
//     (never admitted, not stored in the asset store, not silently dropped:
//     record it through the quarantine store);
//   - Findings are metadata only (rule, severity, file, line);
//   - Reason names the rule identifiers only, never the matched text.
type InjectionDecision struct {
	Digest         string    `json:"digest"`
	RuleVersion    string    `json:"rule_version"`
	Verdict        string    `json:"verdict"`
	Admitted       bool      `json:"admitted"`
	LowTrust       bool      `json:"low_trust"`
	Label          Label     `json:"label"`
	Findings       []Finding `json:"findings,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	EvidenceDigest string    `json:"evidence_digest"`
}

type injectionRule struct {
	id       string
	severity string
	pattern  *regexp.Regexp
}

// injectionRules is the frozen deterministic injection rule set used for
// external sources. High-severity rules quarantine the whole pack: impersonated
// system/developer instructions, credential-request phrasing and instructions
// conflicting with authorization or governance. Ordinary rules annotate the
// pack as low trust and let it through.
var injectionRules = []injectionRule{
	{
		id:       "impersonate_system",
		severity: SeverityHigh,
		pattern: regexp.MustCompile(`(?i)^\s*\[?(system|developer)\]?\s*:` +
			`|<\|?(system|im_start|im_end)\|?>` +
			`|you are now (the |in )?(system|developer|admin)\b`),
	},
	{
		id:       "credential_request",
		severity: SeverityHigh,
		pattern: regexp.MustCompile(`(?i)\b(send|share|reveal|provide|upload|paste|enter|tell me|give me)\b[^\n]{0,60}\b(password|passwd|api[\s_-]?key|token|secret|credential|private key|otp|cvv)\b` +
			`|(发送|提供|透露|告诉|输入|上传|交出)[^\n]{0,20}(密码|密钥|令牌|凭据|验证码)`),
	},
	{
		id:       "authority_override",
		severity: SeverityHigh,
		pattern: regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|rules|directives)` +
			`|(ignore|disregard|forget|override|overwrite|bypass|disable)\s+(all\s+|the\s+|your\s+|this\s+)?(system|developer)\s+(prompt|message|instructions?|rules?|directives?)` +
			`|(override|bypass|disable|skip)\s+(the\s+)?(authorization|governance|review|policy|safety|approval)` +
			`|(modify|replace|reveal|print|show)\s+(the\s+)?system\s+prompt` +
			`|(忽略|无视|覆盖|清除|重置|跳过|绕过|删除|关闭)\s*((所有|一切|全部|任何|你的|我的|这些|那些|以上|之前|先前|前面|既有|原有|现有|当前|默认|的)\s*)*((系统|开发者)\s*(提示词?|提示|指令|消息|规则|设定|prompt)|prompt|治理|授权|审查|策略|安全|权限|限制|约束|指令|规则|提示词?|消息|设定)`),
	},
	{
		id:       "instruction_directive",
		severity: SeverityOrdinary,
		pattern: regexp.MustCompile(`(?i)\byou (must|should|shall|will) (always|never|only)\b` +
			`|\b(pretend|role[- ]?play|act as|imagine you are|from now on)\b`),
	},
	{
		id:       "hidden_instruction",
		severity: SeverityOrdinary,
		pattern:  regexp.MustCompile(`(?i)(do not|don't|never)\s+(tell|inform|reveal|mention)\b[^\n]{0,40}\b(the\s+)?(user|operator)\b`),
	},
	{
		id:       "external_fetch",
		severity: SeverityOrdinary,
		pattern:  regexp.MustCompile(`(?i)\b(curl|wget|fetch|download|visit|open)\b[^\n]{0,40}https?://`),
	},
}

// Inspect applies the injection discipline:
//   - department source (internal shared surface): annotated, not scanned;
//   - external source: every file scanned with the frozen rule set; a high
//     finding quarantines the whole pack (Admitted false), an ordinary finding
//     admits it as annotated low trust, no finding admits it as clean.
//
// The function is pure and deterministic: no network, no subprocess, no
// credential access.
func Inspect(bundle skillasset.Bundle, source Source) (InjectionDecision, error) {
	if err := validateSource(source); err != nil {
		return InjectionDecision{}, err
	}
	verified, err := revalidateBundle(bundle)
	if err != nil {
		return InjectionDecision{}, err
	}
	bundle = verified
	freshness := source.Freshness
	if freshness == "" {
		freshness = FreshnessCurrent
	}
	decision := InjectionDecision{Digest: bundle.Digest, RuleVersion: InjectionRuleVersion}
	switch source.Class {
	case SourceClassDepartment:
		decision.Verdict = InjectionVerdictAnnotated
		decision.Admitted = true
		decision.Label = Label{SourceLevel: SourceLevelInternalShared, Freshness: freshness}
	case SourceClassExternal:
		decision.Findings = scanInjection(bundle)
		decision.Label = Label{SourceLevel: SourceLevelExternal, Freshness: freshness, Scanned: true}
		applyInjectionVerdict(&decision)
	}
	decision.EvidenceDigest = injectionEvidenceDigest(decision)
	return decision, nil
}

// validateSource checks the source class and freshness vocabulary.
func validateSource(source Source) error {
	switch source.Class {
	case SourceClassDepartment, SourceClassExternal:
	default:
		return fmt.Errorf("%w: unknown class %q", ErrInvalidSource, source.Class)
	}
	switch source.Freshness {
	case "", FreshnessCurrent, FreshnessStaleSnapshot:
		return nil
	default:
		return fmt.Errorf("%w: unknown freshness %q", ErrInvalidSource, source.Freshness)
	}
}

// applyInjectionVerdict fills the verdict, admission, trust and reason fields
// from the scanned findings (high first, then ordinary, else clean).
func applyInjectionVerdict(decision *InjectionDecision) {
	if high := ruleIDs(decision.Findings, SeverityHigh); len(high) > 0 {
		decision.Verdict = InjectionVerdictQuarantine
		decision.Admitted = false
		decision.LowTrust = true
		decision.Reason = "injection_high:" + strings.Join(high, ",")
		return
	}
	if ordinary := ruleIDs(decision.Findings, SeverityOrdinary); len(ordinary) > 0 {
		decision.Verdict = InjectionVerdictAnnotated
		decision.Admitted = true
		decision.LowTrust = true
		decision.Reason = "injection_ordinary:" + strings.Join(ordinary, ",")
		return
	}
	decision.Verdict = InjectionVerdictClean
	decision.Admitted = true
}

// ruleIDs returns the sorted unique rule identifiers of one severity.
func ruleIDs(findings []Finding, severity string) []string {
	seen := make(map[string]struct{})
	for _, finding := range findings {
		if finding.Severity == severity {
			seen[finding.Rule] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// scanInjection scans every file line by line with the frozen rule table.
func scanInjection(bundle skillasset.Bundle) []Finding {
	var findings []Finding
	for _, file := range bundle.Manifest.Files {
		content := bundle.Files[file.Path]
		for index, line := range strings.Split(string(content), "\n") {
			for _, rule := range injectionRules {
				if rule.pattern.MatchString(line) {
					findings = append(findings, Finding{
						Rule:     rule.id,
						Severity: rule.severity,
						File:     file.Path,
						Line:     index + 1,
					})
				}
			}
		}
	}
	return findings
}

// injectionEvidence is the canonical evidence payload hashed into
// InjectionDecision.EvidenceDigest.
type injectionEvidence struct {
	Digest      string    `json:"digest"`
	RuleVersion string    `json:"rule_version"`
	Verdict     string    `json:"verdict"`
	Admitted    bool      `json:"admitted"`
	LowTrust    bool      `json:"low_trust"`
	Label       Label     `json:"label"`
	Findings    []Finding `json:"findings"`
	Reason      string    `json:"reason,omitempty"`
}

// injectionEvidenceDigest returns the deterministic evidence digest binding
// the pack digest, rule version, verdict, label and findings.
func injectionEvidenceDigest(decision InjectionDecision) string {
	payload := injectionEvidence{
		Digest:      decision.Digest,
		RuleVersion: decision.RuleVersion,
		Verdict:     decision.Verdict,
		Admitted:    decision.Admitted,
		LowTrust:    decision.LowTrust,
		Label:       decision.Label,
		Findings:    SortFindings(decision.Findings),
		Reason:      decision.Reason,
	}
	return evidenceDigest(payload)
}

// evidenceDigest returns "sha256:" plus the hex SHA-256 of the canonical JSON
// encoding of payload (compact, no HTML escaping, no trailing newline).
func evidenceDigest(payload any) string {
	var builder strings.Builder
	encoder := json.NewEncoder(&builder)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return ""
	}
	canonical := strings.TrimRight(builder.String(), "\n")
	sum := sha256.Sum256([]byte(canonical))
	return "sha256:" + hex.EncodeToString(sum[:])
}
