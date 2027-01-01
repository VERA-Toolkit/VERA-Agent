// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Runtime scan verdicts reuse the frozen skillcheck injection vocabulary.
const (
	scanVerdictClean      = skillcheck.InjectionVerdictClean
	scanVerdictAnnotated  = skillcheck.InjectionVerdictAnnotated
	scanVerdictQuarantine = skillcheck.InjectionVerdictQuarantine

	scanSourceLevelExternal = skillcheck.SourceLevelExternal
	scanSourceTrustTrusted  = "trusted"
	scanSourceTrustLow      = "low"
)

// scanOutcome is the deterministic result of scanning one MCP metadata or
// result text through the shared injection rule engine. It stores only rule
// identifiers and a content digest, never matched body text.
type scanOutcome struct {
	Verdict     string
	RuleVersion string
	Digest      string
	Reasons     []string
	Reason      string
}

func (o scanOutcome) quarantined() bool { return o.Verdict == scanVerdictQuarantine }

// scanToolMetadata scans the model-visible metadata of one discovered tool.
func scanToolMetadata(desc contracts.MCPToolDescriptor) scanOutcome {
	text := desc.Description
	if len(desc.InputSchema) > 0 {
		text += "\n" + string(desc.InputSchema)
	}
	return scanText(text)
}

// scanInstructions scans server-level instructions advertised at discovery.
func scanInstructions(instructions string) scanOutcome { return scanText(instructions) }

// scanResult extracts every JSON string value from a tool result and scans
// the joined text before the result may enter model context.
func scanResult(raw json.RawMessage) scanOutcome {
	return scanText(extractJSONText(raw))
}

// scanText runs the shared deterministic injection rule layer over arbitrary
// text by wrapping it as a bounded synthetic asset bundle. Invalid or
// oversized text fails closed into the quarantine verdict.
func scanText(text string) scanOutcome {
	if text == "" {
		return scanOutcome{Verdict: scanVerdictClean, RuleVersion: skillcheck.InjectionRuleVersion, Digest: contentDigest(nil)}
	}
	bundle, err := scanBundle(text)
	if err != nil {
		return scanOutcome{
			Verdict: scanVerdictQuarantine, RuleVersion: skillcheck.InjectionRuleVersion,
			Digest: contentDigest([]byte(text)), Reasons: []string{"invalid_content"}, Reason: "injection_high:invalid_content",
		}
	}
	decision, err := skillcheck.Inspect(bundle, skillcheck.Source{Class: skillcheck.SourceClassExternal})
	if err != nil {
		return scanOutcome{
			Verdict: scanVerdictQuarantine, RuleVersion: skillcheck.InjectionRuleVersion,
			Digest: contentDigest([]byte(text)), Reasons: []string{"scan_error"}, Reason: "injection_high:scan_error",
		}
	}
	return scanOutcomeFromDecision(decision)
}

func scanOutcomeFromDecision(decision skillcheck.InjectionDecision) scanOutcome {
	outcome := scanOutcome{
		Verdict: decision.Verdict, RuleVersion: decision.RuleVersion,
		Digest: decision.Digest, Reason: decision.Reason,
	}
	severity := ""
	if decision.Verdict == scanVerdictQuarantine {
		severity = skillcheck.SeverityHigh
	} else if decision.Verdict == scanVerdictAnnotated {
		severity = skillcheck.SeverityOrdinary
	}
	seen := make(map[string]struct{})
	for _, finding := range decision.Findings {
		if finding.Severity != severity {
			continue
		}
		if _, dup := seen[finding.Rule]; dup {
			continue
		}
		seen[finding.Rule] = struct{}{}
		outcome.Reasons = append(outcome.Reasons, finding.Rule)
	}
	sort.Strings(outcome.Reasons)
	return outcome
}

func scanBundle(text string) (skillasset.Bundle, error) {
	chunks := splitScanChunks(text)
	if len(chunks) == 0 || len(chunks) > skillasset.MaxFiles {
		return skillasset.Bundle{}, fmt.Errorf("scan text exceeds bounded chunk count")
	}
	files := make(map[string][]byte, len(chunks))
	manifest := skillasset.Manifest{Name: "mcp-scan", Version: "v1", Files: make([]skillasset.File, 0, len(chunks))}
	for index, chunk := range chunks {
		path := skillasset.EntryFile
		if index > 0 {
			path = fmt.Sprintf("%s/part-%04d.txt", skillasset.ReferencesDir, index)
		}
		files[path] = chunk
		manifest.Files = append(manifest.Files, skillasset.File{
			Path: path, SHA256: contentDigest(chunk), Bytes: int64(len(chunk)),
		})
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	return skillasset.NewBundle(manifest, files)
}

func splitScanChunks(text string) [][]byte {
	data := []byte(text)
	limit := skillasset.MaxFileBytes
	var chunks [][]byte
	for len(data) > 0 {
		if len(chunks) >= skillasset.MaxFiles {
			return nil
		}
		end := len(data)
		if end > limit {
			end = limit
			for end > 0 && !utf8.RuneStart(data[end]) {
				end--
			}
			if end == 0 {
				end = limit
			}
		}
		chunks = append(chunks, data[:end])
		data = data[end:]
	}
	return chunks
}

// extractJSONText returns all string values nested in one JSON document joined
// by newlines, so escaped injection text is scanned after decoding.
func extractJSONText(raw json.RawMessage) string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return string(raw)
	}
	var builder strings.Builder
	appendJSONStrings(&builder, value)
	return builder.String()
}

func appendJSONStrings(builder *strings.Builder, value any) {
	switch typed := value.(type) {
	case string:
		builder.WriteString(typed)
		builder.WriteByte('\n')
	case []any:
		for _, item := range typed {
			appendJSONStrings(builder, item)
		}
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			builder.WriteString(key)
			builder.WriteByte('\n')
			appendJSONStrings(builder, typed[key])
		}
	}
}
