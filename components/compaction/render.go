// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// renderTranscript renders the frozen snapshot into the plain-text transcript
// the summary model sees. Calls and results are emitted as explicit PAIRS from
// the snapshot's positional pairing; the rendering is deterministic and bounded.
// When the full transcript exceeds limit it is truncated only at whole tool
// batch boundaries (a batch block always carries its complete call/result
// pairs) with a visible truncation marker; only an oversized prompt header may
// be cut on a UTF-8 rune boundary. The original snapshot stays intact.
func renderTranscript(snapshot runflow.ContextSnapshot, limit int) string {
	header := fmt.Sprintf("governance_version: %s\nUSER:\n%s\n", snapshot.GovernanceVersion, snapshot.Prompt)
	blocks := make([]string, 0, len(snapshot.ToolBatches))
	total := len(header)
	for _, batch := range snapshot.ToolBatches {
		block := renderBatchBlock(batch)
		blocks = append(blocks, block)
		total += len(block)
	}
	if limit <= 0 || total <= limit {
		return header + strings.Join(blocks, "")
	}
	if limit <= len(transcriptCutMarker) || len(header)+len(transcriptCutMarker) > limit {
		return boundTranscript(header, limit)
	}
	var b strings.Builder
	b.WriteString(header)
	for _, block := range blocks {
		if b.Len()+len(block)+len(transcriptCutMarker) > limit {
			break
		}
		b.WriteString(block)
	}
	b.WriteString(transcriptCutMarker)
	if b.Len() > limit {
		return boundTranscript(header, limit)
	}
	return b.String()
}

// renderBatchBlock renders one complete tool round: its assistant text, then
// every call immediately followed by its paired result. A block is never split
// by renderTranscript, so a truncated transcript never ends with a dangling
// TOOL_CALL.
func renderBatchBlock(batch runflow.ToolBatchSummary) string {
	var b strings.Builder
	if batch.Text != "" {
		b.WriteString("ASSISTANT:\n")
		b.WriteString(batch.Text)
		b.WriteString("\n")
	}
	for index, call := range batch.Calls {
		fmt.Fprintf(&b, "TOOL_CALL id=%s tool=%s arguments=%s\n", call.ToolCallID, call.Tool, string(call.Arguments))
		if index < len(batch.Results) {
			fmt.Fprintf(&b, "TOOL_RESULT id=%s %s\n", batch.Results[index].ToolCallID, renderToolResult(batch.Results[index]))
		}
	}
	return b.String()
}

func renderToolResult(result runflow.ToolCallResult) string {
	raw, err := json.Marshal(result)
	if err != nil {
		return fmt.Sprintf(`{"tool_call_id":%q}`, result.ToolCallID)
	}
	return string(raw)
}

// boundTranscript cuts the rendering to at most limit bytes on a rune boundary
// and appends a visible truncation marker when any content was cut.
func boundTranscript(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	if limit <= len(transcriptCutMarker) {
		return text[:runeBoundary(text, limit)]
	}
	cut := limit - len(transcriptCutMarker)
	return text[:runeBoundary(text, cut)] + transcriptCutMarker
}

// runeBoundary returns the largest cut <= limit that does not split a UTF-8
// rune of text.
func runeBoundary(text string, cut int) int {
	if cut > len(text) {
		cut = len(text)
	}
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return cut
}
