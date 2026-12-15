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
// the snapshot's positional pairing; the rendering is deterministic and bounded
// on a UTF-8 rune boundary. Truncation is marked honestly, and the original
// snapshot stays intact in the durable log.
func renderTranscript(snapshot runflow.ContextSnapshot, limit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "governance_version: %s\n", snapshot.GovernanceVersion)
	b.WriteString("USER:\n")
	b.WriteString(snapshot.Prompt)
	b.WriteString("\n")
	for _, batch := range snapshot.ToolBatches {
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
	}
	return boundTranscript(b.String(), limit)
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
