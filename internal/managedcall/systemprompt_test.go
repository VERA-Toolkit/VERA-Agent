// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// TestSystemMessageSaysWhenTheTurnHasNoTools pins the M1 case: the absence of a
// tools array is stated in the prompt, so the model cannot read it as an
// omission and invent tool capability.
func TestSystemMessageSaysWhenTheTurnHasNoTools(t *testing.T) {
	content := systemMessage(nil)
	if content != systemPromptV1+"\n\n"+noToolsTurnNote {
		t.Fatalf("system content = %q; want the baseline plus the no-tools note", content)
	}
	for _, want := range []string{
		"This turn provides no tools.",
		"do not claim that you can call, or have already called, any tool",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("system content is missing %q", want)
		}
	}
	if strings.Contains(content, toolSummaryHeading) {
		t.Fatalf("system content advertises tools: %q", content)
	}
}

// TestSystemMessageSummarizesTheDeclaredToolsWithoutSchemas proves the summary
// comes from the same ToolDefinition registry as the tools array, keeps one
// line per tool, and never copies the schema.
func TestSystemMessageSummarizesTheDeclaredToolsWithoutSchemas(t *testing.T) {
	definitions := []runflow.ToolDefinition{
		{
			Name:        "read_file",
			Description: "Read one\nbounded   chunk.",
			Parameters:  json.RawMessage(`{"sentinel":"schema-must-not-appear"}`),
		},
		{Name: "search_text", Description: "Search text."},
	}
	content := systemMessage(definitions)
	for _, want := range []string{
		toolSummaryHeading,
		"- read_file: Read one bounded chunk.",
		"- search_text: Search text.",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("system content = %q; want %q", content, want)
		}
	}
	for _, schemaFragment := range []string{"schema-must-not-appear", `"type"`, "parameters"} {
		if strings.Contains(content, schemaFragment) {
			t.Fatalf("system content copies schema fragment %q: %q", schemaFragment, content)
		}
	}
}

// TestOneLineTextCollapsesAndBoundsDescriptions keeps a host description from
// turning the system prompt into an unbounded second copy of the tool schema.
func TestOneLineTextCollapsesAndBoundsDescriptions(t *testing.T) {
	if got := oneLineText("  read\n  one   line  "); got != "read one line" {
		t.Fatalf("oneLineText = %q; want collapsed single-line text", got)
	}
	long := strings.Repeat("x", maxToolSummaryDescriptionRunes+40)
	got := oneLineText(long)
	runes := []rune(got)
	if len(runes) != maxToolSummaryDescriptionRunes+3 || !strings.HasSuffix(got, "...") {
		t.Fatalf("oneLineText length = %d suffixes %q; want %d runes plus an ellipsis", len(runes), got[len(got)-3:], maxToolSummaryDescriptionRunes)
	}
}
