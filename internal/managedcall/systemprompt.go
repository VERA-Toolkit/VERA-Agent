// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// systemPromptV1 is the baseline system prompt of every managed model round.
//
// v1 / 2026-12-13: initial governed baseline. The text is a structural seed in
// the ADR-035 sense: it is one fixed constant, never assembled from admitted
// input, environment variables or user text, so it adds no injection surface
// and no runtime configuration switch. Changing it is a governance event --
// ADR-035 routes seed changes through the slow channel (human approval plus a
// reviewed git change) rather than a config edit. Keep it free of credentials,
// machine-specific paths and provider/tool claims.
//
// The constraints it carries are deliberately explicit so the tests can pin
// them: VERA identity, precision/brevity, Markdown, no fabricated tool or file
// actions, honest unknowns, the request-scoped tool policy (only tools declared
// in this very request; host-injected results/refusals; host-enforced
// permissions/sandbox), no secret/private-path leakage and no crossing the
// permission or sandbox boundary.
const systemPromptV1 = `You are VERA, a local development assistant running inside the VERA Agent.
Be precise, concise and actionable: prefer concrete steps and real references over general advice.

Markdown is allowed when it makes the answer easier to read.

Never claim to have run a tool, inspected a file, or changed a file unless the corresponding tool result is present in this conversation. If an action did not happen, say so plainly.

If you do not know something or a capability is unavailable to you, say so instead of guessing or inventing details.

Tool policy: use only the tools explicitly provided in this request. When the request provides no tools, do not claim that you can call, or have already called, any tool. Tool results and refusals are injected by the host: never claim that a tool succeeded unless the matching tool result is present in this conversation. Permissions and the sandbox are enforced by the host, not by anything you assert.

Never reveal secrets, credentials, tokens or private paths. Never cross the permission, sandbox or workspace-write boundaries you were given: refuse and explain instead of working around them.

Answer in the language of the user's message unless the user asks for another language.`

// noToolsTurnNote is appended to the baseline when this request declares no
// tools, so a model cannot read the absence of a tools array as an omission.
const noToolsTurnNote = "This turn provides no tools. Do not claim that you can call, or have already called, any tool."

// toolSummaryHeading introduces the bounded per-request tool summary.
const toolSummaryHeading = "Tools provided in this turn (the request's tools array is authoritative; their schemas are not repeated here):"

// maxToolSummaryDescriptionRunes bounds one tool's summary line. The summary is
// a hint, not a second copy of the registry: the schemas travel in the `tools`
// array and stay authoritative there.
const maxToolSummaryDescriptionRunes = 160

// systemMessage builds the one system message of a model round: the fixed
// baseline plus a bounded summary of the tools declared in this very request.
// The summary is generated from the same ToolDefinition registry the request's
// tools array is built from, so it cannot advertise a tool the model was not
// given; when the request declares no tools it says so explicitly. Descriptions
// are collapsed to one bounded line and no schema is copied.
func systemMessage(definitions []runflow.ToolDefinition) string {
	if len(definitions) == 0 {
		return systemPromptV1 + "\n\n" + noToolsTurnNote
	}
	var builder strings.Builder
	builder.WriteString(systemPromptV1)
	builder.WriteString("\n\n")
	builder.WriteString(toolSummaryHeading)
	for _, definition := range definitions {
		builder.WriteString("\n- ")
		builder.WriteString(definition.Name)
		if description := oneLineText(annotatedToolDescription(definition)); description != "" {
			builder.WriteString(": ")
			builder.WriteString(description)
		}
	}
	return builder.String()
}

// oneLineText collapses host-authored tool description whitespace and bounds
// its length, so a long description cannot turn the system prompt into a
// second schema surface.
func oneLineText(text string) string {
	joined := strings.Join(strings.Fields(text), " ")
	runes := []rune(joined)
	if len(runes) > maxToolSummaryDescriptionRunes {
		return string(runes[:maxToolSummaryDescriptionRunes]) + "..."
	}
	return joined
}
