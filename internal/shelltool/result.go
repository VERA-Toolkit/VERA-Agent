// SPDX-License-Identifier: Apache-2.0

package shelltool

import (
	"encoding/json"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
)

// maxErrorMessageBytes bounds a human-readable refusal message. The machine
// code and hint are separate, bounded tokens.
const maxErrorMessageBytes = 200

// Result is the canonical shell-tool result envelope: either a validated output
// value or one structured bounded refusal. Exactly one of Output and Error is
// present. An executed command (including a non-zero exit, a timeout, a
// cancellation or a truncated capture) carries an output whose code says what
// happened; a refused or unavailable command carries an error and no output, so
// it is never mistaken for a success.
type Result struct {
	Tool        string          `json:"tool"`
	ToolVersion int             `json:"tool_version,omitempty"`
	OK          bool            `json:"ok"`
	Output      json.RawMessage `json:"output,omitempty"`
	Error       *ToolError      `json:"error,omitempty"`
}

// ToolError is the structured refusal half of a result. Code and Hint are the
// machine-readable pair; Message is the bounded human-readable cause.
type ToolError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// refusedResult closes one refused call. It never fills the output field.
func refusedResult(refusal Refusal) Result {
	message := refusal.Message
	if len(message) > maxErrorMessageBytes {
		message = message[:maxErrorMessageBytes]
	}
	return Result{
		Tool:        ToolName,
		ToolVersion: ToolVersion,
		OK:          false,
		Error:       &ToolError{Code: refusal.Code, Message: message, Hint: refusal.Hint},
	}
}

// runOutput is the canonical output of one executed attempt. Code is the
// closed outcome vocabulary of internal/sandbox; the raw exit code and the
// watchdog kill fact are reported next to it, so a killed command is never
// reported as a success.
type runOutput struct {
	Code            string            `json:"code"`
	ExitCode        int               `json:"exit_code"`
	Killed          bool              `json:"killed"`
	Signal          string            `json:"signal,omitempty"`
	DurationMS      int64             `json:"duration_ms"`
	Stdout          string            `json:"stdout"`
	Stderr          string            `json:"stderr"`
	StdoutBytes     int64             `json:"stdout_bytes"`
	StderrBytes     int64             `json:"stderr_bytes"`
	StdoutSeenBytes int64             `json:"stdout_seen_bytes"`
	StderrSeenBytes int64             `json:"stderr_seen_bytes"`
	OutputTruncated bool              `json:"output_truncated"`
	Enforcement     enforcementOutput `json:"enforcement"`
	Cleanup         cleanupOutput     `json:"cleanup"`
}

// enforcementOutput is the per-axis enforcement fact reported to the model; a
// partial axis stays visible and is never consumed as full (ADR-068 §二).
type enforcementOutput struct {
	File    string   `json:"file"`
	Network string   `json:"network"`
	Process string   `json:"process"`
	Cleanup string   `json:"cleanup"`
	Notes   []string `json:"notes,omitempty"`
}

// cleanupOutput is the observed cleanup fact of one run.
type cleanupOutput struct {
	ContainerRemoved bool     `json:"container_removed"`
	ResidualSwept    bool     `json:"residual_swept"`
	Notes            []string `json:"notes,omitempty"`
}

// resultOf maps one sandbox result onto the shell tool result. A sandbox that
// cannot execute is a refusal with no output; every executed outcome (zero or
// non-zero exit, timeout, cancellation, truncation) is one output that names
// what happened.
func (t *Tool) resultOf(outcome sandbox.RunResult) Result {
	switch outcome.Classification {
	case sandbox.CodeSandboxUnavailable:
		t.markUnavailable("the sandbox backend is not available")
		return refusedResult(Refusal{
			Code:    CodeSandboxUnavailable,
			Hint:    HintSandbox,
			Message: "the sandbox backend could not execute the command; no bare-host fallback was attempted",
		})
	case sandbox.CodeOK, sandbox.CodeNonzeroExit, sandbox.CodeTimeout, sandbox.CodeCancelled, sandbox.CodeOutputTruncated:
		encoded, err := json.Marshal(outputOf(outcome))
		if err != nil {
			return refusedResult(Refusal{Code: CodeInternal, Hint: HintInternal, Message: "the shell result could not be encoded"})
		}
		return Result{Tool: ToolName, ToolVersion: ToolVersion, OK: true, Output: encoded}
	default:
		return refusedResult(Refusal{Code: CodeInternal, Hint: HintInternal, Message: "the sandbox returned an unknown outcome"})
	}
}

// outputOf renders the canonical output of one executed attempt.
func outputOf(outcome sandbox.RunResult) runOutput {
	killed := outcome.KillReason != sandbox.KillNormal
	output := runOutput{
		Code:            outcome.Classification,
		ExitCode:        outcome.ExitCode,
		Killed:          killed,
		DurationMS:      outcome.Duration.Milliseconds(),
		Stdout:          string(outcome.Stdout.Text),
		Stderr:          string(outcome.Stderr.Text),
		StdoutBytes:     outcome.Stdout.Bytes,
		StderrBytes:     outcome.Stderr.Bytes,
		StdoutSeenBytes: outcome.Stdout.BytesSeen,
		StderrSeenBytes: outcome.Stderr.BytesSeen,
		OutputTruncated: outcome.Stdout.Truncated || outcome.Stderr.Truncated,
		Enforcement: enforcementOutput{
			File:    string(outcome.Enforcement.File),
			Network: string(outcome.Enforcement.Network),
			Process: string(outcome.Enforcement.Process),
			Cleanup: string(outcome.Enforcement.Cleanup),
			Notes:   append([]string(nil), outcome.Enforcement.Notes...),
		},
		Cleanup: cleanupOutput{
			ContainerRemoved: outcome.Cleanup.ContainerRemoved,
			ResidualSwept:    outcome.Cleanup.ResidualSwept,
			Notes:            append([]string(nil), outcome.Cleanup.Notes...),
		},
	}
	if killed {
		// The host killed the container; this is the host-observed termination,
		// not a guess from the client exit code (spike §0 pitfall 3).
		output.Signal = "SIGKILL"
	}
	return output
}
