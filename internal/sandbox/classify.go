// SPDX-License-Identifier: Apache-2.0

package sandbox

// This file classifies one finished attempt into the tool-visible failure
// vocabulary. The host watchdog's kill reason is authoritative: the podman
// client exit code for a built-in timeout is 0xFFFFFFFF and is not trustworthy
// (spike §0 pitfall 3), so a killed run is classified from what the host did,
// never from the exit code. A non-zero exit after the command ended on its own
// is a normal result of an executed command, not a sandbox failure.

// classifyAttempt returns the classification code of one attempt.
func classifyAttempt(result RunResult, startErr error) string {
	switch result.KillReason {
	case KillTimeout:
		return CodeTimeout
	case KillCancelled:
		return CodeCancelled
	case KillOutputCap:
		return CodeOutputTruncated
	case KillBackendError:
		return CodeSandboxUnavailable
	}
	if startErr != nil {
		return CodeSandboxUnavailable
	}
	if result.ExitCode == 125 && backendErrorStream(result.Stderr.Text) {
		// podman reports its own failures (missing machine, missing image, flag
		// errors) as exit 125 with an "Error:" stderr line. The heuristic avoids
		// disguising a backend failure as a command failure.
		return CodeSandboxUnavailable
	}
	if result.ExitCode != 0 {
		return CodeNonzeroExit
	}
	return CodeOK
}

// backendErrorStream reports whether a stderr capture starts with the podman
// CLI error prefix.
func backendErrorStream(stderr []byte) bool {
	trimmed := trimSpaceBytes(stderr)
	return len(trimmed) >= 6 && string(trimmed[:6]) == "Error:"
}

func trimSpaceBytes(value []byte) []byte {
	start, end := 0, len(value)
	for start < end && isSpaceByte(value[start]) {
		start++
	}
	for end > start && isSpaceByte(value[end-1]) {
		end--
	}
	return value[start:end]
}

func isSpaceByte(value byte) bool {
	switch value {
	case ' ', '\t', '\r', '\n':
		return true
	default:
		return false
	}
}

// Enforcement notes are the honest per-axis caveats carried by every run.
var enforcementNotes = []string{
	"filesystem_mode_bits_not_enforced_on_windows_drvfs",
	"process_isolation_is_shared_host",
}

// enforcementFacts reports the per-axis enforcement of one run. Process is
// always partial: the container namespaces and cgroup limits are limits, not a
// security boundary (ADR-068 §二). Cleanup drops to partial when the container
// removal could not be confirmed.
func enforcementFacts(cleanup CleanupReport) EnforcementFacts {
	facts := EnforcementFacts{
		File:    LevelFull,
		Network: LevelFull,
		Process: LevelPartial,
		Cleanup: LevelFull,
		Notes:   append([]string(nil), enforcementNotes...),
	}
	if !cleanup.ContainerRemoved {
		facts.Cleanup = LevelPartial
		facts.Notes = append(facts.Notes, "container_cleanup_unconfirmed")
	}
	return facts
}
