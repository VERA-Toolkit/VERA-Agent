// SPDX-License-Identifier: Apache-2.0

package sandbox

// This file classifies one finished attempt into the tool-visible failure
// vocabulary. The host watchdog's kill reason is authoritative: the podman
// client exit code for a built-in timeout is 0xFFFFFFFF and is not trustworthy
// (spike §0 pitfall 3), so a killed run is classified from what the host did,
// never from the exit code. A non-zero exit after the command ended on its own
// is a normal result of an executed command, not a sandbox failure.
//
// Exit code 125 is podman's own reserved failure code (usage error, image not
// known, machine not up); a container command exiting 125 is indistinguishable
// from a backend failure because podman propagates the container code. That is
// the spike's classification basis (spike §5.2) and no stderr text is trusted
// for it: CLI error text is localised and can change.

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
	if result.ExitCode == 125 {
		return CodeSandboxUnavailable
	}
	if result.ExitCode != 0 {
		return CodeNonzeroExit
	}
	return CodeOK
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
