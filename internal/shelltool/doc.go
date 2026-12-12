// SPDX-License-Identifier: Apache-2.0

// Package shelltool is the bounded shell tool of the SL1-b ReAct tool face
// (#467): a model may propose ONE argv-only command, the tool face validates its
// structure and working directory, and internal/sandbox executes it in a
// throw-away container. The tool is not compiled into the M2 read-only table and
// has no registration path; a task-bound host exposes it only by injecting a
// Grant, and the runflow permit only lists it when the host granted it.
//
// What this face refuses instead of executing (ADR-059 Q3 structural refusal):
//
//   - shell syntax in any argv token: pipes, redirections, command substitution,
//     control flow, heredocs, process substitution, variable expansion, newlines;
//   - shell interpreters and command-runner wrappers (a second shell or an
//     `env`/`xargs`/`nice` style launcher would re-introduce composition after
//     the structure check), plus sandbox/host-control binaries and network
//     fetchers;
//   - a cwd that is absolute, contains "..", escapes the write domain after
//     symlink resolution or does not exist;
//   - any command when the host did not grant the tool, or when the sandbox
//     backend is not available (fail-closed, never a bare-host fallback).
//
// Scope honesty: the structural check sees the direct argv only. It does not
// inspect the semantics of a command that spawns its own children (`find
// -exec`, `awk 'BEGIN{system(...)}'`, a build tool, an interpreter) — that is
// execve-level interception, a later layer — and it does not scan command
// output for secrets. Both are recorded as known partials in README.
//
// The sweep of crash residue is a host-startup operation, not a task-open step:
// NewTool deliberately never sweeps, so opening another task cannot kill a live
// container.
//
// The decision face returns a machine-readable Refusal code plus a hint, and the
// validated argv is never mutated afterwards: the sandbox spec is derived from
// it deterministically (ADR-059 Q6).
package shelltool
