// SPDX-License-Identifier: Apache-2.0

// Package sandbox is the bounded execution seam of the SL1-b shell tool (#467).
// One RunSpec is one command executed once, in one throw-away container: the
// backend owns the whole podman argv (mounts, network, env, limits, timeout,
// labels), so a tool call can never supply, replace or widen an execution
// parameter (spike report .scratch/spikes/sl1b-sandbox-spike-20261212.md §5.3).
//
// The seam is deliberately narrow and honest:
//
//   - mount file effect: a workspace root is bind-mounted read-only and the
//     granted write domain is bind-mounted read-write at the same path, so no
//     path rewriting is needed (ADR-059 Q6); the container root filesystem is
//     read-only with a tmpfs at /tmp;
//   - network axis: NetworkNone only; an allowlist mode is not implemented and
//     a spec asking for it is refused instead of being silently downgraded;
//   - process axis: the container is one process group, so killing it kills the
//     whole container cgroup; the host is still a shared host and the result
//     always reports process enforcement as partial (ADR-068 §二);
//   - env axis: only host-declared names are forwarded as `podman -e NAME`;
//     values never enter the argv and the host env is not inherited (ADR-064);
//   - output: stdout/stderr are capped by bytes, over-cap output is drained and
//     discarded, and the result says truncated instead of pretending it saw
//     everything;
//   - failures: sandbox_unavailable, timeout, cancelled, nonzero_exit and
//     output_truncated are distinguishable and never reported as success.
//
// The backend never judges policy and never mutates a validated command. Its
// RunSpec is assembled by the decision face and executed as-is; see
// internal/shelltool for the tool face that turns a model proposal into a
// decided RunSpec.
package sandbox
