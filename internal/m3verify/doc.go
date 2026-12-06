// SPDX-License-Identifier: Apache-2.0

// Package m3verify implements the Agent-side M3 fixed verification and process
// ownership (grill decisions D5-D7):
//
//   - D5: a task-level verification manifest pins the target repository check
//     script and an optional target test, including the absolute program, the
//     arguments, the worktree-relative working directory, the explicit
//     environment and the timeout. Verification runs only inside the candidate
//     worktree and records real output, exit, timeout, cancel and not-run facts.
//   - D6: on Windows every verification run owns a Job Object with
//     JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. The process is created suspended,
//     assigned to the job and only then resumed, so no descendant can escape the
//     job. A timeout or cancel terminates the job. A naturally exited root is not
//     trusted on its own: when the owned tree still reports live processes the
//     host terminates the tree and records the orphaned-children fact. The host
//     always attempts release after recording the zero-live-process observation,
//     and closing the ownership container is the documented last-resort kill (the
//     Job Object kills on close; the POSIX process group is killed before
//     release). If zero live processes were not observed, or the release fails,
//     the entry is recorded unknown with the complete termination evidence and is
//     never reported as a passed cleanup.
//   - D7: an unknown or unfinished cleanup is an unresolved responsibility object
//     bound to the original task, candidate and attempt, with an owner, a
//     deadline and a cleanup state. A late result is attached to that original
//     association and never to a newer candidate.
//
// Verification is deliberately not the human review (M3-C), not the acceptance
// runner (M3-D) and not a Client surface. It never accepts, commits, pushes or
// publishes anything, and the product tool table gains no git or network tool.
//
// Known limits, stated so they are not mistaken for guarantees:
//
//   - "offline" is enforced by pinning the environment (no inherited proxy
//     settings, GOPROXY=off, GOTOOLCHAIN=local) and by giving the manifest no
//     network-write capability. This is not an operating-system network sandbox;
//     a program that opens a socket directly is not stopped by this package.
//   - on non-Windows hosts the ownership container is a POSIX process group, not
//     a Job Object; the Job Object guarantees are Windows-only.
//   - the unresolved responsibility registry is an in-memory seam in this slice.
//     Persisting it is a separate storage decision; the objects are structured so
//     a later store can persist them unchanged.
package m3verify
