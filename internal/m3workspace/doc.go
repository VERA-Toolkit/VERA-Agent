// SPDX-License-Identifier: Apache-2.0

// Package m3workspace implements the Agent-side M3 controlled-change host: the
// per-task detached Git worktree, the enforced write-set manifest, the
// single-repository candidate with a real Git diff, the M3 write tool table and
// the product capability deny.
//
// The contract follows the 2026-12-05/06 M3 grill decisions D1-D3, D10 and D12:
//
//   - D1: the host creates one detached Git worktree per task, detached at a
//     resolved baseline commit. The Agent only receives the restricted worktree
//     paths. The host owns add/remove and never commits or pushes.
//   - D2: every task carries a write-set manifest (allowed paths/globs plus
//     exclusions) bound to the baseline and worktree. The host enforces it on
//     every write and on the candidate, refuses out-of-set operations with a
//     structured violation record, and excludes generated/cache paths by
//     default.
//   - D3: a candidate is single-repository. Its baseline is the target
//     repository commit and its diff is the real git diff inside that
//     repository. A main-repository gitlink bump is not part of an M3 candidate
//     and the host refuses a gitlink change outright.
//   - D10: the product surface has no git, commit, push, deploy, shell or
//     network-write tool. Git is a host-internal lifecycle only.
//   - D12: this host belongs to the Agent side. Client presentation, front
//     review, fixed verification, review decisions and process cleanup are
//     separate M3 slices that consume these worktree, write-set and candidate
//     facts.
//
// The write table is compiled and separate from the M2 read-only table: exactly
// create_file, patch_file and delete_file, each with a narrow parameter shape and
// an object version token precondition. A refused call performs zero writes.
//
// Known limits, stated so they are not mistaken for guarantees:
//
//   - a write-set pattern excludes or allows content by path; it is not a
//     sandbox. The host assumes a trusted single-user machine and a disposable
//     detached worktree;
//   - the tracked path and the resolved path are both checked, but a symlink
//     created concurrently between the check and the write is a local TOCTOU
//     window (single-user task workspace, not claimed as isolation);
//   - the candidate diff is bounded in size and the host refuses an oversized
//     candidate instead of truncating it;
//   - create_file requires the parent directory to exist in the baseline
//     worktree; M3 does not materialize new directories implicitly;
//   - Git history, remote refs and the main repository are never modified by
//     this package. A gitlink bump and the human commit/publish step happen
//     outside M3.
package m3workspace
