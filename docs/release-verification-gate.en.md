# Fixed Verification as a Necessary Release-Slot Condition (local increment)

Date: 2026-12-27. This is an independent local specification increment; it does not modify the formal main repository, old frozen versions or earlier acceptance records.

## Start with one real candidate

In an earlier run we observed a scripted-model zero-match candidate. Its host fixed verification was `failed / required_stdout_missing`, while its artifact still carried the correct `-version` identity. When that real artifact was given to the real `vera-release stage` entry, the old implementation returned exit 0, created the immutable slot `slot-249ffeb5615a4e1f`, and a following `activate` could make it active. The build record and version probe were not the problem: `releaseartifact` read the trusted review source and the independent build record, but never read the fixed-verification result.

There was therefore a gap between “fixed verification passed” and “may enter the release slot”: M3 uses `awaiting_review && verification == passed` as its green-review criterion, but that was not a predicate of the old release-slot state machine. This increment makes a passing fixed verification a necessary condition for staging and activating a new version, while preserving human review of failed candidates, the normal release path, and emergency rollback to a known-good version.

## Rules

1. **Staging (Stage)** must, in addition to the existing trusted review source and independent build record, obtain the latest fixed-verification result for the same candidate from `TrustedAuthority` and require it to pass.
2. **Activation (Activate)** reads the review source, build record and fixed-verification result again on every call. A pass obtained while staging does not replace evidence at activation. If the evidence changes to failed, cancelled, unknown, stale, misbound or unreadable after staging, activation must refuse.
3. **Qualification reuses the existing `m3verify` freshness rules** and adds no wall-clock expiry threshold:
   - `result.Binds(candidateKey)` is true and `result.TaskID` matches the candidate's task (so a pass for another candidate or task cannot be reused);
   - `result.Passed()` is true, i.e. `Outcome == passed`, `Unresolved` is empty, and `CandidateStillCurrent == true`.
   Candidate-content or key drift, a result that no longer binds the current candidate, or a candidate that changed while verification was running is unqualified by the existing rules; no new time window is invented.
4. **Failed, cancelled, unknown and similar outcomes never pass.** `failed`, `cancelled`, `timed_out`, `not_run`, `unknown`, non-empty unresolved entries, or `CandidateStillCurrent == false` are refused. A caller-supplied boolean, a cached previous pass, or an existing slot record cannot substitute for reading the trusted source.
5. **Existing checks are not weakened.** The order remains: read and validate the trusted review source (scope, accept record, module binding) and independent build record, then check fixed verification; only afterward run artifact hashing/version probes, slot operations and state writes. Verification refusals happen before the input artifact is opened or the release root is initialized, so they create no slot and do not change the active pointer.
6. **Failed candidates remain reviewable.** This increment does not change `m3review` or the M3 review entry; failed verification remains presentable evidence for human review. The release slot uses passing fixed verification as an entry condition, not as a replacement for review or sign-off.
7. **Emergency rollback is retained, but cannot be used to introduce an unverified new version.** `Rollback` still does not query the mutable verification source; it restores only the previous slot recorded in the active state and rechecks that slot's binary hash and `-version` probe. A later evidence change for the current active slot does not prevent rolling back to a known-good previous slot. A new version can enter that history only through the gated Stage and Activate, so rollback targets can only be slots that already passed the gate; re-enabling an old slot through `Activate` re-reads fixed verification again.

## Interface and errors

`releaseartifact.TrustedAuthority` adds:

```go
FixedVerification(ctx context.Context, key m3workspace.CandidateKey) (m3verify.Result, error)
```

It remains a host-injected trusted seam. This candidate's command-line `main()` injects no implementation; tests use explicit non-human fixtures. No production authority, authorization entry or release action is added.

New error identities (testable with `errors.Is`):

| Error | Trigger |
|---|---|
| `ErrVerificationUnavailable` | Reading fixed verification from the trusted source failed (wraps the cause) |
| `ErrVerificationMissing` | No result, or the result lacks required identity such as `result_sha256` |
| `ErrVerificationDrift` | The result does not bind the same candidate key, or the task identifier differs |
| `ErrVerificationNotPassed` | The result did not pass: failed, cancelled, timed out, not run, unknown, unresolved entries, or candidate no longer current |

`Stage` and `Activate` call the same `trustedFixedVerification` check after the existing `trustedBinding`. `Verify` remains read-only candidate verification and is not newly gated by this increment; `Rollback` keeps its original semantics.

## How to verify

- **Zero-match Z, red then green:** on an untouched baseline copy, give the same Z manifest/artifact, synthetic review and real build record to the real `vera-release stage`; the old code accepts and creates a slot (red). On the current code the same real entry refuses with `ErrVerificationNotPassed`: exit 1, no slot, no active pointer, and the refused artifact is not executed (green).
- **Refusal matrix (unit tests):** Stage refuses missing evidence, read failure, failed, cancelled, timed-out, not-run, unknown, stale (`CandidateStillCurrent=false`), unresolved entries, wrong candidate binding, task mismatch, and missing result digest, and writes no root entries. After B is staged, Activate refuses each changed-evidence variant; `active.json` and every file hash in the release root are unchanged before and after each refusal.
- **Normal A/B:** A's pass is the real positive E2E result; B's pass is a test-only synthetic fixture bound to B's key. The real CLI `verify → stage A → activate A → stage B → activate B → rollback → active A` all succeed, with slot hashes matching independent-process readback and `-version`.
- **Evidence change after staging:** change B's fixed verification to failed after staging; real `activate B` exits 1 with slots and active unchanged. Restoring the pass allows normal activation. After B is active, change its verification to failed again: `rollback` still restores known-good A, while a later `activate B` still refuses.
- **Original refusal regressions:** a missing independent BuildRecord and a tampered artifact are still refused by the real CLI with no slot and no active pointer; the `ErrArtifactInvalid` residue observation is retained and is not reported as a successful release.

Actual commands, exit codes, logs and hashes are in this increment's `evidence/` and `reports/` directories. This document states the rule, not an independent sign-off.

## Scope and what was not verified

- Changes are confined to an isolated local copy; the formal main repository, old freezes, old evidence, permissions and live versions are untouched.
- Tests use synthetic non-human review/authority fixtures, the scripted model and a test-only local Go backend; no real model, production database, container, external network, real human review, sign-off, installation switch or remote write occurred.
- B is an offline fixture candidate, not a real self-source model result; its passing evidence is a test fixture. No real release or formal acceptance is claimed.
- This increment does not change any existing frozen revision or review status; full heavy gates and production authority wiring are outside its scope.
