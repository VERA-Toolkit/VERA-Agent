# Trusted sources for the release slot: reading the real durable evidence chain

Date: 2026-12-27. This is an addendum for the local isolated durable-authority increment. It does not modify the formal main repository, old frozen revisions or existing acceptance records, and it does not turn a synthetic test identity into human approval or a production authorization.

## 1. Start with the concrete problem

The previous increment made `releaseartifact.Stage/Activate` re-read the review, the independent build record and the latest fixed-verification result for the same candidate. But in that version `TrustedAuthority` existed only as an in-memory test map. `vera-release` had no authority by default and therefore always refused first, while the earlier passing evidence came from tests injecting all three objects into memory.

The real question is: **how can the product command read these three sources from records that already persist, instead of continuing to depend on test fixtures?** This increment does not invent another approval database or build database. Review decisions continue to come from the existing M3 review store; the binding comes from `cc_review_bindings`, written in the same transaction; fixed verification comes from the newest `verification` record in `cc_evidence`; build records continue to come from the independent `build-record.json` written by `buildartifact`.

## 2. How the product command works after wiring

`cmd/vera-release` remains refuse-by-default. Only when the host provides all three process environment values does it construct the durable authority:

- `VERA_RELEASE_TRUSTED_SCOPE`: the trusted access scope;
- `VERA_AGENT_PG_DSN`: the existing PostgreSQL connection used only to read durable records (a connection failure prints only a bounded failure class, never the DSN);
- `VERA_RELEASE_BUILD_RECORDS`: an `os.PathListSeparator` list of absolute paths, each either a `build-record.json` file or a directory containing that fixed file name.

If one item is missing or unusable, the command refuses before opening the release root. With none configured it keeps the original "no trusted authority" refusal. There is no flag accepting a self-authored review file or bypassing the scope.

The `TrustedAuthority` implemented in `internal/releaseauthority` re-reads on every call:

1. **Review decision** through the existing `m3review.Store.LatestDecisionByCandidate(scope, taskID, manifestSHA256)`. An older accept never hides a newer reject.
2. **Module binding** from the `cc_review_bindings` row for the same `scope` and `decision_id`. A missing binding is refused; a legacy free-standing decision is never promoted to a module-produced one.
3. **Independent build record** from the host-configured record file each time, decoded strictly as one JSON object by `buildartifact.LoadRecord`. Only a record bound to the exact candidate manifest digest qualifies. Two distinct matching records refuse as ambiguous; a missing, corrupt, symlink or non-regular configured source refuses.
4. **Latest fixed verification for the task** from the `verification` record with the highest sequence in the newest generation of that task in `cc_evidence`. The reader checks the `record_sha256` column, record digest, result digest and canonical document digest before decoding. No verification record means missing; it never falls back to an older generation or older pass.

These reads only supply the evidence. Every existing predicate in `releaseartifact` still runs again: the review must be `accept` with a complete five-class module-bound evidence packet; the build record must bind the candidate; artifact bytes and `-version` output must match the record; `m3verify.Passed()`, `Binds(key)` and `TaskID` must hold. `Activate` rereads all three sources and never reuses a stage-time pass. `Rollback` still restores the recorded previous slot and rechecks its artifact hash and version identity without consulting mutable verification evidence.

## 3. Why failures still stay outside

- **Verification turns failed after staging**: `cc_evidence` appends a new failed record, so the newest durable result is failed. `Activate` refuses with `ErrVerificationNotPassed`; the slot files and `active.json` remain byte-for-byte unchanged.
- **An older pass is followed by a new failure**: the newest record is the failure; an older passing record remains in the database but is not selected.
- **Misbinding to another candidate, stale candidate or wrong scope**: the existing `Binds`/`TaskID`/`Passed` and scope filters refuse.
- **A newer reject or a missing module binding**: the latest decision is reject, or no binding row exists; both refuse before writing a slot or changing active.
- **Emergency rollback to a known-good version**: if B is active and its verification later changes, `Rollback` still restores recorded A; a later direct `Activate B` still refuses.
- **A read failure is not a pass**: database errors surface as `ErrVerificationUnavailable` or review refusal, never as default success.

## 4. What was verified and what was not

**Offline isolated runs this increment (synthetic non-human identity)**:

- A throwaway, self-created PostgreSQL container and database, temporary release roots, temporary record directories and local test probe binaries. The review actor is a fixed test double, not a human review.
- The real `controlledchange.Service` `Precheck → Verify → Decide` flow writes review, binding and fixed verification into real PostgreSQL tables (with an injected synthetic verification result document for the test); real `buildartifact.LoadRecord` reads the independent record; the real `cmd/vera-release` `runMain`/`runDurable` and compiled CLI binaries execute.
- The unmodified baseline `vera-release` binary, facing the same already-persisted data, still exits 1 with `no trusted review authority configured` and zero release-root entries (red). The final binary stages successfully with one slot on the same data (green).
- On the final code the tests verify read-after-restart (journal owner and connection pool closed and reopened), normal A/B verify→stage→activate→rollback, post-stage failure refusal, restored-pass activation, rollback preserved after post-activation failure, and refusal with unchanged root snapshots for wrong binding, older pass followed by newer failure, newer reject, wrong scope, missing binding and stale candidate.

**Not verified or out of scope**:

- No real human review, real signing, production database credential or formal entry wiring. Only synthetic test identities and an isolated temporary database are verified.
- No real `buildartifact.Produce` record was wired into this durable CLI path (the records this round use the real strict format bound to a real small probe binary, but were not generated by `buildartifact.Produce`; the observed residue defect has a separate task candidate).
- No migration of legacy release roots: old slots without durable verification evidence are not retroactively accepted as passing the new gate; migration policy remains undecided.
- Only the PostgreSQL durable path; the single-user SQLite path does not provide ControlledChange durable evidence for this reader. Full seven-case M3, the heavy four-module gate, full PG integration, real models and production switching were not run.

## 5. Boundary and next step

The trust root of this increment is the host-configured database connection, trusted scope and record locations. It adds no signing, producer identity or approval authority. Once real human review records exist, the product command judges them through the same durable read path. Production wiring, legacy-slot migration, build-record producer authentication or cleanup-semantics changes each require a separate decision and are not expanded here.
