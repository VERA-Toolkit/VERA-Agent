# Durable evidence for the release slot: a local non-authoritative test fixture

Date: 2026-12-27. This is an addendum for a local isolated release-test fixture. It does not modify the formal main repository, old frozen revisions or existing acceptance records, and it does not turn a synthetic test identity into human approval or a production authorization.

## 1. Start with the concrete problem

The fixed-verification release gate made `releaseartifact.Stage/Activate` re-read the review, the independent build record and the latest fixed-verification result for the same candidate. In the first iteration `TrustedAuthority` existed only as an in-memory test map, so the passing evidence came from tests injecting all three objects into memory.

This addendum lets local release tests read those three sources from already-persisted records instead of hand-injecting them. It does not invent another approval database or build database. Review decisions come from the existing M3 review store; the binding comes from `cc_review_bindings`, written in the same transaction; fixed verification comes from the newest `verification` record in `cc_evidence`; build records come from the independent `build-record.json` written by `buildartifact`.

**Boundary:** this is a local, non-authoritative test fixture only. It is not a production trusted source and not a formal authorization entry. Wiring real host-configured trusted sources into a product authorization entry is a separate decision and is intentionally not part of this package.

## 2. How the test fixture is gated

`cmd/vera-release` remains refuse-by-default. It has no production authorization entry and never reads host configuration for a trusted release source. The fixture-backed path exists only for local tests and is off by default. It requires an explicit opt-in plus three fixture source values:

- `VERA_RELEASE_TEST_FIXTURE_DURABLE_AUTHORITY`: must be exactly `1` to enable the local test-fixture authority; any other value (or absence) keeps the default refusal and all three source variables below are ignored;
- `VERA_RELEASE_TEST_FIXTURE_SCOPE`: the fixture access scope;
- `VERA_RELEASE_TEST_FIXTURE_PG_DSN`: the fixture PostgreSQL connection used only to read fixture records (a connection failure prints only a bounded failure class, never the DSN);
- `VERA_RELEASE_TEST_FIXTURE_BUILD_RECORDS`: an `os.PathListSeparator` list of absolute paths, each either a `build-record.json` file or a directory containing that fixed file name.

If the opt-in is enabled and one item is missing or unusable, the command refuses before opening the release root. With no opt-in it keeps the original "no trusted authority" refusal. There is no flag accepting a self-authored review file or bypassing the scope.

The fixture authority in `internal/releaseauthority` re-reads on every call:

1. **Review decision** through the existing `m3review.Store.LatestDecisionByCandidate(scope, taskID, manifestSHA256)`. An older accept never hides a newer reject.
2. **Module binding** from the `cc_review_bindings` row for the same `scope` and `decision_id` (read through the fixture-only `pgstore` helper). A missing binding is refused; a legacy free-standing decision is never promoted to a module-produced one.
3. **Independent build record** from the fixture-configured record file each time, decoded strictly as one JSON object by `buildartifact.LoadRecord`. Only a record bound to the exact candidate manifest digest qualifies. Two distinct matching records refuse as ambiguous; a missing, corrupt, symlink or non-regular configured source refuses.
4. **Latest fixed verification for the task** from the `verification` record with the highest sequence in the newest generation of that task in `cc_evidence` (read through the fixture-only `pgstore` helper). The reader checks the `record_sha256` column, record digest, result digest and canonical document digest before decoding. No verification record means missing; it never falls back to an older generation or older pass.

These reads only supply the evidence. Every existing predicate in `releaseartifact` still runs again: the review must be `accept` with a complete five-class module-bound evidence packet; the build record must bind the candidate; artifact bytes and `-version` output must match the record; `m3verify.Passed()`, `Binds(key)` and `TaskID` must hold. `Activate` rereads all three sources and never reuses a stage-time pass. `Rollback` still restores the recorded previous slot and rechecks its artifact hash and version identity without consulting mutable verification evidence.

## 3. Why failures still stay outside

- **Verification turns failed after staging**: `cc_evidence` appends a new failed record, so the newest recorded result is failed. `Activate` refuses with `ErrVerificationNotPassed`; the slot files and `active.json` remain byte-for-byte unchanged.
- **An older pass is followed by a new failure**: the newest record is the failure; an older passing record remains in the database but is not selected.
- **Misbinding to another candidate, stale candidate or wrong scope**: the existing `Binds`/`TaskID`/`Passed` and scope filters refuse.
- **A newer reject or a missing module binding**: the latest decision is reject, or no binding row exists; both refuse before writing a slot or changing active.
- **Emergency rollback to a known-good version**: if B is active and its verification later changes, `Rollback` still restores recorded A; a later direct `Activate B` still refuses.
- **A read failure is not a pass**: database errors surface as `ErrVerificationUnavailable` or review refusal, never as default success.

## 4. What was verified and what was not

**Offline isolated local test-fixture runs (synthetic non-human identity)**:

- A throwaway, self-created local PostgreSQL container and database, temporary release roots, temporary record directories and local test probe binaries. The review actor is a fixed test double, not a human review.
- The real `controlledchange.Service` `Precheck → Verify → Decide` flow writes review, binding and fixed verification into the fixture tables (with an injected synthetic verification result document for the test); real `buildartifact.LoadRecord` reads the independent record; the real `cmd/vera-release` `runMain` and compiled CLI binaries execute behind the test-fixture opt-in.
- The unmodified baseline `vera-release` binary, facing the same already-persisted fixture data, still exits 1 with `no trusted review authority configured` and zero release-root entries (red). The final binary stages successfully with one slot on the same data (green) only with the test-fixture opt-in enabled.
- The tests verify read-after-restart (journal owner and connection pool closed and reopened), normal A/B verify→stage→activate→rollback, post-stage failure refusal, restored-pass activation, rollback preserved after post-activation failure, and refusal with unchanged root snapshots for wrong binding, older pass followed by newer failure, newer reject, wrong scope, missing binding and stale candidate. They also verify that without the explicit opt-in the fixture source variables are ignored and the default refusal is kept.

**Not verified or out of scope**:

- No real human review, real signing, production database credential or formal trusted-source wiring. Only synthetic test identities, an isolated temporary database and an explicitly enabled local test fixture are verified.
- No real `buildartifact.Produce` record was wired into this fixture path (the records this round use the real strict format bound to a real small probe binary, but were not generated by `buildartifact.Produce`).
- No migration of legacy release roots: old slots without fixed-verification evidence are not retroactively accepted as passing the gate; migration policy remains undecided.
- Only the local fixture PostgreSQL path; the single-user SQLite path does not provide ControlledChange durable evidence for this reader. Full seven-case M3, the heavy four-module gate, full PG integration, real models and production switching were not run.

## 5. Boundary and next step

The trust root of this local test fixture is the fixture-configured database connection, fixture scope and fixture record locations, all behind a default-off explicit opt-in. It adds no signing, producer identity or approval authority and is not a formal authorization entry. Real production trusted-source wiring (host configuration, authorization entry, credential handling and release action) requires a separate decision and ticket; it is not implemented here.
