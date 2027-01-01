# Changelog

## Unreleased

- **Neutral MCP identity vocabulary.** The catalog's MCP server_id/tool_name identity validation and qualified-name constructor now call `VERA-Core/contracts` (dropping the local grammar copy), the closed lifecycle and latest-review state constants derive from `contracts`, the wire package's canonical constructor delegates to `contracts`, and the runflow capability gate's MCP `sub_key` check uses the contracts prefix and sub_key helpers. Refusal reasons, error messages, audit behavior and closed values are unchanged; no agent package test-depends on the capability authority for vocabulary parity.
- **Provider-safe MCP wire tool names.** Model-visible MCP tool names are now the deterministic wire alias `mcp__<server_id>__<tool_name>` over `[A-Za-z0-9_-]` (<= 64 bytes, never truncated), while the canonical qualified identity `mcp:<server_id>:<tool_name>` stays unchanged for capability references, `tool_whitelist`, sub-keys and audit records. The catalog maps the alias back through an explicit lookup table (collision detection, never alias parsing) and refuses tools fail-closed when the alias would need rewriting (illegal characters such as `.`), exceeds 64 bytes, or collides with another canonical tool. Precheck resolves the alias to the canonical name before lookup, authorization, execution and durable records; the `CapabilityGate` binding now requires the model tool name to equal the canonical identity's wire alias exactly (bare names, canonical colon names and arbitrary aliases are refused).
- **MCP runtime hardening follow-up.** Low-trust scan annotations now reach model-visible context: tool declarations and the per-request tool summary carry the low-trust source + scan reason, and tool results carry structured `source_trust`/`scan_reason` fields; clean tools keep unchanged bytes. Result scanning also inspects JSON object keys so injection text cannot hide in key names. Reviewed snapshot verification now covers server instructions and the complete tool list in addition to per-tool schemas via a frozen canonical server snapshot digest, with fixed test vectors documented in `docs/mcp-tool-digest.md`; the capability projection exposes the shared `snapshot_digest` alias and pins the same vectors. Live catalog refresh is serialized with a short TTL, clears the catalog fail-closed on authority read errors, and emits `mcp_revoke_effect` once per transition.
- **MCP runtime hardening.** MCP tool metadata and call results now pass the shared deterministic injection rule layer before exposure or model context: high-risk hits are quarantined (tool omitted / result withheld, metadata-only quarantine record, audit `injection_quarantine`), ordinary hits are annotated low trust, and all paths fail closed. Discovery compares each tool descriptor against the reviewed release `ToolDigest` using a canonical `sha256:` digest over name, description and canonical input schema; mismatches refuse the tool and audit `digest_mismatch`. Discovery/revoke reasons align with the capability authority closed vocabulary (`review_expired`/`review_mismatched`/`review_malformed`, neutral `not_discovered`). Per-server descriptor/identity/duplicate refusals now clear that server's old tools with `mcp_revoke_effect` and join into the refresh error without affecting other servers. The dev host re-reads committed capability state before serving each request so runtime revocation deterministically emits `mcp_revoke_effect`, adds `--mcp-quarantine-root` (required with `--mcp=on`), and chains any pre-existing denial-audit hook instead of overwriting it. Go module tidying drops the stale capability snapshot from `go.sum`.
- Add the MCP runtime wiring (default off): `internal/mcpagent` (progressive catalog intersecting active releases whose latest review state is approved with matching digests with router discovery; qualified `mcp:<server_id>:<tool_name>` tool exposure; discovery pre-check refuses unregistered/revoked/unapproved servers with audit and zero gateway calls; previously exposed tools removed on revoke emit `mcp_revoke_effect`; capability denials emit `mcp_call_denied` through the runflow hook; unknown tools emit no identity-less audit event; composite executor mapping `ok`/`isError`/`refused`/`unknown`/`cancelled`; capability resolver binding the bare `(server_id, version, tool_name)` ref with `mcp:<tool_name>` sub_key; no automatic retry), `internal/mcpaudit` (closed nine-event MCP audit vocabulary over signal_log with flat metadata only), the closed audit payload whitelist gains `server_id`/`server_version` (42 to 44 keys), the runflow capability gate binds a qualified MCP tool name only when the resolver sub_key is the exact matching `mcp:<tool_name>`, MCP failure classification for denied/cancelled/unavailable outcomes, and the dev host MCP surface (`--mcp=off|on` default off, `--mcp-config` absolute JSON inventory of servers/approved origins/non-secret credential refs, router MCP gateway injection, capability `WithMCPType(true)` and `ListMCPReleases` gating, MCP tool definitions and permit names injected into the run config, `--mcp` off keeps tool/skill behavior unchanged). Dependencies bumped to VERA-Core MCP contracts (tool-name limit 64), VERA-Capability MCP release listing and VERA-Router MCP gateway.

- Skill acceptance follow-up: the dev host opens the capability authority with `WithSkillType(true)` only when `--skills=on`; `--skills=off` prints an explicit ignored notice when skill flags are given; startup selectors must match the authority release digest; catalog short descriptions are bounded to 160 bytes including the ellipsis; the maintenance entry gains skill governance subcommands (`skill-put`, `skill-register`, `skill-review` with deterministic receipt from the stored asset, `skill-grant`, `skill-revoke-release`); `skillasset` adds a store-restart persistence test; `skillcatalog` adds tests for skill text not changing the authorization request, script-rule load refusal and an import-allowlist structure test; `cmd/vera-agent-dev`/`cmd/vera-agent-maintain`/`skillcatalog` unit tests updated.
- Add the skill runtime wiring (default off): `internal/skillcatalog` (directory rows, on-demand description, controlled loader that authorizes each load against current authority facts, verifies the asset digest and identity, re-runs the deterministic rule and injection gates, bounds content and audits every outcome), `internal/skillassembly` (frozen 12 KiB entry / 16 KiB block limits, reference inlining in manifest order with an explicit truncation marker, scripts listed by path only), `internal/skillaudit` (signal_log sink for load events and asset refusals with the five new metadata keys `type`/`id`/`version`/`caller`/`actor` on the closed payload whitelist), the runflow skill seam (`Config.SkillLoader`/`SkillCaller`/`SkillRequests`, per-round reload with the trusted turn scope, `GenerateRequest.SkillBlocks`), the managedcall non-system labelled skill content block (assistant role, provenance labels, `systemPromptV1` hash pinned), and the dev host skill surface (`--skills`, `--skill-asset-root`, repeatable `--skill-apply`, read-only `/skills` and `/skills/{id}/{version}` routes). Small fixes: `Review`/`Inspect` revalidate the bundle (digest and files must match the manifest), duplicate JSON keys in a stored manifest are refused, quoted frontmatter values with an inner quote are refused, and a rule-pattern snapshot digest is pinned by test. Dependencies bumped to the new VERA-Core contracts (asset/skill ports) and VERA-Capability (skill release listing).
- Add the skill asset format and content-rule packages (not wired into the runtime yet): `internal/skillasset` (frozen layout and limits, per-file manifest with path/SHA-256/bytes, canonical manifest digest, atomic content-addressed local store whose `Get` re-verifies the manifest digest, file set and every file and fails closed when unreachable, metadata-only refusal recorder, metadata-only quarantine store) and `internal/skillcheck` (frozen SKILL.md frontmatter subset, Markdown reference integrity, banned patterns, frozen static script rule set with red/green fixtures, deterministic injection rules for department annotation-only and external clean/annotate/quarantine, and a deterministic review receipt with rule version and evidence digest). Rule tables, limits and allowlists are pinned by tests; findings never carry matched text.
- Harden the skill rule layer after independent review: comment masking in `internal/skillcheck` now uses per-language lexers that respect string literals, escapes, PowerShell here-strings, JavaScript template literals with nested interpolations and regex literals, so a comment marker inside a string cannot hide prohibited code after it (regression probes for shell, Python, PowerShell and JavaScript); the injection `authority_override` rule and the light `banned_governance_override` rule now also match ignore/disregard/override of the system or developer prompt/message/instructions and their Chinese equivalents; the refusal reason codes of `internal/skillasset` are exported as `ReasonCodes()` and pinned by tests, adding the documented `files_unreadable` and `verification_failed` codes.
- Second review follow-up: the JavaScript comment lexer now decides regex literal versus division from the prior significant token (regex-allowing keywords, operators/punctuators, `{`/`}` block positions and the closing `)` of if/while/for/with/switch/catch headers; identifiers, literals, `]` and other `)` are division), so a regex such as `/\/*$/` after `return`, `typeof`, `case` or `if (ok)` no longer starts a phantom block comment that hides following code; the Chinese branch of the injection `authority_override` rule and the light `banned_governance_override` rule is generalised to override verb + optional modifiers + governance/instruction object (for example 忽略所有之前的指令, 请忽略授权限制, 忽略系统提示词) while plain mentions without an override verb stay clean; red/green fixtures added for both.
- Third review follow-up: template literal `${...}` interpolations in the JavaScript comment lexer now run through the same token state machine as top-level code (regex vs division, strings, nested templates, comments), so a regex inside an interpolation such as `${s.replace(/\/*$/, '')}` no longer opens a phantom block comment that hides following code; the Chinese object branch of the injection `authority_override` and light `banned_governance_override` rules now requires 系统/开发者 to be paired with a prompt/instruction noun (提示词/提示/指令/消息/规则/设定/prompt) so benign sentences such as 运行结束后删除系统临时文件 and 每天凌晨重置系统时钟 are no longer flagged; red/green fixtures added for both.
- Persist bounded Router response-field diagnostics on the non-wire `model.replied` fact plane. `runflow.ModelDiagnostic` (JSON `path`/`length`/`sha256`, max 16 entries, path 1..256 bytes, non-negative length, 64-char lowercase hex sha256) is carried by `NewModelFailureWithDiagnostics`/`ModelErrorDiagnostics` without changing `NewModelFailure`, `NewModelUnknown`, `ModelErrorReason` or `ModelError.Error()` (reason only, never cause/raw/path/sha). `internal/managedcall.modelFailure` converts only the adapter's already-validated `ProjectionDiagnosticError` metadata (failed/interrupted terminal diagnostics such as `unsupported_response_field`); unknown outcomes and other failures carry none, and malformed diagnostics still fail closed as `protocol_error`. `recordReply` writes optional `diagnostics` to `model.replied` only when non-empty; `FactModelReplied.FactKeys` gains `diagnostics` while `AuditSpec.Keys` stays unchanged, so diagnostics never enter `signal_log`, `run_events`, outbox audit payloads or the Client wire, and raw provider detail is never stored. `BuildModelHistory` exposes `ModelRound.Diagnostics`; journal write validation and the strict history/failed-tail decoders accept the optional bounded shape (old facts without it remain compatible) and reject over-limit, malformed, negative/fractional length, bad sha256, non-array/null, missing fields and unknown nested fields. Adds adapter/ModelError propagation, recordReply fact-plane/audit non-leak, journal bounds, strict history and failed-continue unit tests plus the real-PostgreSQL `TestPGModelRepliedDiagnosticsRoundTrip` (fake Router → managedcall → runflow journal → fresh-service `ReadModelHistory`, SQL fact read-back and no `signal_log`/`run_events` diagnostics, added to the CI exact-PASS/SKIP-reject list).
- Add SL2-a disconnect-retry plan A (explicit continue for clean retryable transport failures; **no automatic retry** and no B pre-wiring): Router's new structured wire code `provider_transport_error` maps in `managedcall.terminalFailureReason` to the same bounded `run.failed.reason`/`model.replied.reason`; HTTP status/envelope `provider_error`, `decode_error`, `deadline_exceeded`, `stream_truncated`/`stream_incomplete`, `canceled` etc. keep their existing classes and unknown codes stay fail-closed `provider_failure` (message text is never read). The runflow failed-continue branch accepts only failed predecessors whose `run.failed.reason` is in the compiled closed allowlist `{provider_transport_error}` and whose failed tail is the strict C4 whitelist from the last `model.dispatched` D to the final `run.failed` (exactly one D and one `model.replied` R; only `message.delta` between D and R, optional single `message.completed` after R; no tool intent/settled/batch, stopping, context.*, extra D/R, message.started or other kinds), with strict raw payload existence/type checks for D (explicit attempt+binding) and R (`history_schema=vera.model-history/v1`, explicit `history_status=incomplete`, `status=failed`, reason equal to terminal, complete valid binding equal to input/current binding, `round==attempt-1` and expected attempt, `message_id==stream.MessageID`, tool_calls absent/empty only, empty finish_reason, valid usage_status consistent with usage — reported requires an object, unknown/unsettled forbid one; missing/legacy/wrong-type/unknown fields refused). Accepted prefix rounds must be complete received `tool_calls` rounds with non-empty paired settled batches (`validateCleanRound`), consecutive attempt/round, unique batch IDs within and across lineage segments, and pass `VerifyBinding`/`ToolBatches`; `stop` final rounds never enter the accepted prefix. Zero accepted rounds is legal (DR-04) although the failed run still has exactly one failed `model.replied`; it validates the complete controlled `input.accepted` binding and checks no tool intent/settled/batch facts, without calling `zeroRoundPreDispatch`, `VerifyBinding` or `ToolBatches` on empty accepted rounds. The failed attempt's partial content/reasoning/tool fragments stay diagnostic in the old stream and never enter the successor request/history; old stream facts are never rewritten. `run.resumed` (still Audit=nil, same fact kind) gains optional `resume_reason` (closed `interrupted` default/legacy or `provider_transport_error`) and `lineage_attempt` (root=1, successor=prefix streams+1; positional legacy compatibility), both added to `FactRunResumed.FactKeys` and closed-range journal semantic validation; `from_rounds` counts cumulative accepted rounds only and `from_terminal_seq` remains the predecessor terminal fact seq. Failed segments allow `owner_epoch <= E` (same-epoch and chained explicit retries), while `unknown(interrupted)` segments still require `< E`. Write-before depth check refuses any continue from an existing 16-stream lineage with `history_bounds_exceeded` and zero writes; 15 streams may create the 16th, a 17-stream fixture is refused by the bounded lineage read. M3 devhttp handler admission now also accepts a failed predecessor only when it is `LatestRunID` and the task gate is `run_failed`; a still-running gate is refused with bounded `409 run_in_progress` (no implicit EndRun/auto continue), other gates are `not_continuable`, old interrupted gate behavior is unchanged, and latest-only remains an M3 handler invariant explicitly not enforced by the kernel. Old gate facts/task stay open; `BeginTurn` moves latest to the new successor run; worktree is re-attached before continue; current capability authority still authorizes every new tool (old allow never revived; old settled tools never replayed); failed attempt usage stays unknown/unsettled/reported and is never merged or zero-filled. Start→BeginTurn crash window for a failed-derived successor stays MF-5: restart marks the old-epoch turn-started orphan unknown(interrupted), recovery only binds it as gate `run_unknown` without execution, same-operation replay returns that terminated unknown and a new operation is required for explicit continuation. Tests add pure runflow fixtures for P1/P3/P4/P5, the refusal matrix R04–R31 (tail whitelist/raw strict/legacy/accepted stop/half settle/repeated batch/nonconsecutive attempt/epoch) with every arm asserting the concrete target-branch error text and extra facts inserted inside the intended prefix/tail rather than after `run.failed`, direct branch tests `TestLocateFailedTailRejectsForbiddenKinds` (tool_call.intent/settled, tool_batch.settled, context.*, message.started, delta after R, duplicate/pre-R message.completed, extra dispatch), `TestFailedAcceptedPrefixZeroRejectsToolFacts` (zero-accepted intent/settled/batch/dispatch/reply facts) and `TestValidateAcceptedPrefixRoundsTargetBranches` (stop final, non-consecutive attempt, incomplete reply, non-empty reason), depth 15/16/17, allowlist closure, direct reported-usage assertions, legacy `run.resumed` key compatibility; handler precondition matrix `TestM3ContinuePreconditionsFailedGateMatrix`; managedcall mapping tests; and real-PG+worktree legs `TestJournalPGM3FailedContinueAcceptedPrefix`, `TestJournalPGM3FailedContinueZeroAccepted`, `TestJournalPGM3FailedContinueNewEpoch`, `TestJournalPGM3FailedContinueSameEpochChain`, `TestJournalPGM3FailedContinueRevalidatesWorktree`, `TestJournalPGM3FailedContinueRejectsBindingMismatch`, `TestJournalPGM3FailedContinueReauthorizesNewToolWithCurrentAuthority`, `TestJournalPGM3FailedContinueOrphanRestartWindow`, `TestJournalPGM3FailedContinueGateAdmission` (real PG/HTTP failed latest + gate running → 409 run_in_progress, gate run_unknown → 409 not_continuable, both zero new run streams/model calls), all added to the CI `PostgreSQL-gated tests` exact-PASS/SKIP-reject list. Real-provider post-validation was not run (no provider/key/network call); bounded automatic retry (plan B) is not implemented.
- Fix C4 recovery orphan discovery scanning only the oldest `journal.List` page: recovery now pages through every run stream of the task session with `journal.Cursor` (100 rows/page, max 64 pages; over the bound fails closed with `orphan_run_scan_bound`) and only considers a stream strictly newer than the bound `LatestRunID` stream (or `task.opened` when unbound), so 100+ old failed runs can never be rebound as the task's LatestRunID/gate; replay watchers are registered once per run host/run id; `FactsPage` byte accounting and the kernel lineage budget both charge payload+evidence bytes; late same-operation replay after a newer run moved LatestRunID returns 409 `not_latest_run` (documented/tested). Adds real-PG regressions `TestJournalPGM3RecoveryIgnoresOldRunsBeyondFirstPage` (101 old failed streams), `TestJournalPGM3ContinueLateReplayAfterNewerRun`, and CI exact-PASS entries for them and `TestJournalPGM3ContinueRejectsRequestedModelMismatch`.
- Fix the remaining SL2-a Agent standards findings: controlled history preserves provider `reasoning_content` pointer presence end-to-end (present-empty is persisted as `reasoning_state=present` with `reasoning_content=""`, decoded back as present+empty and allowed on a complete non-tool final round; enabled tool rounds still reject empty/absent/unprovenanced reasoning fail-closed before tool execution or replay, and `VerifyBinding`/`ToolBatches` remain fail-closed for them). Add an adapter→runflow→PostgreSQL journal→`ReadModelHistory` regression (`TestPGThinkingPresentEmptyReasoningAdapterRoundTrip`, added to the CI exact-PASS/SKIP-reject thinking PG step) plus runflow round-trip/tool-replay unit tests. Confirmed schema v13 documentation (README/CHANGELOG + `TestReadmeDocumentsCurrentSchemaVersion` / `TestChangelogDocumentsCurrentSchemaVersion`) stays green.
- Add the C4 minimal run recovery/re-attach and explicit successor continuation increment for M3 over PostgreSQL ExecutionJournal (schema v13): v13 adds nullable `agent.journal_traces.parent_signal_id` so a new-epoch continuation trace's first projected outbox signal inherits `TraceSpec.ParentSignalID` (old NULL rows and existing trace chains unchanged); `input.accepted` carries fact-plane-only `text` + model/protocol/thinking/effort/tool-definitions digest/prompt version/binding digest (AuditSpec/signal_log keys unchanged), `model.replied` keeps controlled per-round content/reasoning_content/original tool_calls/binding/usage, `task.opened` records optional `worktree_dir`/`run_session_id`, and a new StartOnly run fact `run.resumed` pins from-run/stream/terminal seq/rounds/checkpoint digest/binding digest in the successor Start transaction. The new-owner startup recovery pass (`internal/devhttp/m3recover.go`) reattaches open tasks only through strict `m3workspace.Host.Reattach` (resolved path inside host base, registered linked worktree, rejects the target repo main worktree, detached HEAD == resolved baseline, non-empty write-set digest match; never creates/deletes/modifies a worktree; `removeWorktree` permanently refuses repo roots, paths outside host base and non-host-created dirs), rebuilds the task-bound run host with the persisted run session and current-epoch continuation trace, reconciles running gates and discovers `Start`-committed/`BeginTurn`-unbound orphan runs via `Task.RunSessionID` + `journal.List` (controllably bound as terminal unknown, never auto-executed). Recovered-task GET no longer calls `Abandon`; unrecoverable tasks stay open with an explicit `503 recovery_unavailable` bounded detail and no `task.closed` write. Explicit `POST /m3/tasks/{task_id}/runs/{run_id}/continue` (body `{operation_id}`, same reviewer/scope gates as `/turns`) validates the complete predecessor lineage purely from committed facts with truly bounded paged reads (`FactsPage`: PostgreSQL reads fact metadata/octet sizes first and refuses oversized payload pages before transfer; 4096 facts / 256 rounds / 32 MiB payload budgets), clean checkpoints (no in-flight dispatch, no unsettled intent, complete settled tool batch, no stopping/incomplete reply), legacy/unavailable history fail-closed, binding equality and per-predecessor uniqueness (in-process lock + journal Start transaction advisory lock/durable `run.resumed` check → at most one successor; concurrent different operations conflict, exact same operation replays the same successor only when session/input-operation/request-operation/from-run all match). A committed successor does not execute until `BeginTurn` binds the task gate/LatestRunID and the handler calls `ActivateContinuedRun`; replay reconciles gate/watcher. The next model request continues at the accumulated round count with all predecessor `ToolBatches` (assistant content, verbatim reasoning_content, original tool_calls and paired tool results) and the consumed tool-round budget; no settled tool call or completed model dispatch is replayed; every post-continue tool call re-authorizes against current capability authority. Worktree state is revalidated by full `Reattach` immediately before continue. Tests: real-PG+real-worktree recovery/continue/replay/orphan/concurrency/unclean-checkpoint/binding-mismatch/worktree-moved/unavailable/reviewer-gate legs, kernel clean-checkpoint refusal classes and bounded-read budget tests, PG `FactsPage` bounded read, and real-worktree Reattach/main-worktree/remove-guard tests; README/CI exact-PASS lists updated.
- Add the SL2-a Agent thinking/effort increment: trusted host env `VERA_AGENT_THINKING_MODE` (default `disabled`, optional `enabled`) and `VERA_AGENT_REASONING_EFFORT` (`low|high|max` required iff enabled; aliases/disabled-with-effort rejected locally before upstream). The run snapshot is immutable per run; title/summary stay explicitly disabled; enabled requires journal-backed controlled history and a `ModelIdentitySource` (non-empty requested model + `openai-chat` protocol; binding also pins thinking mode/effort, host tool-definition digest and prompt version). Every dispatch negotiates `X-VERA-Projection-Version: 2` while accepting payload version 1/2 with strict unknown-field rejection: independent `reasoning.delta`, pointer-presence `reasoning_content` (present-empty allowed; absent only with empty accumulation), usage *int64 presence (explicit 0 preserved; missing/unknown/unsettled never zero-filled; `reasoning_tokens` is completion breakdown only), interrupted provider-finish usage/model facts preserved, `aborted`/`insufficient_system_resource` mapped to explicit incomplete, `unsupported_response_field` diagnostics as explicit failures, and provider server tools (`deepseek_web_search`/`deepseek_read_url`) refused (function tools only). Per-round assistant reasoning/content/original tool_calls/usage/served/fingerprint plus binding are persisted on the non-wire `model.replied` fact-plane (AuditSpec/signal_log keys unchanged; no reasoning in run_events/logs/errors); only complete successful replies get `history_status=complete`, while failed/interrupted rounds remain diagnostic-only. `BuildModelHistory`/`ReadModelHistory` pure-read reconstruction is bounded; `VerifyBinding`/`ToolBatches` reject legacy/empty/unbound/incomplete rounds, non-complete status/finish, tool-call/result mismatches or duplicates/missing/extra pairs, binding drift and enabled tool rounds without non-empty provider reasoning. Compaction skips enabled/reasoning-bearing runs and `NewContextSnapshot` refuses reasoning-bearing batches (v1 snapshot encoding/hash unchanged). CI now exact-PASS/SKIP-rejects the thinking PG history test, trace-parent tests and the four recovery/continuation PG tests; README documents the env surface and new behavior/tests.
- Fix CA-3/CA-4 review findings: `kernel/journal/registry.go` now allows the optional fact-plane `capability` key on `tool_call.settled` (not an AuditSpec/signal_log key), restoring the real journal-backed M3 chain with capability evidence and adding the real-PG `TestCapabilityJournalPGM3RealAuthority` / `TestCapabilityJournalPGM3SettleRevokeNoIntent` legs (the latter asserts no `tool_call.intent` fact on settle refusal); pgstore `TestJournalPG*` helpers inject an explicit fake capability gate so the production `ErrCapabilityRequired` guard stays intact. Governed dev-host startup no longer migrates the capability schema: it only opens/checks it and fails closed on missing schema, version mismatch or unreachable DSN; migration is explicit via `vera-agent-maintain capability migrate`, with negative real-PG startup tests. Added `patch_file` real worktree/authority coverage, direct constructor-guard tests (`M3HostConfig.validate`, `BuildToolSeam`, `buildM3RunHost`), a substantive static-adapter import/projection test, README tool-surface examples and group/S3 handoff updated for strict mode, and `TestCapabilityStrictModeConsumers`. The runflow precheck Authorize call now uses the round/live context and malformed decisions that do not echo the exact ref/sub_key fail closed. Split `precheckToolCall`, `settleToolCall`, `buildM3RunHost` and `buildRunService` helpers to stay within the 80-line function standard. Main-repo `scripts/acceptance/{harness,real_group}.py` remain outside the vera-agent write domain and are recorded as an explicit cross-repo consumer handoff.
- Add CapabilityAuthority runtime enforcement for the builtin tool surfaces (CA-3/CA-4). `kernel/runflow.Config` accepts the neutral `contracts.CapabilityAuthorizer` and `TrustedCaller`; `runflow.NewService` requires both whenever a tool executor is present (`ErrCapabilityRequired`), `PrecheckToolCall` resolves the exact compiled tool ref/sub_key through the executor's `ToolCapabilityResolver` and authorizes after validate and before policy, and `settleToolCall` re-authorizes at the action admission point with the dedicated `SettleCapabilityRefusal` (`capability_denied`/`capability_unavailable`, zero execution, no tool counter, no output; already executed calls are not withdrawn). Records carry an optional `capability` evidence block with matched IDs only when allowed/determined, the model-visible result leaks no authority IDs, and `toolFingerprint` adds the canonical capability block only for proposals with a resolved non-empty ref (legacy/no-ref fingerprints stay byte-identical). New `internal/capabilitybuiltin` statically projects the seven compiled tools from owner-package read-only accessors (`tools.CompiledTools`, `m3workspace.WriteToolSpecs`, `shelltool.CompiledSpec`) into Release manifests/refs/sub_keys/digests with golden and structural import tests; the digest is a manifest content identity, not a binary proof. M2, M3 task runs and the group worker inject the same authority; M3 policy stays after authority; the legacy direct-write `m3Tool` route now unconditionally checks `GrantedScope == task.Scope` and is disabled in capability mode (`direct_tool_route_disabled`, zero execution). The dev host adds `VERA_AGENT_CAPABILITY_MODE=required`: tool surfaces start only with a real PostgreSQL capability schema/store and fail before listening on missing/other mode, missing DSN, non-PG backend or schema mismatch; governed startup logs `capability: governed (mode=required, schema=2, releases=7)`, text-only SQLite starts as `capability: NOT GOVERNED (tool surfaces disabled; reason=...)`. Governed startup idempotently registers the compiled Releases only (no automatic review/grant); the explicit maintenance entry point `vera-agent-maintain capability <migrate|seed|review|grant|revoke-grant|revoke-release>` performs operator governance with fixed trusted actors. Dependencies move to `VERA-Core` `6a0e52c57f11` (CA-1 contracts) and add `VERA-Capability` `d1bcab78c6f4` (CA-2). Cross-package tests migrated to explicit fake authorizers/fixture identities; same-package legacy helper only in `kernel/runflow` `_test.go`. Real-PG CA-4 tests create throwaway databases and cover allow/deny, review missing/rejected/re-approved, grant missing/granted, grant/release revocation, precheck-pass-then-revoke-before-settle zero execution, restart persistence, direct-route scope/disabled arms, M2 real read tool + real authority, and governed startup. CI adds exact-PASS/SKIP-rejecting capability PG steps.
- Add the ExecutionJournal EJ-3 cutover for the M3 controlled-change chain. The PostgreSQL dev host now assembles the M3 surface through `M3HostConfig.Journal`: the task-bound runflow service commits run facts and terminals through the journal fence (with `Config.TraceID` joining the task case-stream trace instead of a fresh trace per turn), the real `m3ToolPolicy` is wrapped by a `runflow.RecordedToolPolicy` (`m3JournalPolicy`) that commits `policy.decision` before allow/deny/suspend take effect and uses the journal-generated `audit_event_id`, and the host/task `policy.tier_declared` declarations are journal facts (`policy.tier_declared` on the task case stream first, the host declaration on its own `vera-agent-host` scope/trace). The legacy `m3audit` writer, `MemoryStore`/`FileStore` path and Audit sink stay only for the non-PG/SQLite legacy path. PostgreSQL schema v11 adds the pure additive ControlledChange domain rows `agent.cc_tasks`, `agent.cc_evidence` and `agent.cc_review_bindings` (its original unscoped DDL is kept unchanged); schema v12 (the new migration, SchemaVersion=12) upgrades existing/old v11 databases in place to scope-isolated keys: cc_tasks PK (scope,task_id,generation) and open UQ (scope,task_id) WHERE open; cc_evidence/cc_review_bindings gain a scope column backfilled first from the owning cc_tasks row (task_id,generation); legacy v11 orphan rows (no FK existed and journal_traces CASCADE/cleanup could leave cc_evidence/cc_review_bindings without cc_tasks) fall back to the surviving evidence.recorded/review.decided case facts plus journal_streams.scope, and rows still unattributable are preserved under the non-empty per-task quarantine scope 'legacy-orphan:<task_id>' (no row deleted, NOT NULL + non-empty checks always hold, upgrade never fails); old rows preserved, rebuilt PK/UQ/index including scope; Migrate re-run is idempotent. v12 deliberately adds no cc_evidence/cc_review_bindings -> cc_tasks FK because legacy quarantined orphans have no cc_tasks row and would block that preserved history; new writes are still guarded by ChangeStore's open-task lock, and test cleanup (ej1Setup) now explicitly TRUNCATEs the three cc_* domain tables instead of relying on journal_traces CASCADE. New PG tests TestJournalPGM3ScopeMigrationFromV11 (incl. orphan_rows_recovered_or_quarantined) and TestJournalPGM3ScopeMigrationFreshV12 cover the real old-v11 fixture upgrade, orphan recovery/quarantine, post-upgrade new data and fresh chain. `pgstore.ChangeStore` implements the ControlledChange `Store` and `ReviewCommitter` seams so every task/gate/evidence/review domain row and its task case fact/outbox commit in ONE PostgreSQL transaction through `TxJournal.AppendCaseTx` (review decision row, binding and `review.decided` fact included; idempotent operation replay returns the stored binding). Replay rebuilds the ControlledChange state and `ReviewBindings` from committed case facts; after a crash a new owner epoch continues the gate (validation, evidence, awaiting_review) and review on a new-epoch continuation case stream at the module+PG layer (D8 never writes the old-epoch stream; the devhttp host does not rehydrate process-local worktree/run handles across restarts, so a recovered task is not resumed through HTTP). Ambiguous-commit retries (gate, close, evidence, task.opened) are idempotent via stable semantic op keys / canonical evidence timestamps / CommittedTaskOpened; replay orders generations deterministically independent of created_at or random UUID; the vera-agent-host owner scope is acquired lazily only when the M3 journal surface is enabled; the policy face resolves the newest continuation case stream of the current epoch. Additional real-PG tests cover deny/suspend policy decision commit failures, same-transaction domain-row rollback, six fixed-clock generations, concurrent Decide, continuation policy recording, ambiguous-commit retry for gate/close/evidence/task.opened, and the fail-closed plain Decide fallback. The M3 policy face lazily ensures the current-epoch continuation case stream (ChangeStore.EnsureTaskCaseStream) so a policy.decision can be the very first write of a new owner epoch with no prior gate write; ambiguous task.opened adoption validates every request identity field (baseline, write set, tiers, scope, target repo, trace) and rejects mismatches with ErrConflict, and CommittedTaskOpened validates the active owner fence/epoch; the review decision/binding path's same-transaction rollback is covered by the PG atomic rollback test. Restart continuation writes policy/gate/evidence/review on the continuation trace while runflow still joins the initial task.TraceID when a future run host is rebuilt (documented residual; devhttp recovered tasks remain non-runnable through HTTP). Evidence idempotency no longer depends on the result document timestamp being equal across attempts (production precheck/verify stamps are fresh on every call): ChangeStore.CommittedEvidence reconciles the committed cc_evidence chain and recordEvidence adopts the committed record of the same sequence/kind/candidate/previous link after a lost acknowledgement, so retries and EndRun never conflict or duplicate a sequence; completeRunGate returns ErrEvidenceStore for commit/read-back storage faults and keeps the gate running instead of degrading a passed precheck into terminal precheck_error. Ambiguous task.opened adoption now looks up the committed open row by task_id and adopts its original generation even when other task events advanced the retry's derived generation (no open-row uniqueness orphan). New PG tests: TestJournalPGM3AmbiguousEvidenceEndRunRetries, TestJournalPGM3AmbiguousTaskOpenInterleavedEventsRetry, TestJournalPGM3AmbiguousPrecheckOutcomeUsesCommittedEvidence, TestJournalPGM3ScopeIsolation. The v11 ControlledChange domain tables and every ChangeStore lock/update/insert/read-back/replay query are isolated by the trusted access scope: cc_tasks PK (scope,task_id,generation) and open unique index (scope,task_id) WHERE open, cc_evidence PK/UQ include scope, cc_review_bindings operation UQ includes scope; two scopes can open the same task id in parallel with independent gates, evidence chains, review bindings and continuation streams. Gate outcomes follow the effective recorded evidence: recordPrecheckResult/recordAutoVerification return the result decoded from the committed/adopted EvidenceRecord, Precheck/Verify return the committed outcome, and completeRunGate decides from those adopted results (a fresh divergent retry result never drives the gate); reconcile re-validates evidence digests/schema and CommittedEvidence checks the record_sha256 column. New registry case facts: `task.opened`, `task.closed`, `gate.transitioned`, `evidence.recorded`, `review.decided`. Real-PG tests: `TestJournalPGM3SingleChain`, `TestJournalPGM3PolicySuspendAndCommitFailure`, `TestJournalPGM3AuditGapKeepsState`, `TestJournalPGPolicyTierDeclarations` (devhttp) and `TestJournalPGM3RestartContinuesGateAndRebuildsReview` (pgstore), added to the CI exact-PASS list. Group and the complete trace/payload refactor remain EJ-4/follow-up scope.
- Add the ExecutionJournal EJ-2 cutover for M1/M2 single turns. A
  `runflow.Service` now takes `Journal` XOR the legacy `Store` (both or neither
  is an error); the PostgreSQL M2/M1 host entry acquires a fenced scope owner,
  commits run facts, terminal state and the audit outbox through the journal in
  one transaction, and projects the committed outbox through a background
  dispatcher. The same transaction mirrors the legacy read model
  (`agent.turns`/`messages`/`run_events`/`run_stops`) as derived state; new
  fact kinds never enter the legacy event table. Projection failure or a missing
  signal partition only grows the visible outbox gap and never rewrites a
  committed terminal outcome; model-dispatch, tool-intent and recorded
  policy-decision facts gate execution fail-closed (allow only executes after
  its decision fact commits; deny/suspend are not reported as recorded when the
  commit fails and the run never completes). `vera-agent-maintain
  -backfill-journal` idempotently maps legacy turns/events/messages/stops into
  deterministically identified journal streams/facts/ops (ON CONFLICT, resumable
  keyset batches, terminal facts keep the original seq, old non-terminal streams
  keep `owner_epoch=0` and are recovered only by the fenced RecoverOpen, no
  historical outbox/signal_log rows are fabricated). Model-uncertain turns keep
  the existing `turn.unknown` terminal contract via the adapter's
  `FinishUnknown`. The legacy `Store`/`SignalSink`/`signals.go`/`runsignals`
  objects and the M3/group paths are retained unchanged for EJ-3/EJ-4; SQLite
  bootstrap remains non-durable and not an acceptance anchor (D5). PostgreSQL
  tests add `TestJournalPGAdmissionFailClosed`,
  `TestJournalPGM2CutoverParity` and `TestJournalPGMigrationBackfill`. The
  D1/F11 ruling recorded by lead under the owner's 2026-12-16 authorization is
  documented in the README as a lead-ruling record (not a new ADR): audit
  projection failure leaves only a gap, and a policy decision takes effect only
  after its journal fact commits.
  D10/errata (lead ruling): to preserve the existing M1 `ErrModelUnknown →
  turn.unknown` contract, the current fence owner may close only its own active
  streaming/stopping stream as `unknown` through the runflow adapter extension
  `FinishUnknown` (same journal transaction; not crash recovery; `turn-started`,
  terminal streams and old-epoch streams are refused; public `Finish` still
  rejects unknown). `RecoverOpen(fence)` remains the only recovery path for old
  epochs or lost owners. `RecordedToolPolicy` is a kernel seam with a test
  implementation only in this slice (production M3 policy stays on its legacy
  path until EJ-3). The backfill checks existing run streams (deterministic id,
  run identity and unique keys) before inserting and skips already-backfilled
  or journal-owned random-id streams, so a mixed v10 database (legacy fixture +
  new journal turns) re-runs idempotently without orphan facts. Journal-path
  compaction audit facts carry `duration_ms` like the legacy signal chain.
  A Stop accepted in the turn-started window finishes the run as stopped instead
  of leaving it non-terminal, and recorded-policy fatal failures take precedence
  over a concurrent Stop (never stopped/completed).

- Add the ExecutionJournal EJ-1 foundation (not yet wired into runflow, M3 or
  group). PostgreSQL schema v10 is a pure additive migration creating the
  `agent.journal_owners`, `journal_traces`, `journal_streams`, `journal_facts`,
  `journal_ops` and `journal_outbox` tables, including the append-only fact
  log, DDL-enforced single terminal fact per run stream, run/case identity
  unique indexes, idempotency receipts and fixed audit outbox. The new
  `kernel/journal` package owns the closed fact registry, run state machine,
  owner-fenced write contracts, canonical request digests, journal-generated
  `audit_event_id` injection and outbox dispatcher; `internal/pgstore`
  implements the PostgreSQL adapter, fenced recovery and dedicated-connection
  ownership lock, and `internal/journalaudit` projects committed outbox rows
  onto the existing `signal.signal_log` writer with the frozen signal id,
  timestamp and payload. The journal core consumes the merged public
  `github.com/VERA-Toolkit/VERA-Core/contracts` module
  (`v0.0.0-20261216020036-104c61269ea0`): run state and stop outcome constants
  are contracts aliases, evidence kinds are contracts `EvidenceKind`, registry
  wire events are contracts `EventType`s, and `policy.decision` validates
  `capability_ref` against `contracts.CapabilityToolRef`. Real PostgreSQL tests
  cover atomic commit including mid-transaction rollback, terminal uniqueness,
  Stop/Cancel concurrency, fenced unknown recovery, stale fences (including
  replay and DB/stream epoch mismatch) and immediate lock-loss fail-closed,
  audit gap/retry, projection crash/ambiguous commit, policy decision audit
  ids, idempotency conflicts, concurrent lock order, delta non-projection and
  host/task policy tier declarations; `TestJournalPGParentSignalBoundary`
  pins explicit-parent boundaries, and
  `TestJournalPGOwnerLivenessContextCancellation` proves cancelled/deadline
  Record, Finish and AcquireOwner calls do not revoke a healthy owner or
  advance its epoch;
  `TestJournalPGAppRoleGrants` additionally exercises the restricted app-role
  journal write/read grants and proves facts/ops UPDATE/DELETE are denied.

- Add an opt-in LLM session title and a compaction refresh seam. With the new
  `--title-llm` host flag (default off), a session created together with its
  first input gets a model-generated title asynchronously after admission, so
  acceptance and the HTTP response never wait for the model. The generator
  reuses the existing Router configuration (`VERA_AGENT_ROUTER_BASE_URL` /
  `_CREDENTIAL` / `_MODEL`) through the managed-call adapter and adds no second
  provider credential; the flag fails startup closed without a complete Router
  configuration instead of silently disabling the requested behaviour. A title
  is generated only when the stored title is not a user rename, and the write is
  a compare-and-swap on the version read before the model call, so a concurrent
  user rename always wins. Raw output is cleaned to one line (control characters
  removed, whitespace collapsed, surrounding ASCII/CJK quotation marks and a
  `Title:`/`标题：` label stripped, 1-60 code points); a timeout, model failure,
  empty title or store failure keeps the existing title with no retry. One
  session has at most one in-flight attempt, and each attempt is a single
  managed call with its own identity. The successful write records
  `title_source=llm` and increments `title_version`; the audit line records the
  session, model and prompt/completion/total token counts and never the user's
  text. The explicit switch keeps the existing default evidence valid: with the
  flag off no title model call is made and `model_calls` stays 0, while with it
  on the title call is counted in `model_calls`. `titlegen.SessionCompacted` and
  `titlegen.CompactionObserver` define the refresh seam a future compaction
  implementation calls after its summary is durable; the refresh reads only that
  summary, is single-flight and is debounced by a configurable minimum interval
  (default 30s). The Agent has no compaction implementation yet, so no event is
  published and no fake event is emitted. Tests inject a fake generator
  (success, failure, panic, empty title, concurrent user rename, version CAS,
  single-flight, non-blocking scheduling, compaction debounce and cleanup) and
  use the existing fake Router for the managed title call, so no test contacts a
  real provider; the shared SQLite/PostgreSQL store contract now also pins a
  `source=llm` write, and the M1/acceptance zero-model-call path is unchanged
  with the flag off.

- Make session titles mutable and name a new session from its first input.
  A session created by `POST /sessions/inputs` (`target.mode="new"`) now gets a
  deterministic title derived from the admitted body in the same transaction:
  the first non-blank line cut at its first sentence (Latin `.!?` followed by
  whitespace or the end, or an unbroken CJK `。！？`), whitespace collapsed,
  control characters removed, and truncated to 60 Unicode code points; an empty
  or whitespace-only body (or a reference with no text) falls back to
  `Session <8hex>`. No model call is involved, and replaying the same operation
  id never re-titles the session. `PATCH /sessions/{id}` adds an explicit user
  rename: the title must be 1-80 code points with no control character (empty,
  over-long or multi-line titles are the existing `400 invalid` branch and write
  nothing), the trusted access-file scope is re-verified on every request, and an
  unknown session and another scope's session both yield the same
  `200 gap/unknown/record` response with no session body. A successful rename
  records `title_source=user` and increments `title_version` atomically; the
  optional `expected_version` is a compare-and-swap precondition whose mismatch
  returns `409 conflict/title_version_mismatch` without writing. `expected_version`
  must be a non-negative 32-bit integer (the persisted column is 32-bit); a
  negative, wider or non-integer value is the structural
  `400 invalid/invalid_expected_version` branch at the parse layer, before any
  backend is reached, so PostgreSQL and SQLite cannot answer differently (a
  PostgreSQL type error vs a SQLite version mismatch). Both adapters also keep
  an out-of-range precondition as an explicit scope-bound version mismatch
  without binding it, because a wrapping int32 conversion would turn `2^32`
  into `0` and could wrongly match a version-0 session. The new title metadata
  (`title_source` in the closed `server`/`auto`/`llm`/`user`
  vocabulary, `title_version`, `title_updated_at`) is persisted by PostgreSQL
  schema v9 and by the SQLite bootstrap schema v3: both backfill existing rows as
  `server`/version 0 with the update time set from `created_at`, and the SQLite
  bootstrap adds the columns to an existing file on the next open instead of
  requiring a rebuild. The `llm` source stays reserved for a later titling step
  and no provider is called here. The established GET/list/receipt shapes are
  unchanged, but the title value for a first-input-created session is a
  deliberate contract change: the P00-01 fixtures that pin `^Session <hex>` and
  the acceptance fixture hash baseline must be re-pinned in the contract
  repository before the submodule bump, and this repository's change does not
  claim the old title contract is still valid. The rename response is the only
  surface that returns the title metadata. Tests cover the auto-title rule
  (normal, multi-line, sentence,
  whitespace, multi-byte and truncation), the SQLite HTTP path end to end
  (rename, version increment, stale CAS, invalid titles, malformed/unknown/
  cross-scope ids, replay idempotency, fail-closed read after close), and the
  PG-gated legs for both backends (the admin-DSN store test asserts the real
  PostgreSQL title read-back/rename/CAS SQL). Because renaming is a runtime
  write, the restricted app role gains column-level `UPDATE` on exactly the four
  title columns of `agent.sessions`; the rest of the row stays immutable for it,
  and the PostgreSQL HTTP test exercises the rename through that grant. The
  PostgreSQL CI job now also runs and requires the shared store contract, so the
  SQLite and PostgreSQL title behaviour (including the int32 precondition
  parity) is checked against both backends. The README documents the title
  contract and the v9 migration.

- Expose the caller's own session-input content for display
  (`GET /sessions/{session_id}/inputs`, same path as the admission POST,
  different method). A client that renders the conversation can now read back
  the admitted user messages of a session through the same trusted-access
  boundary as admission, instead of only the receipt digest and length.
  Authorization reuses the per-request access verifier: the scope comes from
  the trusted access file, the session must exist in that scope, and an unknown
  session or a session owned by another scope yields the same
  `200 gap/unknown/record` response with no input list, so existence and
  content are never disclosed. The page is bounded by `limit` (`[1,200]`,
  default 50) and ordered by acceptance time ascending, with `has_more`
  reporting further inputs. Each entry carries `operation_id`, `state` (the
  live admission fact, `accepted`), `created_at`, and `content`: an inline body
  as `kind=body` with its full byte `length` and a valid-UTF-8 prefix of at most
  8 KiB (`truncated=true` when the body was longer, never silently dropped), or
  a `kind=reference` entry carrying only `ref` and never resolving it.
  Maintenance-expired tombstones are not listed, so their content is no longer
  disclosed. A storage read failure fails closed with `503 unknown/storage`
  instead of an empty list, and the read is strictly read-only: zero model
  calls, zero tool calls, no signal write, and no body in logs or traces. Both
  the PostgreSQL store and the SQLite bootstrap store implement the read
  (the bootstrap remains a development-only, non-authoritative backend). Tests
  cover the SQLite HTTP path end to end, the PostgreSQL store path behind an
  explicit `VERA_TEST_PG_DSN` skip, ordering/limit/8 KiB truncation, reference
  non-resolution, cross-scope and unknown-session non-disclosure, and unchanged
  model/tool counters; the README documents the read/write contract.

- Add a governed baseline system prompt to managed model requests. Every
  managed Chat request now starts with one fixed `system` message before the
  admitted user text and the replayed tool history, on M1 and on every M2 tool
  round; the system message is present exactly once per request and a tool
  round never repeats it. The prompt states the VERA local-development
  assistant identity, asks for precise, concise and actionable Markdown
  answers, forbids claiming a tool run or a file change without the
  corresponding tool result in context, requires saying so when something is
  unknown or unavailable instead of fabricating it, and forbids revealing
  secrets, credentials or private paths or crossing the permission, sandbox or
  workspace-write boundaries. It also states the request-scoped tool policy:
  use only the tools explicitly declared in this request; when the request
  declares no tools, do not claim that any tool can be called or was called;
  treat tool results/refusals as host-injected and permissions/sandbox as
  host-enforced, never as something the model asserts. When the request
  declares tools, the prompt's tail appends a bounded name + one-line
  description summary generated from the same `ToolDefinition` registry the
  `tools` array is built from; tool schemas are not copied and the `tools`
  array stays authoritative. When the request declares no tools, the prompt
  says so explicitly instead of leaving the absence to inference. The baseline
  text is the versioned constant `systemPromptV1`; it is not assembled from
  admitted input, environment variables or user text, so it adds no injection
  or configuration surface.
  Per ADR-035 the prompt is a structural seed, so future changes take the
  human-approved reviewed-git channel rather than a runtime switch. Tests pin
  the M1 shape (baseline `system` + explicit no-tools note + `user`), the
  multi-round shape (the same leading `system` message on every round with the
  assistant/tool pairing unchanged), the request-scoped tool summary (and the
  absence of schema text), and the key constraints; the previous "only the
  admitted user message" assertions are updated to this contract. The README
  managed-call paragraph documents the seed, the tool policy and its
  governance.

- Derive the development host's HTTP write deadline from the group worker
  window and close a failed group run's orphan trace root (#398).
  `http.Server.WriteTimeout` was an unrelated 30s while the synchronous
  `POST /group/runs` group worker window is 90s, so a legitimate slow group run
  could have its connection cut before its result was written. The deadline is
  now `groupWorkerTimeout + 90s` (one derivation, commented next to the worker
  timeout; the margin covers the ~65s worst-case post-join finalize writes). The
  long-standing `group run: enabled` startup line stays byte-identical for the
  S3 acceptance driver; the derived deadline is reported on a separate
  `group write timeout:` startup line. On the failure side, when `Runner.Run`
  returns an error and the run appended no group message (e.g. plan
  creation/status update failed
  before dispatch), the host appends one bounded terminal signal
  (`event=group_run_failed`, `status=failed`, `reason=group_run_unavailable`,
  parent = the external request signal) through a counting wrapper shared by the
  host and the group runner. The failed trace therefore has exactly one NULL
  root and is reconstructable; when the group already wrote a message the host
  adds nothing (one run per caller trace; trace reuse is not rejected). The
  group protocol, the success-path seven-signal shape and the wire responses are
  unchanged. Tests: dev-server assembly assertion plus a scaled slow-runner HTTP
  leg; scripted failing-runner host tests for the closed trace, the
  already-written trace, a failed terminal append and a reused trace; and a
  PostgreSQL-gated trace read-back asserting exactly one NULL root; the existing
  seven-signal PostgreSQL end-to-end leg is re-run.

- Cancel an in-flight shell command on turn Stop (#477). The runflow tool seam
  gained an optional `ContextToolExecutor`/`ExecuteContext(ctx, tool, args)`
  extension, so an executor that can be long-running receives the run-level
  context without changing the signature of every existing `ToolExecutor`
  implementation; an executor that does not implement it keeps the previous
  `Execute` path byte for byte. A turn Stop now cancels that run context in the
  same `signalStop` step that closes the model stop channel, and the task-bound
  M3 executor intersects it with the task-lifetime context before calling the
  bounded shell tool. The shell command therefore takes the existing
  `podman kill` -> drain -> bounded `podman rm -f` path instead of running to
  its own timeout; task close and host cancellation keep working. The decision
  surface is unchanged (cancel only, no re-targeting or re-parameterisation,
  ADR-059 Q6). Because the command did cross the execution boundary, its tool
  call record stays `disposition=executed` and reports the honest
  `output.code=cancelled`, `killed=true`, `kill_reason=cancelled` (never a
  fabricated signal); an unconfirmed `rm -f` stays `cleanup.container_removed=false`
  with `enforcement.cleanup=partial`. The kill/client-drain and the force-remove
  are each bounded by `PodmanConfig.OperationTimeout` (10s default per
  operation, so the worst case is a small multiple of it; the normal path is
  1-3s); measured on this host, dev-host Stop -> terminal run was ~2.3s and
  Stop -> container gone ~2.2s. The fake e2e (`internal/devhttp`), the runflow unit leg and the real
  podman legs (`internal/sandbox` cancellation subtest plus the dev-host
  `TestM3ShellStopKillsContainerPodmanIntegration` under `VERA_TEST_PODMAN=1`,
  explicit SKIP without it) cover the wiring, the container/client disappearance,
  the `vera.sl1b.managed` label sweep and the absence of a residual host podman
  client. The README shell boundary is updated accordingly.

- Expose the SL1-b bounded shell grant and the podman sandbox backend on the
  development host (#473). `cmd/vera-agent-dev` gained two host-only flags:
  `--m3-shell-write-domain <task-worktree-relative dir>` (empty is the default
  and keeps the shell tool off exactly as before) and
  `--m3-shell-backend none|podman` (default `none`; `podman` is the only
  implemented backend). Only when both are supplied does startup construct
  `sandbox.NewPodmanBackend`, validate a `shelltool.Grant` whose write domain
  must exist as a directory inside `--m3-target-repo` (separators normalized;
  absolute, `..` and symlink-escaping domains refused), probe the backend, and
  inject the grant into `M3HostConfig.Shell`; the task-bound run then exposes the
  `shell` tool with that write domain in the model tool table and the permit. A
  shell flag that cannot be enabled — write domain missing/not a directory/out
  of the target repository, unknown backend, backend probe failure, a shell
  request without a usable `/m3` surface, or an unusable execution-tier
  declaration (a value outside the closed set, `danger-full-access`,
  `network full` or `process isolated`) — fails startup explicitly instead of
  starting the host with a silently disabled shell tool (configuration class
  exits 2, an unavailable sandbox backend exits 1). The write-domain failure
  classes are exported by `internal/shelltool` as `ErrWriteDomain*` sentinels so
  the host classifies them with `errors.Is` instead of matching error text. A
  *valid* read-only file tier or network-allowlist declaration with the shell
  flags is not a startup error: the host starts, the shell tool stays exposed and
  every shell call is refused at the policy face (`FORBIDDEN_TOOL` /
  `NETWORK_DENIED`) with the file axis still reported as `full`, matching the
  documented tier semantics. The enabled `/m3` startup line always
  declares the shell state, including the default-off form, and the enabled form
  names the backend, the canonical write domain and the per-axis enforcement
  statement (the file axis is `partial` exactly when the shell mount can
  execute). With both flags empty the host is the previous default: no grant, no
  backend probe, no shell in the model tool table or permit (pinned end to end
  through `devhttp.NewHandler` -> `buildM3RunHost`). Real provider runs remain
  S5; the real-podman leg stays behind `VERA_TEST_PODMAN=1` (explicit SKIP
  without it), and no new dependency or wire change is introduced.

- Add SL1-b execution permission tiers and the unified refusal interface to the
  M3 task-bound run (#468). The new `internal/execpolicy` package is the closed
  decision vocabulary: the three independent axes (`file`: `read-only` /
  `workspace-write` / `danger-full-access`, `network`: `none` / `allowlist` /
  `full`, `process`: `shared-host` / `isolated`), one deterministic `Decider`
  and the eight design refusal codes
  (`FORBIDDEN_WRITE_DOMAIN`/`FORBIDDEN_TOOL`/`NETWORK_DENIED`/
  `SANDBOX_UNAVAILABLE`/`APPROVAL_REQUIRED`/`INVALID_REQUEST`/
  `POLICY_UNAVAILABLE`/`REFUSED_UNKNOWN`). Every refusal carries
  code/axis/action/target/scope/message/hint/escalation/audit_event_id, with a
  deterministic machine-readable hint; unknown input, an unreadable policy and a
  decision that cannot be audited all fail closed (`POLICY_UNAVAILABLE` /
  `REFUSED_UNKNOWN`), and `danger-full-access` is never dispatched. The M3 host
  now decides **all** tool calls (read/write/shell) through one
  `runflow.ToolPolicy` face at precheck time: the host adapter classifies the
  compiled tool, delegates shell structure/cwd checks to the new validate-only
  `shelltool.Check`, and the runflow precheck hands the policy a detached copy of
  the canonical arguments, so the decision cannot mutate what is executed
  (ADR-059 Q6). A declared read-only tier keeps the task-contract tool face
  visible but decides every write/shell call at the policy face, so a tier
  crossing yields `APPROVAL_REQUIRED` (suspend, policy axis, escalation) or
  `FORBIDDEN_TOOL` with an audit event instead of a generic permit/registration
  denial outside the eight closed codes. The shell write domain is intersected with the task
  contract: `m3workspace.WriteSet.CoversSubtree` requires a directory allow rule
  of the manifest to cover the mountable domain, so a host grant wider than the
  task contract is refused `FORBIDDEN_WRITE_DOMAIN` (the S3 partial is closed;
  per-file exclusions inside a mounted domain remain a documented partial).
  Deny/suspend/allow decisions are written to `signal.signal_log` through the new
  `devhttp.NewSignalPolicyAudit` sink (the payload guard whitelist gained the
  shared `code`/`axis`/`target`/`scope`/`decision`/`audit_event_id`/
  `escalation`/`enforcement` keys; the audit event id is the signal id) — the
  sink is wired only on the PostgreSQL path, and without it the host keeps a
  bounded in-memory fallback that the startup log explicitly declares
  non-durable, never a signal_log write (its retained/dropped summary is logged
  at task close). `partial` stays visible in the audit `enforcement` field, in
  the refusal itself (model-visible synthetic error) and in the shell output: an
  exposed directory-granularity shell mount reports the file axis as partial
  only when it can actually execute (workspace-write + network none); a
  read-only or allowlist grant refuses every shell call before it can write and
  keeps the file axis full. The refusal enforcement statement is carried end to
  end into the runflow `tool_call.settled` error; for a task-bound M3 run that
  record lives in the process-local `runflow.MemoryStore` (restart loses it) —
  the durable audit facts are the PostgreSQL `signal.signal_log` rows proven by
  `TestSignalPolicyAuditPostgres`.
  A refused-only tool round (every call denied/unavailable before execution) no
  longer consumes the `MaxToolRounds` retry budget (ADR-059 Q3); a round with an
  expired replay, a cancellation or an unconfirmed execution is not a refusal and
  still consumes the normal budget. A new absolute `MaxRefusedToolRounds` bound
  (default 4) keeps a refused-call loop terminating. The dev host gained
  `--m3-file-tier` / `--m3-network-tier` (no credential material) and logs the
  declared tiers plus the enforcement statement at startup; a single declared axis
  keeps the task-contract baseline for the others (declaring only the network
  tier does not downgrade the file tier), the default is the task-contract
  derived `workspace-write`, the generic no-contract default stays
  `read-only`/`none`/`shared-host`, `network allowlist` is accepted as a declared
  closed-set value but every execution/network effect is refused `NETWORK_DENIED`
  (no egress enforcement exists) and `full`/`isolated`/`danger-full-access` fail
  startup closed. The durable audit path is proven end to end by the
  PostgreSQL-gated `TestSignalPolicyAuditPostgres` (real writer, three decisions,
  direct `signal.signal_log` read-back; the CI PostgreSQL job requires a PASS and
  treats a SKIP as red). Symlink/junction escapes are anchored to the execution
  layer: the lexical policy face admits the path and `m3workspace`'s real-path
  check refuses the resolved escape (`CodeSymlinkEscape`), covered by real-link
  tests including a host-level S4 case (Windows `mklink /J` fallback, explicit
  SKIP when the host cannot create a link). Known partials/remaining: allowlist
  egress implementation, execve-level interception, per-file write-set exclusions
  inside a mounted shell domain (reported as `partial`), the design §3.5
  task-contract/durable tier-elevation trace is not implemented (host-level tiers
  are declared at startup and carried by decision/audit events only), M2's
  read-only service is structurally read-only but does not share the policy
  object, and the #93/#94 input/output scans; S5 owns the real provider run and
  acceptance.

- Add the SL1-b bounded shell tool to the M3 task-bound ReAct run (#467). The
  `shell` tool is **off by default**: only an injected `M3HostConfig.Shell`
  grant (a task-worktree-relative write domain plus a sandbox backend) puts its
  name in the run permit and its declaration in the model tool table; without
  the grant the tool is not registered, not permitted and never executed. The
  new `internal/shelltool` decision face executes one argv-only command with no
  shell and structurally refuses redirections, pipes, command substitution,
  control flow, heredocs, newlines, process substitution and variable expansion
  (ADR-059 Q3), plus shell interpreters, command-runner wrappers
  (`env`/`xargs`/`nice`/`timeout`/...), sandbox/host-control binaries and
  network fetchers; it also refuses a `cwd` that is absolute, escapes the
  granted write domain (`..`/symlink/`..`-style) or is missing (ADR-059 Q8
  double check), and it returns a machine-readable refusal code and hint before
  any backend work. The structure check sees the direct argv only; a command
  that spawns its own children (`find -exec`, `awk system()`, interpreters) is
  bounded by the sandbox and left for a later execve-level layer. The new
  `internal/sandbox` seam runs each command in one `podman run --rm` container
  with a read-only root, `--tmpfs /tmp`, `--network none`, a read-only
  workspace mount plus a read-write write-domain mount at the same path (no path
  rewrite, ADR-059 Q6), `--cpus/--memory/--pids-limit` limits, a host watchdog
  with a built-in `--timeout` backstop, per-stream byte caps that keep draining
  over-cap output and report `output_truncated`, host-declared env names only
  (`-e NAME`, no host env inheritance) with an empty credential surface
  (credential-shaped declarations are refused, ADR-064), and honest
  exit-code/kill-reason/duration reporting (a fabricated signal number is never
  reported). Timeout, caller cancellation and output cap kill the container
  (not just the client), drain the client and `rm -f` it; a managed label plus a
  **host-startup-only** sweep handles crash residue — the sweep is never a
  per-task step and skips containers of this backend's in-flight runs, so
  opening another task cannot kill a live command — and closing a task cancels
  an in-flight shell command. Failure codes `invalid_command`,
  `forbidden_command`, `sandbox_unavailable`, `nonzero_exit`, `timeout`,
  `cancelled` and `output_truncated` are mutually distinguishable and never
  reported as success; the runflow lifecycle maps the first two to `denied` and
  the third to `unavailable`. `sandbox_unavailable` follows the spike's podman
  exit-code-125 convention instead of trusting localised stderr text (a
  container command exiting 125 is indistinguishable), and a runtime
  unavailability is **not sticky**: the next call re-probes. Enforcement is
  reported per axis with `process` always `partial` and cleanup dropping to
  `partial` when unconfirmed (ADR-068). Unit tests inject a fake podman CLI and a
  fake sandbox backend (no podman needed); the real-container leg is opt-in with
  `VERA_TEST_PODMAN=1` and explicitly SKIPs without it. Known partials (S4
  #468): the closed policy-refusal set, signal_log refusal events, a precheck
  refusal code (structural refusals happen at the execution boundary today), a
  separate `hint` field, allowlist egress, execve interception, the
  retry-budget exemption for denied calls, and dev-host CLI flags; the shell
  write domain comes from the host grant and is not intersected with the task's
  pattern-based WriteSet; shell stdout/stderr are bounded but not
  content-scanned, so reading a tracked sensitive file and returning it to the
  model is not prevented here (output-side leakage is #94); no allowlist was
  added, no real provider was called.

- Make the dev SQLite bootstrap deadline load-tolerant (#423). `Open` still
  bounds the bootstrap DDL so a stuck open fails explicitly, but the bound is no
  longer a hard-coded 10s constant: `sqlitestore.DefaultBootstrapTimeout` is
  30s (the development acceptance harness's own startup discovery window, and
  3x the old limit that expired under ordinary parallel load at CPU 66-85% in
  #417/#423; the host still has to finish its remaining startup inside that
  window, so the usable margin is smaller). The same default governs the SQLite
  path of `vera-agent-maintain`; the dev host additionally reads
  `VERA_AGENT_SQLITE_BOOTSTRAP_TIMEOUT` as a bounded override (positive Go
  duration, at most `sqlitestore.MaxBootstrapTimeout` = 10m; an unusable value
  fails startup explicitly, echoing the variable, the rejected value and the
  parse cause, instead of being silently ignored or clamped). An expired
  deadline is reported as `sqlitestore.ErrBootstrapTimeout` wrapping
  `context.DeadlineExceeded`, so a slow/hung bootstrap stays distinguishable
  from an unusable path or a real SQL error, and `OpenContext` ties the
  bootstrap to the caller's context so a shutdown cancels it instead of waiting
  out the deadline (a parent cancellation is not classified as a bootstrap
  timeout). No route, wire, schema or PostgreSQL change; the SQLite bootstrap
  stays non-production and is not an acceptance anchor.

- Classify a cancelled M3 verify candidate read instead of reporting 503
  `unknown/storage` (#418). A client that disconnects while the host reads the
  live candidate cancels the Git child; the host now classifies that read once:
  a task that closed concurrently stays the 404 `unknown_task` gap, a request
  context cancellation is `499 refused/cancelled/request_cancelled` (dev `/m3`
  only, the client is already gone), and only a real infrastructure failure
  stays the unchanged 503 `unknown/storage`. The verify route records the
  cancelled attempt before it answers as a `not_run` verification document
  (`reason=cancelled_before_candidate`, no candidate binding, no entries), so
  `/evidence` no longer serves the previous attempt as the latest fact and the
  unbound record reads as verification `unknown` with its bounded
  `result_sha256` instead of stale. `Verifier.Verify` success/failure/timeout/
  cancellation semantics and termination evidence, the `/m3` route shape and
  the P00-01 wire are unchanged. Main-repo `m3-controlled-change-delta.md`
  §10.3/§10.4 and the acceptance early-cancel branch are re-pinned by
  ch1bug/VERA#452 after the gitlink bump (README compatibility note #418).

- Move the minimal-agent implementation into the top-level `kernel/` boundary
  (#421, ADR-094 §二): `internal/runflow` is now `kernel/runflow` under the same
  package name and API, so the turn/run state machine, SSE stream, tool
  lifecycle and Stop/recovery reads live where the kernel doc says the kernel
  implementation lives. `kernel/doc.go` now records the boundary, the non-goals
  and the allowed group → kernel direction, and `kernel/boundary_test.go`
  mechanically guards it: the kernel root and `kernel/runflow` must not import
  `group`/`devhttp`/`cmd`, `group` may only reach `kernel/runflow` from the
  kernel, and the old `internal/runflow` directory must not come back. Behavior,
  wire contracts and test expectations are unchanged; the group layer, the dev
  host and the stores only changed import paths.

- Add the stage-3 agent-group runtime in the top-level `group` package (#389,
  ADR-053): a deterministic supervisor splits a fixed two-member roster, the
  `CloserComm` seam (dispatch/collect/progress/broadcast + lifecycle `Close`)
  carries the subtasks over the in-process transport, and each member runs one
  real runflow worker over the compiled read-only tool table. One group run
  writes its dispatch/progress/collect messages into the caller-supplied trace
  (two dispatch siblings under the external request signal, progress/collect
  parented on their own dispatch), creates exactly one `exec.task_plans` row
  whose status only the supervisor writes, and appends exactly one
  `exec.task_steps` row per member (the worker appends its own; the supervisor
  appends only a bounded failed row for a member that has no row of its own).
  The supervisor closes and joins the transport before it settles missing
  subtasks, validates the step log and finalizes the plan, so a join timeout or
  cancellation cannot append a late step and every return path, including the
  dispatch/collect/validate/store error arms, leaves a terminal plan status
  instead of `draft`/`in_progress`. A completed result without the worker's own
  step row is rejected as a protocol violation instead of fabricating a done
  step. The optional dev-only `POST /group/runs` surface (enabled only with the
  PostgreSQL backend, a group workspace root, two roster files and the existing
  Router env vars) assembles the production entry; SQLite bootstrap refuses the
  surface explicitly. Tests: the same caller suite over the in-process comm and
  a scripted fake comm, failure/timeout/cancellation arms with real runflow
  workers, error-arm plan finalization, and a PostgreSQL-gated
  `internal/devhttp` end-to-end test driving the real HTTP route, writer and exec
  store and reading the trace subtree and exec rows back.

- Add the bootstrap exec layer behind `internal/execstore` and PostgreSQL
  schema v8 (#388): `exec.task_plans` holds the supervisor-owned plan (status
  `draft`/`approved`/`in_progress`/`completed`/`failed`/`cancelled`) and
  `exec.task_steps` is append-only with a per-plan contiguous `seq`
  (`pending`/`in_progress`/`done`/`failed`/`skipped`). `AppendStep` takes a
  per-plan advisory lock keyed by the canonical plan id text, so the accepted
  32-hex and hyphenated spellings of one plan serialize instead of racing
  `MAX(seq)+1` into `UNIQUE (plan_id, seq)`. The migrated columns keep the
  doc19 §七 shapes but declare no cross-schema foreign key (the agent library
  has none of the referenced projects/project_tasks/subjects tables; the
  bootstrap delta is recorded in doc19 §六), and the only enforced reference
  is the intra-schema step -> plan foreign key. `task_plans.status` has
  exactly one writable path; a step row is never updated or deleted. The
  single-user SQLite backend has no exec layer and refuses every exec call
  with `execstore.ErrUnsupported` (`Capabilities.ExecLayer=false`), and the
  exec family is deliberately outside the shared `storecontract.Run` suite
  because the two backends do not have equivalent semantics. Tests: bootstrap
  vocabulary/validation coverage, a structural scan bounding the three step
  SQL constants to INSERT/SELECT text, schema-shape assertions (v8 appends a
  schema and two tables without touching v1-v7), and a PostgreSQL-gated
  integration test driving a real plan/step round trip (status update,
  contiguous per-plan seq, append-only read-back, invalid-request rejection).

- Emit the full per-turn signal trace for an M2 run (#377): with the optional
  `runflow.SignalSink` injected, one `trace_id` (UUID) is generated per started
  turn and shared by a linear causal chain — `client_input_accepted`,
  `turn_started`, one `router_dispatch`/`provider_reply` pair per model round
  (the M2 tool loop is covered round by round) and exactly one terminal signal
  (`turn_completed`/`turn_failed`/`turn_interrupted`/`turn_unknown`). Every
  signal's `parent_signal_id` is the previously appended signal's id and the
  S2 writer assigns `trace_seq` 1..N, so the chain can be rebuilt from the first
  signal to the terminal one. The bounded envelope constants are agent-side
  (`channel_type=agent`, one of three sources/destinations/topics, `P1`) and the
  Router is unchanged: the trace never enters the P00-01 wire. Payloads are flat
  audit metadata only (`event`, `status`, `reason`, `attempt`, `duration_ms`,
  `content_length`, `content_sha256`); prompt/completion/tool body text is never
  carried, and the non-whitelisted-key/secret-shaped guard remains the S2
  writer's fail-closed responsibility (`internal/runsignals` is the only adapter
  and no path writes `signal.signal_log` SQL directly). The host injects the
  sink only on the PostgreSQL backend (`VERA_AGENT_PG_DSN`); the SQLite
  bootstrap path gets a nil sink, emits no signal, and startup still never
  migrates or creates partitions. An audit write that must precede completion
  fails the turn with the bounded `audit_write_failed` reason instead of
  reporting an untraced success; a failed/interrupted/unknown terminal signal is
  logged as an explicit audit gap and never rewrites the terminal fact. Tests:
  runflow unit coverage for the chain and both audit-failure policies, plus a
  PostgreSQL-gated `internal/devhttp` integration test that runs a real M2 tool
  loop and reads `signal.signal_log` back (single trace, contiguous `trace_seq`,
  parent chain, payload body/secret scan, and a failure path with no completed
  or passed status).

- Add the append-only `signal.signal_log` writer (`internal/signallog`):
  PostgreSQL schema v7 creates the `signal` schema and the monthly
  RANGE-partitioned parent table, and `vera-agent-maintain -signal-partitions`
  idempotently ensures the current and next month partitions (`-migrate` runs
  the same step; startup never creates them implicitly). One append takes the
  global chain advisory lock, assigns the per-trace `trace_seq`, extends the
  sha256 chain and inserts exactly one row. Every hash field is length-prefixed
  (8-byte big-endian length plus raw bytes) so a variable-length payload cannot
  alias the empty-or-32-byte `prev_hash`; the ADR-019 field tuple and order are
  unchanged. The payload guard is a closed whitelist of flat audit-metadata JSON
  keys (any unlisted key or nested value is refused) plus a secret-shaped value
  scan whose `sk-` rule requires a token boundary, so `task-id` and
  `risk-assessment` are not rejected. Invalid envelopes, rejected payloads,
  missing partitions and duplicate signals roll back without advancing the
  chain; a commit failure is reported as indeterminate `ErrStore`.

- Bind M3 tasks to runs and admit their write tools to the model loop:
  `POST /m3/tasks/{id}/turns` starts a task-bound run on a per-task runflow
  service, and `GET /m3/tasks/{id}/runs/{rid}`, `GET .../events` and
  `POST .../stop` live in the same `/m3` namespace. The model tool table of such
  a run is exactly the task's compiled `list_files`/`read_file`/`search_text`
  plus `create_file`/`patch_file`/`delete_file`, rooted at the detached
  worktree (`m3workspace.ValidateTool` is the validate-only write entrance).
  Write proposals pass the existing precheck lifecycle (task-level permit plus
  validate-only parameter check) and every call is closed by one disposition
  record and one paired synthetic result; `write_failed` maps to an unknown
  outcome and every other write refusal is a known zero-write failure. When the
  model ends its editing run the host automatically front-checks the live
  candidate and, only when it passes, runs the fixed verification and records
  the evidence for the human review decision; a failed front check ends the run
  gate as `precheck_failed` with its evidence kept. The M2 service, the
  `/sessions|/runs` routes, the P00-01 wire and the runflow state machine are
  unchanged, and `internal/runflow` still does not import `m3workspace`.

- Wire the M3 controlled-change host surface into the development host:
  `--m3-worktree-base`, `--m3-target-repo`, `--m3-verify-manifest` and
  `--m3-precheck-reviewer` assemble `internal/m3workspace`,
  `internal/m3precheck` and `internal/m3verify` behind a new `/m3` namespace
  (canonical plus `/api` mirror). The routes open/get/close a task with a real
  detached Git worktree, execute the compiled
  `create_file`/`patch_file`/`delete_file` table, recompute the live
  single-repository candidate, run the same-candidate precheck with the
  deterministic development reviewer, run host-pinned fixed verification with a
  real owned child process, and read back the five evidence classes
  (`candidate_baseline_diff`, `precheck`, `verification`, `unknown_cleanup_cost`,
  `limits_uncovered`) with present/stale/missing/unknown candidate binding.
  Tasks and evidence are process-local and are lost on restart; the
  deterministic precheck reviewer is explicitly a development-only seam. An
  incomplete or unusable M3 configuration leaves the whole namespace at
  `503 refused/not_configured` instead of a half-enabled surface: startup
  validates that the target repository is a real Git work tree root, that the
  worktree base is outside it, and that the verification manifest contains the
  mandatory `check_script` entry, and one log line names the failing item
  without echoing an absolute path. An over-bound tool request body is a
  transport-level `400 invalid/body_too_large` (no write), distinct from the
  `200` structured write-table results for within-bound parameter/policy
  refusals. The P00-01 wire (`/health`, `/sessions*`, `/lookup`, `/runs*`,
  `/review-decisions`), its `schema_version` and the Client are unchanged.

- Unify the persistence seam: `internal/store.Backend` now composes the
  session-input, turn/run and review-decision contracts on one interface plus a
  `Capabilities` durability report, so the host no longer probes the backend
  with runtime type assertions. `internal/storeid` holds the id/UUID helpers
  the domain packages share; the SQLite bootstrap keeps turn/run facts in an
  embedded process-local `runflow.MemoryStore` (`DurableRuns=false`) while
  review decisions stay durable.
- Raise the M3 review route body bound to 4 MiB: the 1 MiB manifest plus
  the 256 KiB evidence content can expand to six bytes per content byte under
  JSON escaping, so the former 2 MiB bound could refuse a packet whose classes
  were all within their own bounds. A shared cross-repo bounds contract pins
  every bound, and the domain/route bounds are asserted against it.
- Add the M3 human review decision seam to the development host (#287):
  `POST /review-decisions` records one human accept/reject decision bound to the
  content-addressed candidate key and the canonical candidate manifest, and
  `GET /review-decisions` reads it back by candidate (found/gap) or lists a
  bounded task-history summary page. Each of the five mandatory evidence classes
  carries an opaque reference plus bounded content (64 KiB per class, 256 KiB
  total); an accept requires both in every class, and a missing or over-bound
  content is refused fail-closed. The route body bound is 4 MiB, the candidate
  manifest bound stays 1 MiB, and the list page returns summaries without the
  manifest or evidence content so it cannot be truncated. Storage is
  `agent.review_decisions` (PostgreSQL schema v6) with the same seam on the
  SQLite bootstrap backend (internal schema v2). The P00-01 wire
  `schema_version` remains the frozen contract value: 4 for `agent-postgres`
  and 1 for `agent-sqlite-bootstrap`, never the internal migration version.
  Recording a decision never commits, pushes, deploys or publishes.
- Add the M3 controlled-change packages: `internal/m3workspace` (per-task
  detached worktree, enforced write set, single-repository candidate with a real
  diff and the compiled create/patch/delete write table), `internal/m3precheck`
  (same-candidate deterministic checklist plus a document-only semantic review)
  and `internal/m3verify` (fixed-verification manifest, owned process tree and
  the unknown-responsibility registry). `golang.org/x/sys` is now a direct
  dependency: the Windows process ownership uses the Job Object API
  (`CreateJobObject`, `AssignProcessToJobObject`, `TerminateJobObject`,
  `QueryInformationJobObject`) that the standard `syscall` package does not
  expose. The pinned version stays v0.49.0 (BSD-3-Clause); a cgo or
  helper-shell process killer was rejected because it would widen the host
  execution surface for a Windows-only containment need.
- Give each continued managed model round its own call identity and replay the
  paired tool results (#280). Round 0 keeps the durable run id as the managed
  `call_id`; every later tool round derives a deterministic distinct id from the
  run id and the round, so a same-round replay is still refused locally with no
  Router request while a different round is never a `call_conflict`. The next
  Chat request replays the assistant `tool_calls` message plus one paired
  `role=tool` result per proposal, in the order the model produced them; a
  proposal that cannot be replayed as a valid Chat tool call fails the request
  closed instead of inventing a pairing.
- Consume the Router's projected provider tool calls in the managed-call adapter
  (#276). `tool_call.delta` fragments are aggregated by index into complete
  proposals; the dispatch stream yields tool calls only when each call's id,
  name and JSON-object arguments are present and the terminal `finish_reason` is
  `tool_calls`, otherwise the outcome is `unknown`/`tool_calls_partial` and no
  call is fabricated. A lost or interrupted stream never yields a proposal.
- Wire the M2 read-only tool seam into the development host (#275) on top of the
  `internal/tools` contract and execution seam (#271): `--workspace-root` binds
  the fixed root and injects the compiled table plus a range permit for the
  trusted access scope and the provider-ready tool declarations.
  `--tool-permit-version` versions the permit and `--tool-root-ref` names the
  permitted root without copying the absolute path into a durable approval
  binding. A partial or unusable tool configuration is a startup error; an empty
  one leaves the seam disabled and every tool proposal unavailable, with the M1
  text path unchanged. A new admitted input advances the input epoch and fences
  prechecked-but-unexecuted proposals.
- Add the M2-B tool lifecycle to `internal/runflow` (#272) on top of the M2-A
  read-only tool seam: the model seam may return complete tool proposals and the
  next model call receives the paired synthetic results. A host-injected
  `ToolExecutor` + `ToolPermit` admits permit-covered read-only calls inside the
  fixed root automatically; each proposal carries a fingerprint/version binding
  so a changed proposal or a new supplementary input invalidates an old approval,
  while a call outside the root is unavailable rather than an interactive
  approval. Every call is closed with a durable `tool_call.settled` record
  (tool_call_id/tool/fingerprint/tool_disposition/reason/output ref) plus a
  paired synthetic result that never fills a success field for denied /
  cancelled / unavailable / expired / unknown; each round records a
  `tool_batch.settled` event with the batch-level `partial` fact only.
  `Service.NoteAdmittedInput` fences prechecked-but-unexecuted proposals when a
  new input arrives, and Stop before the action admission point cancels without
  executing while an in-flight read settles honestly. The lifecycle is a
  `runflow` seam: it is enabled only when the host injects an executor and a
  permit, and the development host does so from `--workspace-root`.
- Add the Agent-side managed-call adapter (`internal/managedcall`, M1-A2): it
  P1-admits, dispatches and stops the Router's development-only minimal real
  model chain (#262) over the managed-call surface only, reuses the exact
  admitted start-envelope bytes for admission and dispatch, enforces one
  dispatch per call, consumes the VERA-owned SSE projection strictly, and maps
  it to turn.completed/stopped/failed/unknown without forwarding provider
  frames, usage or error envelopes. Connection configuration is read only from
  `VERA_AGENT_ROUTER_BASE_URL` / `VERA_AGENT_ROUTER_CREDENTIAL` /
  `VERA_AGENT_ROUTER_MODEL` and fails closed when absent; there is no
  `/chat/completions` bypass and no provider credential in the Agent.
- Turn start now carries the admitted input value (the admission read-back body)
  to the model seam instead of only its operation id; the run never re-admits
  or re-encodes the content. A classified `ModelError` distinguishes confirmed
  failures from unconfirmed outcomes, Stop is propagated to the model seam, and
  a completed call racing a Stop is never rewritten as stopped.
- The development host no longer falls back to a deterministic fake model: with
  a complete Router configuration it uses the managed-call adapter, otherwise
  every turn fails closed before any Router request. Repeatable managed-turn
  evidence uses the fake Router HTTP server under
  `internal/managedcall/managedtest`; a real DeepSeek call remains blocked on an
  owner-injected credential (#265) and is not claimed here.
- Add the M1 turn/run skeleton (`internal/runflow`): explicit turn start that
  references an already-admitted input operation (idempotent; one turn per
  input), a run state machine (turn-started/streaming/stopping/completed/
  stopped/failed/unknown), a per-run monotonic SSE event stream with bounded
  replay, an idempotent Stop that reports stop-requested / already-finished /
  stopped / stop-unknown honestly, and durable turn/message facts. The
  development host exposes the corresponding routes; reads never call a model,
  Router or tool. M1-A1 uses a deterministic fake model and fake Router only.
- Schema v5: `agent.turns`, `agent.messages`, `agent.run_events` and
  `agent.run_stops` persist the turn/run facts, including a stop-operation fact
  used for idempotent Stop replay. A process restart marks open runs unknown
  instead of leaving them streaming.
- Sessions are now formed only together with their first input. `POST /sessions`
  is withdrawn and always answers `422 unsupported/unsupported_kind` without
  touching the store; the new `POST /sessions/inputs` creates the session and
  admits the first input in one transaction and answers a `kind=session-input`
  receipt with `target.mode=new` and the new `session.session_id`. The request
  may state `target: {"mode": "new"}` explicitly; an omitted target means the
  same, and any other mode is refused with `400 invalid`. Replaying the
  same operation id returns the same session and receipt, and concurrent first
  inputs with one operation id commit exactly one session through the unique
  identity constraint. A failed first input leaves neither a session nor an
  input behind.
- Add a single-user SQLite bootstrap backend (`internal/sqlitestore`) behind a
  dialect-neutral store seam (`internal/store`). Set `VERA_AGENT_SQLITE_PATH` to
  choose the file (default `./vera-agent.db`); the bootstrap schema is created on
  first open.
- Startup no longer requires `VERA_AGENT_PG_DSN`. Without it, `vera-agent-dev`
  and `vera-agent-maintain` use the SQLite bootstrap store instead of refusing to
  start; with it, the PostgreSQL path is unchanged. The bootstrap store is
  single-user, non-production and never an acceptance anchor.
- Receipts and lookup evidence from the bootstrap backend carry
  `acceptance.stored_in` / `source` = `agent-sqlite-bootstrap` with schema
  version `1`. The PostgreSQL path keeps `agent-postgres` with schema version
  `5`, so a consumer can always tell which backend produced a fact.
- The session-input HTTP host now requires an explicit persistence source label;
  it no longer defaults a missing label to `agent-postgres`.
- The bootstrap store's `Close` is safe to call concurrently and more than once.
- The session-input HTTP contract: L1 wire with `/health` (instance, schema version, zero-call counters),
  contract-shaped receipts with session titles, `created/replayed/listed/found/
  accepted/gap/refused/unknown` outcomes, 200 gaps instead of 404.
- Trusted wiring: per-request `X-VERA-Agent-Instance` binding, Host allowlist
  from the actual listen address, and an owner-injected access file re-read on
  every request (`access_missing`/`access_expired`).
- Schema v4: server-generated session title and `agent.inputs.expired_at`;
  maintenance `expire --older-than <duration>` marks old inputs expired without
  deleting them, and lookup reports `gap/expired` while the same identity is
  refused as `conflict/identity_expired`.
