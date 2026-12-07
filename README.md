# VERA-Agent

Execution runtime and group coordination package.

## Status

Local Go scaffold with one unified dialect-neutral persistence seam
(`internal/store.Backend`: session input, turn/run facts and review decisions,
with an explicit `Capabilities` durability report), a PostgreSQL persistence
package (`internal/pgstore`) and a single-user SQLite bootstrap backend
(`internal/sqlitestore`): explicit schema
maintenance (internal schema v6; the P00-01 wire `schema_version` stays the
contract value — 4 for PostgreSQL, 1 for the SQLite bootstrap backend — and is
never the internal version), a startup readiness check, and a real
`sessioninput.Store`/`Tx` adapter for dedicated session input admission and
read-back. A **development-only, loopback-only, access-file-scoped** thin HTTP
host (`cmd/vera-agent-dev`, `internal/devhttp`) exposes health, first-input
session formation, a bounded session directory, single-session read,
existing-session input admission and original-identity lookup. It is disabled by
default and loops back
only. It still has no production service loop, no isolation, no multi-user
support and no UI. Turn execution now goes through the real managed-call adapter
(`internal/managedcall`): the Agent performs P1 admission, dispatch and Stop on
the Router's managed-call surface (#262) and consumes its VERA-owned SSE
projection, without ever calling `/chat/completions` or holding a provider
credential. A real provider round trip still requires an owner-injected DeepSeek
credential and Router configuration (#265); when that configuration is absent at
startup the host fails closed and never falls back to a fake model. Schema v5
adds durable turn/message/event facts; schema v6 adds durable M3 human review
decisions (`agent.review_decisions`) behind the `m3review.Store` seam.
Expiry is written by the separate `vera-agent-maintain expire` command, not over
HTTP.

## Assembly criteria consumption

Consumption of assembly criteria (source / principal / object / version /
reference and the current criterion) is **not implemented**: this module has no
real call site that would consume them, so no interface is pre-built for a seam
without an actual caller. See
[docs/assembly-criteria-consumption-check.md](docs/assembly-criteria-consumption-check.md)
for the verification and its evidence boundary.

## Requirements and checks

- Go 1.27.4.
- PostgreSQL driver: `github.com/jackc/pgx/v5` v5.13.0 (MIT, pure Go, requires
  Go 1.25+).
- Bootstrap SQLite driver: `modernc.org/sqlite` v1.63.0 (BSD-3-Clause, pure Go,
  no CGO), used only by the zero-dependency path. Its transitive modules
  (`modernc.org/libc`, `modernc.org/memory`, `modernc.org/mathutil`,
  `bigfft`, `go-humanize`, `go-isatty`, `go-strftime`, `google/uuid`,
  `golang.org/x/sys`) are MIT or BSD-3-Clause and add roughly 240 MB of
  extracted module cache on a clean machine. Because the driver is pure Go,
  `check.sh` needs no C toolchain; the built `cmd/vera-agent-dev` binary is about
  22 MB.
- Module: `github.com/VERA-Toolkit/VERA-Agent` (repository path casing is
  intentional).
- From MSYS2 UCRT64 or another Bash-capable development shell:

```sh
bash scripts/check.sh
```

The checks run `gofmt`, `go vet`, `go test`, and `go build` with `GOWORK=off`
and `GOTOOLCHAIN=local`.

> **PostgreSQL integration tests are SKIPPED unless `VERA_TEST_PG_DSN` is
> set.** The thin HTTP integration additionally needs `VERA_TEST_PG_APP_DSN` (a
> restricted app role) and skips unless both are set. A passing `check.sh`
> without those variables does not mean the PostgreSQL or HTTP paths were
> exercised. The integration cases use fixed operation IDs in places, so they
> require a **clean database** (reset the schema first) to be re-runnable.

## Zero-dependency bootstrap (SQLite)

A single device can run the Agent with no external service. When
`VERA_AGENT_PG_DSN` is unset, `cmd/vera-agent-dev` opens a single-user SQLite
file instead (default `./vera-agent.db`, override with
`VERA_AGENT_SQLITE_PATH`) and creates its schema on first open:

```sh
VERA_AGENT_SQLITE_PATH=./vera-agent.db go run ./cmd/vera-agent-dev \
  --dev-unauthenticated --access-file ./access.json
```

The SQLite backend is **single-user, bootstrap-only and non-production**; it is
never an acceptance anchor. PostgreSQL remains the authority for every
acceptance claim. Responses label their origin as `agent-sqlite-bootstrap`
(`acceptance.stored_in`, lookup `source`), and startup prints the same status.
`vera-agent-maintain -check` and `vera-agent-maintain expire` use the same
environment selection; `-migrate` is a no-op there because the bootstrap schema
is created on open.

## Development-only thin HTTP host

> **DEVELOPMENT ONLY — loopback-only, access-file-scoped, no isolation.** This
> host is not a production service. It has no isolation, no multi-user support
> and no transport security. It must only be started explicitly, must only
> listen on loopback, and must never be exposed as a public API. Its trusted
> access basis comes from an owner-injected local file, not from a request:
> a request can never supply a subject, scope or role.

The host is off unless `--dev-unauthenticated` is passed. It refuses a
non-loopback listen address and never migrates the database at startup. The
PostgreSQL DSN is read from `VERA_AGENT_PG_DSN`; it is not required: without it
the host uses the SQLite bootstrap store described above, and the DSN is never
hard-coded in product code.

Required flags:

- `--access-file <path>`: JSON `{"subject":"dev:local","scope":"dev:local","expires_at":"<RFC 3339>"}`.
  The file is read at startup (startup fails if it is missing, malformed or
  already expired) and **re-read on every request**: deleting it or letting it
  expire takes effect on the next request. Missing/unusable → `403 denied/access_missing`;
  expired → `403 denied/access_expired`. An empty subject/scope is
  `access_missing`.
- `--agent-instance <id>`: the Agent **process-instance** identity returned by
  `GET /health` (it changes when the process restarts; the logical Agent instance
  is a separate, stable name). When omitted the host generates one and logs it.
  The effective value is always returned by `GET /health`.
- `--workspace-root <path>`: absolute workspace directory for the M2 read-only
  tool seam. Empty (the default) disables the seam; a partial or unusable tool
  configuration is a startup error instead of a silently half-enabled seam.
- `--tool-permit-version <n>`: versions the read-only range permit. `0` means
  `1` when the seam is enabled, and a changed version invalidates every approval
  bound to the old one.
- `--tool-root-ref <ref>`: opaque, non-secret host reference of the permitted
  root (default `dev-workspace`). It is part of the proposal fingerprint, so
  changing it invalidates old approvals; the absolute path is never copied into a
  durable approval binding.
- `--m3-worktree-base <abs>`, `--m3-target-repo <abs>`,
  `--m3-verify-manifest <path>` and
  `--m3-precheck-reviewer none|accept|reject|needs-human|unavailable`: the
  development-only M3 controlled-change host surface. Every value is host
  configuration read at startup; a request can never supply the target
  repository, a worktree path or a verification program/cwd/env. Startup
  validates the whole configuration before enabling anything: the target
  repository must be the root of a real Git work tree (resolved path compared
  case-insensitively with `git rev-parse --show-toplevel`, as
  `m3workspace` does), the worktree base must be resolvable and outside the
  target repository, and the fixed-verification manifest must contain the
  mandatory `check_script` entry. Any missing or unusable item leaves the whole
  `/m3` namespace at `503 refused/not_configured` — the startup log names the
  missing flag or the unusable item, and there is no half-enabled surface — and
  `--m3-precheck-reviewer none` disables only the precheck route. Tasks and
  their recorded precheck/verification results are **process-local** and are
  lost when the devhost restarts; nothing pretends to persist them.

Every request except `GET /health` must carry
`X-VERA-Agent-Instance: <instance-id>`; a missing or different value is
`403 denied/instance_mismatch` and does not touch the store. Every request,
including `/health`, must carry an allowed `Host` header built from the actual
listen address (`127.0.0.1:<port>`, `[::1]:<port>`, and `localhost:<port>` only
when bound there); a foreign `Host` is `400 invalid/host_not_allowed` (DNS
rebinding defense). Every response carries
`X-VERA-Warning: local-development, access-file-scoped, loopback-only`.

| Method and path | Purpose |
| --- | --- |
| `GET /health` | Report `instance_id`, `schema_version`, `contract_version`, `model_calls`, `tool_calls` and `development_only`. Needs neither the instance header nor a current access file. `schema_version` is the frozen P00-01 contract value for the connected backend: 4 for `agent-postgres` (internal migration v6) and 1 for `agent-sqlite-bootstrap` (internal bootstrap v2); an internal version is never reported. The same wire value is used in receipts and lookup findings. |
| `POST /sessions` | **Withdrawn**: the Agent no longer creates a session without an input. Always `422 unsupported/unsupported_kind`; the request never reaches the store. |
| `GET /sessions` | Bounded page of sessions in the access file's scope, ordered by `(created_at DESC, session_id DESC)` with an opaque cursor. |
| `GET /sessions/{id}` | Read one session in the access file's scope. |
| `POST /sessions/inputs` | Admit the first input of a new session: the request carries no session id, and the session and its input are created in one transaction. The request must carry `target` with `mode="new"`; a missing target, `"target":null` or an empty mode is `400 invalid/missing_field`, and any other mode is refused. The route never infers "new" from an absent target. The receipt reports `kind=session-input`, `target.mode=new` and the new `session.session_id`. |
| `POST /sessions/{id}/inputs` | Admit a session input for an existing session (`target.mode=existing`); idempotent replay returns the original receipt; a changed binding is a conflict. |
| `GET /lookup` | Read back a session-input receipt (`kind=session-input`) by its original identity; a session-creation fact (`kind=session-create`) is still readable when it predates the withdrawal, but no new one can be produced. |
| `POST /sessions/{id}/turns` | Start a turn that references an already-admitted input operation. `201 started` / `200 replayed`; the same input never starts a second turn and a replay never calls the model again. The body is `{"operation_id","input_operation_id"}` and never carries content. |
| `GET /sessions/{id}/turns` | Bounded turn history with messages, ordered `(created_at ASC, turn_id ASC)`. Zero model/tool calls; it never generates or completes anything. |
| `GET /runs/{id}` | Read one run's durable turn/message facts. It never triggers execution. A missing run is `200 gap` (`scope=run`). |
| `GET /runs/{id}/events` | SSE event stream (`id` = seq; envelope in `data`). The **live resume window** is bounded: an explicit resume (`Last-Event-ID` or `after_seq`) that lags beyond it gets `409 resume_unavailable` with `snapshot_required`, never a synthesized terminal. That bound applies only while the run is live in this process. A terminal run, or a run with no live in-memory entry (for example after a restart), is a static replay of the durable event log: it is not subject to the in-memory window bound and ends after the last persisted event. Real-time delivery is strictly increasing in seq with the terminal event last, matching the durable order. |
| `POST /runs/{id}/stop` | Idempotent Stop operation: `202 stop-requested` / `200 stopped` / `200 already-finished` / `202 stop-unknown`. A request is never reported as a proven stop. |
| `POST /review-decisions` | Record one M3 human review decision (`accept`/`reject`) bound to the content-addressed candidate key and its canonical candidate manifest. The actor comes from the trusted access-file subject and the decision time from the host clock. Each evidence class carries an opaque `ref` plus bounded `content` packet text; an accept requires both in all five mandatory classes, and missing or over-bound content is refused. Bounds: 1 MiB candidate manifest, 64 KiB content per class, 256 KiB total, 4 MiB request body (covers the six-bytes-per-byte JSON-escaping worst case of the content bound). Idempotent by operation id: `201 created` / `200 replayed`, different facts on the same operation id `409 conflict`. It never commits, pushes or deploys. |
| `GET /review-decisions` | Read durable review decisions in the access scope. `?task_id=<task/run>` lists the bounded history newest first as summaries (`evidence_count`, candidate key; no candidate manifest or evidence content, so a page can never exceed the read bound); adding `?manifest_sha256=<hex>` returns the one newest full decision bound to exactly that candidate, and a candidate with no decision is `200 gap` (so a changed candidate never reads an older acceptance). The Agent returns `found`/`gap` only; `stale` is a Client-side derivation, not an Agent read branch. Zero model/tool calls. |
| `POST /m3/tasks` | Open one M3 task: create a real detached Git worktree at `baseline_commit` under `--m3-worktree-base` and bind the `write_set` manifest. Body `{"task_id","baseline_commit","write_set":{"allow":[...],"exclude":[...]}}`; `201 opened` with the bounded task view, `409 conflict` for an id that is already open. |
| `GET /m3/tasks/{task_id}` | Read the bounded task view (`task_id`, `baseline_commit`, `repo_ref`, `write_set_digest`, `worktree_head`). `404 gap/unknown_task` when the task is not open or already closed. |
| `DELETE /m3/tasks/{task_id}` | Remove the detached worktree and drop the process-local task. `200 closed`; a failed cleanup is `503 unknown/storage` and the task stays registered so close can be retried. Never commits or pushes. |
| `POST /m3/tasks/{task_id}/tools/{tool}` | Execute exactly one call of the compiled M3 write table: `create_file`, `patch_file` or `delete_file`, each with its narrow parameters and object-version precondition. The transport bound is separate from the domain result: a body over the 16 MiB transport bound is `400 invalid/body_too_large` and never reaches the table, while a within-bound call is HTTP `200` with the canonical `m3workspace.Result` — a write-set violation, stale token, malformed/missing parameter, unknown field, denied capability or unknown tool is a structured `error.code`, never an HTTP error. A refused call performs zero writes. |
| `GET /m3/tasks/{task_id}/candidate` | Recompute and return the live single-repository candidate view (`key`, `manifest`, real `diff`, `diff_sha256`, `diff_bytes`, `files`). An oversized diff or a gitlink change is refused by `m3workspace`, never truncated. |
| `POST /m3/tasks/{task_id}/precheck` | Run the same-candidate deterministic checklist plus the injected development-only semantic seam once (`m3precheck.Result`). `503 refused/not_configured` when `--m3-precheck-reviewer none`. |
| `POST /m3/tasks/{task_id}/verify` | Run the host-pinned fixed verification against the live candidate with a real owned child process and record `m3verify.Result`. Body `{"attempt_id","owner"}` only; program/cwd/args/env/timeout come from `--m3-verify-manifest`. |
| `GET /m3/tasks/{task_id}/evidence` | Read-only five-class evidence summary (`candidate_baseline_diff`, `precheck`, `verification`, `unknown_cleanup_cost`, `limits_uncovered`) with `present`/`stale`/`missing`/`unknown` binding. It never re-runs the precheck or verification and never calls the semantic model. |

A failed turn-start commit is a technical storage outcome: it is `503
unknown/storage`, never `409 operation_mismatch`. Only a genuine turn-start
operation reuse (the same operation id already owning a turn for another input) is
a `409`; the PostgreSQL store recovers that decision after a unique-violation
savepoint rollback instead of reading an aborted transaction.

Any session created **through this host** has at least one input: no route
creates an empty session, and the first-input branch writes both rows in the
same transaction (a failure leaves neither behind). This is a property of the
HTTP surface, not of the database schema: the domain package retains an
independent creation API that no production entry point calls (see the next
section).

Wire status mapping (the session-input HTTP contract): `201 created`, `200
replayed|listed|found|accepted|gap`, `202 unknown/commit`, `400 invalid`, `403
denied`, `409 conflict`, `422 unsupported`, `503 unknown/storage`. A missing
record is a normal `200 gap` (reason `unknown` or `expired`), never a `404`.
Every refusal is `{"outcome":"refused","refusal":{"code","reason"}}`; every
technical failure is `{"outcome":"unknown",...}` with a failure class. The raw
driver error is never logged or returned.

Session titles are server-generated as `Session ` plus the first eight lowercase
hex digits of the session UUID; renaming is outside this batch.

### M3 controlled-change host surface (#314)

The `/m3` namespace is additive and development-only. It does not change or
reuse the P00-01 wire: `GET /health`, `/sessions*`, `/lookup`, `/runs*` and
`/review-decisions` keep their routes, fields, error codes and `schema_version`.
The canonical routes are also mirrored under `/api`, exactly like the turn/run
and review-decision routes. The surface is assembled only from host flags:

```sh
go run ./cmd/vera-agent-dev --dev-unauthenticated \
  --access-file /tmp/vera-agent-access.json \
  --m3-worktree-base /tmp/vera-m3-worktrees \
  --m3-target-repo /path/to/target-repo \
  --m3-verify-manifest ./verify-manifest.json \
  --m3-precheck-reviewer accept
```

- Startup validates the whole configuration before enabling the surface: the
  target repository must be the root of a real Git work tree (not a plain
  directory and not a repository subdirectory), the worktree base must be an
  absolute existing directory outside that repository, and the verification
  manifest must contain the mandatory `check_script` entry. Any missing or
  unusable item keeps the entire namespace at `503 refused/not_configured` with
  one startup log line naming the reason; there is no half-enabled surface.
  Each open task then gets a real `git worktree add --detach` workspace, and
  close removes the worktree and its registration. M3 never commits, pushes or
  deploys.
- The write table is the compiled `create_file`/`patch_file`/`delete_file`
  triple with object-version preconditions, the enforced per-task write set and
  the compiled secret/generated-path policy. A refused call is a structured
  tool error and performs zero writes. The transport bound is distinct from the
  domain result: an over-bound tool body is `400 invalid/body_too_large` and
  performs no write, while a within-bound call with bad parameters is a `200`
  structured result. There is no git, shell or network-write tool and no
  tool-registration API.
- Fixed verification runs only the host-pinned `check_script` (and optional
  `target_test`) from the manifest, with an explicit environment, the compiled
  offline defaults and owned process trees; entry output is bounded and recorded
  with digests. A manifest without a `check_script` entry is refused at startup,
  because such a task could only ever record `not_run`.
- `/evidence` is a read-only summary of the five evidence classes. A class is
  `present` while it binds the live candidate key, `stale` when a recorded
  result belongs to an older candidate, `missing` when the fact was never
  produced, and `unknown` when the live candidate cannot be recomputed or the
  precheck semantic half did not confirm. Reading evidence never re-runs the
  precheck or verification and never calls the semantic model.
- The precheck reviewer injected by `--m3-precheck-reviewer` is a deterministic
  **development/test seam** (`dev-fixed-<verdict>`) only; a production adapter
  is a separate decision. `unavailable` records the semantic half as `unknown`;
  `none` disables the precheck route.
- Task state (open tasks and the last precheck/verification results) is
  **process-local**: restarting the devhost loses it. There is no persistence
  and none is claimed.

### Run

```sh
# 0. Owner-injected trusted access file (the only access basis).
cat > /tmp/vera-agent-access.json <<'JSON'
{"subject":"dev:local","scope":"dev:local","expires_at":"2099-01-01T00:00:00Z"}
JSON

# 1. Explicit maintenance: apply the schema (v6) before starting the host.
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -migrate

# 2. Start the development host. Without --dev-unauthenticated it refuses.
#    Turn execution also needs a running Router (#262) and these three
#    environment variables. They are examples, not committed values: without
#    them the host still starts, but every turn fails closed before any Router
#    request. The credential value is never logged.
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
VERA_AGENT_ROUTER_BASE_URL='http://127.0.0.1:8080' \
VERA_AGENT_ROUTER_CREDENTIAL='dev-credential-id' \
VERA_AGENT_ROUTER_MODEL='deepseek-flash' \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0 \
    --agent-instance agent-dev-1 --access-file /tmp/vera-agent-access.json
```

The printed address is the loopback base URL and the logged instance id is the
value `GET /health` returns. Example requests (replace `INSTANCE` with that id;
operation IDs below are internal placeholder values, not a frozen wire):

```sh
curl -sS http://127.0.0.1:PORT/health

# The first input creates its session; no session id is sent.
curl -sS -X POST http://127.0.0.1:PORT/sessions/inputs \
  -H 'Content-Type: application/json' \
  -H 'X-VERA-Agent-Instance: INSTANCE' \
  -d '{"contract_version":"agent-session-input-v1","operation_id":"dev-input-1","target":{"mode":"new"},"premise_basis":"dev-basis","content_text":"hello"}'

curl -sS -H 'X-VERA-Agent-Instance: INSTANCE' 'http://127.0.0.1:PORT/sessions?limit=20'
curl -sS -H 'X-VERA-Agent-Instance: INSTANCE' http://127.0.0.1:PORT/sessions/SESSION_ID

# A later input targets the existing session.
curl -sS -X POST http://127.0.0.1:PORT/sessions/SESSION_ID/inputs \
  -H 'Content-Type: application/json' \
  -H 'X-VERA-Agent-Instance: INSTANCE' \
  -d '{"contract_version":"agent-session-input-v1","operation_id":"dev-input-2","premise_basis":"dev-basis","content_text":"second"}'

curl -sS -H 'X-VERA-Agent-Instance: INSTANCE' \
  'http://127.0.0.1:PORT/lookup?version=agent-session-input-v1&kind=session-input&id=dev-input-1'

# Start a turn for an already-admitted input, read the run, stream its events.
curl -sS -X POST http://127.0.0.1:PORT/sessions/SESSION_ID/turns \
  -H 'Content-Type: application/json' \
  -H 'X-VERA-Agent-Instance: INSTANCE' \
  -d '{"operation_id":"dev-turn-1","input_operation_id":"dev-input-1"}'
curl -sS -H 'X-VERA-Agent-Instance: INSTANCE' http://127.0.0.1:PORT/runs/RUN_ID
curl -sS -N -H 'X-VERA-Agent-Instance: INSTANCE' http://127.0.0.1:PORT/runs/RUN_ID/events
```

Limitations of this host:

- No authentication lifecycle, no isolation, no TLS and no multi-user support.
  The access file is an owner-injected development grant, not a login system;
  any local process that can read it can act within its scope while it is valid.
- **Sessions are formed only by a first input.** `POST /sessions` is withdrawn
  and always refused (`422 unsupported/unsupported_kind`); the session and its
  first input are written in one transaction by `POST /sessions/inputs`. The
  domain package still contains an independent empty-session creation API, but no
  executable HTTP path reaches it, and no route can produce a session with zero
  inputs. The store implementations of that API are annotated as retained for the
  store contract tests only; no production call site exists:
  `git grep -n 'CreateEmptySession' -- '*.go' ':!*_test.go'` lists only the two
  backend implementations, the domain interface, the `Gate.CreateSession`
  wrapper -- which has no caller anywhere -- and the shared store contract
  fixture, which is imported only from test files. `git grep -n '.CreateSession('`
  lists the method declarations, the first-input `tx.CreateSession` call and the
  same fixture; it contains no call of `Gate.CreateSession`. The only production
  session write is `tx.CreateSession` on the first-input path.
- Content references are rejected (`content_ref` is not a wire field); the host
  has no reference resolver.
- Turn execution goes through the managed-call adapter described below. Without
  a complete `VERA_AGENT_ROUTER_*` configuration every turn fails closed before
  any Router request; `model_calls` counts attempted model rounds. The
  development host injects the M2 read-only tool seam only when
  `--workspace-root` is given; `--tool-permit-version` and `--tool-root-ref`
  refine the permit. With a configured seam the real `list_files` /
  `search_text` / `read_file` tools run and the multi-round ReAct loop is
  active; without it every tool proposal is closed as unavailable and
  `tool_calls` stays at zero. Reads (run, history, event replay) never call a
  model, a Router or a tool. No task/execution/delivery projection and no Web
  UI.
- A session is a real persistent fact created by its first input, but that does
  not start any work and does not imply a task or an answer exists.

## M2 tool lifecycle (M2-B, #272)

`internal/runflow` carries the M2-B lifecycle on top of the M2-A read-only
execution seam in `internal/tools`. It is inactive unless the host injects a
`ToolExecutor` (built with `runflow.NewToolsExecutor` over a compiled
`tools.Table`) and a `ToolPermit` (trusted scope, permit version, root
reference and the permitted read-only tool names). With either missing, a tool
proposal is closed as unavailable and the M1 text path is unchanged.

- The model seam may return complete tool proposals (`GenerateResult.ToolCalls`);
  the next model call receives the paired synthetic results
  (`GenerateRequest.ToolBatches`). An adapter that only produces text is
  unaffected.
- The whole proposal set is prechecked before any action. A permit-covered
  read-only call in the fixed root is admitted automatically. Each proposal has
  a content fingerprint (tool, compiled version, canonical arguments, permit
  version/root, input epoch) and an occurrence version; a decision binds both, so
  a changed proposal or a new input cannot reuse an old approval. A call outside
  the fixed root is `unavailable`, not an interactive approval.
- Each call gets exactly one durable `tool_call.settled` event
  (`tool_call_id`/`tool`/`fingerprint`/`tool_disposition`/`reason`/
  `output_ref`/paired synthetic result) and each round one
  `tool_batch.settled` event with the batch-level `partial` fact. Denied /
  cancelled / unavailable / expired / unknown results carry no success field;
  partial is never a per-call disposition.
- Supplementary input: `Service.NoteAdmittedInput` fences prechecked but not
  yet executed proposals of live runs of that session. They close as
  expired/input_superseded and the model must re-propose; old approvals and
  fingerprints no longer bind.
- Stop ordering: Stop before the action admission point closes every remaining
  proposal as cancelled without executing. A Stop accepted while a call is in
  flight lets that call settle honestly (executed/completed or unknown); the turn
  terminal is stopped but no tool disposition is rewritten.

The development HTTP host injects this seam from host configuration only: when
`--workspace-root` is set it assembles the compiled read-only table, the range
permit for the trusted access scope and the provider-ready tool declarations, and
passes all three into the run service. The managed-call adapter turns the
Router's `tool_call.delta` fragments into complete proposals, so one run can
take several tool rounds: the whole proposal set is prechecked, each admitted
call is executed serially and settled, and the next model round receives the
paired results in its Chat history. Without the flag the seam stays disabled and
the M1 text path is unchanged.

`GET /health`'s `tool_calls` counter increments when a call crosses its action
admission point (the executor was invoked). It does not distinguish a successful
execution from a structural refusal the executor reported, and it never counts a
proposal refused before the action point; the per-call durable record carries the
honest disposition.

## Managed call adapter (M1-A2)

`internal/managedcall` is the Agent side of the Router's development-only
minimal real model chain (#262). It is the only code path that speaks HTTP to the
Router and it speaks only the managed-call surface:

| Operation | Router path | Purpose |
| --- | --- | --- |
| P1 admission | `POST /vera/managed/v1/calls` | Admit the logical call with the exact start envelope |
| dispatch | `POST /vera/managed/v1/calls/dispatch` | Re-submit those exact admitted bytes and consume the SSE projection |
| stop | `POST /vera/managed/v1/calls/stop` | Cancel an in-flight upstream dispatch |

A turn reuses the admitted input value carried from the admission read-back: for
each model round the Agent builds the OpenAI Chat Completions request and the
managed-call start envelope once, and the same envelope bytes are used for P1
admission and dispatch (the Router rejects a mismatching digest before any
provider send). One model round is one logical managed call: round 0 keeps
call id = run id, and every later tool round uses a deterministic distinct call
id derived from the run id and the round (namespace = trusted scope, fixed
development-only generation). That keeps a same-round replay refused locally with
no Router request while a different round is never a `call_conflict`. The
adapter enforces one dispatch per call.

The dispatch SSE projection (`call.started`, `content.delta` and
`tool_call.delta`, then exactly one `call.completed` / `call.failed` /
`call.interrupted`) is consumed strictly: one start first, deltas between start
and terminal, one terminal last, no data after it. Provider tool-call fragments
are aggregated by index into complete proposals; a completed stream yields tool
calls only when each call's id, name and JSON-object arguments are present and
the terminal `finish_reason` is `tool_calls`, otherwise the outcome is `unknown`
with reason `tool_calls_partial` and no call is fabricated. The adapter projects
the text deltas into the runflow model seam as `message.delta` and maps the
terminal to `turn.completed`, `turn.stopped`, `turn.failed` or
`turn.unknown`. Provider SSE frames, usage facts and provider error envelopes
are never forwarded to the Client; only a bounded failure class reaches the turn
event. Stop is propagated to `/calls/stop`, and a completed call racing a Stop
is never rewritten as stopped. A dispatch that loses its connection before a
terminal event is reported as `turn.unknown`, never success; a deadline is
reported as `turn.failed` with `deadline_exceeded`.

The connection configuration is read from environment variables only and never
logged by value:

| Variable | Meaning |
| --- | --- |
| `VERA_AGENT_ROUTER_BASE_URL` | Router root (http/https, no userinfo/query/fragment) |
| `VERA_AGENT_ROUTER_CREDENTIAL` | Credential identifier sent on the controlled authentication channel |
| `VERA_AGENT_ROUTER_MODEL` | Fixed model id the Agent requests through the Router; must match the Router's fixed local model |

A missing or invalid item makes every turn fail closed (`turn.failed` reason
`model_unavailable`) with zero Router contact; there is no default URL,
in-repository credential or fake-model fallback. The #262 development entry
point authenticates a fixed development principal and ignores the credential
header, so this proves no real authentication. A real DeepSeek round trip is still
**blocked on an owner-injected credential** (#265) and is not claimed by the
test suite: the repeatable evidence is the fake Router HTTP server under
`internal/managedcall/managedtest`, exercised end-to-end through the run service
and the development HTTP host.

## PostgreSQL hosting

`internal/pgstore` owns the Agent's PostgreSQL connection and schema lifecycle:

- `pgstore.NewPool(dsn)` only parses configuration and performs no network I/O.
- `pgstore.Pool.Connect` dials and pings; the pool owner calls `Close` to
  release the underlying pool.
- `pgstore.Pool.Migrate` applies the versioned schema explicitly. Normal
  startup never migrates, never creates databases, and never falls back to an
  in-memory store.
- `pgstore.Pool.Check` verifies the connection and schema version before the
  Agent admits sessions. It performs no DDL; passing it only means persistence
  is ready, not that work has started.

Schema versioning records each applied version in `agent.schema_migrations`.
Version 1 creates `agent.sessions` plus the unique
`original_operation_id` index used for create/lookup. Version 2 creates
`agent.inputs`, the durable admission record for a session input: the four-part
identity (contract version, trusted scope, operation kind, operation ID) in a
single `original_operation_id` column, the intent (`new_session` | `existing`),
the result session association, the content binding, `accepted_at`, and the
recoverable original receipt. Version 3 adds `agent.sessions.scope` and a
partial `(scope, created_at DESC, session_id DESC)` index for bounded, stable
session directory queries; the v3 migration is append-only and rows created
before v3 keep a `NULL` scope (they are **not included in development directory
queries**; this is a fail-closed query boundary, not a security acceptance).
Version 4 adds `agent.sessions.title` (server-generated, backfilled for
existing rows, `NOT NULL` with `CHECK (title <> '')`) and
`agent.inputs.expired_at` (`timestamptz`, `NULL` = live) with a partial
`accepted_at` index over live rows. Expiry is a **mark, never a delete**: lookup
reports `gap/expired` for a marked fact, and the same identity is refused as
`conflict/identity_expired` instead of being re-admitted. Version 5 adds the M1
turn/run facts: `agent.turns` (one explicit turn per admitted input, unique
`(session_id, input_operation_id)`, 1:1 run, per-run `last_seq`), `agent.messages`
(the assistant message; a streaming row carries no final text), `agent.run_events`
(per-run event log with `PRIMARY KEY (run_id, seq)`) and `agent.run_stops`
(idempotent Stop facts). A terminal event and its terminal run state commit
together, so history and events cannot disagree.

### Session title and expiry maintenance

`title` is generated at insert time as `Session ` plus the first eight lowercase
hex digits of the session UUID; the v4 backfill uses the same rule. Renaming and
session deletion are outside this batch.

`agent.inputs.expired_at` is written only by the explicit maintenance command:

```sh
VERA_AGENT_PG_DSN='postgres://migrator@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain expire --older-than 3s
```

It runs one `UPDATE ... SET expired_at = now() WHERE accepted_at < now() -
make_interval(secs => $1) AND expired_at IS NULL` and prints the number of rows
newly marked (`0s` marks every current input). It never deletes a row. The
maintenance API can also restrict the sweep to one session scope (the command
uses the store-wide form), so a caller that shares a database can expire only
its own rows. The command mutates `agent.inputs`, so it requires the
migration/owner role; the runtime app role deliberately cannot run it.

### Identity encoding and enum placeholders

The four-part identity is encoded as a single JSON array
`["<version>","<scope>","<kind>","<id>"]` and stored in
`agent.sessions.original_operation_id`. This deliberately overloads the v1
column so its existing unique index stays the identity-uniqueness authority for
the new-session path; `agent.inputs.original_operation_id` holds the same value
(its primary key), so the two keys can never disagree about what "same
identity" means. A session row whose `original_operation_id` is not this
encoding (for example a session created by a path that is not session input)
has no recoverable scope, so `SessionExists` reports `false` — the same answer
as "does not exist" — rather than guessing an owner. From schema v3,
`agent.sessions.scope` is the directory query key and is written with every new
row (the first-input path writes it; the independent creation path, still present
in the domain package but no longer reachable over HTTP, writes it too).
`SessionExists` keeps using the decoded identity so pre-v3 sessions remain
bindable even though their `scope` column is `NULL`.

`agent.inputs.premise_shape` (1 = frozen basis) and `agent.inputs.content_kind`
(1 = body, 2 = reference) store Go-side placeholder enum numbers, **not frozen
wire numbers**. The `CHECK` constraints accept only those placeholder numbers.
The Gate accepts only the frozen-basis premise shape and refuses any other
shape as `unsupported`; if a future freeze renumbers these enums, a migration
must re-map stored values and update the `CHECK`s. This is recorded in the
schema via `COMMENT ON COLUMN` and in `internal/sessioninput/types.go`.

`accepted_at` is normalized to UTC microsecond precision (the precision of
PostgreSQL `timestamptz`) before storing, so the stored value and the receipt
returned on read-back are reproducible. This is a storage/receipt consistency
normalization choice; the contract does not require any particular precision.

### PostgreSQL permissions

The app never inserts into `agent.schema_migrations`; only the migrator does.
PostgreSQL checks privileges at several levels, so they are listed separately.
DDL such as `CREATE INDEX` and `COMMENT ON COLUMN` is **not a grantable
privilege**: it requires ownership of the object (or superuser), which is why
the migrator owns the objects it creates.

Database and schema level:

| Level | Privilege | app (runtime) | migrator |
| --- | --- | --- | --- |
| database | `CONNECT` | required | required |
| database | `CREATE` | not needed | required (for `CREATE SCHEMA`) |
| schema `agent` | `USAGE` | required | required |
| schema `agent` | `CREATE` | not needed | required (for `CREATE TABLE`/`CREATE INDEX` inside `agent`) |

Table privileges on migrator-owned objects:

| Object | app (runtime) | migrator |
| --- | --- | --- |
| `agent.schema_migrations` | `SELECT` only (no write) | owner (`SELECT`, `INSERT`) |
| `agent.sessions` | `SELECT`, `INSERT` | owner |
| `agent.inputs` | `SELECT`, `INSERT` | owner |
| `agent.review_decisions` | `SELECT`, `INSERT` | owner |

- The `agent.sessions`/`agent.inputs` tables and their indexes are **owned by
the migrator**. `CREATE INDEX` and `COMMENT ON COLUMN` are owner (or
superuser) actions, not grantable DDL privileges; do not configure them as
grants.
- The v3 `agent.sessions.scope` column and the v4 `title`/`expired_at` columns
  need **no new app grant**: the existing table-level `SELECT`/`INSERT` on
  `agent.sessions` covers `title`, and `SELECT` on `agent.inputs` covers
  `expired_at`. The migrator's owner role performs the `ALTER TABLE`, the `UPDATE` title backfill and `CREATE INDEX`.
- `expire` performs `UPDATE agent.inputs`; the app role is intentionally not
  granted `UPDATE` or `DELETE`, so expiry is a migration-role operation. Do not
  add `UPDATE`/`DELETE` on `agent.inputs` to the app grant set.
- `CREATE SCHEMA` uses the database-level `CREATE`; creating objects inside
`agent` uses the schema-level `CREATE`. The migrator needs both.
- The v5 tables (`agent.turns`, `agent.messages`, `agent.run_events`,
`agent.run_stops`) are created and owned by the migrator, so its schema-level
`CREATE` already covers `CREATE TABLE`/`CREATE INDEX` inside `agent`. The runtime
needs `SELECT`, `INSERT` and `UPDATE` on `agent.turns` and `agent.messages` (turn
state, sequence counter and message completion) and `SELECT`/`INSERT` on
`agent.run_events` and `agent.run_stops`; no `UPDATE` or `DELETE` is needed on
the event or stop log. Deployment grants are operator-managed and are not
encoded in this repository.
- The v6 `agent.review_decisions` table is created and owned by the migrator.
  The runtime needs `SELECT` and `INSERT` on it; a review decision is never
  updated or deleted, and recording one adds no Git, deploy or network-write
  privilege.
- `pg_advisory_xact_lock(...)` is a public function; no explicit grant is
needed.

The explicit maintenance entry point is:

```sh
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -migrate
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -check
VERA_AGENT_PG_DSN='postgres://migrator@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain expire --older-than 3s
```

The DSN is read from `VERA_AGENT_PG_DSN`; when it is unset the maintenance
command targets the SQLite bootstrap store instead. It is never hard-coded in
product code.

### Resetting the test database (idempotent)

The conformance profile requires a clean schema (see the P00-01 contract
§11.3). `DROP SCHEMA` also drops the app role's grants, so the reset is
**drop → migrate → re-grant**; skipping the last step makes the app-role check
fail with `permission denied for schema agent` (SQLSTATE 42501). Run this with
the admin DSN before a PostgreSQL test leg:

```sh
psql "$VERA_TEST_PG_DSN" -v ON_ERROR_STOP=1 -c 'DROP SCHEMA IF EXISTS agent CASCADE'
VERA_AGENT_PG_DSN="$VERA_TEST_PG_DSN" go run ./cmd/vera-agent-maintain -migrate
psql "$VERA_TEST_PG_DSN" -v ON_ERROR_STOP=1 \
  -c "GRANT USAGE ON SCHEMA agent TO $APP_ROLE" \
  -c "GRANT SELECT, INSERT ON agent.sessions, agent.inputs TO $APP_ROLE" \
  -c "GRANT SELECT, INSERT, UPDATE ON agent.turns, agent.messages TO $APP_ROLE" \
  -c "GRANT SELECT, INSERT ON agent.run_events, agent.run_stops TO $APP_ROLE" \
  -c "GRANT SELECT, INSERT ON agent.review_decisions TO $APP_ROLE" \
  -c "GRANT SELECT ON agent.schema_migrations TO $APP_ROLE"
```

`$APP_ROLE` is the restricted runtime role; `$VERA_TEST_PG_APP_DSN` must then
connect as that role. The steps are idempotent and can be repeated between test
runs.

## Package layout

- `cmd/vera-agent-maintain/`: explicit schema maintenance, readiness check and
  the `expire` subcommand.
- `cmd/vera-agent-dev/`: development-only, loopback-only, access-file-scoped
  HTTP host; requires the explicit `--dev-unauthenticated`, `--access-file` and
  (optionally) `--agent-instance` flags and a loopback address. The M2 read-only
  tool seam is host configuration only: `--workspace-root` binds the fixed root
  and assembles the permit, `--tool-permit-version` versions the permit and
  `--tool-root-ref` names the permitted root. The M3 controlled-change surface is
  host configuration only as well: `--m3-worktree-base`, `--m3-target-repo`,
  `--m3-verify-manifest` and `--m3-precheck-reviewer` assemble the M3 host and
  verifier, and any missing/unusable item leaves the whole `/m3` namespace
  not configured.
- `internal/devhttp/`: the development handler (health, withdrawn empty-session
  creation, first-input session formation, the session directory, single-session
  read, existing-session input admission, lookup, the M1 turn/history/SSE routes
  and the M3 controlled-change host surface), Host allowlist, instance binding,
  per-request access-file reading and local JSON mapping, plus the M2 tool-host
  assembly (`ToolHostConfig` / `BuildToolSeam`, fail-closed on a partial
  configuration), the input epoch that fences prechecked tool proposals, the M3
  review decision routes (`POST`/`GET /review-decisions`) over the
  `m3review.Store` seam, and the `/m3` task/write/candidate/precheck/verify/
  evidence routes over `m3workspace`/`m3precheck`/`m3verify` (`M3HostConfig`,
  process-local task state, deterministic development reviewer seam).
- `internal/managedcall/`: the Agent-side managed-call adapter: environment-only
  Router configuration (fail-closed), P1 admission, dispatch SSE projection and
  Stop, aggregation of the projected `tool_call.delta` fragments into complete
  proposals, one managed-call identity per model round and the paired tool-result
  replay, plus the runflow model implementation and its single-flight guard. Its
  `managedtest/` subpackage is a deterministic fake Router HTTP server used only
  by tests (no product entry point imports it).
- `internal/pgstore/`: PostgreSQL pool ownership, migration (v6), startup check,
  the `sessioninput.Store`/`Tx` implementation (`Pool.NewStore`, wired into a
  `sessioninput.Gate` by `NewSessionInputGate`), the `runflow.Store`
  implementation for durable turn/message/event/stop facts, the `m3review.Store`
  implementation for durable human review decisions, and the expiry maintenance
  statement.
- `internal/store/`: the unified dialect-neutral persistence seam (`Backend`
  composes the session-input, turn/run and review-decision contracts plus the
  maintenance/lifecycle operations and a `Capabilities` durability report); it
  contains no driver code and no PostgreSQL types.
- `internal/storeid/`: the leaf identifier/UUID helpers shared by the
  persistence backends and the domain persistence packages, so `internal/store`
  can compose those contracts without an import cycle.
- `internal/runflow/`: the M1 turn/run seam: explicit turn start that carries
  the admitted input value, the run state machine, bounded live replay plus
  durable event reads, idempotent Stop, and the classified model seam (`Model`,
  with `ModelError` failure/unknown classes), plus the M2-B tool lifecycle:
  whole-set precheck, per-call action admission, durable `tool_call.settled` /
  `tool_batch.settled` records, input-epoch fencing and the bounded ReAct
  tool-round loop. M1-A1 tests use deterministic fakes; the real transport lives
  in `internal/managedcall`. It contains no HTTP and no PostgreSQL code.
- `internal/tools/`: the M2-A compiled read-only tool table
  (`list_files`/`search_text`/`read_file`) over one fixed workspace root,
  with absolute-path/`..`/secret/root-outside-refusal and bounded output. It has
  no write path and performs no HTTP; provider-ready declarations are projected
  from the same compiled table.
- `internal/sessioninput/`: domain logic for dedicated session input admission
  (`Admit`), read-back (`Lookup`), independent empty-session creation, bounded
  session list, single-session read and creation-identity lookup; no PostgreSQL
  code or wire encoding. Its tests use an in-memory fake; the production
  `Store` lives in `internal/pgstore`.
- `internal/m3review/`: the M3 human review decision domain and its dialect-neutral
  persistence seam: the closed five-class evidence vocabulary (opaque reference
  plus bounded packet content), accept/reject validation, the candidate-bound
  decision record and candidate-change staleness. PostgreSQL
  (`internal/pgstore`) and the SQLite bootstrap backend
  (`internal/sqlitestore`) both implement the seam and share one contract test;
  the bootstrap backend reports the frozen P00-01 wire `schema_version` 1 while
  its internal schema version moves independently. It has no Git, model, tool or
  HTTP code; accepting a decision records a fact and never commits, pushes or
  deploys.
- `runtime/`, `group/`: reserved package areas; no interfaces or behavior yet.

No extra framework, generic DTO layer, domain model, or cross-repository
dependency is implied by this layout. The dev HTTP host uses only the standard
library; it adds no HTTP framework and no provider client.

## Session input: implemented vs undecided

`internal/sessioninput` implements the domain vocabulary, `Admit`/`Lookup`, and
the create/list/get/lookup-creation additions; `internal/pgstore`
implements the extended `Store` persistence contract on PostgreSQL (v4 schema).
The HTTP transport no longer exposes independent empty-session creation: a
session is formed only together with its first input.
The following are still **not decided or verified**:

- **Access supplier for production**: the development host derives its access
  basis from the owner-injected `--access-file`; that is a development grant,
  not a login or identity provider. A production trusted source is undecided.
  `pgstore.NewSessionInputGate` still requires an `AccessVerifier`, and
  `pgstore.UndecidedAccessVerifier` remains the fail-closed stand-in. A
  self-reported scope is never an authorization.
- **Real PostgreSQL behavior**: concurrency, pool close/reopen durability,
  permission 42501, the create conflict read-back and expiry marking are
  exercised only by integration tests that skip unless `VERA_TEST_PG_DSN` (and,
  for the thin HTTP host, `VERA_TEST_PG_APP_DSN`) is set. **Not verified**: lost-
  receipt recovery after a lost response, and the v4 backfill against a
  pre-existing v3 database (the integration tests migrate a fresh schema). No
  claim is made about compatibility with pre-existing rows: rows created before
  v3 keep a `NULL` scope and are outside development directory queries.
- **Processing facts on `Found`/`Receipt`** and the **acceptance position
  domain** remain deferred; this module does not add those fields yet.
- **Receiver / 接收范围** is not persisted yet: the main-repo spec for the
  input's receiver (acceptance scope) is not frozen, so no column is added and
  no runtime behavior depends on it. Deferred until the spec freezes the
  field.
- **Expiry retention policy** (how old an input must be, and whether expired
  rows are ever removed) is a maintenance choice, not frozen here. Expiry only
  marks `expired_at`; deleting expired rows is not implemented.

## License

Code: Apache-2.0 (see LICENSE). Original repository documentation: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).