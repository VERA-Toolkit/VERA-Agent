# VERA-Agent

Execution runtime and group coordination package.

## Status

Local Go scaffold with a PostgreSQL persistence package (`internal/pgstore`):
explicit schema maintenance, a startup readiness check, and a real
`sessioninput.Store`/`Tx` adapter for dedicated session input admission and
read-back. A **development-only, unauthenticated, unisolated** thin HTTP host
(`cmd/vera-agent-dev`, `internal/devhttp`) exposes session creation, a bounded
session directory, single-session read, existing-session input admission and
original-identity lookup. It is disabled by default and loopback-only. No
production service loop, authentication supplier, isolation, model calls or UI
is implemented.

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
> exercised.

## Development-only thin HTTP host

> **DEVELOPMENT ONLY — unauthenticated, unisolated.** This host has no
> authentication, no authorization lifecycle, no isolation and no transport
> security. It must only be started explicitly, must only listen on loopback,
> and must never be exposed as a public API. The fixed subject/scope
> `dev:local` is a label, not a verified identity.

The host is off unless `--dev-unauthenticated` is passed; it refuses a
non-loopback listen address and never migrates the database at startup. The DSN
is read from `VERA_AGENT_PG_DSN`. Every response carries
`X-VERA-Warning: development-only, unauthenticated, unisolated` and
`X-VERA-Dev-Subject: dev:local`.

| Method and path | Purpose |
| --- | --- |
| `POST /sessions` | Create an independent empty session for an original creation identity; idempotent replay returns the same session. |
| `GET /sessions` | Bounded page of sessions in the fixed development scope, ordered by `(created_at DESC, session_id DESC)` with an opaque cursor. |
| `GET /sessions/{id}` | Read one session in the fixed development scope. |
| `POST /sessions/{id}/inputs` | Admit a session input for an existing session; idempotent replay returns the original receipt; a changed binding is a conflict. |
| `GET /lookup` | Read back a session-input receipt (`kind=session-input`) or a session creation (`kind=session-create`) by its original identity. |

HTTP status codes are **this development host's local transport mapping**, not
a frozen wire: `400` invalid request, `403` denied, `404` unknown record
(including a session in another scope), `409` conflict, `422` unsupported,
`503` persistence/dependency unavailable or indeterminate. `422 unsupported`
covers an unsupported contract version, operation kind or premise shape (the
same domain `unsupported` class), and the development host's unsupported
content reference (it has no reference resolver). These are not `400 invalid
request`. The JSON `reason` fields carry the domain refusal/gap reasons; they
are the authoritative values.

### Run

```sh
# 1. Explicit maintenance: apply the schema (v3) before starting the host.
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -migrate

# 2. Start the development-only host. Without --dev-unauthenticated it refuses.
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-dev --dev-unauthenticated --addr 127.0.0.1:0
```

The printed address is the loopback base URL. Example requests (the version and
operation IDs below are internal placeholder values, not a frozen wire):

```sh
curl -sS -X POST http://127.0.0.1:PORT/sessions \
  -H 'Content-Type: application/json' \
  -d '{"contract_version":"agent-session-input-v1","operation_id":"dev-create-1"}'

curl -sS 'http://127.0.0.1:PORT/sessions?limit=20'
curl -sS http://127.0.0.1:PORT/sessions/SESSION_ID

curl -sS -X POST http://127.0.0.1:PORT/sessions/SESSION_ID/inputs \
  -H 'Content-Type: application/json' \
  -d '{"contract_version":"agent-session-input-v1","operation_id":"dev-input-1","premise_basis":"dev-basis","content_text":"hello"}'

curl -sS 'http://127.0.0.1:PORT/lookup?version=agent-session-input-v1&kind=session-input&id=dev-input-1'
curl -sS 'http://127.0.0.1:PORT/lookup?version=agent-session-input-v1&kind=session-create&id=dev-create-1'
```

Limitations of this host:

- No authentication, no authorization lifecycle, no isolation, no TLS and no
  multi-user support. Any local process can call it while it runs.
- **The first-input new-session branch is not exposed over HTTP.** The domain
  and PostgreSQL adapter still support `Admit` with a new-session target, but
  this host exposes only independent empty creation (`POST /sessions`) and
  existing-session input (`POST /sessions/{id}/inputs`). The shared first-input
  entry is unreachable over this HTTP surface; the single-machine path is
  create first, then admit input.
- Content references are rejected (`content_ref` is unsupported); the host has
  no reference resolver.
- No model/provider call, no task/execution/delivery projection, no Web UI.
- A creation is a real persistent session fact, but it does not start any work
  and does not imply a task or an answer exists.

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
session directory queries. The v3 migration is append-only: it adds a nullable
column and an index, does not rewrite rows, does not add a NOT NULL constraint
and does not change grants. Rows created before v3 keep a `NULL` scope and are
**not included in development directory queries** (list/get); this is a
fail-closed query boundary, not a security acceptance.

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
row (both the independent creation path and the first-input path).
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

- The `agent.sessions`/`agent.inputs` tables and their indexes are **owned by
the migrator**. `CREATE INDEX` and `COMMENT ON COLUMN` are owner (or
superuser) actions, not grantable DDL privileges; do not configure them as
grants.
- The v3 `agent.sessions.scope` column needs **no new app grant**: the existing
table-level `SELECT`/`INSERT` on `agent.sessions` covers it. The migrator's
owner role performs the `ALTER TABLE ... ADD COLUMN` and `CREATE INDEX`.
- `CREATE SCHEMA` uses the database-level `CREATE`; creating objects inside
`agent` uses the schema-level `CREATE`. The migrator needs both.
- `pg_advisory_xact_lock(...)` is a public function; no explicit grant is
needed.

The explicit maintenance entry point is:

```sh
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -migrate
VERA_AGENT_PG_DSN='postgres://user@127.0.0.1:5432/vera_dev?sslmode=disable' \
  go run ./cmd/vera-agent-maintain -check
```

The DSN is read from `VERA_AGENT_PG_DSN`; it is never hard-coded in product
code.

## Package layout

- `cmd/vera-agent-maintain/`: explicit schema maintenance and readiness check.
- `cmd/vera-agent-dev/`: development-only, unauthenticated, unisolated HTTP
  host; requires the explicit `--dev-unauthenticated` flag and a loopback
  address.
- `internal/devhttp/`: the five-route development handler, fixed `dev:local`
  label/scope, loopback address validation and local JSON mapping.
- `internal/pgstore/`: PostgreSQL pool ownership, migration, startup check, and
  the `sessioninput.Store`/`Tx` implementation (`Pool.NewStore`, wired into a
  `sessioninput.Gate` by `NewSessionInputGate`).
- `internal/sessioninput/`: domain logic for dedicated session input admission
  (`Admit`), read-back (`Lookup`), independent empty-session creation, bounded
  session list, single-session read and creation-identity lookup; no PostgreSQL
  code or wire encoding. Its tests use an in-memory fake; the production
  `Store` lives in `internal/pgstore`.
- `runtime/`, `group/`: reserved package areas; no interfaces or behavior yet.

No extra framework, generic DTO layer, domain model, or cross-repository
dependency is implied by this layout. The dev HTTP host uses only the standard
library; it adds no HTTP framework and no provider client.

## Session input: implemented vs undecided

`internal/sessioninput` implements the domain vocabulary, `Admit`/`Lookup`, and
the independent create/list/get/lookup-creation additions; `internal/pgstore`
implements the extended `Store` persistence contract on PostgreSQL (v3 schema).
The following are still **not decided or verified**:

- **Access supplier**: the trusted source from which `Access.GrantedScope` is
  derived is undecided. `pgstore.NewSessionInputGate` requires an
  `AccessVerifier`; `pgstore.UndecidedAccessVerifier` is an explicit stand-in
  that authorizes nothing and is marked as undecided. A self-reported scope is
  never an authorization.
- **Real PostgreSQL behavior** (concurrency, open/reopen, lost receipts,
  disconnect during commit, permission 42501, the create conflict read-back) is
  exercised only by integration tests that skip unless `VERA_TEST_PG_DSN` (and,
  for the thin HTTP host, `VERA_TEST_PG_APP_DSN`) is set. No claim is made about
  compatibility with pre-existing rows: rows created before v3 keep a `NULL`
  scope and are outside development directory queries.
- **Processing facts on `Found`/`Receipt`** and the **acceptance position
  domain** remain deferred; this module does not add those fields yet.
- **Receiver / 接收范围** is not persisted yet: the main-repo spec for the
  input's receiver (acceptance scope) is not frozen, so no column is added and
  no runtime behavior depends on it. Deferred until the spec freezes the
  field.

## License

Code: Apache-2.0 (see LICENSE). Original repository documentation: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
