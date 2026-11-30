# VERA-Agent

Execution runtime and group coordination package.

## Status

Local Go scaffold with a PostgreSQL persistence package (`internal/pgstore`):
explicit schema maintenance, a startup readiness check, and a real
`sessioninput.Store`/`Tx` adapter for dedicated session input admission and
read-back. No service loop, authorization supplier, HTTP surface, model calls,
or UI is implemented yet.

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
> set.** A passing `check.sh` without that variable does not mean the
> PostgreSQL paths were exercised.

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
recoverable original receipt. The existing `agent.sessions` unique index remains
the identity-uniqueness authority for the new-session path.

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
as "does not exist" — rather than guessing an owner.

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
- `internal/pgstore/`: PostgreSQL pool ownership, migration, startup check, and
  the `sessioninput.Store`/`Tx` implementation (`Pool.NewStore`, wired into a
  `sessioninput.Gate` by `NewSessionInputGate`).
- `internal/sessioninput/`: domain logic for dedicated session input admission
  (`Admit`) and read-back (`Lookup`); no PostgreSQL code or wire encoding. Its
  tests use an in-memory fake; the production `Store` lives in
  `internal/pgstore`.
- `runtime/`, `group/`: reserved package areas; no interfaces or behavior yet.

No extra framework, endpoint, domain model, or cross-repository dependency is
implied by this layout.

## Session input: implemented vs undecided

`internal/sessioninput` implements the domain vocabulary and the `Admit`/`Lookup`
gate; `internal/pgstore` now implements the `Store`/`Tx` persistence contract on
PostgreSQL (v2 schema). The following are still **not decided or verified**:

- **Access supplier**: the trusted source from which `Access.GrantedScope` is
  derived is undecided. `pgstore.NewSessionInputGate` requires an
  `AccessVerifier`; `pgstore.UndecidedAccessVerifier` is an explicit stand-in
  that authorizes nothing and is marked as undecided. A self-reported scope is
  never an authorization.
- **Real PostgreSQL behavior** (concurrency, open/reopen, lost receipts,
  disconnect during commit, permission 42501) is exercised only by integration
  tests that skip unless `VERA_TEST_PG_DSN` is set. No claim is made about
  compatibility with pre-existing rows: this module has not been run against an
  existing database.
- **Processing facts on `Found`/`Receipt`** and the **acceptance position
  domain** remain deferred; this module does not add those fields yet.
- **Receiver / 接收范围** is not persisted yet: the main-repo spec for the
  input's receiver (acceptance scope) is not frozen, so no column is added and
  no runtime behavior depends on it. Deferred until the spec freezes the
  field.

## License

Code: Apache-2.0 (see LICENSE). Original repository documentation: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
