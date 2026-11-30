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

## License

Code: Apache-2.0 (see LICENSE). Original repository documentation: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
