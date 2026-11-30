# VERA-Agent

Execution runtime and group coordination package.

## Status

Local Go scaffold with the first persistence package (`internal/pgstore`):
explicit PostgreSQL schema maintenance and a startup readiness check. No
service, runtime behavior, authorization, HTTP surface, model calls, or UI is
implemented yet.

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
`original_operation_id` index used for create/lookup.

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
- `internal/pgstore/`: PostgreSQL pool ownership, migration, and startup check.
- `internal/sessioninput/`: domain logic for dedicated session input admission
  (`Admit`) and read-back (`Lookup`); no PostgreSQL code or wire encoding, and
  no `Store` implementation in the production package (tests use an in-memory
  fake).
- `runtime/`, `group/`: reserved package areas; no interfaces or behavior yet.

No extra framework, endpoint, domain model, or cross-repository dependency is
implied by this layout.

## Session input domain logic: unverified and deferred

`internal/sessioninput` implements the domain vocabulary and the
`Admit`/`Lookup` gate, but the following are **not verified by this module yet**
(do not treat "re-verifies access on every call" as proof of them):

- **Scope origin**: the trusted source from which `Access.GrantedScope` is
  derived is not verified here. The `Gate` only consumes the verdict of an
  injected `AccessVerifier`; a self-reported scope is never an authorization.
- **Processing facts on `Found`/`Receipt`** and the **acceptance position
  domain** are deferred to the PostgreSQL/wire segment; this module does not
  add those fields yet.

## License

Code: Apache-2.0 (see LICENSE). Original repository documentation: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
