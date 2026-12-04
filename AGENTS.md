# Repository Agent Guide

- Go 1.27.4; use gofmt and the standard Go toolchain.
- Run `bash scripts/check.sh` at this repository root. It checks formatting, vet, test and build independently of a local Go workspace.
- Implemented scope: the development-only loopback HTTP host (`cmd/vera-agent-dev`), PostgreSQL session/input persistence (`internal/pgstore`), a single-user SQLite bootstrap backend (`internal/sqlitestore`) behind the dialect-neutral `internal/store` seam, the L1 session-input contract routes (health/create/list/get/input/lookup), and the M1 turn/run skeleton (`internal/runflow`) with turn/history/SSE/Stop routes driven by a deterministic fake model and fake Router. The SQLite backend is bootstrap-only and never an acceptance anchor; PostgreSQL remains the authority. Turn/run facts are durable only on PostgreSQL; the bootstrap path keeps them process-local. The host has no user authentication, authorization lifecycle, isolation or TLS. Do not report `[no test files]` as business acceptance.
- Use feature branches; do not commit directly to main. Commits, pushes, remote changes and implementation scope need the active task's authorization.
- Never commit credentials, local machine settings, downloaded dependencies or build caches.
- Keep README and code comments focused on this module. Do not copy private architecture documents or development history into a public release.
- Add dependencies, shared abstractions and runtime side effects only for actual approved implementation requirements, not anticipated frameworks.
