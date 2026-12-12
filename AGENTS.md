# Repository Agent Guide

- Go 1.27.4; use gofmt and the standard Go toolchain.
- Run `bash scripts/check.sh` at this repository root. It checks formatting, vet, test and build independently of a local Go workspace.
- PostgreSQL-gated tests are opt-in: `bash scripts/check.sh` without a DSN must report an explicit SKIP, never a PASS (the CI `go` job covers that); the CI `pg` job (`PostgreSQL-gated tests` in `.github/workflows/go.yml`) runs the real PostgreSQL legs. Setup, DSNs, local reproduction and failure triage live in README `## PostgreSQL-gated tests`.
- Implemented scope: `README.md` (`## What it does`, `## PostgreSQL-gated tests`, `## Turn signal trace`, `## M3 controlled-change host`, `## Agent group run`). Hard boundaries, do not weaken: the SQLite backend is bootstrap-only and never an acceptance anchor (PostgreSQL is the authority; turn/run facts are durable only there), the host has no authentication, authorization lifecycle, isolation or TLS, a real model round trip needs an owner-injected credential, and `[no test files]` is never business acceptance.
- Use feature branches; do not commit directly to main. Commits, pushes, remote changes and implementation scope need the active task's authorization.
- Never commit credentials, local machine settings, downloaded dependencies or build caches.
- Keep README and code comments focused on this module. Do not copy private architecture documents or development history into a public release.
- Add dependencies, shared abstractions and runtime side effects only for actual approved implementation requirements, not anticipated frameworks.
