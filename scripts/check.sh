#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export GOTOOLCHAIN=local
export GOWORK=off
# Resolve the approved Go SDK the same way scripts/check-go-modules.sh and
# scripts/dev/tools.py do, so a bare `bash scripts/check.sh` does not depend on
# the caller's PATH (batch m342 retro R22; #359).
if ! command -v go >/dev/null 2>&1; then
  go_bin="${VERA_GO_BINARY:-}"
  if [[ -z "$go_bin" && -f /c/msys64/ucrt64/bin/go.exe ]]; then
    go_bin=/c/msys64/ucrt64/bin/go.exe
  fi
  if [[ -n "$go_bin" && -f "$go_bin" ]]; then
    go_dir="$(cd -- "$(dirname -- "$go_bin")" && pwd)"
    go_root_candidate="$(dirname -- "$go_dir")/lib/go"
    if [[ -d "$go_root_candidate" ]]; then
      export GOROOT="$go_root_candidate"
    fi
    export PATH="$go_dir:$PATH"
  fi
fi
if ! command -v go >/dev/null 2>&1; then
  printf 'Go SDK not found; set VERA_GO_BINARY or see docs/agents/development-tooling.md\n' >&2
  exit 127
fi
# The M2/M3 tests create real git worktrees; fail fast with a clear message
# instead of a per-test "git not found" error.
if ! command -v git >/dev/null 2>&1; then
  printf 'git executable not found on PATH; the Go test suite needs real git\n' >&2
  exit 127
fi
unformatted="$(gofmt -l .)"
if [[ -n "$unformatted" ]]; then
  printf 'Unformatted Go files:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
go test ./...
go build ./...
# Say whether the PG-gated tests had a DSN instead of a fixed "skip" sentence:
# a fixed sentence reads as "skipped" even on a run where they actually ran.
if [[ -n "${VERA_TEST_PG_DSN:-}${VERA_TEST_PG_APP_DSN:-}" ]]; then
  printf 'CHECKS_PASS (formatting, vet, test, build; PG DSNs set: PostgreSQL integration tests ran where a DSN is required)\n'
else
  printf 'CHECKS_PASS (formatting, vet, test, build; no PG DSN: PostgreSQL integration tests were skipped with an explicit SKIP)\n'
fi
