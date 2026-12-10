#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export GOTOOLCHAIN=local
export GOWORK=off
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
