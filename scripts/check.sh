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
printf 'CHECKS_PASS (formatting, vet, test, build; PostgreSQL integration tests skip without VERA_TEST_PG_DSN/VERA_TEST_PG_APP_DSN)\n'
