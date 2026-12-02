# Changelog

## Unreleased

- The session-input HTTP contract: L1 wire with `/health` (instance, schema version, zero-call counters),
  contract-shaped receipts with session titles, `created/replayed/listed/found/
  accepted/gap/refused/unknown` outcomes, 200 gaps instead of 404.
- Trusted wiring: per-request `X-VERA-Agent-Instance` binding, Host allowlist
  from the actual listen address, and an owner-injected access file re-read on
  every request (`access_missing`/`access_expired`).
- Schema v4: server-generated session title and `agent.inputs.expired_at`;
  maintenance `expire --older-than <duration>` marks old inputs expired without
  deleting them, and lookup reports `gap/expired` while the same identity is
  refused as `conflict/identity_expired`.
