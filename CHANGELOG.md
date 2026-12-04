# Changelog

## Unreleased

- Add the M1 turn/run skeleton (`internal/runflow`): explicit turn start that
  references an already-admitted input operation (idempotent; one turn per
  input), a run state machine (turn-started/streaming/stopping/completed/
  stopped/failed/unknown), a per-run monotonic SSE event stream with bounded
  replay, an idempotent Stop that reports stop-requested / already-finished /
  stopped / stop-unknown honestly, and durable turn/message facts. The
  development host exposes the corresponding routes; reads never call a model,
  Router or tool. M1-A1 uses a deterministic fake model and fake Router only.
- Schema v5: `agent.turns`, `agent.messages`, `agent.run_events` and
  `agent.run_stops` persist the turn/run facts, including a stop-operation fact
  used for idempotent Stop replay. A process restart marks open runs unknown
  instead of leaving them streaming.
- Sessions are now formed only together with their first input. `POST /sessions`
  is withdrawn and always answers `422 unsupported/unsupported_kind` without
  touching the store; the new `POST /sessions/inputs` creates the session and
  admits the first input in one transaction and answers a `kind=session-input`
  receipt with `target.mode=new` and the new `session.session_id`. The request
  may state `target: {"mode": "new"}` explicitly; an omitted target means the
  same, and any other mode is refused with `400 invalid`. Replaying the
  same operation id returns the same session and receipt, and concurrent first
  inputs with one operation id commit exactly one session through the unique
  identity constraint. A failed first input leaves neither a session nor an
  input behind.
- Add a single-user SQLite bootstrap backend (`internal/sqlitestore`) behind a
  dialect-neutral store seam (`internal/store`). Set `VERA_AGENT_SQLITE_PATH` to
  choose the file (default `./vera-agent.db`); the bootstrap schema is created on
  first open.
- Startup no longer requires `VERA_AGENT_PG_DSN`. Without it, `vera-agent-dev`
  and `vera-agent-maintain` use the SQLite bootstrap store instead of refusing to
  start; with it, the PostgreSQL path is unchanged. The bootstrap store is
  single-user, non-production and never an acceptance anchor.
- Receipts and lookup evidence from the bootstrap backend carry
  `acceptance.stored_in` / `source` = `agent-sqlite-bootstrap` with schema
  version `1`. The PostgreSQL path keeps `agent-postgres` with schema version
  `5`, so a consumer can always tell which backend produced a fact.
- The session-input HTTP host now requires an explicit persistence source label;
  it no longer defaults a missing label to `agent-postgres`.
- The bootstrap store's `Close` is safe to call concurrently and more than once.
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
