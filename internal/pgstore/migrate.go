// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"
)

// migrationLockID is an arbitrary fixed advisory-lock key. It only serializes
// VERA-Agent schema maintenance against itself inside one database.
const migrationLockID int64 = 0x564552414147454E // "VERAAGEN"

type migration struct {
	version    int
	statements []string
}

// migrations is the append-only schema history. Each migration is applied
// inside the Migrate transaction together with its schema_migrations row.
var migrations = []migration{
	{
		version: 1,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS agent.sessions (
				session_id uuid PRIMARY KEY,
				original_operation_id text NOT NULL,
				created_at timestamptz NOT NULL DEFAULT now()
			)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS agent_sessions_original_operation_id_uq
				ON agent.sessions (original_operation_id)`,
		},
	},
	{
		version: 2,
		statements: []string{
			`CREATE TABLE IF NOT EXISTS agent.inputs (
				original_operation_id text PRIMARY KEY,
				intent text NOT NULL,
				session_id uuid NOT NULL REFERENCES agent.sessions(session_id),
				premise_shape smallint NOT NULL,
				premise_basis text NOT NULL,
				content_kind smallint NOT NULL,
				content_text text,
				content_ref text,
				accepted_at timestamptz NOT NULL,
				CONSTRAINT agent_inputs_intent_chk CHECK (intent IN ('new_session', 'existing')),
				CONSTRAINT agent_inputs_premise_chk CHECK (premise_shape = 1 AND premise_basis <> ''),
				CONSTRAINT agent_inputs_content_chk CHECK (
					content_kind IN (1, 2)
					AND (
						(content_kind = 1 AND content_text IS NOT NULL AND content_ref IS NULL)
						OR (content_kind = 2 AND content_ref IS NOT NULL AND content_text IS NULL)
					)
				)
			)`,
			`COMMENT ON COLUMN agent.inputs.premise_shape IS 'Go-side placeholder PremiseShape enum: 1 = frozen basis (the only supported shape). Not a frozen wire number; freezing the enum may require re-mapping stored values and updating this CHECK.'`,
			`COMMENT ON COLUMN agent.inputs.content_kind IS 'Go-side placeholder ContentKind enum: 1 = body, 2 = reference. Not a frozen wire number; freezing the enum may require a migration.'`,
		},
	},
	{
		version: 3,
		statements: []string{
			`ALTER TABLE agent.sessions ADD COLUMN scope text`,
			`COMMENT ON COLUMN agent.sessions.scope IS 'Trusted scope from the session owner identity. NULL for rows created before schema v3; those rows are not included in development directory queries (list/get). New rows always carry a scope.'`,
			`CREATE INDEX agent_sessions_scope_created_idx ON agent.sessions (scope, created_at DESC, session_id DESC) WHERE scope IS NOT NULL`,
		},
	},
	{
		version: 4,
		statements: []string{
			`ALTER TABLE agent.sessions ADD COLUMN title text NOT NULL DEFAULT ''`,
			`UPDATE agent.sessions SET title = 'Session ' || left(session_id::text, 8) WHERE title = ''`,
			`ALTER TABLE agent.sessions ALTER COLUMN title DROP DEFAULT`,
			`ALTER TABLE agent.sessions ADD CONSTRAINT agent_sessions_title_chk CHECK (title <> '')`,
			`COMMENT ON COLUMN agent.sessions.title IS 'Server-generated session title: "Session " plus the first eight lowercase hex digits of session_id. Renaming is outside this batch.'`,
			`ALTER TABLE agent.inputs ADD COLUMN expired_at timestamptz`,
			`COMMENT ON COLUMN agent.inputs.expired_at IS 'Maintenance tombstone time. NULL means live. Non-NULL means lookup reports gap/expired and the same identity is refused as conflict/identity_expired; the acceptance fact is never deleted.'`,
			`CREATE INDEX agent_inputs_unexpired_accepted_idx ON agent.inputs (accepted_at) WHERE expired_at IS NULL`,
		},
	},
	{
		version: 5,
		statements: []string{
			// agent.turns is the durable conversation fact: one explicit turn of
			// one session that references one already-admitted input operation.
			// The 1:1 run is the execution fact; run_id is unique here.
			`CREATE TABLE IF NOT EXISTS agent.turns (
				turn_id uuid PRIMARY KEY,
				run_id uuid NOT NULL UNIQUE,
				session_id uuid NOT NULL REFERENCES agent.sessions(session_id),
				scope text NOT NULL,
				input_operation_id text NOT NULL,
				request_operation_id text NOT NULL,
				state text NOT NULL,
				message_id uuid NOT NULL,
				last_seq bigint NOT NULL DEFAULT 0,
				summary text NOT NULL DEFAULT '',
				created_at timestamptz NOT NULL,
				started_at timestamptz NOT NULL,
				ended_at timestamptz,
				CONSTRAINT agent_turns_state_chk CHECK (state IN ('turn-started','streaming','stopping','completed','stopped','failed','unknown')),
				CONSTRAINT agent_turns_seq_chk CHECK (last_seq >= 0),
				CONSTRAINT agent_turns_input_uq UNIQUE (session_id, input_operation_id),
				CONSTRAINT agent_turns_request_uq UNIQUE (scope, request_operation_id)
			)`,
			`CREATE INDEX IF NOT EXISTS agent_turns_session_idx ON agent.turns (session_id, created_at ASC, turn_id ASC)`,
			`COMMENT ON COLUMN agent.turns.last_seq IS 'Last assigned event seq of this run. The event log and the run state transition commit together, so the terminal event and the terminal state cannot disagree.'`,
			`COMMENT ON COLUMN agent.turns.input_operation_id IS 'Already-admitted session input operation this turn references. A turn never re-admits content; the unique (session_id, input_operation_id) constraint is the one-turn-per-input invariant.'`,
			// agent.messages holds the assistant message fact. A streaming message
			// carries no final text; completion fills text/digest/length atomically.
			`CREATE TABLE IF NOT EXISTS agent.messages (
				message_id uuid PRIMARY KEY,
				run_id uuid NOT NULL REFERENCES agent.turns(run_id),
				role text NOT NULL,
				state text NOT NULL,
				text text,
				digest text,
				length integer,
				created_at timestamptz NOT NULL,
				completed_at timestamptz,
				CONSTRAINT agent_messages_state_chk CHECK (state IN ('streaming','completed')),
				CONSTRAINT agent_messages_content_chk CHECK (
					(state = 'streaming' AND text IS NULL AND digest IS NULL AND length IS NULL AND completed_at IS NULL)
					OR (state = 'completed' AND text IS NOT NULL AND digest IS NOT NULL AND digest <> '' AND length IS NOT NULL AND length >= 0 AND completed_at IS NOT NULL)
				)
			)`,
			// agent.run_events is the per-run event log. seq is per run, starts
			// at 1 and the timeline only moves forward.
			`CREATE TABLE IF NOT EXISTS agent.run_events (
				run_id uuid NOT NULL REFERENCES agent.turns(run_id),
				scope text NOT NULL,
				seq bigint NOT NULL,
				event_id text NOT NULL,
				type text NOT NULL,
				at timestamptz NOT NULL,
				payload jsonb NOT NULL,
				PRIMARY KEY (run_id, seq),
				CONSTRAINT agent_run_events_seq_chk CHECK (seq >= 1)
			)`,
			`CREATE INDEX IF NOT EXISTS agent_run_events_at_idx ON agent.run_events (run_id, at ASC)`,
			// agent.run_stops records one idempotent Stop operation per run.
			`CREATE TABLE IF NOT EXISTS agent.run_stops (
				run_id uuid NOT NULL REFERENCES agent.turns(run_id),
				scope text NOT NULL,
				operation_id text NOT NULL,
				outcome text NOT NULL,
				requested_at timestamptz NOT NULL,
				PRIMARY KEY (run_id, operation_id),
				CONSTRAINT agent_run_stops_outcome_chk CHECK (outcome IN ('stop-requested','already-finished','stopped','stop-unknown'))
			)`,
		},
	},
	{
		version: 6,
		statements: []string{
			// agent.review_decisions is the M3 human review fact (grill D9): one
			// independent record per decision, bound to the content-addressed
			// candidate key and to the exact canonical candidate manifest. An old
			// decision is never updated when a candidate changes; the decision is
			// simply no longer bound to the new candidate key.
			`CREATE TABLE IF NOT EXISTS agent.review_decisions (
				decision_id uuid PRIMARY KEY,
				operation_id text NOT NULL,
				scope text NOT NULL,
				request_sha256 text NOT NULL,
				task_id text NOT NULL,
				baseline_commit text NOT NULL,
				repo_ref text NOT NULL,
				write_set_digest text NOT NULL,
				diff_sha256 text NOT NULL,
				manifest_sha256 text NOT NULL,
				candidate_manifest text NOT NULL,
				evidence jsonb NOT NULL,
				decision text NOT NULL,
				reason text NOT NULL DEFAULT '',
				actor text NOT NULL,
				decided_at timestamptz NOT NULL,
				record_sha256 text NOT NULL,
				CONSTRAINT agent_review_decisions_operation_uq UNIQUE (scope, operation_id),
				CONSTRAINT agent_review_decisions_decision_chk CHECK (decision IN ('accept','reject')),
				CONSTRAINT agent_review_decisions_actor_chk CHECK (actor <> ''),
				CONSTRAINT agent_review_decisions_scope_chk CHECK (scope <> '')
			)`,
			`CREATE INDEX IF NOT EXISTS agent_review_decisions_task_idx
				ON agent.review_decisions (scope, task_id, decided_at DESC, decision_id DESC)`,
			`CREATE INDEX IF NOT EXISTS agent_review_decisions_candidate_idx
				ON agent.review_decisions (scope, task_id, manifest_sha256, decided_at DESC, decision_id DESC)`,
			`COMMENT ON TABLE agent.review_decisions IS 'M3 human review decisions (grill D9). Bound to the candidate key and canonical candidate manifest; accepting a candidate never commits, pushes or deploys, and a changed candidate never reads an older decision.'`,
			`COMMENT ON COLUMN agent.review_decisions.candidate_manifest IS 'Exact canonical candidate manifest document. sha256(candidate_manifest) must equal manifest_sha256, which the candidate key covers.'`,
			`COMMENT ON COLUMN agent.review_decisions.evidence IS 'JSON array of {kind,ref} evidence references. The five mandatory human-review classes are required for an accept decision; refs are identifiers, not evidence bodies.'`,
		},
	},
	{
		version: 7,
		statements: []string{
			// Bootstrap signal_log carry (doc19 §六, 2026-12-09 approval). The
			// shared schema and the parent partitioned table are created here;
			// monthly partitions are a maintenance action
			// (vera-agent-maintain -signal-partitions), never an implicit startup
			// side effect.
			`CREATE SCHEMA IF NOT EXISTS signal`,
			`CREATE TABLE IF NOT EXISTS signal.signal_log (
				signal_id uuid NOT NULL,
				trace_id uuid NOT NULL,
				parent_signal_id uuid,
				trace_seq integer NOT NULL DEFAULT 0,
				channel_type text NOT NULL,
				source text NOT NULL,
				destination text,
				topic text,
				priority text NOT NULL,
				timestamp timestamptz NOT NULL,
				payload bytea NOT NULL,
				prev_hash bytea,
				curr_hash bytea,
				created_at timestamptz NOT NULL DEFAULT now(),
				PRIMARY KEY (signal_id, timestamp)
			) PARTITION BY RANGE (timestamp)`,
			`CREATE INDEX IF NOT EXISTS idx_signal_log_source ON signal.signal_log (source)`,
			`CREATE INDEX IF NOT EXISTS idx_signal_log_ts ON signal.signal_log (timestamp)`,
			`CREATE INDEX IF NOT EXISTS idx_signal_log_channel ON signal.signal_log (channel_type)`,
			`CREATE INDEX IF NOT EXISTS idx_signal_log_trace ON signal.signal_log (trace_id)`,
			`COMMENT ON TABLE signal.signal_log IS 'Append-only audit log (ADR-019). Monthly RANGE partitions on timestamp; partitions are created by vera-agent-maintain -signal-partitions. Bootstrap carry approved by doc19 §六 on 2026-12-09; the stage-4 中台 takeover owns the final chain/read contract.'`,
			`COMMENT ON COLUMN signal.signal_log.payload IS 'Audit-representation bytes only: IDs, types, source/destination, topic, priority, state, length, digest and similar metadata. Never prompt/completion body. The writer rejects forbidden envelope keys and secret-shaped bytes (ADR-062/ADR-091) before anything is written.'`,
			`COMMENT ON COLUMN signal.signal_log.trace_seq IS 'Per-trace sequence (ADR-024): starts at 1 and increases by one per appended signal of the same trace. 0 is the legacy backfill default only; the writer never assigns 0.'`,
			`COMMENT ON COLUMN signal.signal_log.prev_hash IS 'ADR-019 chain: the previous link curr_hash in receive order; NULL only for the first link of the chain.'`,
			`COMMENT ON COLUMN signal.signal_log.curr_hash IS 'ADR-019 chain: sha256 over the four fields in ADR-019 order, each prefixed by an 8-byte big-endian length (doc19 §六 bootstrap encoding); authoritative implementation: internal/signallog ChainHash.'`,
			`COMMENT ON COLUMN signal.signal_log.created_at IS 'Receive-order key for the global bootstrap chain. The writer keeps it strictly increasing, so ORDER BY created_at is an exact chain order.'`,
		},
	},
	{
		version: 8,
		statements: []string{
			// Bootstrap exec-layer carry (doc19 §六, 2026-12-10 approval). This
			// is the second shared schema after `signal`: the exec layer tables
			// are created here and are written by vera-agent (the supervisor
			// owns task_plans status; workers only append task_steps). The
			// stage-4 中台 takeover owns the final referential-integrity
			// contract.
			//
			// Bootstrap boundary, stated honestly: doc19 §七 declares
			// project_id -> projects(project_id), project_task_id ->
			// project_tasks(task_id) and owner_subject_id ->
			// subjects(subject_id). The agent bootstrap library has none of
			// those middle-platform tables, so this migration keeps the column
			// shapes but deliberately declares NO cross-schema foreign key: a
			// foreign key here would fail to create. The only enforced reference
			// is the intra-schema task_steps.plan_id -> task_plans.plan_id.
			// bootstrap callers pass placeholder project/subject identities
			// until the stage-4 review decides the real ownership.
			`CREATE SCHEMA IF NOT EXISTS exec`,
			`CREATE TABLE IF NOT EXISTS exec.task_plans (
				plan_id uuid PRIMARY KEY,
				project_id uuid NOT NULL,
				project_task_id uuid,
				owner_subject_id text NOT NULL,
				assignee_id uuid,
				goal text NOT NULL,
				status text NOT NULL DEFAULT 'draft',
				created_at timestamptz NOT NULL DEFAULT now(),
				updated_at timestamptz NOT NULL DEFAULT now(),
				CONSTRAINT exec_task_plans_status_chk CHECK (status IN ('draft','approved','in_progress','completed','failed','cancelled')),
				CONSTRAINT exec_task_plans_goal_chk CHECK (goal <> '')
			)`,
			`COMMENT ON TABLE exec.task_plans IS 'Bootstrap exec-layer plan (doc19 §六 2026-12-10 approval; doc19 §七 shape). Bootstrap carry: project_id/project_task_id/owner_subject_id keep the §七 column shapes but have no foreign key because the agent library has no projects/subjects tables yet. Stage-4 中台 takeover owns the final contract.'`,
			`COMMENT ON COLUMN exec.task_plans.status IS 'Frozen doc19 §六/§七 vocabulary: draft/approved/in_progress/completed/failed/cancelled. Only the supervisor writes this column (internal/execstore.UpdatePlanStatus is the single writable plan path).'`,
			`COMMENT ON COLUMN exec.task_plans.project_id IS 'doc19 §七 declares REFERENCES projects(project_id). Deliberately unenforced during bootstrap (no projects table in the agent library); stage-4 中台 takeover decides the final reference.'`,
			`COMMENT ON COLUMN exec.task_plans.owner_subject_id IS 'doc19 §七 declares REFERENCES subjects(subject_id). Deliberately unenforced during bootstrap (no subjects table in the agent library); stage-4 中台 takeover decides the final reference.'`,
			// The UNIQUE (plan_id, seq) constraint already builds the same
			// btree index on (plan_id, seq), so no separate CREATE INDEX is
			// declared here (a duplicate index would only add write cost).
			`CREATE TABLE IF NOT EXISTS exec.task_steps (
				step_id uuid PRIMARY KEY,
				plan_id uuid NOT NULL REFERENCES exec.task_plans(plan_id),
				seq integer NOT NULL,
				description text NOT NULL,
				status text NOT NULL DEFAULT 'pending',
				result jsonb,
				updated_at timestamptz NOT NULL DEFAULT now(),
				CONSTRAINT exec_task_steps_plan_seq_uq UNIQUE (plan_id, seq),
				CONSTRAINT exec_task_steps_seq_chk CHECK (seq >= 1),
				CONSTRAINT exec_task_steps_status_chk CHECK (status IN ('pending','in_progress','done','failed','skipped'))
			)`,
			`COMMENT ON TABLE exec.task_steps IS 'Bootstrap exec-layer step log (doc19 §六 2026-12-10 approval; doc19 §七 shape). Append-only: the only writable path is internal/execstore.AppendStep, which assigns a contiguous seq; there is no UPDATE or DELETE path for a step in this library.'`,
			`COMMENT ON COLUMN exec.task_steps.seq IS 'Contiguous per-plan step sequence: AppendStep assigns MAX(seq)+1 under a per-plan advisory lock keyed by the canonical plan id text, starting at 1. UNIQUE (plan_id, seq) is the durable invariant.'`,
			`COMMENT ON COLUMN exec.task_steps.status IS 'Frozen doc19 §六/§七 vocabulary: pending/in_progress/done/failed/skipped. A step row is never updated in place by this library; AppendStep only appends new rows.'`,
		},
	},
	{
		version: 9,
		statements: []string{
			// Mutable session titles. The first-input path derives the initial
			// title from the admitted body and a user rename replaces it, so the
			// row carries which component set it, a monotonically increasing
			// version for compare-and-swap writers and the last update time.
			// Existing rows are backfilled as server/0 by the column defaults;
			// their update time is their creation time.
			`ALTER TABLE agent.sessions ADD COLUMN title_source text NOT NULL DEFAULT 'server'`,
			`ALTER TABLE agent.sessions ADD COLUMN title_version integer NOT NULL DEFAULT 0`,
			`ALTER TABLE agent.sessions ADD COLUMN title_updated_at timestamptz NOT NULL DEFAULT now()`,
			`UPDATE agent.sessions SET title_updated_at = created_at`,
			`ALTER TABLE agent.sessions ADD CONSTRAINT agent_sessions_title_source_chk CHECK (title_source IN ('server','auto','llm','user'))`,
			`ALTER TABLE agent.sessions ADD CONSTRAINT agent_sessions_title_version_chk CHECK (title_version >= 0)`,
			`ALTER TABLE agent.sessions DROP CONSTRAINT agent_sessions_title_chk`,
			`ALTER TABLE agent.sessions ADD CONSTRAINT agent_sessions_title_chk CHECK (title <> '' AND char_length(title) <= 80)`,
			`COMMENT ON COLUMN agent.sessions.title IS 'Current session title. Set by the first-input auto title (source=auto), an explicit user rename (source=user) or the server-generated fallback/backfill (source=server); source=llm is reserved for a later model titling step. 1-80 characters, no control characters.'`,
			`COMMENT ON COLUMN agent.sessions.title_source IS 'Closed vocabulary: server, auto, llm, user. Identifies the component that last set title.'`,
			`COMMENT ON COLUMN agent.sessions.title_version IS 'Starts at 0 and increments atomically by one on every title change. Optional compare-and-swap precondition for optimistic writers.'`,
			`COMMENT ON COLUMN agent.sessions.title_updated_at IS 'Write time of the current title. For a session created together with its first input this equals created_at.'`,
		},
	},
	{
		version: 10,
		statements: []string{
			// ExecutionJournal EJ-1 (design v3 §4.1). Pure addition: new
			// agent.journal_* tables only; no existing table, row or grant is
			// touched. journal_facts is append-only and receives no UPDATE/DELETE
			// grant; the terminal uniqueness invariant is enforced by DDL, not
			// only by the service predicate.
			`CREATE TABLE IF NOT EXISTS agent.journal_owners (
				scope text PRIMARY KEY,
				epoch bigint NOT NULL DEFAULT 0,
				holder text NOT NULL,
				updated_at timestamptz NOT NULL DEFAULT now(),
				CONSTRAINT journal_owners_epoch_chk CHECK (epoch >= 0),
				CONSTRAINT journal_owners_scope_chk CHECK (scope <> '')
			)`,
			`COMMENT ON TABLE agent.journal_owners IS 'ExecutionJournal scope ownership epoch (D8). AcquireOwner holds a session advisory lock on a dedicated connection and advances epoch in this table; every write command checks its fence against epoch with FOR SHARE.'`,
			`CREATE TABLE IF NOT EXISTS agent.journal_traces (
				trace_id uuid PRIMARY KEY,
				next_ordinal bigint NOT NULL DEFAULT 1,
				created_at timestamptz NOT NULL DEFAULT now(),
				CONSTRAINT journal_traces_ordinal_chk CHECK (next_ordinal >= 1)
			)`,
			`COMMENT ON TABLE agent.journal_traces IS 'ExecutionJournal audit traces. The per-trace row lock serializes outbox ordinal and parent-signal assignment; next_ordinal is the next ordinal to allocate.'`,
			`CREATE TABLE IF NOT EXISTS agent.journal_streams (
				stream_id uuid PRIMARY KEY,
				kind text NOT NULL,
				scope text NOT NULL,
				session_id uuid,
				turn_id uuid,
				run_id uuid,
				message_id uuid,
				external_key text,
				request_operation_id text,
				input_operation_id text,
				trace_id uuid NOT NULL REFERENCES agent.journal_traces(trace_id),
				state text NOT NULL,
				last_seq bigint NOT NULL DEFAULT 0,
				terminal_seq bigint,
				owner_epoch bigint NOT NULL,
				summary text NOT NULL DEFAULT '',
				created_at timestamptz NOT NULL,
				started_at timestamptz NOT NULL,
				ended_at timestamptz,
				request_sha256 text NOT NULL,
				CONSTRAINT journal_streams_kind_chk CHECK (kind IN ('run','case')),
				CONSTRAINT journal_streams_scope_chk CHECK (scope <> ''),
				CONSTRAINT journal_streams_seq_chk CHECK (last_seq >= 0),
				CONSTRAINT journal_streams_terminal_seq_chk CHECK (terminal_seq IS NULL OR terminal_seq >= 1),
				CONSTRAINT journal_streams_owner_epoch_chk CHECK (owner_epoch >= 0),
				CONSTRAINT journal_streams_request_sha_chk CHECK (request_sha256 <> ''),
				CONSTRAINT journal_streams_kind_identity_chk CHECK (
					(kind = 'run' AND session_id IS NOT NULL AND input_operation_id IS NOT NULL
						AND request_operation_id IS NOT NULL)
					OR
					(kind = 'case' AND external_key IS NOT NULL AND external_key <> ''
						AND input_operation_id IS NULL AND request_operation_id IS NULL)
				),
				CONSTRAINT journal_streams_state_kind_chk CHECK (
					(kind = 'run' AND state IN ('turn-started','streaming','stopping','completed','stopped','failed','unknown'))
					OR
					(kind = 'case' AND state = '' AND terminal_seq IS NULL)
				)
			)`,
			`COMMENT ON TABLE agent.journal_streams IS 'ExecutionJournal stream aggregate: run streams carry the run state machine, case streams are append-only with empty state. Run identity uses (session_id,input_operation_id) and (scope,request_operation_id); case identity uses (scope,external_key).'`,
			`CREATE TABLE IF NOT EXISTS agent.journal_facts (
				stream_id uuid NOT NULL REFERENCES agent.journal_streams(stream_id),
				seq bigint NOT NULL,
				fact_id text NOT NULL,
				kind text NOT NULL,
				at timestamptz NOT NULL,
				payload jsonb NOT NULL DEFAULT '{}'::jsonb,
				evidence jsonb NOT NULL DEFAULT '[]'::jsonb,
				PRIMARY KEY (stream_id, seq),
				CONSTRAINT journal_facts_seq_chk CHECK (seq >= 1),
				CONSTRAINT journal_facts_kind_chk CHECK (kind <> ''),
				CONSTRAINT journal_facts_fact_id_uq UNIQUE (fact_id),
				CONSTRAINT journal_facts_payload_chk CHECK (jsonb_typeof(payload) = 'object'),
				CONSTRAINT journal_facts_evidence_chk CHECK (jsonb_typeof(evidence) = 'array')
			)`,
			`COMMENT ON TABLE agent.journal_facts IS 'ExecutionJournal append-only authoritative fact log. Rows are INSERT-only (no UPDATE/DELETE grant for the app role); audit_event_id in payload is written once, at INSERT, by the journal transaction.'`,
			`CREATE UNIQUE INDEX journal_one_terminal_fact_uq
				ON agent.journal_facts (stream_id)
				WHERE kind IN ('run.completed','run.stopped','run.failed','run.unknown')`,
			`CREATE TABLE IF NOT EXISTS agent.journal_ops (
				stream_id uuid NOT NULL REFERENCES agent.journal_streams(stream_id),
				op_kind text NOT NULL,
				op_key text NOT NULL,
				request_sha256 text NOT NULL,
				result jsonb NOT NULL,
				fact_seq bigint,
				created_at timestamptz NOT NULL,
				PRIMARY KEY (stream_id, op_kind, op_key),
				CONSTRAINT journal_ops_kind_chk CHECK (op_kind IN ('record','finish','stop')),
				CONSTRAINT journal_ops_key_chk CHECK (op_key <> ''),
				CONSTRAINT journal_ops_sha_chk CHECK (request_sha256 <> ''),
				CONSTRAINT journal_ops_fact_fk FOREIGN KEY (stream_id, fact_seq)
					REFERENCES agent.journal_facts (stream_id, seq)
			)`,
			`COMMENT ON TABLE agent.journal_ops IS 'ExecutionJournal idempotency receipts for Record, Finish and RequestStop. Same op key with the same request digest replays the stored result; a different digest is a conflict.'`,
			`CREATE TABLE IF NOT EXISTS agent.journal_outbox (
				outbox_id uuid PRIMARY KEY,
				trace_id uuid NOT NULL REFERENCES agent.journal_traces(trace_id),
				ordinal bigint NOT NULL,
				projection text NOT NULL,
				signal_id uuid NOT NULL,
				signal_ts timestamptz NOT NULL,
				parent_signal_id uuid,
				stream_id uuid NOT NULL REFERENCES agent.journal_streams(stream_id),
				fact_seq bigint NOT NULL,
				channel_type text NOT NULL,
				source text NOT NULL,
				destination text NOT NULL DEFAULT '',
				topic text NOT NULL DEFAULT '',
				priority text NOT NULL,
				signal_payload jsonb NOT NULL,
				delivered_at timestamptz,
				attempts integer NOT NULL DEFAULT 0,
				next_attempt_at timestamptz NOT NULL DEFAULT now(),
				last_error_class text NOT NULL DEFAULT '',
				created_at timestamptz NOT NULL DEFAULT now(),
				CONSTRAINT journal_outbox_ordinal_chk CHECK (ordinal >= 1),
				CONSTRAINT journal_outbox_attempts_chk CHECK (attempts >= 0),
				CONSTRAINT journal_outbox_payload_chk CHECK (jsonb_typeof(signal_payload) = 'object'),
				CONSTRAINT journal_outbox_projection_uq UNIQUE (stream_id, fact_seq, projection),
				CONSTRAINT journal_outbox_trace_ordinal_uq UNIQUE (trace_id, ordinal),
				CONSTRAINT journal_outbox_signal_uq UNIQUE (signal_id),
				CONSTRAINT journal_outbox_fact_fk FOREIGN KEY (stream_id, fact_seq)
					REFERENCES agent.journal_facts (stream_id, seq)
			)`,
			`CREATE INDEX journal_outbox_pending_idx
				ON agent.journal_outbox (trace_id, ordinal)
				WHERE delivered_at IS NULL`,
			`COMMENT ON TABLE agent.journal_outbox IS 'ExecutionJournal audit intent written in the same transaction as its fact. The complete normalized Signal input (signal_id, signal_ts, parent, envelope, payload) is frozen at commit and re-encoded identically on every redelivery.'`,
			`CREATE UNIQUE INDEX journal_run_input_uq
				ON agent.journal_streams (session_id, input_operation_id) WHERE kind = 'run'`,
			`CREATE UNIQUE INDEX journal_run_request_uq
				ON agent.journal_streams (scope, request_operation_id) WHERE kind = 'run'`,
			`CREATE UNIQUE INDEX journal_case_external_uq
				ON agent.journal_streams (scope, external_key) WHERE kind = 'case'`,
			`CREATE INDEX journal_streams_scope_idx
				ON agent.journal_streams (scope, created_at ASC, stream_id ASC)`,
			`ALTER TABLE agent.journal_streams
				ADD CONSTRAINT journal_stream_terminal_fk
				FOREIGN KEY (stream_id, terminal_seq) REFERENCES agent.journal_facts (stream_id, seq)`,
			`ALTER TABLE agent.journal_streams
				ADD CONSTRAINT journal_stream_terminal_chk
				CHECK ((state IN ('completed','stopped','failed','unknown')) = (terminal_seq IS NOT NULL))`,
			`COMMENT ON CONSTRAINT journal_stream_terminal_fk ON agent.journal_streams IS 'terminal_seq points at a committed fact of this same stream; the fact is inserted before the stream UPDATE.'`,
			`COMMENT ON CONSTRAINT journal_stream_terminal_chk ON agent.journal_streams IS 'Terminal state and terminal_seq are set or absent together; combined with journal_one_terminal_fact_uq this makes a second terminal fact impossible at the DDL layer.'`,
		},
	},
	{
		version: 11,
		statements: []string{
			// ExecutionJournal EJ-3: ControlledChange M3 domain rows. These are
			// the same-transaction read-model rows of the task case stream: the
			// PostgreSQL ControlledChange adapter writes them together with the
			// case facts/outbox via TxJournal.AppendCaseTx, so there is one commit
			// point. Pure addition; no existing table is altered.
			`CREATE TABLE IF NOT EXISTS agent.cc_tasks (
				task_id text NOT NULL,
				generation bigint NOT NULL,
				scope text NOT NULL,
				target_repo text NOT NULL,
				repo_ref text NOT NULL,
				baseline_commit text NOT NULL,
				write_set_digest text NOT NULL,
				tiers text NOT NULL,
				trace_id uuid NOT NULL REFERENCES agent.journal_traces(trace_id),
				opened_at timestamptz NOT NULL,
				closed_at timestamptz,
				close_reason text NOT NULL DEFAULT '',
				latest_run_id text NOT NULL DEFAULT '',
				latest_operation_id text NOT NULL DEFAULT '',
				gate jsonb NOT NULL DEFAULT '{}'::jsonb,
				state text NOT NULL,
				PRIMARY KEY (task_id, generation),
				CONSTRAINT cc_tasks_state_chk CHECK (state IN ('open','closed')),
				CONSTRAINT cc_tasks_open_closed_chk CHECK ((state = 'open') = (closed_at IS NULL)),
				CONSTRAINT cc_tasks_generation_chk CHECK (generation >= 1),
				CONSTRAINT cc_tasks_task_chk CHECK (task_id <> ''),
				CONSTRAINT cc_tasks_scope_chk CHECK (scope <> ''),
				CONSTRAINT cc_tasks_gate_object_chk CHECK (jsonb_typeof(gate) = 'object')
			)`,
			`CREATE UNIQUE INDEX cc_tasks_open_uq ON agent.cc_tasks (task_id) WHERE state = 'open'`,
			`COMMENT ON TABLE agent.cc_tasks IS 'ControlledChange M3 task/gate domain rows, written in the same transaction as the task case-stream facts (task.opened/task.closed/gate.transitioned). Not a second journal: the ExecutionJournal case facts are the durable authority and these rows are the same-commit domain read model.'`,
			`CREATE TABLE IF NOT EXISTS agent.cc_evidence (
				task_id text NOT NULL,
				generation bigint NOT NULL,
				sequence bigint NOT NULL,
				kind text NOT NULL,
				record_sha256 text NOT NULL,
				record text NOT NULL,
				recorded_at timestamptz NOT NULL,
				PRIMARY KEY (task_id, generation, sequence),
				CONSTRAINT cc_evidence_kind_chk CHECK (kind IN ('precheck','verification')),
				CONSTRAINT cc_evidence_seq_chk CHECK (sequence >= 1),
				CONSTRAINT cc_evidence_record_uq UNIQUE (task_id, generation, record_sha256),
				CONSTRAINT cc_evidence_record_chk CHECK (record <> '')
			)`,
			`COMMENT ON TABLE agent.cc_evidence IS 'ControlledChange append-only evidence records (exact canonical EvidenceRecord JSON incl. document content, stored as text so the record digest stays exact), written in the same transaction as the evidence.recorded case fact. The journal fact carries only the digest summary and opaque refs; the document body stays here.'`,
			`CREATE TABLE IF NOT EXISTS agent.cc_review_bindings (
				decision_id uuid PRIMARY KEY,
				task_id text NOT NULL,
				generation bigint NOT NULL,
				operation_id text NOT NULL,
				record_sha256 text NOT NULL,
				binding jsonb NOT NULL,
				recorded_at timestamptz NOT NULL,
				CONSTRAINT cc_review_bindings_binding_object_chk CHECK (jsonb_typeof(binding) = 'object'),
				CONSTRAINT cc_review_bindings_op_uq UNIQUE (task_id, generation, operation_id)
			)`,
			`CREATE INDEX cc_review_bindings_task_idx ON agent.cc_review_bindings (task_id, generation)`,
			`COMMENT ON TABLE agent.cc_review_bindings IS 'ControlledChange review bindings written in the same transaction as the agent.review_decisions row and the review.decided case fact. ReviewBindings reads are rebuildable from the committed case facts; this table is the same-commit domain projection.'`,
		},
	},
	{
		version: 12,
		statements: []string{
			// ExecutionJournal EJ-3 follow-up: scope-isolate the ControlledChange
			// domain rows. v11 is kept byte-for-byte as originally shipped; this
			// migration upgrades existing v11 databases in place:
			//   cc_tasks PK/open uniqueness become (scope, task_id[, generation]);
			//   cc_evidence/cc_review_bindings gain scope backfilled from the
			//   owning cc_tasks row (task_id, generation), then their PK/UQ/index
			//   are rebuilt with scope. All old rows are preserved.
			`ALTER TABLE agent.cc_tasks DROP CONSTRAINT IF EXISTS cc_tasks_pkey`,
			`ALTER TABLE agent.cc_tasks ADD CONSTRAINT cc_tasks_pkey PRIMARY KEY (scope, task_id, generation)`,
			`DROP INDEX IF EXISTS agent.cc_tasks_open_uq`,
			`CREATE UNIQUE INDEX cc_tasks_open_uq ON agent.cc_tasks (scope, task_id) WHERE state = 'open'`,
			`COMMENT ON TABLE agent.cc_tasks IS 'ControlledChange M3 task/gate domain rows, written in the same transaction as the task case-stream facts (task.opened/task.closed/gate.transitioned). Not a second journal: the ExecutionJournal case facts are the durable authority and these rows are the same-commit domain read model. Identity and the one-open-task uniqueness are scoped by the trusted access scope (scope, task_id).'`,
			`ALTER TABLE agent.cc_evidence ADD COLUMN IF NOT EXISTS scope text`,
			`UPDATE agent.cc_evidence e SET scope = t.scope FROM agent.cc_tasks t
				WHERE e.scope IS NULL AND t.task_id = e.task_id AND t.generation = e.generation`,
			// Old v11 had no FK from cc_evidence to cc_tasks: rows orphaned by a
			// test/maintenance truncation of journal_traces CASCADE (or a direct
			// cc_tasks cleanup) remain. Recover their scope from the surviving
			// evidence.recorded case fact when possible (the fact's case stream
			// carries the trusted scope; task_id/generation/sequence/record_sha
			// identify the row). Rows that cannot be attributed are preserved in a
			// non-empty per-task quarantine scope instead of failing the upgrade.
			`UPDATE agent.cc_evidence e SET scope = s.scope
				FROM agent.journal_facts f
				JOIN agent.journal_streams s ON s.stream_id = f.stream_id
				WHERE e.scope IS NULL AND s.kind = 'case' AND f.kind = 'evidence.recorded'
				  AND f.payload->>'task_id' = e.task_id
				  AND f.payload->>'generation' = e.generation::text
				  AND f.payload->>'sequence' = e.sequence::text
				  AND f.payload->>'record_sha256' = e.record_sha256`,
			`UPDATE agent.cc_evidence SET scope = 'legacy-orphan:' || task_id WHERE scope IS NULL`,
			`ALTER TABLE agent.cc_evidence ALTER COLUMN scope SET NOT NULL`,
			`DO $$ BEGIN
				IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'agent.cc_evidence'::regclass AND conname = 'cc_evidence_scope_chk') THEN
					ALTER TABLE agent.cc_evidence ADD CONSTRAINT cc_evidence_scope_chk CHECK (scope <> '');
				END IF;
			END $$`,
			`ALTER TABLE agent.cc_evidence DROP CONSTRAINT IF EXISTS cc_evidence_pkey`,
			`ALTER TABLE agent.cc_evidence ADD CONSTRAINT cc_evidence_pkey PRIMARY KEY (scope, task_id, generation, sequence)`,
			`ALTER TABLE agent.cc_evidence DROP CONSTRAINT IF EXISTS cc_evidence_record_uq`,
			`ALTER TABLE agent.cc_evidence ADD CONSTRAINT cc_evidence_record_uq UNIQUE (scope, task_id, generation, record_sha256)`,
			`COMMENT ON TABLE agent.cc_evidence IS 'ControlledChange append-only evidence records (exact canonical EvidenceRecord JSON incl. document content, stored as text so the record digest stays exact), written in the same transaction as the evidence.recorded case fact. The journal fact carries only the digest summary and opaque refs; the document body stays here. Evidence chains are keyed by the trusted access scope (scope, task_id, generation, sequence).'`,
			`ALTER TABLE agent.cc_review_bindings ADD COLUMN IF NOT EXISTS scope text`,
			`UPDATE agent.cc_review_bindings b SET scope = t.scope FROM agent.cc_tasks t
				WHERE b.scope IS NULL AND t.task_id = b.task_id AND t.generation = b.generation`,
			// Same orphan handling for review bindings: recover from the
			// review.decided case fact when its stream survived, else quarantine
			// per task_id. No row is deleted and the NOT NULL/CHECK always holds.
			`UPDATE agent.cc_review_bindings b SET scope = s.scope
				FROM agent.journal_facts f
				JOIN agent.journal_streams s ON s.stream_id = f.stream_id
				WHERE b.scope IS NULL AND s.kind = 'case' AND f.kind = 'review.decided'
				  AND f.payload->>'task_id' = b.task_id
				  AND f.payload->>'generation' = b.generation::text
				  AND f.payload->>'operation_id' = b.operation_id
				  AND f.payload->>'decision_id' = b.decision_id::text`,
			`UPDATE agent.cc_review_bindings SET scope = 'legacy-orphan:' || task_id WHERE scope IS NULL`,
			`ALTER TABLE agent.cc_review_bindings ALTER COLUMN scope SET NOT NULL`,
			`DO $$ BEGIN
				IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'agent.cc_review_bindings'::regclass AND conname = 'cc_review_bindings_scope_chk') THEN
					ALTER TABLE agent.cc_review_bindings ADD CONSTRAINT cc_review_bindings_scope_chk CHECK (scope <> '');
				END IF;
			END $$`,
			`ALTER TABLE agent.cc_review_bindings DROP CONSTRAINT IF EXISTS cc_review_bindings_op_uq`,
			`ALTER TABLE agent.cc_review_bindings ADD CONSTRAINT cc_review_bindings_op_uq UNIQUE (scope, task_id, generation, operation_id)`,
			`DROP INDEX IF EXISTS agent.cc_review_bindings_task_idx`,
			`CREATE INDEX cc_review_bindings_task_idx ON agent.cc_review_bindings (scope, task_id, generation)`,
			`COMMENT ON TABLE agent.cc_review_bindings IS 'ControlledChange review bindings written in the same transaction as the agent.review_decisions row and the review.decided case fact. ReviewBindings reads are rebuildable from the committed case facts; this table is the same-commit domain projection, keyed by the trusted access scope (scope, task_id, generation, operation_id).'`,
		},
	},
	{
		version: 13,
		statements: []string{
			// ExecutionJournal EJ-3 errata / C4 minimal run recovery (D-5):
			// pure additive nullable column recording the TraceSpec.ParentSignalID
			// given when a trace is created. A new-epoch continuation trace has
			// no outbox rows yet, so its first projected fact's outbox row takes
			// this parent; once the trace has an outbox row the per-trace tail
			// chain is unchanged. Old rows keep NULL and old traces behave as
			// before (their first outbox row has no parent).
			`ALTER TABLE agent.journal_traces ADD COLUMN IF NOT EXISTS parent_signal_id uuid`,
			`COMMENT ON COLUMN agent.journal_traces.parent_signal_id IS 'Optional causal parent signal given at trace creation (TraceSpec.ParentSignalID). Used only for the first outbox row of a trace that has no outbox row yet; NULL preserves the legacy no-parent first signal behavior.'`,
		},
	},
}

// Migrate applies pending schema migrations under an advisory lock and records
// each applied version. It is an explicit maintenance action: startup code must
// call it only from the maintenance command, never as part of normal admission.
func (p *Pool) Migrate(ctx context.Context) error {
	if p.pool == nil {
		return ErrNotConnected
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin: %v", ErrConnect, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLockID); err != nil {
		return fmt.Errorf("pgstore: acquire migration lock: %w", err)
	}
	if _, err := tx.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS agent"); err != nil {
		return fmt.Errorf("pgstore: create schema: %w", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS agent.schema_migrations (
		version integer PRIMARY KEY,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return fmt.Errorf("pgstore: create version table: %w", err)
	}

	var current int
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM agent.schema_migrations").Scan(&current); err != nil {
		return fmt.Errorf("pgstore: read schema version: %w", err)
	}
	if current > SchemaVersion {
		return fmt.Errorf("%w: database at version %d, binary supports %d", ErrSchemaVersionMismatch, current, SchemaVersion)
	}

	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		for _, stmt := range m.statements {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("pgstore: apply migration %d: %w", m.version, err)
			}
		}
		if _, err := tx.Exec(ctx, "INSERT INTO agent.schema_migrations (version) VALUES ($1)", m.version); err != nil {
			return fmt.Errorf("pgstore: record migration %d: %w", m.version, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("pgstore: commit migration: %w", err)
	}
	return nil
}
