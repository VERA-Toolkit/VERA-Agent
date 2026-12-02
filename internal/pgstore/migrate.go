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
