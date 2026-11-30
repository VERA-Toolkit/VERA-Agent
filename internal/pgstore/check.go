// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// checkVersionSQL is the only query Check issues. It must remain a single
// SELECT: Check performs no DDL and no migration. This const is referenced by
// an offline test that asserts the query is read-only.
const checkVersionSQL = "SELECT version FROM agent.schema_migrations ORDER BY version DESC LIMIT 1"

// Check verifies, at admission time, that the pool can reach the database and
// that the database schema is exactly SchemaVersion. It performs no DDL and no
// migration: a missing or mismatched schema is an error, not a reason to create
// or repair it. Passing Check only means the persistence layer is ready; it
// does not mean the Agent has started any work.
func (p *Pool) Check(ctx context.Context) error {
	if p.pool == nil {
		return ErrNotConnected
	}
	if err := p.pool.Ping(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrConnect, err)
	}

	var version int
	err := p.pool.QueryRow(ctx, checkVersionSQL).Scan(&version)
	if err != nil {
		return classifyCheckError(err)
	}
	if version != SchemaVersion {
		return fmt.Errorf("%w: database at version %d, binary requires %d", ErrSchemaVersionMismatch, version, SchemaVersion)
	}
	return nil
}

func classifyCheckError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: no schema version row", ErrNotMigrated)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "42501": // insufficient_privilege
			return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		case "42P01", "3F000": // undefined_table, invalid_schema_name
			return fmt.Errorf("%w: %v", ErrNotMigrated, err)
		}
	}
	return fmt.Errorf("pgstore: check schema version: %w", err)
}
