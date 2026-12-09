// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// Error identities returned by this package. Callers classify failures with
// errors.Is; the driver text is never the contract.
var (
	// ErrNotConnected means the writer has no database handle.
	ErrNotConnected = errors.New("signallog: not connected")
	// ErrInvalidSignal means a required envelope field is missing or outside
	// the frozen vocabulary (for example an unknown priority).
	ErrInvalidSignal = errors.New("signallog: invalid signal")
	// ErrPayloadRejected means the payload is not an audit representation, or
	// it looks like it carries body text or a secret. Nothing is written.
	ErrPayloadRejected = errors.New("signallog: payload rejected")
	// ErrNoPartition means signal.signal_log has no monthly partition covering
	// the signal timestamp. The maintenance command creates the current and the
	// next month partition; older or future months need an explicit partition.
	ErrNoPartition = errors.New("signallog: no monthly partition covers the signal timestamp")
	// ErrDuplicateSignal means the (signal_id, timestamp) row already exists.
	// signal_id is the idempotent dedupe key, so this is not retried with a new
	// identifier.
	ErrDuplicateSignal = errors.New("signallog: signal already recorded")
	// ErrStore means the database rejected the append for a reason without its
	// own identity, or the connection failed.
	ErrStore = errors.New("signallog: store failed")
)

// classifyAppendError maps a statement error to exactly one identity. The only
// retry-safe case is a duplicate signal: retrying the same envelope is refused
// again, so a caller that retries must first reconcile by signal_id.
func classifyAppendError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return fmt.Errorf("%w: %v", ErrDuplicateSignal, err)
		case "23514": // check_violation; a partitioned parent reports a missing
			// partition as 23514 "no partition of relation ... found for row".
			if strings.Contains(strings.ToLower(pgErr.Message), "no partition") {
				return fmt.Errorf("%w: %v", ErrNoPartition, err)
			}
			return fmt.Errorf("%w: %v", ErrStore, err)
		case "42P01", "3F000": // undefined_table, invalid_schema_name
			return fmt.Errorf("%w: signal.signal_log is not migrated: %v", ErrStore, err)
		case "42501": // insufficient_privilege
			return fmt.Errorf("%w: permission denied: %v", ErrStore, err)
		}
	}
	return fmt.Errorf("%w: %v", ErrStore, err)
}

// isUndefinedTable reports whether err is PostgreSQL's missing-schema or
// missing-table class, used to name the not-migrated case explicitly.
func isUndefinedTable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "42P01" || pgErr.Code == "3F000"
	}
	return false
}
