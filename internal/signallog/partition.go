// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"context"
	"fmt"
	"time"
)

// partitionLockKey is the fixed advisory-lock key that serializes partition
// creation. 0x5645524150415254 is "VERAPART". CREATE TABLE ... PARTITION OF is
// not fully concurrency-safe with IF NOT EXISTS, so the maintenance entry point
// takes this lock instead of relying on the DDL to be race-free.
const partitionLockKey int64 = 0x5645524150415254

// partitionNamePrefix is the doc19 §六 partition naming rule:
// signal_log_YYYY_MM, where the month is the UTC month.
const partitionNamePrefix = "signal_log_"

// Month is one UTC calendar month of the monthly RANGE partition.
type Month struct {
	year  int
	month time.Month
}

// MonthOf returns the UTC month that contains t.
func MonthOf(t time.Time) Month {
	u := t.UTC()
	return Month{year: u.Year(), month: u.Month()}
}

// Name returns the partition relation name (without the schema qualifier):
// signal_log_YYYY_MM.
func (m Month) Name() string {
	return fmt.Sprintf("%s%04d_%02d", partitionNamePrefix, m.year, m.month)
}

// Next returns the following month.
func (m Month) Next() Month {
	if m.month == time.December {
		return Month{year: m.year + 1, month: time.January}
	}
	return Month{year: m.year, month: m.month + 1}
}

// Start returns the inclusive lower bound, 00:00:00 UTC on the first day.
func (m Month) Start() time.Time {
	return time.Date(m.year, m.month, 1, 0, 0, 0, 0, time.UTC)
}

// End returns the exclusive upper bound, 00:00:00 UTC on the first day of the
// next month.
func (m Month) End() time.Time {
	next := m.Next()
	return time.Date(next.year, next.month, 1, 0, 0, 0, 0, time.UTC)
}

// partitionDDL renders the idempotent partition creation statement. Every value
// comes from the Year/Month integers, so the statement text carries no
// caller-controlled string.
func (m Month) partitionDDL() string {
	return fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS signal.%s PARTITION OF signal.signal_log FOR VALUES FROM ('%s') TO ('%s')`,
		m.Name(),
		m.Start().Format(time.RFC3339),
		m.End().Format(time.RFC3339),
	)
}

// EnsurePartitions creates the monthly partitions for the UTC month containing
// at and for the following month. It is idempotent and safe to run repeatedly:
// existing partitions are left untouched, and the two CREATE statements run in
// one transaction under the partition advisory lock.
//
// The maintenance command calls it after -migrate and through
// -signal-partitions. Appending a signal outside the created months fails with
// ErrNoPartition; partitions older than the created range are never recreated
// implicitly.
func EnsurePartitions(ctx context.Context, db DB, at time.Time) ([]Month, error) {
	if db == nil {
		return nil, ErrNotConnected
	}
	current := MonthOf(at)
	months := []Month{current, current.Next()}

	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: begin: %v", ErrStore, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, partitionLockKey); err != nil {
		return nil, fmt.Errorf("%w: acquire partition lock: %v", ErrStore, err)
	}
	for _, month := range months {
		if _, err := tx.Exec(ctx, month.partitionDDL()); err != nil {
			return nil, classifyPartitionError(month, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("%w: commit partitions: %v", ErrStore, err)
	}
	return months, nil
}

// classifyPartitionError wraps a partition DDL failure with the month name and
// the missing-parent case, without hiding the driver error.
func classifyPartitionError(month Month, err error) error {
	if isUndefinedTable(err) {
		return fmt.Errorf("%w: signal.signal_log is not migrated: %v", ErrStore, err)
	}
	return fmt.Errorf("%w: ensure partition %s: %v", ErrStore, month.Name(), err)
}
