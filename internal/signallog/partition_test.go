// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMonthOfUsesUTC(t *testing.T) {
	// 2026-12-31 23:30 at UTC+08:00 is 2026-12-31 15:30 UTC: still December.
	plus8 := time.FixedZone("UTC+8", 8*3600)
	got := MonthOf(time.Date(2026, 12, 31, 23, 30, 0, 0, plus8))
	if got.Name() != "signal_log_2026_12" {
		t.Fatalf("MonthOf = %s; want signal_log_2026_12", got.Name())
	}

	// 2027-01-01 00:30 at UTC+08:00 is 2026-12-31 16:30 UTC: December, not
	// January. The partition month is the UTC month.
	got = MonthOf(time.Date(2027, 1, 1, 0, 30, 0, 0, plus8))
	if got.Name() != "signal_log_2026_12" {
		t.Fatalf("MonthOf = %s; want signal_log_2026_12", got.Name())
	}
}

func TestMonthNameAndBounds(t *testing.T) {
	month := MonthOf(time.Date(2026, 12, 15, 4, 5, 6, 0, time.UTC))
	if month.Name() != "signal_log_2026_12" {
		t.Fatalf("Name = %q; want signal_log_2026_12", month.Name())
	}
	if want := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC); !month.Start().Equal(want) {
		t.Fatalf("Start = %s; want %s", month.Start(), want)
	}
	if want := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC); !month.End().Equal(want) {
		t.Fatalf("End = %s; want %s", month.End(), want)
	}

	next := month.Next()
	if next.Name() != "signal_log_2027_01" {
		t.Fatalf("Next = %q; want signal_log_2027_01", next.Name())
	}
}

func TestPartitionDDLIsIdempotentAndBoundsTheMonth(t *testing.T) {
	month := MonthOf(time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC))
	ddl := month.partitionDDL()
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS signal.signal_log_2027_02",
		"PARTITION OF signal.signal_log",
		"FROM ('2027-02-01T00:00:00Z')",
		"TO ('2027-03-01T00:00:00Z')",
	} {
		if !strings.Contains(ddl, want) {
			t.Fatalf("partitionDDL missing %q: %s", want, ddl)
		}
	}
}

func TestEnsurePartitionsRequiresDB(t *testing.T) {
	if _, err := EnsurePartitions(context.Background(), nil, time.Now()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("EnsurePartitions(nil) = %v; want ErrNotConnected", err)
	}
}
