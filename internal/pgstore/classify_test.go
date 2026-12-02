// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// safeToRetryErr models a pgconn error that reports "no data was sent to the
// server", i.e. the commit never reached PostgreSQL.
type safeToRetryErr struct{ err error }

func (e *safeToRetryErr) Error() string { return e.err.Error() }
func (e *safeToRetryErr) SafeToRetry() bool {
	return true
}

func TestClassifyCommitError(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantIndet bool
		wantIs    error // optional target for errors.Is
	}{
		{
			name:   "transaction already closed is deterministic",
			err:    pgx.ErrTxClosed,
			wantIs: nil,
		},
		{
			name:   "server answered commit with rollback is deterministic",
			err:    pgx.ErrTxCommitRollback,
			wantIs: nil,
		},
		{
			name: "serialization failure is deterministic",
			err:  &pgconn.PgError{Code: "40001"},
		},
		{
			name:   "unique violation maps to identity exists",
			err:    &pgconn.PgError{Code: "23505"},
			wantIs: sessioninput.ErrIdentityExists,
		},
		{
			name: "check violation is deterministic",
			err:  &pgconn.PgError{Code: "23514"},
		},
		{
			name:   "permission denied maps to permission denied",
			err:    &pgconn.PgError{Code: "42501"},
			wantIs: ErrPermissionDenied,
		},
		{
			name: "other server error is deterministic",
			err:  &pgconn.PgError{Code: "23503"}, // foreign_key_violation
		},
		{
			name:   "commit never sent is deterministic connect error",
			err:    &safeToRetryErr{err: errors.New("conn closed before send")},
			wantIs: ErrConnect,
		},
		{
			name:      "transport error with no ack is indeterminate",
			err:       errors.New("connection reset by peer"),
			wantIndet: true,
		},
		{
			name:      "context deadline during commit is indeterminate",
			err:       context.DeadlineExceeded,
			wantIndet: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyCommitError(tc.err)
			if errors.Is(got, sessioninput.ErrIndeterminate) != tc.wantIndet {
				t.Fatalf("classifyCommitError(%v) = %v; indeterminate=%v, want %v",
					tc.err, got, errors.Is(got, sessioninput.ErrIndeterminate), tc.wantIndet)
			}
			if tc.wantIs != nil && !errors.Is(got, tc.wantIs) {
				t.Fatalf("classifyCommitError(%v) = %v; want errors.Is target %v", tc.err, got, tc.wantIs)
			}
			if tc.wantIndet && tc.wantIs != nil {
				t.Fatalf("test case %q cannot be both indeterminate and a specific error", tc.name)
			}
		})
	}
}

func TestFailureClass(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{ErrSchemaVersionMismatch, "schema-version-mismatch"},
		{ErrPermissionDenied, "permission-denied"},
		{ErrNotMigrated, "not-migrated"},
		{ErrConnect, "connect-failed"},
		{ErrInvalidConfig, "invalid-config"},
		{errors.New("other"), "error"},
	}
	for _, tc := range cases {
		if got := FailureClass(tc.err); got != tc.want {
			t.Fatalf("FailureClass(%v) = %q; want %q", tc.err, got, tc.want)
		}
	}
	// A wrapped sentinel classifies as the sentinel.
	if got := FailureClass(fmt.Errorf("startup: %w", ErrConnect)); got != "connect-failed" {
		t.Fatalf("FailureClass(wrapped connect) = %q; want connect-failed", got)
	}
}
