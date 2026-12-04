// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// TestTurnCommitErrorIsNeverAContractConflict is the regression for #253: a
// failed turn-start commit is a technical storage outcome and must not be
// reported as runflow.ErrConflict (which the HTTP host maps to 409
// operation_mismatch). A lost acknowledgement stays indeterminate, and a
// deterministic "not committed" stays a technical error.
func TestTurnCommitErrorIsNeverAContractConflict(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantIndet bool
	}{
		{name: "lost acknowledgement", err: errors.New("connection reset by peer"), wantIndet: true},
		{name: "commit deadline", err: context.DeadlineExceeded, wantIndet: true},
		{name: "transaction already closed", err: pgx.ErrTxClosed},
		{name: "server rolled the commit back", err: pgx.ErrTxCommitRollback},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := turnCommitError(tc.err)
			if errors.Is(got, runflow.ErrConflict) {
				t.Fatalf("turnCommitError(%v) = %v; must not wrap runflow.ErrConflict (HTTP 409)", tc.err, got)
			}
			if errors.Is(got, runflow.ErrInvalid) {
				t.Fatalf("turnCommitError(%v) = %v; a commit failure is not an invalid request", tc.err, got)
			}
			if gotIs := errors.Is(got, sessioninput.ErrIndeterminate); gotIs != tc.wantIndet {
				t.Fatalf("turnCommitError(%v) = %v; indeterminate=%v, want %v", tc.err, got, gotIs, tc.wantIndet)
			}
		})
	}
}
