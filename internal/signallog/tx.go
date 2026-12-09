// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// beginTx starts one owned transaction and returns its rollback cleanup. The
// caller still owns Commit: this helper only removes the duplicated Begin plus
// deferred-Rollback scaffolding from the writer and the partition maintenance
// path.
//
// Rollback runs with context.WithoutCancel: cleanup must still release the
// transaction and its advisory locks after the caller's request context has
// been cancelled. Commit itself uses the caller's context and its error remains
// the caller's contract (ErrStore, possibly indeterminate).
func beginTx(ctx context.Context, db DB) (pgx.Tx, func(), error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	return tx, func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }, nil
}
