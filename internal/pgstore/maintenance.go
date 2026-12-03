// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// ExpireInputs marks admission facts accepted before now-olderThan as expired
// and returns the number of rows newly marked. It is a single UPDATE in one
// implicit transaction: facts are never deleted, and an already expired fact is
// left unchanged.
//
// An empty scope is the store-wide sweep used by the maintenance entry point. A
// non-empty scope restricts the UPDATE to facts whose session carries that
// scope, which is how a caller can expire its own rows on a database shared
// with other data. Under concurrent calls the statement is safe either way:
// rows with expired_at IS NULL are marked once, and a scoped call can never
// touch a fact outside its scope.
//
// It mutates agent.inputs and therefore needs the migrator/owner role: the app
// role is granted only SELECT/INSERT on agent.inputs, so an app-role call fails
// with ErrPermissionDenied rather than silently doing nothing.
func (p *Pool) ExpireInputs(ctx context.Context, olderThan time.Duration, scope sessioninput.Scope) (int64, error) {
	if p == nil || p.pool == nil {
		return 0, ErrNotConnected
	}
	if olderThan < 0 {
		return 0, fmt.Errorf("%w: expire duration must not be negative", ErrInvalidConfig)
	}
	var (
		tag pgconn.CommandTag
		err error
	)
	if scope == "" {
		tag, err = p.pool.Exec(ctx, expireInputsSQL, olderThan.Seconds())
	} else {
		tag, err = p.pool.Exec(ctx, expireInputsInScopeSQL, olderThan.Seconds(), string(scope))
	}
	if err != nil {
		return 0, classifyStoreErr(err)
	}
	return tag.RowsAffected(), nil
}
