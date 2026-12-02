// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"
	"time"
)

// ExpireInputs marks admission facts accepted before now-olderThan as expired
// and returns the number of rows newly marked. It is a single UPDATE in one
// implicit transaction: facts are never deleted, and an already expired fact is
// left unchanged.
//
// It mutates agent.inputs and therefore needs the migrator/owner role: the app
// role is granted only SELECT/INSERT on agent.inputs, so an app-role call fails
// with ErrPermissionDenied rather than silently doing nothing.
func (p *Pool) ExpireInputs(ctx context.Context, olderThan time.Duration) (int64, error) {
	if p == nil || p.pool == nil {
		return 0, ErrNotConnected
	}
	if olderThan < 0 {
		return 0, fmt.Errorf("%w: expire duration must not be negative", ErrInvalidConfig)
	}
	tag, err := p.pool.Exec(ctx, expireInputsSQL, olderThan.Seconds())
	if err != nil {
		return 0, classifyStoreErr(err)
	}
	return tag.RowsAffected(), nil
}
