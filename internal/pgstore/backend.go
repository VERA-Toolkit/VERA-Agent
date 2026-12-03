// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
)

// Store implements the dialect-neutral store.Backend so that the PostgreSQL
// backend and the single-user SQLite backend can be selected by the composition
// root without changing the session-input consumer.
var _ store.Backend = (*Store)(nil)

// ExpireInputs implements store.Backend by delegating to the pool that owns the
// write path. The app role holds only SELECT/INSERT on agent.inputs, so an
// app-role call fails with ErrPermissionDenied instead of silently doing
// nothing.
func (s *Store) ExpireInputs(ctx context.Context, olderThan time.Duration, scope sessioninput.Scope) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, ErrNotConnected
	}
	return s.pool.ExpireInputs(ctx, olderThan, scope)
}

// Check implements store.Backend by delegating to the pool readiness check.
func (s *Store) Check(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return ErrNotConnected
	}
	return s.pool.Check(ctx)
}

// SchemaVersion implements store.Backend.
func (s *Store) SchemaVersion() int { return SchemaVersion }

// Close implements store.Backend by releasing the pool owned by the Store. It
// is safe to call more than once and before Connect.
func (s *Store) Close() error {
	if s == nil || s.pool == nil {
		return nil
	}
	s.pool.Close()
	return nil
}
