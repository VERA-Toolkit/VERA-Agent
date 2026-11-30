// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Pool owns a pgx connection pool. It is created by NewPool without I/O and is
// connected by an explicit Connect call. The owner of a Pool must call Close
// when done; Close releases only resources owned by Pool and waits for
// connections borrowed through Acquire to be returned.
type Pool struct {
	config *pgxpool.Config
	pool   *pgxpool.Pool
}

// NewPool parses dsn and returns a disconnected Pool. It performs no external
// I/O and therefore cannot fail because the database is unreachable.
func NewPool(dsn string) (*Pool, error) {
	if dsn == "" {
		return nil, fmt.Errorf("%w: DSN is empty", ErrInvalidConfig)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return &Pool{config: cfg}, nil
}

// Connect creates the underlying pool on first use and verifies that the
// database is reachable. It is safe to call again; subsequent calls only ping.
func (p *Pool) Connect(ctx context.Context) error {
	if p.pool != nil {
		if err := p.pool.Ping(ctx); err != nil {
			return fmt.Errorf("%w: %v", ErrConnect, err)
		}
		return nil
	}

	pool, err := pgxpool.NewWithConfig(ctx, p.config)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConnect, err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return fmt.Errorf("%w: %v", ErrConnect, err)
	}
	p.pool = pool
	return nil
}

// Close releases the pool owned by this Pool. It is safe to call more than once
// and before Connect. Close does not close connections that have been borrowed
// through Acquire and not yet released; it waits for them to be returned.
func (p *Pool) Close() {
	if p.pool != nil {
		p.pool.Close()
		p.pool = nil
	}
}

// Ping reports whether the already-connected pool can reach the database.
func (p *Pool) Ping(ctx context.Context) error {
	if p.pool == nil {
		return ErrNotConnected
	}
	return p.pool.Ping(ctx)
}

// Acquire borrows a connection from the pool. The caller owns the returned
// connection and must call Release on it; Pool.Close never releases or closes
// it on the caller's behalf.
func (p *Pool) Acquire(ctx context.Context) (*pgxpool.Conn, error) {
	if p.pool == nil {
		return nil, ErrNotConnected
	}
	return p.pool.Acquire(ctx)
}
