// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Pool owns a pgx connection pool. It is created by NewPool without I/O and is
// connected by an explicit Connect call. The owner of a Pool must call Close
// when done.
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
// and before Connect.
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

// Begin starts a transaction on the connected pool. It is the seam used by
// maintenance writers that own a separate schema (internal/signallog) without
// this package importing them. Admission paths must keep using Store methods;
// Begin deliberately exposes no read helper and changes no admission semantics.
func (p *Pool) Begin(ctx context.Context) (pgx.Tx, error) {
	if p.pool == nil {
		return nil, ErrNotConnected
	}
	return p.pool.Begin(ctx)
}
