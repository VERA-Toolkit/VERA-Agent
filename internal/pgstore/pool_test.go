// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"testing"
)

// The DSN below is intentionally unreachable and carries no credentials; it is
// only used to prove that NewPool parses configuration without dialing.
func TestNewPoolDoesNoIO(t *testing.T) {
	p, err := NewPool("postgres://nobody@127.0.0.1:1/nope?sslmode=disable")
	if err != nil {
		t.Fatalf("NewPool returned error: %v", err)
	}
	if p.pool != nil {
		t.Fatal("NewPool created a connection pool; constructor must not connect")
	}
	if p.config == nil {
		t.Fatal("NewPool did not retain parsed configuration")
	}

	if err := p.Ping(context.Background()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Ping before Connect = %v; want ErrNotConnected", err)
	}
	if _, err := p.Acquire(context.Background()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Acquire before Connect = %v; want ErrNotConnected", err)
	}

	p.Close() // must be safe before Connect
}
