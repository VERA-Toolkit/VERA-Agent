// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import (
	"path/filepath"
	"testing"
)

// TestBootstrapCapabilities pins what the single-user bootstrap backend claims
// on the unified seam : review decisions survive a restart, turn/run facts
// do not (they live in the embedded process-local memory store).
func TestBootstrapCapabilities(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "capabilities.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = store.Close() }()

	capabilities := store.Capabilities()
	if capabilities.DurableRuns {
		t.Fatal("SQLite bootstrap must not claim durable turn/run facts")
	}
	if !capabilities.DurableReviews {
		t.Fatal("SQLite bootstrap records durable review decisions")
	}
	if capabilities.ExecLayer {
		t.Fatal("SQLite bootstrap must not claim an exec layer")
	}
}
