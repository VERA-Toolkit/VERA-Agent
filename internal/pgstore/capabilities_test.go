// SPDX-License-Identifier: Apache-2.0

package pgstore

import "testing"

// TestPostgresCapabilities pins what the authoritative backend claims on the
// unified seam (#318): session input, turn/run facts and review decisions are
// all durable on PostgreSQL.
func TestPostgresCapabilities(t *testing.T) {
	var store Store
	capabilities := store.Capabilities()
	if !capabilities.DurableRuns {
		t.Fatal("PostgreSQL is the durable authority for turn/run facts")
	}
	if !capabilities.DurableReviews {
		t.Fatal("PostgreSQL is the durable authority for review decisions")
	}
}
