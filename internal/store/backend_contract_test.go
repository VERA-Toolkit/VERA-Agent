// SPDX-License-Identifier: Apache-2.0

package store_test

import (
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
)

// TestBackendCapabilityZeroValueIsNonDurable pins the capability vocabulary: the
// zero value means "nothing is durable", so a backend that forgets to report a
// capability can never claim durability by accident. The compile-time
// "this backend implements Backend" pins live next to each adapter
// (internal/pgstore/backend.go and internal/sqlitestore/sqlite.go) so this
// package's test binary does not import the two drivers.
func TestBackendCapabilityZeroValueIsNonDurable(t *testing.T) {
	var capabilities store.Capabilities
	if capabilities.DurableRuns || capabilities.DurableReviews || capabilities.ExecLayer {
		t.Fatalf("zero Capabilities = %+v; want all false", capabilities)
	}
}
