// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storecontract"
)

// TestStoreContractPostgres runs the same dialect contract as the SQLite
// backend against real PostgreSQL. It is skipped with an explicit reason when
// VERA_TEST_PG_DSN is unset; a green run without that variable proves nothing
// about PostgreSQL behavior.
func TestStoreContractPostgres(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)

	storecontract.Run(t, func(t *testing.T) store.Backend {
		t.Helper()
		return connectPool(t, dsn).NewStore()
	})
}
