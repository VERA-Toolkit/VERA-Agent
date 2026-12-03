// SPDX-License-Identifier: Apache-2.0

package sqlitestore_test

import (
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storecontract"
)

// TestSQLiteContract runs the shared dialect contract against the single-user
// SQLite bootstrap backend. It needs no external service, so it always runs.
func TestSQLiteContract(t *testing.T) {
	storecontract.Run(t, func(t *testing.T) store.Backend {
		t.Helper()
		b, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
		if err != nil {
			t.Fatalf("sqlitestore.Open: %v", err)
		}
		return b
	})
}
