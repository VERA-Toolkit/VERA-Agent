// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import "github.com/VERA-Toolkit/VERA-Agent/internal/store"

// Capabilities reports which domains the single-user bootstrap backend stores
// durably (#318): review decisions survive a restart, turn/run facts live in
// the embedded process-local memory store.
func (s *Store) Capabilities() store.Capabilities {
	return store.Capabilities{DurableRuns: false, DurableReviews: true}
}
