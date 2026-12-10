// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import "github.com/VERA-Toolkit/VERA-Agent/internal/store"

// Capabilities reports which domains the single-user bootstrap backend stores
// durably : review decisions survive a restart, turn/run facts live in
// the embedded process-local memory store, and the exec layer is unsupported
// (every exec call refuses with execstore.ErrUnsupported, never a silent
// success).
func (s *Store) Capabilities() store.Capabilities {
	return store.Capabilities{DurableRuns: false, DurableReviews: true, ExecLayer: false}
}
