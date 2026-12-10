// SPDX-License-Identifier: Apache-2.0

package pgstore

import "github.com/VERA-Toolkit/VERA-Agent/internal/store"

// Capabilities reports that PostgreSQL durably stores every domain composed by
// the unified persistence seam . The compile-time assertion that the
// backend implements the whole seam lives next to the maintenance methods in
// backend.go.
func (s *Store) Capabilities() store.Capabilities {
	return store.Capabilities{DurableRuns: true, DurableReviews: true, ExecLayer: true}
}
