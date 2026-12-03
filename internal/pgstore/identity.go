// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
)

// encodeIdentity renders a session-input Identity as the shared durable text
// encoding. The encoding lives in internal/store so the PostgreSQL and SQLite
// backends cannot drift; the PostgreSQL column still stores the JSON array
// verbatim in agent.sessions.original_operation_id, where the unique index
// enforces identity uniqueness.
func encodeIdentity(id sessioninput.Identity) string {
	return store.EncodeIdentity(id)
}

// decodeIdentity is the exact inverse of encodeIdentity.
func decodeIdentity(s string) (sessioninput.Identity, error) {
	return store.DecodeIdentity(s)
}
