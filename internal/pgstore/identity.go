// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"encoding/json"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// encodeIdentity renders a session-input Identity as a single text value that
// is stored verbatim in agent.sessions.original_operation_id (where the v1
// unique index already enforces identity uniqueness) and reused as the primary
// key of agent.inputs.
//
// The encoding is a JSON array of the four components in a fixed order:
//
//	["<contract version>", "<trusted scope>", "<operation kind>", "<operation id>"]
//
// JSON is injective over valid UTF-8 strings (string escaping removes any
// delimiter ambiguity), so no two distinct Identities with text components can
// produce the same stored value, and decodeIdentity is the exact inverse. It is
// also directly human-readable: a reviewer can see all four identity parts in
// the stored value without a decoder. Identity components are identifiers and
// must be valid UTF-8 text; encodeIdentity does not base64-encode them.
func encodeIdentity(id sessioninput.Identity) string {
	b, err := json.Marshal([]string{string(id.Version), string(id.Scope), string(id.Kind), string(id.ID)})
	if err != nil {
		// json.Marshal of a []string cannot fail; this branch is defensive and
		// is intentionally unreachable.
		panic(fmt.Sprintf("pgstore: encode identity: %v", err))
	}
	return string(b)
}

// decodeIdentity is the exact inverse of encodeIdentity. It rejects values that
// are not a JSON array of exactly four strings.
func decodeIdentity(s string) (sessioninput.Identity, error) {
	var parts []string
	if err := json.Unmarshal([]byte(s), &parts); err != nil {
		return sessioninput.Identity{}, fmt.Errorf("pgstore: decode identity: %w", err)
	}
	if len(parts) != 4 {
		return sessioninput.Identity{}, fmt.Errorf("pgstore: decode identity: want 4 components, got %d", len(parts))
	}
	return sessioninput.Identity{
		Version: sessioninput.ContractVersion(parts[0]),
		Scope:   sessioninput.Scope(parts[1]),
		Kind:    sessioninput.OperationKind(parts[2]),
		ID:      sessioninput.OperationID(parts[3]),
	}, nil
}
