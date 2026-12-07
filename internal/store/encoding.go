// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// EncodeIdentity renders a session-input Identity as one durable text value.
//
// The encoding is a JSON array of the four components in a fixed order:
//
//	["<contract version>", "<trusted scope>", "<operation kind>", "<operation id>"]
//
// JSON is injective over valid UTF-8 strings (string escaping removes any
// delimiter ambiguity), so distinct identities cannot collide, and
// DecodeIdentity is the exact inverse. The value is also directly readable: all
// four identity parts are visible without a decoder.
func EncodeIdentity(id sessioninput.Identity) string {
	b, err := json.Marshal([]string{string(id.Version), string(id.Scope), string(id.Kind), string(id.ID)})
	if err != nil {
		// json.Marshal of a []string cannot fail; this branch is defensive.
		panic(fmt.Sprintf("store: encode identity: %v", err))
	}
	return string(b)
}

// DecodeIdentity is the exact inverse of EncodeIdentity. It rejects values that
// are not a JSON array of exactly four strings.
func DecodeIdentity(s string) (sessioninput.Identity, error) {
	var parts []string
	if err := json.Unmarshal([]byte(s), &parts); err != nil {
		return sessioninput.Identity{}, fmt.Errorf("store: decode identity: %w", err)
	}
	if len(parts) != 4 {
		return sessioninput.Identity{}, fmt.Errorf("store: decode identity: want 4 components, got %d", len(parts))
	}
	return sessioninput.Identity{
		Version: sessioninput.ContractVersion(parts[0]),
		Scope:   sessioninput.Scope(parts[1]),
		Kind:    sessioninput.OperationKind(parts[2]),
		ID:      sessioninput.OperationID(parts[3]),
	}, nil
}
