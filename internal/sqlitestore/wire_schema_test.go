// SPDX-License-Identifier: Apache-2.0

package sqlitestore

import "testing"

// TestWireSchemaVersionIsFrozenContractValue is the regression for #287
// spec-1: the internal bootstrap schema version must never be used as the
// P00-01 wire schema_version. The contract pins
// agent-sqlite-bootstrap -> schema_version 1, so every internal version
// (including future ones) maps to that frozen value. The assertion uses the
// literal contract value, not the internal constant, so a future bootstrap
// migration cannot make the test follow the bug.
func TestWireSchemaVersionIsFrozenContractValue(t *testing.T) {
	const contractValue = 1
	if WireSchemaVersion != contractValue {
		t.Fatalf("WireSchemaVersion = %d; want the P00-01 contract value %d", WireSchemaVersion, contractValue)
	}
	for _, internal := range []int{1, 2, 3, SchemaVersion, SchemaVersion + 1, SchemaVersion + 42} {
		if got := WireSchemaVersionFor(internal); got != contractValue {
			t.Fatalf("WireSchemaVersionFor(%d) = %d; want the frozen contract value %d", internal, got, contractValue)
		}
	}
	if WireSchemaVersion == SchemaVersion {
		t.Fatal("this test no longer proves a mapping: the internal SchemaVersion already equals the wire value")
	}
}
