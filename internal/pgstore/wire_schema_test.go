// SPDX-License-Identifier: Apache-2.0

package pgstore

import "testing"

// TestWireSchemaVersionIsFrozenContractValue is the regression for #251: the
// internal migration version must never be used as the P00-01 wire
// schema_version. The contract fixtures require 4, so every internal version
// (including future ones) maps to that frozen value.
func TestWireSchemaVersionIsFrozenContractValue(t *testing.T) {
	const contractValue = 4
	if WireSchemaVersion != contractValue {
		t.Fatalf("WireSchemaVersion = %d; want the P00-01 contract value %d", WireSchemaVersion, contractValue)
	}
	for _, internal := range []int{1, 2, 3, 4, SchemaVersion, SchemaVersion + 1, SchemaVersion + 42} {
		if got := WireSchemaVersionFor(internal); got != contractValue {
			t.Fatalf("WireSchemaVersionFor(%d) = %d; want the frozen contract value %d", internal, got, contractValue)
		}
	}
	if got := WireSchemaVersionFor(SchemaVersion); got == SchemaVersion {
		t.Fatalf("internal SchemaVersion %d leaked to the wire", SchemaVersion)
	}
	if SchemaVersion == contractValue {
		t.Fatal("this test no longer proves a mapping: internal SchemaVersion already equals the wire value")
	}
}
