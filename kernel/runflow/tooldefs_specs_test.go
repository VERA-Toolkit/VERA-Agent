// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"bytes"
	"encoding/json"
	"testing"
)

// TestToolDefinitionsFromSpecsPreserveDeclarations proves the generic projection
// is a faithful pass-through: input order is kept, the description is carried,
// and the raw parameter schema bytes are exactly the compiled bytes, not a
// re-encoded approximation.
func TestToolDefinitionsFromSpecsPreserveDeclarations(t *testing.T) {
	createSchema := json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}`)
	patchSchema := json.RawMessage(`{"type":"object","properties":{"old":{"type":"string","minLength":1}},"required":["old"],"additionalProperties":false}`)
	specs := []ToolSpec{
		{Name: "create_file", Description: "Create one file.", Parameters: createSchema},
		{Name: "patch_file", Description: "Replace one anchor.", Parameters: patchSchema},
	}
	definitions, err := ToolDefinitionsFromSpecs(specs)
	if err != nil {
		t.Fatalf("ToolDefinitionsFromSpecs: %v", err)
	}
	if len(definitions) != len(specs) {
		t.Fatalf("definitions = %d; want %d", len(definitions), len(specs))
	}
	for index, spec := range specs {
		definition := definitions[index]
		if definition.Name != spec.Name {
			t.Fatalf("definition[%d] name = %q; want %q", index, definition.Name, spec.Name)
		}
		if definition.Description != spec.Description {
			t.Fatalf("definition[%d] description = %q; want %q", index, definition.Description, spec.Description)
		}
		if !bytes.Equal(definition.Parameters, spec.Parameters) {
			t.Fatalf("definition[%d] parameters = %s; want the raw compiled bytes %s", index, definition.Parameters, spec.Parameters)
		}
		if !json.Valid(definition.Parameters) {
			t.Fatalf("definition[%d] parameters are not valid JSON: %s", index, definition.Parameters)
		}
	}

	// The projection owns its bytes: mutating the caller's spec afterwards must
	// not change a declaration that was already published.
	wantCreateSchema := append(json.RawMessage(nil), createSchema...)
	specs[0].Parameters[0] = 'x'
	if !bytes.Equal(definitions[0].Parameters, wantCreateSchema) {
		t.Fatalf("definition aliases the caller's raw parameters: %s", definitions[0].Parameters)
	}
}

// TestToolDefinitionsFromSpecsRefuseBrokenSpecs proves a declaration that would
// make an invalid provider request fails projection instead of being published
// with an empty name or a broken schema.
func TestToolDefinitionsFromSpecsRefuseBrokenSpecs(t *testing.T) {
	validSchema := json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`)
	cases := []struct {
		name string
		spec ToolSpec
	}{
		{"empty name", ToolSpec{Parameters: validSchema}},
		{"blank name", ToolSpec{Name: "   ", Parameters: validSchema}},
		{"missing parameters", ToolSpec{Name: "create_file"}},
		{"empty parameters", ToolSpec{Name: "create_file", Parameters: json.RawMessage(``)}},
		{"whitespace parameters", ToolSpec{Name: "create_file", Parameters: json.RawMessage("  \n\t")}},
		{"truncated json", ToolSpec{Name: "create_file", Parameters: json.RawMessage(`{"type":`)}},
		{"trailing json", ToolSpec{Name: "create_file", Parameters: json.RawMessage(`{"type":"object"} {}`)}},
		{"array root", ToolSpec{Name: "create_file", Parameters: json.RawMessage(`[]`)}},
		{"string root", ToolSpec{Name: "create_file", Parameters: json.RawMessage(`"object"`)}},
		{"number root", ToolSpec{Name: "create_file", Parameters: json.RawMessage(`7`)}},
		{"null root", ToolSpec{Name: "create_file", Parameters: json.RawMessage(`null`)}},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			definitions, err := ToolDefinitionsFromSpecs([]ToolSpec{testCase.spec})
			if err == nil {
				t.Fatalf("ToolDefinitionsFromSpecs accepted %+v as %+v", testCase.spec, definitions)
			}
			if definitions != nil {
				t.Fatalf("a refused spec must not return definitions: %+v", definitions)
			}
		})
	}
}

// TestToolDefinitionsFromSpecsEmptyInput proves an empty compiled set projects
// to an empty declaration list, matching the M2 projection's empty-set shape.
func TestToolDefinitionsFromSpecsEmptyInput(t *testing.T) {
	for _, specs := range [][]ToolSpec{nil, {}} {
		definitions, err := ToolDefinitionsFromSpecs(specs)
		if err != nil {
			t.Fatalf("ToolDefinitionsFromSpecs(%v): %v", specs, err)
		}
		if definitions == nil || len(definitions) != 0 {
			t.Fatalf("definitions = %#v; want an empty non-nil slice", definitions)
		}
	}
}
