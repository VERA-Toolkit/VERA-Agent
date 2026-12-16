// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"encoding/json"
	"testing"
)

// TestToolSeamProjectsProviderDeclarations proves the host seam hands the run
// service provider-ready declarations projected from the same compiled table the
// executor enforces, so a continued tool round can replay them in the Chat
// request without a second schema.
func TestToolSeamProjectsProviderDeclarations(t *testing.T) {
	root := writableToolRoot(t)
	authorizer, caller := fixtureToolHostCapability()
	seam, err := BuildToolSeam(ToolHostConfig{WorkspaceRoot: root, Capability: authorizer, CapabilityCaller: caller}, testScope)
	if err != nil {
		t.Fatalf("BuildToolSeam: %v", err)
	}
	want := []string{"list_files", "read_file", "search_text"}
	if len(seam.Definitions) != len(want) {
		t.Fatalf("definitions = %d; want %d", len(seam.Definitions), len(want))
	}
	for index, name := range want {
		definition := seam.Definitions[index]
		if definition.Name != name || definition.Description == "" {
			t.Fatalf("definition[%d] = %+v; want %q with a description", index, definition, name)
		}
		if !json.Valid(definition.Parameters) {
			t.Fatalf("definition %q parameters are not valid JSON: %s", name, definition.Parameters)
		}
	}
	var readFile struct {
		Type                 string                     `json:"type"`
		Properties           map[string]json.RawMessage `json:"properties"`
		Required             []string                   `json:"required"`
		AdditionalProperties *bool                      `json:"additionalProperties"`
	}
	if err := json.Unmarshal(seam.Definitions[1].Parameters, &readFile); err != nil {
		t.Fatalf("decode read_file parameters: %v", err)
	}
	if readFile.Type != "object" || readFile.AdditionalProperties == nil || *readFile.AdditionalProperties {
		t.Fatalf("read_file schema = %+v; want a closed object", readFile)
	}
	if len(readFile.Required) != 1 || readFile.Required[0] != "path" {
		t.Fatalf("read_file required = %v; want [path]", readFile.Required)
	}
	if _, ok := readFile.Properties["path"]; !ok {
		t.Fatalf("read_file schema has no path property: %v", readFile.Properties)
	}
}
