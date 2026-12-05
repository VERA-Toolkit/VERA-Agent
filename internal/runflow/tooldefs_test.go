// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"encoding/json"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
)

// TestToolDefinitionsProjectTheCompiledTable proves the provider-facing
// declarations are a projection of the compiled table, not a second schema: the
// names follow the table order, every declaration is valid JSON, and the
// read_file parameter object is closed with only the table's fields.
func TestToolDefinitionsProjectTheCompiledTable(t *testing.T) {
	root, err := tools.NewRoot(t.TempDir())
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	table, err := tools.New(root)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	definitions, err := ToolDefinitions(table.Tools())
	if err != nil {
		t.Fatalf("ToolDefinitions: %v", err)
	}
	wantNames := []string{"list_files", "read_file", "search_text"}
	if len(definitions) != len(wantNames) {
		t.Fatalf("definitions = %d; want %d", len(definitions), len(wantNames))
	}
	for index, want := range wantNames {
		if definitions[index].Name != want {
			t.Fatalf("definition[%d] = %q; want %q", index, definitions[index].Name, want)
		}
		if definitions[index].Description == "" {
			t.Fatalf("definition %q has no description", want)
		}
		if !json.Valid(definitions[index].Parameters) {
			t.Fatalf("definition %q parameters are not valid JSON: %s", want, definitions[index].Parameters)
		}
	}

	var readFile struct {
		Type                 string                     `json:"type"`
		Properties           map[string]json.RawMessage `json:"properties"`
		Required             []string                   `json:"required"`
		AdditionalProperties *bool                      `json:"additionalProperties"`
	}
	if err := json.Unmarshal(definitions[1].Parameters, &readFile); err != nil {
		t.Fatalf("decode read_file parameters: %v", err)
	}
	if readFile.Type != "object" {
		t.Fatalf("read_file type = %q; want object", readFile.Type)
	}
	if readFile.AdditionalProperties == nil || *readFile.AdditionalProperties {
		t.Fatalf("read_file schema is not closed: %+v", readFile.AdditionalProperties)
	}
	if len(readFile.Required) != 1 || readFile.Required[0] != "path" {
		t.Fatalf("read_file required = %v; want [path]", readFile.Required)
	}
	for _, field := range []string{"path", "offset_bytes", "max_bytes"} {
		if _, ok := readFile.Properties[field]; !ok {
			t.Fatalf("read_file schema is missing %q: %v", field, readFile.Properties)
		}
	}
}

// TestToolDefinitionsRefuseAnUnsupportedSchemaKind proves an unsupported
// compiled schema fails startup projection instead of being silently widened or
// dropped from the provider request.
func TestToolDefinitionsRefuseAnUnsupportedSchemaKind(t *testing.T) {
	_, err := ToolDefinitions([]tools.ToolInfo{{
		Name:   "future_tool",
		Params: tools.Schema{Kind: tools.ValueKind("variant")},
	}})
	if err == nil {
		t.Fatal("ToolDefinitions accepted an unsupported schema kind")
	}
}
