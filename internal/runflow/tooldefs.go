// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"encoding/json"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
)

// ToolDefinition is the provider-ready declaration of one compiled read-only
// tool: its Chat tool name, its description and a JSON Schema for its
// parameters. It is a read-only projection of the compiled table, never a
// second source of truth: the table still owns validation and execution, and a
// definition can only describe a tool the table already exposes.
type ToolDefinition struct {
	Name        string
	Description string
	// Parameters is the JSON Schema of the tool's narrow parameter object.
	Parameters json.RawMessage
}

// ToolDefinitions projects compiled tool descriptions into provider-ready
// declarations. It is pure and performs no I/O. The returned slice follows the
// input order (the compiled table is already in name order), so the request
// bytes are deterministic.
func ToolDefinitions(infos []tools.ToolInfo) ([]ToolDefinition, error) {
	definitions := make([]ToolDefinition, 0, len(infos))
	for _, info := range infos {
		parameters, err := jsonSchemaOf(info.Params)
		if err != nil {
			return nil, fmt.Errorf("runflow: tool %q parameters: %w", info.Name, err)
		}
		definitions = append(definitions, ToolDefinition{
			Name:        info.Name,
			Description: info.Description,
			Parameters:  parameters,
		})
	}
	return definitions, nil
}

// jsonSchemaOf renders one narrow compiled schema as the closed JSON Schema a
// Chat provider expects. Objects stay closed (additionalProperties false) and
// strings/integers carry their declared bounds, so the declaration never
// promises a value the table would refuse.
func jsonSchemaOf(schema tools.Schema) (json.RawMessage, error) {
	document, err := schemaDocument(schema)
	if err != nil {
		return nil, err
	}
	return json.Marshal(document)
}

func schemaDocument(schema tools.Schema) (map[string]any, error) {
	document := make(map[string]any, 4)
	switch schema.Kind {
	case tools.KindObject:
		document["type"] = "object"
		properties := make(map[string]any, len(schema.Fields))
		required := make([]string, 0, len(schema.Fields))
		for _, field := range schema.Fields {
			property, err := schemaDocument(field.Schema)
			if err != nil {
				return nil, fmt.Errorf("field %q: %w", field.Name, err)
			}
			properties[field.Name] = property
			if field.Required {
				required = append(required, field.Name)
			}
		}
		document["properties"] = properties
		document["additionalProperties"] = false
		if len(required) > 0 {
			document["required"] = required
		}
	case tools.KindArray:
		if schema.Items == nil {
			return nil, fmt.Errorf("array schema has no item schema")
		}
		items, err := schemaDocument(*schema.Items)
		if err != nil {
			return nil, fmt.Errorf("items: %w", err)
		}
		document["type"] = "array"
		document["items"] = items
	case tools.KindString:
		document["type"] = "string"
		if schema.MinLength != nil {
			document["minLength"] = *schema.MinLength
		}
		if schema.MaxLength != nil {
			document["maxLength"] = *schema.MaxLength
		}
		if len(schema.Enum) > 0 {
			document["enum"] = append([]string(nil), schema.Enum...)
		}
	case tools.KindInteger:
		document["type"] = "integer"
		if schema.Minimum != nil {
			document["minimum"] = *schema.Minimum
		}
		if schema.Maximum != nil {
			document["maximum"] = *schema.Maximum
		}
	case tools.KindBoolean:
		document["type"] = "boolean"
	default:
		return nil, fmt.Errorf("schema kind %q is not supported", schema.Kind)
	}
	return document, nil
}
