// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
)

// ToolDefinition is the provider-ready declaration of one compiled tool: its
// Chat tool name, its description and a JSON Schema for its parameters. It is a
// projection of the compiled table, never a second source of truth: the table
// still owns validation and execution, and a definition can only describe a tool
// the table already exposes. The M2 host projects the read-only table; the M3
// task-bound host projects its compiled write tools through the same shape.
type ToolDefinition struct {
	Name        string
	Description string
	// Parameters is the JSON Schema of the tool's narrow parameter object.
	Parameters json.RawMessage
	// SourceTrust and ScanReason carry the session-level provenance annotation
	// from runtime scanning into provider-ready declarations.
	SourceTrust string
	ScanReason  string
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

// ToolSpec is the provider-facing input of the generic projection: one compiled
// tool's Chat name, its description and the raw JSON Schema document of its
// closed parameter object. It carries no executor: a spec only declares a tool,
// it never validates or runs a call.
// Tool source trust labels carried from runtime scanning to model-visible
// tool declarations and tool results. Empty means unannotated.
const (
	ToolSourceTrustTrusted = "trusted"
	ToolSourceTrustLow     = "low"
)

type ToolSpec struct {
	Name        string
	Description string
	// Parameters is the JSON Schema document of the tool's parameter object, as
	// produced by the compiled table that owns the tool.
	Parameters json.RawMessage
	// SourceTrust and ScanReason carry the session-level provenance annotation
	// from runtime scanning; empty for tools that were not scanned or clean.
	SourceTrust string
	ScanReason  string
}

// ToolDefinitionsFromSpecs projects already-compiled tool specs into
// provider-ready declarations, preserving the input order and the raw parameter
// schema bytes. It is the generic seam for tool tables that do not live in
// internal/tools (the M3 write table, for example); the M2 path through
// ToolDefinitions is unchanged and keeps its own projected bytes. The projection
// is pure and performs no I/O.
//
// A spec is refused instead of published when its name is blank or when its
// parameter schema is not exactly one JSON object document, so a broken
// declaration fails startup instead of producing an invalid provider request.
func ToolDefinitionsFromSpecs(specs []ToolSpec) ([]ToolDefinition, error) {
	definitions := make([]ToolDefinition, 0, len(specs))
	for index, spec := range specs {
		if strings.TrimSpace(spec.Name) == "" {
			return nil, fmt.Errorf("runflow: tool spec %d has an empty name", index)
		}
		parameters, err := toolSpecParameters(spec.Parameters)
		if err != nil {
			return nil, fmt.Errorf("runflow: tool %q parameters: %w", spec.Name, err)
		}
		definitions = append(definitions, ToolDefinition{
			Name:        spec.Name,
			Description: spec.Description,
			Parameters:  parameters,
			SourceTrust: spec.SourceTrust,
			ScanReason:  spec.ScanReason,
		})
	}
	return definitions, nil
}

// toolSpecParameters checks the minimum structural contract of a raw parameter
// schema and returns an owned copy of it. Semantic JSON Schema validity stays
// with the compiled table that produced the spec; the projection only refuses
// what would make the provider request invalid: no document, invalid JSON, or a
// root that is not a JSON object.
func toolSpecParameters(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("parameters schema is missing")
	}
	if !json.Valid(trimmed) {
		return nil, errors.New("parameters schema is not valid JSON")
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &document); err != nil || document == nil {
		return nil, errors.New("parameters schema must be one JSON object")
	}
	return append(json.RawMessage(nil), trimmed...), nil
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
