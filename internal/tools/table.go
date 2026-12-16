// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"encoding/json"
	"sort"
)

// ToolInfo is the compiled, read-only description of one tool: its narrow
// parameter schema, narrow output schema, declared error-code set and table
// version. There is no registration path; builtinSpecs builds the table.
type ToolInfo struct {
	Name        string
	Version     int
	Description string
	Params      Schema
	Output      Schema
	Errors      []ErrorCode
}

// ErrorSchema returns the narrow canonical error schema of this tool. A tool
// error payload must validate against it, which makes the per-tool error-code
// set independently checkable.
func (i ToolInfo) ErrorSchema() Schema {
	codes := make([]string, len(i.Errors))
	for index, code := range i.Errors {
		codes[index] = string(code)
	}
	return Schema{
		Kind: KindObject,
		Fields: []Field{
			{Name: "code", Required: true, Schema: Schema{Kind: KindString, Enum: codes}},
			{Name: "message", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxErrorMessageBytes + 16)}},
		},
	}
}

func (i ToolInfo) hasErrorCode(code ErrorCode) bool {
	for _, declared := range i.Errors {
		if declared == code {
			return true
		}
	}
	return false
}

// clone returns a deep copy of a compiled tool description.
func (i ToolInfo) clone() ToolInfo {
	out := i
	out.Params = i.Params.clone()
	out.Output = i.Output.clone()
	out.Errors = append([]ErrorCode(nil), i.Errors...)
	return out
}

// Result is the minimal canonical tool-result shape: a tool/version envelope
// around either a schema-validated output value or a structured error. Exactly
// one of Output and Error is present; Execute enforces that invariant.
type Result struct {
	Tool        string          `json:"tool"`
	ToolVersion int             `json:"tool_version,omitempty"`
	OK          bool            `json:"ok"`
	Output      json.RawMessage `json:"output,omitempty"`
	Error       *ToolError      `json:"error,omitempty"`
}

// Table is the compiled-in M2-A tool table bound to one fixed workspace root.
// Its only public operations describe the table or execute one validated read.
// It deliberately has no write, create, patch or register method.
type Table struct {
	root  Root
	specs []toolSpec
}

// toolSpec is one compiled table entry: its description and its local read
// implementation.
type toolSpec struct {
	info ToolInfo
	run  func(root Root, params map[string]any) (any, *ToolError)
}

// New builds the compiled tool table for a host-injected root.
func New(root Root) (*Table, error) {
	if root.real == "" {
		return nil, ErrRootInvalid
	}
	return &Table{root: root, specs: builtinSpecs()}, nil
}

func builtinSpecs() []toolSpec {
	specs := []toolSpec{listFilesSpec(), readFileSpec(), searchTextSpec()}
	sort.Slice(specs, func(a, b int) bool { return specs[a].info.Name < specs[b].info.Name })
	return specs
}

// CompiledTools returns a deep copy of the compiled read-only table
// descriptions without binding a workspace root. It is the read-only
// projection a static capability adapter uses to describe the compiled tools
// without constructing a table or touching the filesystem. The returned slice
// and every schema are copies, so a caller cannot mutate the compiled table.
func CompiledTools() []ToolInfo {
	specs := builtinSpecs()
	infos := make([]ToolInfo, len(specs))
	for index, spec := range specs {
		infos[index] = spec.info.clone()
	}
	return infos
}

// Tools returns a deep copy of the tool descriptions in name order.
func (t *Table) Tools() []ToolInfo {
	infos := make([]ToolInfo, len(t.specs))
	for index, spec := range t.specs {
		infos[index] = spec.info.clone()
	}
	return infos
}

// Tool returns the description of one tool.
func (t *Table) Tool(name string) (ToolInfo, bool) {
	for _, spec := range t.specs {
		if spec.info.Name == name {
			return spec.info.clone(), true
		}
	}
	return ToolInfo{}, false
}

// Execute validates and runs exactly one tool call. It always returns the
// canonical Result shape: an unknown tool, invalid or half-shaped parameters and
// a policy refusal all produce a structured error, never an output.
func (t *Table) Execute(name string, params json.RawMessage) Result {
	spec, found := t.lookup(name)
	if !found {
		return Result{
			Tool:  boundedToolName(name),
			OK:    false,
			Error: newToolError(CodeUnknownTool, "tool %q is not registered", boundedToolName(name)),
		}
	}
	values, terr := validateParams(spec.info.Params, params)
	if terr != nil {
		return failure(spec.info, terr)
	}
	output, terr := spec.run(t.root, values)
	if terr != nil {
		if !spec.info.hasErrorCode(terr.Code) {
			return failure(spec.info, newToolError(CodeOutputNotCanonical, "tool reported an error code outside its schema"))
		}
		return failure(spec.info, terr)
	}
	raw, err := json.Marshal(output)
	if err != nil {
		return failure(spec.info, newToolError(CodeOutputNotCanonical, "tool output could not be encoded"))
	}
	if err := spec.info.Output.ValidateRaw(raw); err != nil {
		return failure(spec.info, newToolError(CodeOutputNotCanonical, "tool output does not match its canonical schema"))
	}
	return Result{Tool: spec.info.Name, ToolVersion: spec.info.Version, OK: true, Output: raw}
}

func (t *Table) lookup(name string) (toolSpec, bool) {
	for _, spec := range t.specs {
		if spec.info.Name == name {
			return spec, true
		}
	}
	return toolSpec{}, false
}

func validateParams(schema Schema, params json.RawMessage) (map[string]any, *ToolError) {
	value, err := decodeJSONValue(params)
	if err != nil {
		return nil, newToolError(CodeInvalidArguments, "parameters must be one JSON object")
	}
	if err := schema.validate(value, ""); err != nil {
		return nil, newToolError(CodeInvalidArguments, "parameters do not match the tool schema: %s", err.Error())
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, newToolError(CodeInvalidArguments, "parameters must be one JSON object")
	}
	return object, nil
}

func failure(info ToolInfo, terr *ToolError) Result {
	return Result{Tool: info.Name, ToolVersion: info.Version, OK: false, Error: terr}
}

// boundedToolName keeps an unknown or oversized model-supplied name from
// becoming an unbounded result field.
func boundedToolName(name string) string {
	bounded := boundToken(name, maxToolNameBytes)
	if bounded == "" {
		return "<empty>"
	}
	return bounded
}
