// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// writeToolParamStructs maps each compiled tool name to the param struct its
// executor decodes. The schema tests derive their expectations from these types,
// so the model-visible declarations and the decode shapes are cross-checked
// instead of being trusted as two independent sources.
var writeToolParamStructs = map[string]reflect.Type{
	ToolCreateFile: reflect.TypeOf(createFileParams{}),
	ToolDeleteFile: reflect.TypeOf(deleteFileParams{}),
	ToolPatchFile:  reflect.TypeOf(patchFileParams{}),
}

// paramSchemaDocument is the narrow JSON Schema subset the compiled M3 write
// declarations use: a closed object of bounded strings. The test interprets
// exactly that subset instead of adding a general JSON Schema engine, so the
// package stays a zero-dependency leaf.
type paramSchemaDocument struct {
	Type                 string                         `json:"type"`
	Properties           map[string]paramSchemaProperty `json:"properties"`
	Required             []string                       `json:"required"`
	AdditionalProperties *bool                          `json:"additionalProperties"`
}

// paramSchemaProperty is one declared member of a param schema document.
type paramSchemaProperty struct {
	Type      string `json:"type"`
	MinLength *int   `json:"minLength"`
	MaxLength *int   `json:"maxLength"`
	Pattern   string `json:"pattern"`
}

// decodeParamSchema decodes one declaration's raw JSON Schema and checks the
// closed-object envelope every compiled declaration must carry.
func decodeParamSchema(t *testing.T, spec WriteToolSpec) paramSchemaDocument {
	t.Helper()
	if !json.Valid(spec.Parameters) {
		t.Fatalf("%s parameters are not valid JSON: %s", spec.Name, spec.Parameters)
	}
	var document paramSchemaDocument
	if err := json.Unmarshal(spec.Parameters, &document); err != nil {
		t.Fatalf("decode %s parameters: %v", spec.Name, err)
	}
	if document.Type != "object" {
		t.Fatalf("%s schema type = %q; want object", spec.Name, document.Type)
	}
	if document.AdditionalProperties == nil || *document.AdditionalProperties {
		t.Fatalf("%s schema is not closed: additionalProperties = %v", spec.Name, document.AdditionalProperties)
	}
	return document
}

// writeToolSpecByName returns one compiled declaration.
func writeToolSpecByName(t *testing.T, name string) WriteToolSpec {
	t.Helper()
	for _, spec := range WriteToolSpecs() {
		if spec.Name == name {
			return spec
		}
	}
	t.Fatalf("no write tool spec named %q", name)
	return WriteToolSpec{}
}

// validateParamsAgainstSchema interprets the compiled declaration subset for one
// raw parameter object: exactly one JSON object, no undeclared member, every
// required member present, and each present member a string within its bounds.
func validateParamsAgainstSchema(document paramSchemaDocument, raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("parameters must be one JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("parameters must be exactly one JSON object")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("parameters must be a JSON object")
	}
	for name := range object {
		if _, declared := document.Properties[name]; !declared {
			return fmt.Errorf("field %q is not defined by the schema", name)
		}
	}
	for _, name := range document.Required {
		if _, present := object[name]; !present {
			return fmt.Errorf("field %q is required", name)
		}
	}
	for name, member := range object {
		property := document.Properties[name]
		if property.Type != "string" {
			return fmt.Errorf("field %q declares unsupported type %q", name, property.Type)
		}
		text, ok := member.(string)
		if !ok {
			return fmt.Errorf("field %q must be a string", name)
		}
		if property.MinLength != nil && len(text) < *property.MinLength {
			return fmt.Errorf("field %q is shorter than the declared minimum", name)
		}
		if property.MaxLength != nil && len(text) > *property.MaxLength {
			return fmt.Errorf("field %q is longer than the declared maximum", name)
		}
		if property.Pattern != "" {
			matched, err := regexp.MatchString(property.Pattern, text)
			if err != nil {
				return fmt.Errorf("field %q has an invalid pattern: %v", name, err)
			}
			if !matched {
				return fmt.Errorf("field %q does not match the declared pattern", name)
			}
		}
	}
	return nil
}

// deriveParamShape derives the expected properties, required set and JSON types
// from one param struct's json tags. The compiled shapes have no optional
// parameter: a field is required unless its tag carries omitempty.
func deriveParamShape(t *testing.T, structType reflect.Type) (properties, required []string, types map[string]string) {
	t.Helper()
	types = make(map[string]string, structType.NumField())
	for index := 0; index < structType.NumField(); index++ {
		field := structType.Field(index)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Fatalf("%s.%s has no usable json tag", structType, field.Name)
		}
		fieldType := field.Type
		if fieldType.Kind() == reflect.Pointer {
			// A pointer field lets the executor tell an absent member from a
			// present one, but the model-visible schema still declares the value
			// type, never JSON null: a null member is refused by the executor, so
			// the declaration must not promise it.
			fieldType = fieldType.Elem()
		}
		if fieldType.Kind() != reflect.String {
			t.Fatalf("%s.%s has unsupported param kind %s", structType, field.Name, fieldType.Kind())
		}
		properties = append(properties, name)
		types[name] = "string"
		if !strings.Contains(","+options+",", ",omitempty,") {
			required = append(required, name)
		}
	}
	return properties, required, types
}

// TestWriteToolSpecsDeclareTheirParamStruct proves the model-visible schema of
// every write tool is the same closed object its param struct decodes: the
// property names, the required set, the string types, the closed-object rule and
// the compiled version all match, so neither side can drift alone.
func TestWriteToolSpecsDeclareTheirParamStruct(t *testing.T) {
	specs := WriteToolSpecs()
	if len(specs) != len(writeToolParamStructs) {
		t.Fatalf("specs = %d; want %d", len(specs), len(writeToolParamStructs))
	}
	seen := make(map[string]bool, len(specs))
	for _, spec := range specs {
		spec := spec
		t.Run(spec.Name, func(t *testing.T) {
			if seen[spec.Name] {
				t.Fatalf("duplicate write tool spec %q", spec.Name)
			}
			seen[spec.Name] = true
			if spec.Version != writeToolVersion {
				t.Fatalf("%s version = %d; want %d", spec.Name, spec.Version, writeToolVersion)
			}
			if strings.TrimSpace(spec.Description) == "" {
				t.Fatalf("%s has no description", spec.Name)
			}
			structType, ok := writeToolParamStructs[spec.Name]
			if !ok {
				t.Fatalf("%s has no param struct", spec.Name)
			}
			document := decodeParamSchema(t, spec)
			wantProperties, wantRequired, wantTypes := deriveParamShape(t, structType)
			if len(document.Properties) != len(wantProperties) {
				t.Fatalf("%s properties = %v; want %v", spec.Name, document.Properties, wantProperties)
			}
			for _, name := range wantProperties {
				property, declared := document.Properties[name]
				if !declared {
					t.Fatalf("%s schema is missing property %q", spec.Name, name)
				}
				if property.Type != wantTypes[name] {
					t.Fatalf("%s property %q type = %q; want %q", spec.Name, name, property.Type, wantTypes[name])
				}
			}
			if strings.Join(document.Required, ",") != strings.Join(wantRequired, ",") {
				t.Fatalf("%s required = %v; want %v", spec.Name, document.Required, wantRequired)
			}
			// Every pointer field is still required: an absent member is refused
			// by the executor, never defaulted.
			for index := 0; index < structType.NumField(); index++ {
				field := structType.Field(index)
				if field.Type.Kind() != reflect.Pointer {
					continue
				}
				name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
				found := false
				for _, required := range document.Required {
					if required == name {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s pointer field %q is not declared required", spec.Name, name)
				}
			}
		})
	}
	if len(seen) != len(writeToolParamStructs) {
		t.Fatalf("spec names = %v; want every param struct covered", seen)
	}
}

// TestWriteToolSchemaBoundsMatchCompiledLimits ties the declared bounds to the
// compiled limits, so a bound change without a schema change fails the build's
// tests instead of publishing a declaration that disagrees with the executor.
func TestWriteToolSchemaBoundsMatchCompiledLimits(t *testing.T) {
	pathProperty := func(t *testing.T, spec WriteToolSpec) paramSchemaProperty {
		t.Helper()
		property := decodeParamSchema(t, spec).Properties["path"]
		if property.MinLength == nil || *property.MinLength != 1 {
			t.Fatalf("%s path minLength = %v; want 1", spec.Name, property.MinLength)
		}
		if property.MaxLength == nil || *property.MaxLength != maxRelativePathBytes {
			t.Fatalf("%s path maxLength = %v; want %d", spec.Name, property.MaxLength, maxRelativePathBytes)
		}
		return property
	}
	for _, name := range writeToolNames() {
		pathProperty(t, writeToolSpecByName(t, name))
	}

	create := writeToolSpecByName(t, ToolCreateFile)
	content := decodeParamSchema(t, create).Properties["content"]
	if content.MinLength != nil {
		t.Fatalf("create_file content minLength = %d; want unbounded (an empty file is valid)", *content.MinLength)
	}
	if content.MaxLength == nil || *content.MaxLength != maxWriteBytes {
		t.Fatalf("create_file content maxLength = %v; want %d", content.MaxLength, maxWriteBytes)
	}

	patch := writeToolSpecByName(t, ToolPatchFile)
	patchFields := decodeParamSchema(t, patch).Properties
	if old := patchFields["old"]; old.MinLength == nil || *old.MinLength != 1 {
		t.Fatalf("patch_file old minLength = %v; want 1", old.MinLength)
	}
	if old := patchFields["old"]; old.MaxLength == nil || *old.MaxLength != maxWriteBytes {
		t.Fatalf("patch_file old maxLength = %v; want %d", old.MaxLength, maxWriteBytes)
	}
	if fresh := patchFields["new"]; fresh.MinLength != nil {
		t.Fatalf("patch_file new minLength = %d; want unbounded (deleting the anchor is valid)", *fresh.MinLength)
	}
	if fresh := patchFields["new"]; fresh.MaxLength == nil || *fresh.MaxLength != maxWriteBytes {
		t.Fatalf("patch_file new maxLength = %v; want %d", fresh.MaxLength, maxWriteBytes)
	}

	// The version-token pattern is the compiled token vocabulary: "absent" or a
	// sha256 content token. The executor accepts upper-case hex and normalizes it,
	// so the declared pattern must accept it too.
	for _, name := range writeToolNames() {
		pattern := decodeParamSchema(t, writeToolSpecByName(t, name)).Properties["expected_version"].Pattern
		if pattern == "" {
			t.Fatalf("%s expected_version has no pattern", name)
		}
		for _, accepted := range []string{versionTokenAbsent, versionTokenPrefix + strings.Repeat("0", 64), versionTokenPrefix + strings.Repeat("A", 64)} {
			matched, err := regexp.MatchString(pattern, accepted)
			if err != nil || !matched {
				t.Fatalf("%s expected_version pattern %q does not accept %q (err=%v)", name, pattern, accepted, err)
			}
		}
		for _, refused := range []string{"", "deadbeef", versionTokenPrefix, versionTokenPrefix + strings.Repeat("0", 63)} {
			matched, err := regexp.MatchString(pattern, refused)
			if err != nil || matched {
				t.Fatalf("%s expected_version pattern %q accepts %q (err=%v)", name, pattern, refused, err)
			}
		}
	}

	if version := writeToolSpecByName(t, ToolCreateFile).Version; version != writeToolVersion {
		t.Fatalf("create_file version = %d; want %d", version, writeToolVersion)
	}
}

// decodeWithExecutorParser runs the same unexported decoder the executor uses, so
// the schema's unknown-field and type refusals are reconciled with the real
// parser instead of a second hand-written expectation.
func decodeWithExecutorParser(t *testing.T, tool, arguments string) *ToolError {
	t.Helper()
	switch tool {
	case ToolCreateFile:
		var params createFileParams
		return decodeParams([]byte(arguments), &params)
	case ToolDeleteFile:
		var params deleteFileParams
		return decodeParams([]byte(arguments), &params)
	case ToolPatchFile:
		var params patchFileParams
		return decodeParams([]byte(arguments), &params)
	default:
		t.Fatalf("unknown write tool %q", tool)
		return nil
	}
}

// TestWriteToolSchemaAcceptRefuseAgreesWithExecutor is the accept/refuse parity
// test: the declaration refuses a parameter object exactly when the executor
// refuses it as an invalid argument (rather than as a semantic stale/policy
// choice), and it never accepts an object the executor's decoder refuses. Legit
// but semantically stale arguments are accepted by the schema and refused later
// by the executor, which is the one allowed direction.
func TestWriteToolSchemaAcceptRefuseAgreesWithExecutor(t *testing.T) {
	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"**"}})
	zeroToken := versionTokenPrefix + strings.Repeat("0", 64)
	oversized := strings.Repeat("a", maxWriteBytes+1)

	cases := []struct {
		name string
		tool string
		args string
	}{
		{"create valid", ToolCreateFile, `{"path":"created.txt","content":"x","expected_version":"absent"}`},
		{"create unknown field", ToolCreateFile, `{"path":"created.txt","content":"x","expected_version":"absent","extra":"y"}`},
		{"create missing content", ToolCreateFile, `{"path":"created.txt","expected_version":"absent"}`},
		{"create missing path", ToolCreateFile, `{"content":"x","expected_version":"absent"}`},
		{"create missing token", ToolCreateFile, `{"path":"created.txt","content":"x"}`},
		{"create content null", ToolCreateFile, `{"path":"created.txt","content":null,"expected_version":"absent"}`},
		{"create token null", ToolCreateFile, `{"path":"created.txt","content":"x","expected_version":null}`},
		{"create content wrong type", ToolCreateFile, `{"path":"created.txt","content":7,"expected_version":"absent"}`},
		{"create empty path", ToolCreateFile, `{"path":"","content":"x","expected_version":"absent"}`},
		{"create oversized content", ToolCreateFile, `{"path":"created.txt","content":"` + oversized + `","expected_version":"absent"}`},
		{"create not one object", ToolCreateFile, `[]`},
		{"create empty input", ToolCreateFile, ``},
		{"create trailing input", ToolCreateFile, `{"path":"created.txt","content":"x","expected_version":"absent"} {}`},
		{"create absolute path", ToolCreateFile, `{"path":"C:/Windows/x.txt","content":"x","expected_version":"absent"}`},
		{"create escaping path", ToolCreateFile, `{"path":"../escape.txt","content":"x","expected_version":"absent"}`},
		{"patch valid", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":"hello","new":"bye"}`},
		{"patch legacy old_text", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old_text":"hello","new":"bye"}`},
		{"patch legacy new_text", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":"hello","new_text":"bye"}`},
		{"patch unknown field", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":"hello","new":"bye","extra":"z"}`},
		{"patch missing old", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","new":"bye"}`},
		{"patch missing new", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":"hello"}`},
		{"patch empty old", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":"","new":"bye"}`},
		{"patch old null", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":null,"new":"bye"}`},
		{"patch new null", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":"hello","new":null}`},
		{"patch malformed token", ToolPatchFile, `{"path":"readme.txt","expected_version":"deadbeef","old":"hello","new":"bye"}`},
		{"patch oversized old", ToolPatchFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","old":"` + oversized + `","new":"bye"}`},
		{"delete valid", ToolDeleteFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `"}`},
		{"delete missing token", ToolDeleteFile, `{"path":"readme.txt"}`},
		{"delete unknown field", ToolDeleteFile, `{"path":"readme.txt","expected_version":"` + zeroToken + `","extra":"z"}`},
		{"delete token null", ToolDeleteFile, `{"path":"readme.txt","expected_version":null}`},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			document := decodeParamSchema(t, writeToolSpecByName(t, testCase.tool))
			schemaErr := validateParamsAgainstSchema(document, []byte(testCase.args))
			result := execute(t, task, testCase.tool, testCase.args)
			executorRefusedAsInvalid := !result.OK && result.Error != nil && result.Error.Code == CodeInvalidArguments
			if (schemaErr == nil) == executorRefusedAsInvalid {
				t.Fatalf("schemaErr = %v; executor result = %+v; want the schema to refuse exactly what the executor refuses as invalid_arguments", schemaErr, result)
			}
			// The decoder may accept an absent optional member (the executor
			// refuses it later as invalid), but a decoder refusal must always be a
			// schema refusal: the declaration may be stricter, never looser.
			if decoderErr := decodeWithExecutorParser(t, testCase.tool, testCase.args); decoderErr != nil && schemaErr == nil {
				t.Fatalf("executor decoder refused the object but the schema accepted it: %v", decoderErr)
			}
		})
	}
}

// TestWriteToolSpecsFollowTheCompiledTable proves the declarations describe the
// same three tools in the same canonical order as the compiled name table and the
// product capability surface.
func TestWriteToolSpecsFollowTheCompiledTable(t *testing.T) {
	specs := WriteToolSpecs()
	names := writeToolNames()
	if len(specs) != len(names) {
		t.Fatalf("specs = %d; compiled names = %d", len(specs), len(names))
	}
	for index, name := range names {
		if specs[index].Name != name {
			t.Fatalf("spec[%d] = %q; want %q", index, specs[index].Name, name)
		}
	}
	if got := strings.Join(ProductCapabilities().WriteTools, ","); got != strings.Join(names, ",") {
		t.Fatalf("capability write tools = %q; want %q", got, strings.Join(names, ","))
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if seen[name] {
			t.Fatalf("duplicate compiled write tool name %q", name)
		}
		seen[name] = true
	}
}

// TestWriteToolSpecsAreCopies proves a caller cannot mutate the compiled
// declarations through the returned slice.
func TestWriteToolSpecsAreCopies(t *testing.T) {
	first := WriteToolSpecs()
	first[0].Name = "tampered"
	first[0].Parameters[0] = 'x'
	first[0].Errors[0] = CodeDeniedTool

	second := WriteToolSpecs()
	if second[0].Name != ToolCreateFile {
		t.Fatalf("spec name was mutated through the returned slice: %q", second[0].Name)
	}
	if !json.Valid(second[0].Parameters) {
		t.Fatalf("raw parameters were mutated through the returned slice: %s", second[0].Parameters)
	}
	if second[0].Errors[0] != CodeInvalidArguments {
		t.Fatalf("error codes were mutated through the returned slice: %v", second[0].Errors)
	}
}

// TestWriteToolSpecsDeclareObservedErrorCodes reconciles the declared error sets
// with codes the executor really returns, and keeps every declared code inside
// the compiled bounded vocabulary.
func TestWriteToolSpecsDeclareObservedErrorCodes(t *testing.T) {
	vocabulary := map[ErrorCode]bool{
		CodeInvalidArguments: true, CodeUnknownTool: true, CodeDeniedTool: true,
		CodePathOutsideRoot: true, CodeSymlinkEscape: true, CodeSecretPath: true,
		CodeExcludedPath: true, CodeWriteSetViolation: true, CodeStaleVersion: true,
		CodeNotFound: true, CodeAlreadyExists: true, CodePatchMismatch: true,
		CodeNotAFile: true, CodeWriteFailed: true, CodeOutputNotCanonical: true,
	}
	declared := make(map[string]map[ErrorCode]bool, len(writeToolNames()))
	for _, spec := range WriteToolSpecs() {
		if len(spec.Errors) == 0 {
			t.Fatalf("%s declares no error code", spec.Name)
		}
		declared[spec.Name] = make(map[ErrorCode]bool, len(spec.Errors))
		for _, code := range spec.Errors {
			if !vocabulary[code] {
				t.Fatalf("%s declares an unknown error code %q", spec.Name, code)
			}
			if declared[spec.Name][code] {
				t.Fatalf("%s declares %q twice", spec.Name, code)
			}
			declared[spec.Name][code] = true
		}
		if !declared[spec.Name][CodeInvalidArguments] {
			t.Fatalf("%s must declare invalid_arguments", spec.Name)
		}
	}

	repo := initTestRepo(t)
	task := openTestTask(t, repo, WriteSet{Allow: []string{"**"}})
	created := decodeOutput(t, execute(t, task, ToolCreateFile, `{"path":"patchme.txt","content":"hello world","expected_version":"absent"}`))
	if err := os.Mkdir(filepath.Join(task.Worktree(), "dir"), 0o755); err != nil {
		t.Fatalf("create a directory fixture: %v", err)
	}
	zeroToken := versionTokenPrefix + strings.Repeat("0", 64)
	oversized := strings.Repeat("a", maxWriteBytes+1)

	observed := []struct {
		tool string
		args string
	}{
		{ToolCreateFile, `{"path":"readme.txt","content":"x","expected_version":"absent"}`},
		{ToolCreateFile, `{"path":"notes.txt","content":"` + oversized + `","expected_version":"absent"}`},
		{ToolCreateFile, `{"path":"C:/Windows/x.txt","content":"x","expected_version":"absent"}`},
		{ToolCreateFile, `{"path":".env","content":"x","expected_version":"absent"}`},
		{ToolCreateFile, `{"path":"bin/app.exe","content":"x","expected_version":"absent"}`},
		{ToolCreateFile, `{"path":"missing_dir/x.txt","content":"x","expected_version":"absent"}`},
		{ToolCreateFile, `{"path":"created.txt","content":"x","expected_version":"absent","extra":"y"}`},
		{ToolPatchFile, `{"path":"patchme.txt","expected_version":"` + created.Version + `","old":"absent text","new":"y"}`},
		{ToolPatchFile, `{"path":"missing.txt","expected_version":"` + zeroToken + `","old":"a","new":"b"}`},
		{ToolPatchFile, `{"path":"dir","expected_version":"` + zeroToken + `","old":"a","new":"b"}`},
		{ToolPatchFile, `{"path":"patchme.txt","expected_version":"` + zeroToken + `","old":"hello","new":"bye"}`},
		{ToolDeleteFile, `{"path":"missing.txt","expected_version":"` + zeroToken + `"}`},
		{ToolDeleteFile, `{"path":"dir","expected_version":"` + zeroToken + `"}`},
	}
	for _, testCase := range observed {
		result := execute(t, task, testCase.tool, testCase.args)
		if result.OK || result.Error == nil {
			t.Fatalf("%s %s unexpectedly succeeded: %+v", testCase.tool, testCase.args, result)
		}
		if !declared[testCase.tool][result.Error.Code] {
			t.Fatalf("%s returned %q which its spec does not declare: %v", testCase.tool, result.Error.Code, declared[testCase.tool])
		}
	}

	// A write-set refusal is declared by every write tool's compiled set.
	restricted := openTestTask(t, repo, WriteSet{Allow: []string{"readme.txt"}})
	outside := execute(t, restricted, ToolCreateFile, `{"path":"notes.txt","content":"x","expected_version":"absent"}`)
	if outside.OK || outside.Error == nil || outside.Error.Code != CodeWriteSetViolation {
		t.Fatalf("out-of-set create = %+v", outside)
	}
	if !declared[ToolCreateFile][outside.Error.Code] {
		t.Fatalf("create_file does not declare %q", outside.Error.Code)
	}
}
