// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"testing"
)

func TestSchemaValidateRaw(t *testing.T) {
	params := Schema{Kind: KindObject, Fields: []Field{
		{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(8)}},
		{Name: "limit", Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(1), Maximum: int64Ptr(5)}},
		{Name: "kind", Schema: Schema{Kind: KindString, Enum: []string{"file", "dir"}}},
		{Name: "tags", Schema: Schema{Kind: KindArray, Items: &Schema{Kind: KindString, MinLength: intPtr(1)}}},
	}}
	cases := []struct {
		name  string
		raw   string
		valid bool
	}{
		{"valid minimal", `{"path":"a.txt"}`, true},
		{"valid full", `{"path":"a.txt","limit":5,"kind":"dir","tags":["x"]}`, true},
		{"missing required", `{"limit":1}`, false},
		{"unknown field", `{"path":"a","extra":true}`, false},
		{"null member", `{"path":null}`, false},
		{"wrong member type", `{"path":1}`, false},
		{"empty string", `{"path":""}`, false},
		{"string too long", `{"path":"123456789"}`, false},
		{"integer as string", `{"path":"a","limit":"5"}`, false},
		{"integer fraction", `{"path":"a","limit":1.5}`, false},
		{"integer exponent", `{"path":"a","limit":1e2}`, false},
		{"integer below minimum", `{"path":"a","limit":0}`, false},
		{"integer above maximum", `{"path":"a","limit":6}`, false},
		{"enum outside", `{"path":"a","kind":"link"}`, false},
		{"array item wrong type", `{"path":"a","tags":[1]}`, false},
		{"array item empty", `{"path":"a","tags":[""]}`, false},
		{"trailing value", `{"path":"a"} {}`, false},
		{"not json", `not json`, false},
		{"not object", `[]`, false},
		{"empty input", ``, false},
		{"null input", `null`, false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := params.ValidateRaw([]byte(testCase.raw))
			if testCase.valid && err != nil {
				t.Fatalf("expected valid, got %v", err)
			}
			if !testCase.valid && err == nil {
				t.Fatalf("expected invalid, got valid")
			}
		})
	}
}

func TestSchemaValidatesNestedOutput(t *testing.T) {
	output := Schema{Kind: KindObject, Fields: []Field{
		{Name: "matches", Required: true, Schema: Schema{Kind: KindArray, Items: &Schema{Kind: KindObject, Fields: []Field{
			{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1)}},
			{Name: "line", Required: true, Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(1)}},
		}}}},
	}}
	valid := `{"matches":[{"path":"a","line":1}]}`
	if err := output.ValidateRaw([]byte(valid)); err != nil {
		t.Fatalf("expected valid output, got %v", err)
	}
	for name, raw := range map[string]string{
		"line below minimum":   `{"matches":[{"path":"a","line":0}]}`,
		"nested unknown field": `{"matches":[{"path":"a","line":1,"extra":true}]}`,
		"null array":           `{"matches":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := output.ValidateRaw([]byte(raw)); err == nil {
				t.Fatalf("expected invalid output")
			}
		})
	}
}

func TestSchemaCloneIsDeep(t *testing.T) {
	original := Schema{Kind: KindObject, Fields: []Field{
		{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1)}},
	}}
	copied := original.clone()
	copied.Fields[0].Name = "changed"
	copied.Fields[0].Required = false
	*copied.Fields[0].Schema.MinLength = 99
	if original.Fields[0].Name != "path" || !original.Fields[0].Required || *original.Fields[0].Schema.MinLength != 1 {
		t.Fatalf("clone mutated the original schema")
	}
}
