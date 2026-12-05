// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
)

// ValueKind is the closed JSON-kind vocabulary of a narrow tool schema. The M2
// read-only tools need no composition, references or open objects, so a schema
// stays a small data value instead of a general JSON Schema engine.
type ValueKind string

const (
	// KindObject is a closed JSON object: declared fields only.
	KindObject ValueKind = "object"
	// KindArray is a JSON array of one item schema.
	KindArray ValueKind = "array"
	// KindString is a JSON string.
	KindString ValueKind = "string"
	// KindInteger is a JSON integer without a fraction or exponent.
	KindInteger ValueKind = "integer"
	// KindBoolean is a JSON boolean.
	KindBoolean ValueKind = "boolean"
)

// Schema is one narrow, compiled-in schema for a tool's parameters, output or
// error payload. Every object is closed: an undeclared field is refused, so a
// half-shaped proposal cannot pass validation. Schemas are validated against;
// they are never negotiated or loaded at run time.
type Schema struct {
	Kind      ValueKind
	Fields    []Field
	Items     *Schema
	Enum      []string
	MinLength *int
	MaxLength *int
	Minimum   *int64
	Maximum   *int64
}

// Field is one declared member of an object schema, in canonical order.
type Field struct {
	Name     string
	Required bool
	Schema   Schema
}

// ValidationError explains why a JSON value does not match a Schema. It carries
// a schema path, never the offending value, so model-supplied text is not
// echoed into a tool result or a log line.
type ValidationError struct {
	Path   string
	Reason string
}

// Error implements error.
func (e *ValidationError) Error() string {
	if e.Path == "" {
		return e.Reason
	}
	return e.Path + ": " + e.Reason
}

// ValidateRaw parses raw as exactly one JSON value and validates it against s.
func (s Schema) ValidateRaw(raw []byte) error {
	value, err := decodeJSONValue(raw)
	if err != nil {
		return &ValidationError{Reason: err.Error()}
	}
	return s.validate(value, "")
}

// decodeJSONValue decodes exactly one JSON value and refuses trailing input.
func decodeJSONValue(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &ValidationError{Reason: "value is missing"}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, &ValidationError{Reason: "value must be valid JSON"}
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, &ValidationError{Reason: "value must be exactly one JSON value"}
	}
	return value, nil
}

func (s Schema) validate(value any, where string) error {
	if value == nil {
		return &ValidationError{Path: where, Reason: "must not be null"}
	}
	switch s.Kind {
	case KindObject:
		object, ok := value.(map[string]any)
		if !ok {
			return &ValidationError{Path: where, Reason: "must be an object"}
		}
		declared := make(map[string]struct{}, len(s.Fields))
		for _, field := range s.Fields {
			declared[field.Name] = struct{}{}
		}
		extra := make([]string, 0, len(object))
		for name := range object {
			if _, known := declared[name]; !known {
				extra = append(extra, name)
			}
		}
		sort.Strings(extra)
		if len(extra) > 0 {
			return &ValidationError{Path: joinSchemaPath(where, extra[0]), Reason: "field is not defined by the schema"}
		}
		for _, field := range s.Fields {
			member, present := object[field.Name]
			if !present {
				if field.Required {
					return &ValidationError{Path: joinSchemaPath(where, field.Name), Reason: "field is required"}
				}
				continue
			}
			if err := field.Schema.validate(member, joinSchemaPath(where, field.Name)); err != nil {
				return err
			}
		}
		return nil
	case KindArray:
		array, ok := value.([]any)
		if !ok {
			return &ValidationError{Path: where, Reason: "must be an array"}
		}
		if s.Items != nil {
			for index, item := range array {
				if err := s.Items.validate(item, fmt.Sprintf("%s[%d]", where, index)); err != nil {
					return err
				}
			}
		}
		return nil
	case KindString:
		text, ok := value.(string)
		if !ok {
			return &ValidationError{Path: where, Reason: "must be a string"}
		}
		if s.MinLength != nil && len(text) < *s.MinLength {
			return &ValidationError{Path: where, Reason: fmt.Sprintf("must be at least %d bytes", *s.MinLength)}
		}
		if s.MaxLength != nil && len(text) > *s.MaxLength {
			return &ValidationError{Path: where, Reason: fmt.Sprintf("must be at most %d bytes", *s.MaxLength)}
		}
		if len(s.Enum) > 0 {
			allowed := false
			for _, candidate := range s.Enum {
				if text == candidate {
					allowed = true
					break
				}
			}
			if !allowed {
				return &ValidationError{Path: where, Reason: fmt.Sprintf("must be one of %q", s.Enum)}
			}
		}
		return nil
	case KindInteger:
		number, ok := value.(json.Number)
		if !ok {
			return &ValidationError{Path: where, Reason: "must be an integer"}
		}
		integer, err := strconv.ParseInt(string(number), 10, 64)
		if err != nil {
			return &ValidationError{Path: where, Reason: "must be an integer"}
		}
		if s.Minimum != nil && integer < *s.Minimum {
			return &ValidationError{Path: where, Reason: fmt.Sprintf("must be at least %d", *s.Minimum)}
		}
		if s.Maximum != nil && integer > *s.Maximum {
			return &ValidationError{Path: where, Reason: fmt.Sprintf("must be at most %d", *s.Maximum)}
		}
		return nil
	case KindBoolean:
		if _, ok := value.(bool); !ok {
			return &ValidationError{Path: where, Reason: "must be a boolean"}
		}
		return nil
	default:
		return &ValidationError{Path: where, Reason: "schema kind is not supported"}
	}
}

func joinSchemaPath(where, name string) string {
	if where == "" {
		return name
	}
	return where + "." + name
}

// clone returns a deep copy so callers cannot mutate a shared compiled schema.
func (s Schema) clone() Schema {
	out := s
	out.Fields = make([]Field, len(s.Fields))
	for index, field := range s.Fields {
		out.Fields[index] = field.clone()
	}
	out.Items = nil
	if s.Items != nil {
		items := s.Items.clone()
		out.Items = &items
	}
	out.Enum = append([]string(nil), s.Enum...)
	out.MinLength = cloneIntPtr(s.MinLength)
	out.MaxLength = cloneIntPtr(s.MaxLength)
	out.Minimum = cloneInt64Ptr(s.Minimum)
	out.Maximum = cloneInt64Ptr(s.Maximum)
	return out
}

func (f Field) clone() Field {
	f.Schema = f.Schema.clone()
	return f
}

func cloneIntPtr(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func intPtr(value int) *int { return &value }

func int64Ptr(value int64) *int64 { return &value }
