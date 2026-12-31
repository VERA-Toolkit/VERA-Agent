// SPDX-License-Identifier: Apache-2.0

package skillcheck

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

// Rule versions bound into every receipt and evidence digest.
const (
	FrontmatterRuleVersion = "skill-frontmatter-v1"
	LightRuleVersion       = "skill-light-v1"
	ScriptRuleVersion      = "skill-scripts-v1"
	InjectionRuleVersion   = "skill-injection-v1"
	ReviewRuleVersion      = "skill-review-v1"
)

// Frozen frontmatter subset limits.
const (
	MaxFrontmatterBytes = 8 << 10
	MaxDescriptionBytes = 1024
	MaxShortFieldBytes  = 512
)

// ErrFrontmatterInvalid reports a SKILL.md frontmatter outside the frozen
// compatible subset.
var ErrFrontmatterInvalid = errors.New("skillcheck: SKILL.md frontmatter is invalid")

// Frontmatter is the parsed frozen subset of the SKILL.md header. Only flat
// single-line scalar keys from the closed key set are accepted; Body holds the
// content after the closing delimiter.
type Frontmatter struct {
	Name          string
	Description   string
	Version       string
	License       string
	AllowedTools  string
	Compatibility string
	Body          string
}

// frontmatterKeys is the frozen closed set of allowed top-level keys.
var frontmatterKeys = map[string]struct{}{
	"name": {}, "description": {}, "version": {},
	"license": {}, "allowed-tools": {}, "compatibility": {},
}

// ParseFrontmatter parses the frozen frontmatter subset: the document starts
// with a "---" line, the header ends at the next "---" line within
// MaxFrontmatterBytes, and every header line is "key: value" with a key from
// the closed set, no indentation, no tabs, no blank lines and no comments.
// Values are plain or single/double quoted scalars; nested structures, flow
// collections, anchors, tags and block scalars are rejected.
func ParseFrontmatter(skillMD []byte) (Frontmatter, error) {
	if !utf8.Valid(skillMD) {
		return Frontmatter{}, fmt.Errorf("%w: entry is not valid UTF-8", ErrFrontmatterInvalid)
	}
	lines := strings.Split(string(skillMD), "\n")
	if strings.TrimSuffix(lines[0], "\r") != "---" {
		return Frontmatter{}, fmt.Errorf("%w: line 1: must open with ---", ErrFrontmatterInvalid)
	}
	var out Frontmatter
	seen := make(map[string]struct{})
	headerBytes := 0
	for index := 1; index < len(lines); index++ {
		line := strings.TrimSuffix(lines[index], "\r")
		headerBytes += len(line) + 1
		if headerBytes > MaxFrontmatterBytes {
			return Frontmatter{}, fmt.Errorf("%w: line %d: header exceeds %d bytes",
				ErrFrontmatterInvalid, index+1, MaxFrontmatterBytes)
		}
		if line == "---" {
			out.Body = bodyAfter(lines, index+1)
			return out, nil
		}
		if err := parseFrontmatterLine(&out, seen, line, index+1); err != nil {
			return Frontmatter{}, err
		}
	}
	return Frontmatter{}, fmt.Errorf("%w: missing closing --- delimiter", ErrFrontmatterInvalid)
}

// bodyAfter joins the lines after the closing delimiter.
func bodyAfter(lines []string, start int) string {
	if start >= len(lines) {
		return ""
	}
	return strings.Join(lines[start:], "\n")
}

// parseFrontmatterLine parses and validates one "key: value" line and assigns
// it to the matching Frontmatter field.
func parseFrontmatterLine(out *Frontmatter, seen map[string]struct{}, line string, number int) error {
	if line == "" {
		return fmt.Errorf("%w: line %d: blank lines are not allowed", ErrFrontmatterInvalid, number)
	}
	if strings.ContainsRune(line, '\t') {
		return fmt.Errorf("%w: line %d: tabs are not allowed", ErrFrontmatterInvalid, number)
	}
	colon := strings.IndexByte(line, ':')
	if colon <= 0 || strings.TrimSpace(line[:colon]) != line[:colon] {
		return fmt.Errorf("%w: line %d: want 'key: value' with no indentation", ErrFrontmatterInvalid, number)
	}
	key := line[:colon]
	if _, ok := frontmatterKeys[key]; !ok {
		return fmt.Errorf("%w: line %d: key %q is outside the frozen subset", ErrFrontmatterInvalid, number, key)
	}
	if _, duplicate := seen[key]; duplicate {
		return fmt.Errorf("%w: line %d: duplicate key %q", ErrFrontmatterInvalid, number, key)
	}
	seen[key] = struct{}{}
	value, err := parseFrontmatterScalar(line[colon+1:])
	if err != nil {
		return fmt.Errorf("%w: line %d: %v", ErrFrontmatterInvalid, number, err)
	}
	assignFrontmatterField(out, key, value)
	return nil
}

// parseFrontmatterScalar accepts a plain or quoted scalar and rejects every
// YAML construct outside the frozen subset.
func parseFrontmatterScalar(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if value[0] == '"' || value[0] == '\'' {
		quote := value[0]
		if len(value) < 2 || value[len(value)-1] != quote {
			return "", fmt.Errorf("unterminated quoted value")
		}
		value = value[1 : len(value)-1]
		// The frozen subset has no escape sequences: an inner quote character
		// would be read differently by a full YAML parser, so it is refused.
		if strings.ContainsRune(value, rune(quote)) {
			return "", fmt.Errorf("quoted value contains the quote character (no escapes in the frozen subset)")
		}
	} else if strings.ContainsAny(value[:1], "[{|>&*!%@`]") {
		return "", fmt.Errorf("value uses a YAML construct outside the frozen scalar subset")
	}
	return value, nil
}

func assignFrontmatterField(out *Frontmatter, key, value string) {
	switch key {
	case "name":
		out.Name = value
	case "description":
		out.Description = value
	case "version":
		out.Version = value
	case "license":
		out.License = value
	case "allowed-tools":
		out.AllowedTools = value
	case "compatibility":
		out.Compatibility = value
	}
}

// validateFrontmatterFields checks the required keys, their frozen syntax and
// their length limits. Equality with the manifest name and version is checked
// separately by the light review so each failure has its own rule identifier.
func validateFrontmatterFields(fm Frontmatter) error {
	if err := skillasset.ValidateName(fm.Name); err != nil {
		return fmt.Errorf("%w: name: %v", ErrFrontmatterInvalid, err)
	}
	if strings.TrimSpace(fm.Description) == "" || len(fm.Description) > MaxDescriptionBytes {
		return fmt.Errorf("%w: description must be 1..%d bytes",
			ErrFrontmatterInvalid, MaxDescriptionBytes)
	}
	if fm.Version != "" {
		if err := skillasset.ValidateVersion(fm.Version); err != nil {
			return fmt.Errorf("%w: version: %v", ErrFrontmatterInvalid, err)
		}
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{"license", fm.License},
		{"allowed-tools", fm.AllowedTools},
		{"compatibility", fm.Compatibility},
	} {
		if len(field.value) > MaxShortFieldBytes {
			return fmt.Errorf("%w: %s exceeds %d bytes",
				ErrFrontmatterInvalid, field.name, MaxShortFieldBytes)
		}
	}
	return nil
}
