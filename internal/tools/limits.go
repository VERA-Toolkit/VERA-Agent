// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"encoding/json"
	"strconv"
)

// Compiled M2-A execution bounds. A result that hits one of these bounds reports
// truncated=true; the bound is never silently treated as a complete result.
const (
	toolVersion = 1

	maxToolNameBytes     = 64
	maxRelativePathBytes = 4096

	defaultListLimit = 100
	maxListLimit     = 1000

	defaultSearchMatches = 50
	maxSearchMatches     = 500
	maxSearchQueryBytes  = 256
	maxSearchLineBytes   = 300
	maxSearchFileBytes   = 1 << 20
	maxSearchEntries     = 100000

	defaultReadBytes = 16 << 10
	maxReadBytes     = 64 << 10
	maxReadOffset    = 1 << 30

	maxParamInt = 1 << 40
)

// paramString returns a validated string parameter. The parameter schema has
// already proven the type, so a present parameter of another type is impossible.
func paramString(params map[string]any, name string) (string, bool) {
	value, present := params[name]
	if !present {
		return "", false
	}
	text, ok := value.(string)
	return text, ok
}

// paramInt returns a validated non-negative integer parameter.
func paramInt(params map[string]any, name string) (int, bool) {
	value, present := params[name]
	if !present {
		return 0, false
	}
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	integer, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil || integer < 0 || integer > maxParamInt {
		return 0, false
	}
	return int(integer), true
}
