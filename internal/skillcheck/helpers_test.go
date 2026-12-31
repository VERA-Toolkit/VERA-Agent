// SPDX-License-Identifier: Apache-2.0

package skillcheck_test

import (
	"encoding/json"
	"strings"
	"testing"
)

func encodeReport(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(data)
}

func contains(haystack, needle string) bool { return strings.Contains(haystack, needle) }
