// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"strings"
	"testing"
)

func TestCleanTitle(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"trim", "  hello world  ", "hello world", true},
		{"double quotes", `"Fix the parser bug"`, "Fix the parser bug", true},
		{"single quotes", "'Fix the parser bug'", "Fix the parser bug", true},
		{"curly quotes", "“修复解析器”", "修复解析器", true},
		{"cjk corner quotes", "「修复解析器」", "修复解析器", true},
		{"title prefix", "Title: Fix the parser bug", "Fix the parser bug", true},
		{"quoted title prefix", `"Title: Fix the parser bug"`, "Fix the parser bug", true},
		{"cjk title prefix", "标题：修复解析器缺陷", "修复解析器缺陷", true},
		{"first line only", "Fix the parser bug\nsecond line", "Fix the parser bug", true},
		{"prefix on its own line", "Title:\nFix the parser bug", "Fix the parser bug", true},
		{"control characters", "a\x00b\x7fc", "abc", true},
		{"tab becomes a space", "a\tb", "a b", true},
		{"truncate to 60 code points", strings.Repeat("x", 70), strings.Repeat("x", 60), true},
		{"truncate multibyte by code point", strings.Repeat("好", 70), strings.Repeat("好", 60), true},
		{"emoji stays intact", "🚀 launch the rocket", "🚀 launch the rocket", true},
		{"blank", "   \n\t  ", "", false},
		{"quotes only", `""`, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := CleanTitle(tc.in)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("CleanTitle(%q) = (%q,%v); want (%q,%v)", tc.in, got, ok, tc.want, tc.ok)
			}
		})
	}
}
