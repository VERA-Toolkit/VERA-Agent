// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxTitleLength bounds a cleaned LLM title in Unicode code points. It is a
// Go-side implementation bound, not a frozen wire value; the persisted title
// column accepts up to 80 code points, and a generated title never needs the
// caller-authored budget.
const MaxTitleLength = 60

// CleanTitle turns raw model output into a storable session title. The rule is:
// the first line that yields non-empty text, with control characters removed,
// whitespace collapsed, a leading "Title:"/"标题:"-style prefix and surrounding
// quotation marks removed, then truncated to MaxTitleLength code points. It
// returns ok=false only when no line yields any text; empty output must leave the
// existing title untouched.
func CleanTitle(raw string) (string, bool) {
	for _, line := range strings.Split(raw, "\n") {
		title := cleanTitleLine(line)
		if title == "" {
			continue
		}
		return truncateTitle(title, MaxTitleLength), true
	}
	return "", false
}

// cleanTitleLine applies the one-line cleaning rules to a candidate line.
func cleanTitleLine(line string) string {
	line = strings.TrimSpace(line)
	line = collapseTitleSpace(line)
	line = stripTitleControls(line)
	line = collapseTitleSpace(line)
	// A model may wrap its answer in quotes and/or label it ("Title: ...");
	// stripping the label first lets a quoted label be removed as well.
	for i := 0; i < 2; i++ {
		line = trimTitlePrefix(line)
		line = trimTitleQuotes(line)
	}
	line = collapseTitleSpace(line)
	return strings.TrimSpace(line)
}

// titlePrefixes are the labels a model sometimes prepends to its answer. They
// are stripped only as an exact prefix so the title never loses real text.
var titlePrefixes = []string{"Title:", "title:", "TITLE:", "标题:", "标题：", "会话标题:", "Session title:"}

// trimTitlePrefix removes one known title label from the start of s.
func trimTitlePrefix(s string) string {
	for _, prefix := range titlePrefixes {
		if strings.HasPrefix(s, prefix) {
			return strings.TrimSpace(s[len(prefix):])
		}
	}
	return s
}

// titleQuote reports whether r is a quotation mark a model may wrap its answer
// in. Both ASCII and common CJK quotation forms are covered.
func titleQuote(r rune) bool {
	switch r {
	case '"', '\'', '`', '“', '”', '‘', '’', '„', '‟', '「', '」', '『', '』', '《', '》', '＂', '＇':
		return true
	default:
		return false
	}
}

// trimTitleQuotes removes wrapping quotation marks and the whitespace they may
// enclose. It only trims from the ends, so a quote inside the title stays.
func trimTitleQuotes(s string) string {
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if !titleQuote(r) {
			break
		}
		s = s[size:]
	}
	for len(s) > 0 {
		r, size := utf8.DecodeLastRuneInString(s)
		if !titleQuote(r) {
			break
		}
		s = s[:len(s)-size]
	}
	return strings.TrimSpace(s)
}

// collapseTitleSpace collapses every whitespace run to one ASCII space and trims
// the ends.
func collapseTitleSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// stripTitleControls removes control characters, mirroring the structural rule
// of a caller-supplied title so a generated title is always storable.
func stripTitleControls(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// truncateTitle cuts s to at most max code points without splitting one.
func truncateTitle(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}
