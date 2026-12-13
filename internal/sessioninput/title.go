// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Title length bounds. MaxTitleLength bounds a caller-supplied title; a title
// longer than this is refused as structurally invalid rather than truncated, so
// a rename never silently loses part of the caller's text. AutoTitleLength
// bounds the deterministic first-input title, which is derived (and therefore
// safe to truncate) instead of caller-authored.
//
// Both bounds count Unicode code points, not bytes: a multi-byte title must be
// allowed to use the same 80-character budget as an ASCII one. They are Go-side
// implementation bounds, not frozen wire values.
const (
	MaxTitleLength  = 80
	AutoTitleLength = 60
)

// MaxTitleVersion is the largest title_version a caller may supply as a
// compare-and-swap precondition. The persisted PostgreSQL column is a 32-bit
// integer, so a wider precondition is not storable: PostgreSQL would raise a
// type error (a technical failure) while SQLite would merely see a value that
// does not match (a version conflict). Both layers therefore refuse anything
// outside [0, MaxTitleVersion] as structurally invalid before a backend sees
// it, and the adapters additionally keep an out-of-range value non-matching
// instead of letting it become a backend-specific error.
const MaxTitleVersion = 1<<31 - 1

// TitleSource identifies the component that last set a session title. It is a
// closed vocabulary persisted with the session row so a later LLM titling step
// can tell an automatic title apart from a user rename without guessing from
// the title text.
type TitleSource string

const (
	// TitleSourceServer is the server-generated "Session <hex>" title. It is
	// the backfill value for rows created before titles were mutable and the
	// title of an independently created empty session.
	TitleSourceServer TitleSource = "server"
	// TitleSourceAuto is a title derived deterministically from the first
	// input of a session, with no model call.
	TitleSourceAuto TitleSource = "auto"
	// TitleSourceLLM is a title produced by a model call. This batch never
	// writes it; the reserved value keeps the vocabulary closed when a later
	// step starts producing LLM titles.
	TitleSourceLLM TitleSource = "llm"
	// TitleSourceUser is an explicit user rename.
	TitleSourceUser TitleSource = "user"
)

// Valid reports whether s is one of the closed title sources.
func (s TitleSource) Valid() bool {
	switch s {
	case TitleSourceServer, TitleSourceAuto, TitleSourceLLM, TitleSourceUser:
		return true
	default:
		return false
	}
}

// NormalizeTitle validates and normalizes a caller-supplied session title. The
// value must be 1-80 Unicode code points after trimming surrounding whitespace,
// must contain no control character (this rejects newlines, carriage returns,
// tabs and NUL), and is returned with its surrounding whitespace removed.
// ok=false is the structural invalid case; the caller must not persist it.
func NormalizeTitle(raw string) (title string, ok bool) {
	title = strings.TrimSpace(raw)
	if title == "" {
		return "", false
	}
	if utf8.RuneCountInString(title) > MaxTitleLength {
		return "", false
	}
	for _, r := range title {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return title, true
}

// AutoTitleFromInput derives the deterministic first-input session title. It
// makes no model call. The rule is: the first non-blank line of the input, cut
// at its first sentence terminator (a Latin .!? followed by whitespace or the
// end, or an unbroken CJK 。！？), with whitespace collapsed and control
// characters removed, truncated to AutoTitleLength code points. An empty or
// pure-whitespace input yields the empty string, and the caller falls back to
// the server-generated "Session <hex>" title.
func AutoTitleFromInput(text string) string {
	line := firstNonBlankLine(text)
	if line == "" {
		return ""
	}
	line = firstSentence(line)
	line = collapseTitleSpace(line)
	line = stripTitleControls(line)
	line = collapseTitleSpace(line)
	line = truncateTitle(strings.TrimSpace(line), AutoTitleLength)
	return strings.TrimSpace(line)
}

// firstNonBlankLine returns the first line of text whose trimmed form is
// non-empty, or "" when every line is blank.
func firstNonBlankLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

// firstSentence cuts line at its first sentence terminator. Latin terminators
// only count when followed by whitespace or the end of the line, so a dotted
// word like "server.go" or "3.14" is not mistaken for a sentence boundary. CJK
// terminators stand alone and always count.
func firstSentence(line string) string {
	runes := []rune(line)
	for i, r := range runes {
		switch r {
		case '.', '!', '?':
			if i == len(runes)-1 || unicode.IsSpace(runes[i+1]) {
				return string(runes[:i+1])
			}
		case '。', '！', '？':
			return string(runes[:i+1])
		}
	}
	return line
}

// collapseTitleSpace collapses every whitespace run to one ASCII space and
// trims the ends.
func collapseTitleSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// stripTitleControls removes control characters that strings.Fields treats as
// content rather than whitespace (for example DEL), so an auto title always
// satisfies NormalizeTitle's control-character rule.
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
