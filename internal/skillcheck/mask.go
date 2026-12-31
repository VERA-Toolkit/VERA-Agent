// SPDX-License-Identifier: Apache-2.0

package skillcheck

import (
	"bytes"
	"strings"
)

// maskComments blanks comments in a copy of content using a per-language
// lexer that respects string literals, template literals and escape
// sequences. Only real comments are blanked; string contents are left intact
// (the frozen rules do not exempt string literals). Byte offsets and newlines
// are preserved so match line numbers refer to the original file.
func maskComments(lang string, content []byte) []byte {
	out := append([]byte(nil), content...)
	switch lang {
	case langShell:
		maskShell(out)
	case langPython:
		maskPython(out)
	case langPowerShell:
		maskPowerShell(out)
	case langJavaScript:
		maskJavaScript(out)
	case langBatch:
		maskBatchCommentLines(out)
	}
	return out
}

// blankLine replaces bytes from start to the end of the line with spaces and
// returns the index of the line terminator (or len(out)).
func blankLine(out []byte, start int) int {
	end := start
	for end < len(out) && out[end] != '\n' {
		out[end] = ' '
		end++
	}
	return end
}

// blankRange replaces bytes in [start, end) with spaces, keeping newlines.
func blankRange(out []byte, start, end int) {
	for i := start; i < end && i < len(out); i++ {
		if out[i] != '\n' {
			out[i] = ' '
		}
	}
}

// maskBatchCommentLines blanks whole lines starting with REM or "::".
func maskBatchCommentLines(out []byte) {
	start := 0
	for start <= len(out) {
		end := bytes.IndexByte(out[start:], '\n')
		if end < 0 {
			end = len(out)
		} else {
			end += start
		}
		line := strings.TrimLeft(string(out[start:end]), " \t")
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "rem ") || strings.HasPrefix(lower, "rem\t") ||
			lower == "rem" || strings.HasPrefix(lower, "::") {
			blankRange(out, start, end)
		}
		start = end + 1
	}
}

// maskShell blanks shell comments outside single/double-quoted strings.
// Backslash escapes outside quotes and inside double quotes are respected;
// '#' starts a comment only at a word boundary.
func maskShell(out []byte) {
	for i := 0; i < len(out); {
		switch c := out[i]; {
		case c == '\\':
			i += 2
		case c == '\'':
			i = skipShellSingle(out, i+1)
		case c == '"':
			i = skipShellDouble(out, i+1)
		case c == '#' && (i == 0 || shellWordBreak(out[i-1])):
			i = blankLine(out, i)
		default:
			i++
		}
	}
}

func shellWordBreak(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '{':
		return true
	}
	return false
}

// skipShellSingle returns the index just past a single-quoted shell string
// (no escapes inside) or len(out) when unterminated.
func skipShellSingle(out []byte, i int) int {
	for ; i < len(out); i++ {
		if out[i] == '\'' {
			return i + 1
		}
	}
	return len(out)
}

// skipShellDouble returns the index just past a double-quoted shell string,
// where a backslash escapes the next byte.
func skipShellDouble(out []byte, i int) int {
	for ; i < len(out); i++ {
		if out[i] == '\\' {
			i++
			continue
		}
		if out[i] == '"' {
			return i + 1
		}
	}
	return len(out)
}

// maskPython blanks python comments outside string literals, including
// single, double and triple-quoted strings with backslash escapes.
func maskPython(out []byte) {
	for i := 0; i < len(out); {
		switch out[i] {
		case '#':
			i = blankLine(out, i)
		case '\'', '"':
			quote := out[i]
			if i+2 < len(out) && out[i+1] == quote && out[i+2] == quote {
				i = skipPythonTriple(out, i+3, quote)
			} else {
				i = skipPythonSingle(out, i+1, quote)
			}
		default:
			i++
		}
	}
}

// skipPythonSingle returns the index just past a single-line python string.
func skipPythonSingle(out []byte, i int, quote byte) int {
	for ; i < len(out); i++ {
		if out[i] == '\\' {
			i++
			continue
		}
		if out[i] == quote {
			return i + 1
		}
		if out[i] == '\n' {
			return i
		}
	}
	return len(out)
}

// skipPythonTriple returns the index just past a triple-quoted python string.
func skipPythonTriple(out []byte, i int, quote byte) int {
	for ; i < len(out); i++ {
		if out[i] == '\\' {
			i++
			continue
		}
		if i+2 < len(out) && out[i] == quote && out[i+1] == quote && out[i+2] == quote {
			return i + 3
		}
	}
	return len(out)
}

// maskPowerShell blanks powershell comments outside strings: block comments
// <# ... #>, line comments '#', single-quoted strings with ” escapes,
// double-quoted strings with backtick escapes and here-strings @' / @".
func maskPowerShell(out []byte) {
	for i := 0; i < len(out); {
		switch c := out[i]; {
		case i+1 < len(out) && c == '<' && out[i+1] == '#':
			i = maskPowerShellBlock(out, i)
		case c == '#':
			i = blankLine(out, i)
		case c == '\'':
			i = skipPowerShellSingle(out, i+1)
		case c == '"':
			i = skipPowerShellDouble(out, i+1)
		case c == '@' && i+1 < len(out) && (out[i+1] == '\'' || out[i+1] == '"'):
			i = skipPowerShellHereString(out, i+2, out[i+1])
		default:
			i++
		}
	}
}

// maskPowerShellBlock blanks one <# ... #> block starting at start.
func maskPowerShellBlock(out []byte, start int) int {
	for i := start + 2; i < len(out); i++ {
		if i+1 < len(out) && out[i] == '#' && out[i+1] == '>' {
			blankRange(out, start, i+2)
			return i + 2
		}
	}
	blankRange(out, start, len(out))
	return len(out)
}

// skipPowerShellSingle returns the index just past a single-quoted string
// where a doubled quote is an escaped quote.
func skipPowerShellSingle(out []byte, i int) int {
	for ; i < len(out); i++ {
		if out[i] == '\'' {
			if i+1 < len(out) && out[i+1] == '\'' {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(out)
}

// skipPowerShellDouble returns the index just past a double-quoted string
// where a backtick escapes the next byte.
func skipPowerShellDouble(out []byte, i int) int {
	for ; i < len(out); i++ {
		if out[i] == '`' {
			i++
			continue
		}
		if out[i] == '"' {
			return i + 1
		}
	}
	return len(out)
}

// skipPowerShellHereString returns the index just past a here-string whose
// terminator is the quote followed by '@' at the start of a line.
func skipPowerShellHereString(out []byte, i int, quote byte) int {
	for ; i < len(out); i++ {
		if out[i] == quote && i+1 < len(out) && out[i+1] == '@' && (i == 0 || out[i-1] == '\n') {
			return i + 2
		}
	}
	return len(out)
}

// maskJavaScript blanks javascript comments outside string literals, template
// literals (including ${...} interpolations, possibly nested) and regex
// literals, respecting backslash escapes.
func maskJavaScript(out []byte) {
	last := byte(0)
	for i := 0; i < len(out); {
		c := out[i]
		switch {
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			i = blankLine(out, i)
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			i = maskJavaScriptBlock(out, i)
		case c == '\'' || c == '"':
			i = skipJavaScriptString(out, i+1, c)
			last = c
		case c == '`':
			i = skipJavaScriptTemplate(out, i+1)
			last = '`'
		case c == '/' && javascriptRegexCanStart(last):
			i = skipJavaScriptRegex(out, i+1)
			last = '/'
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		default:
			last = c
			i++
		}
	}
}

// javascriptRegexCanStart reports whether a '/' at this point (given the last
// significant byte outside strings and comments) starts a regex literal
// rather than a division operator.
func javascriptRegexCanStart(last byte) bool {
	if last == 0 {
		return true
	}
	return strings.IndexByte("=(:,[!&|?{};~^+-*%<>", last) >= 0
}

// maskJavaScriptBlock blanks one /* ... */ block starting at start.
func maskJavaScriptBlock(out []byte, start int) int {
	for i := start + 2; i < len(out); i++ {
		if out[i] == '*' && i+1 < len(out) && out[i+1] == '/' {
			blankRange(out, start, i+2)
			return i + 2
		}
	}
	blankRange(out, start, len(out))
	return len(out)
}

// skipJavaScriptString returns the index just past a single-line quoted string.
func skipJavaScriptString(out []byte, i int, quote byte) int {
	for ; i < len(out); i++ {
		if out[i] == '\\' {
			i++
			continue
		}
		if out[i] == quote {
			return i + 1
		}
		if out[i] == '\n' {
			return i
		}
	}
	return len(out)
}

// skipJavaScriptTemplate returns the index just past a template literal that
// starts at i (just after the opening backtick), handling escapes and nested
// ${...} expressions.
func skipJavaScriptTemplate(out []byte, i int) int {
	for ; i < len(out); i++ {
		switch out[i] {
		case '\\':
			i++
		case '`':
			return i + 1
		case '$':
			if i+1 < len(out) && out[i+1] == '{' {
				i = skipJavaScriptExpression(out, i+2) - 1
			}
		}
	}
	return len(out)
}

// skipJavaScriptExpression scans one template interpolation until its matching
// closing brace, handling nested braces, strings, templates and comments.
func skipJavaScriptExpression(out []byte, i int) int {
	depth := 1
	for ; i < len(out); i++ {
		switch c := out[i]; {
		case c == '\'' || c == '"':
			i = skipJavaScriptString(out, i+1, c) - 1
		case c == '`':
			i = skipJavaScriptTemplate(out, i+1) - 1
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			i = blankLine(out, i) - 1
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			i = maskJavaScriptBlock(out, i) - 1
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(out)
}

// skipJavaScriptRegex returns the index just past a regex literal (and its
// flags), respecting escapes and character classes.
func skipJavaScriptRegex(out []byte, i int) int {
	inClass := false
	for ; i < len(out); i++ {
		c := out[i]
		if c == '\\' {
			i++
			continue
		}
		if c == '\n' {
			return i
		}
		if c == '[' {
			inClass = true
			continue
		}
		if c == ']' {
			inClass = false
			continue
		}
		if c == '/' && !inClass {
			i++
			for i < len(out) && isASCIILetter(out[i]) {
				i++
			}
			return i
		}
	}
	return len(out)
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
