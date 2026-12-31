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

// JavaScript lexer token classes used to disambiguate a '/' as the start of a
// regex literal versus a division operator.
const (
	jsTokenStart = iota
	// jsTokenValue means the previous significant token is an identifier, a
	// literal (number, string, template, regex) or a non-control ')' or ']',
	// after which '/' is division (or the start of a block comment).
	jsTokenValue
	// jsTokenRegexOK means the previous significant token is an operator,
	// punctuator, regex-allowing keyword or a control-statement's closing ')',
	// after which '/' starts a regex literal.
	jsTokenRegexOK
)

// maskJavaScript blanks javascript comments outside string literals, template
// literals (including ${...} interpolations, possibly nested) and regex
// literals, respecting backslash escapes. Whether '/' starts a regex literal
// or is a division operator is decided from the previous significant token,
// following the JavaScript lexical grammar: regex-allowing keywords (return,
// typeof, instanceof, in, of, new, delete, void, throw, case, do, else, yield,
// await), operators and punctuators, '{', '[', ',', ';', ':', '?', '=', '!'
// and the closing ')' of an if/while/for/with/switch/catch header start a
// regex; identifiers, literals and other ')' or ']' are followed by division.
// Template interpolations are scanned by the same state machine.
func maskJavaScript(out []byte) {
	scanJavaScript(out, 0, false)
}

// jsScanner is the token state of the javascript comment lexer.
type jsScanner struct {
	state          int
	controlParens  []bool
	pendingControl bool
}

func (s *jsScanner) setValue() { s.state, s.pendingControl = jsTokenValue, false }
func (s *jsScanner) setRegexOK() {
	s.state, s.pendingControl = jsTokenRegexOK, false
}

// onIdent records one identifier or keyword token.
func (s *jsScanner) onIdent(word string) {
	s.pendingControl = javascriptControlKeyword(word)
	if javascriptRegexKeyword(word) {
		s.state = jsTokenRegexOK
		return
	}
	s.state = jsTokenValue
}

// onOpenParen pushes whether this '(' opens a control statement header.
func (s *jsScanner) onOpenParen() {
	s.controlParens = append(s.controlParens, s.pendingControl)
	s.setRegexOK()
}

// onCloseParen pops the matching '(' and lets a regex start after the
// closing ')' of an if/while/for/with/switch/catch header only.
func (s *jsScanner) onCloseParen() {
	control := false
	if n := len(s.controlParens); n > 0 {
		control = s.controlParens[n-1]
		s.controlParens = s.controlParens[:n-1]
	}
	if control {
		s.setRegexOK()
		return
	}
	s.setValue()
}

// scanJavaScript runs the javascript token scanner from i. With expression
// false it scans to the end of out; with expression true it scans one
// template interpolation until its matching closing brace and returns the
// index just past that brace.
func scanJavaScript(out []byte, i int, expression bool) int {
	scanner := jsScanner{state: jsTokenStart}
	depth := 0
	if expression {
		depth = 1
	}
	for i < len(out) {
		c := out[i]
		switch {
		case isJavaScriptSpace(c):
			i++
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			i = blankLine(out, i)
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			i = maskJavaScriptBlock(out, i)
		case c == '\'' || c == '"':
			i = skipJavaScriptString(out, i+1, c)
			scanner.setValue()
		case c == '`':
			i = skipJavaScriptTemplate(out, i+1)
			scanner.setValue()
		case c == '/' && scanner.state != jsTokenValue:
			i = skipJavaScriptRegex(out, i+1)
			scanner.setValue()
		case isJavaScriptIdentStart(c):
			word, next := readJavaScriptIdent(out, i)
			i = next
			scanner.onIdent(word)
		case c >= '0' && c <= '9':
			i = readJavaScriptNumber(out, i)
			scanner.setValue()
		case c == '(':
			scanner.onOpenParen()
			i++
		case c == ')':
			scanner.onCloseParen()
			i++
		case c == '[' || c == '{':
			if expression && c == '{' {
				depth++
			}
			scanner.setRegexOK()
			i++
		case c == '}':
			if expression {
				depth--
				if depth == 0 {
					return i + 1
				}
			}
			scanner.setRegexOK()
			i++
		case c == ']':
			scanner.setValue()
			i++
		case (c == '+' || c == '-') && scanner.state == jsTokenValue && i+1 < len(out) && out[i+1] == c:
			// postfix increment/decrement keeps the value position
			i += 2
			scanner.pendingControl = false
		default:
			// operators and punctuators (including multi-byte ones, whose last
			// byte is also followed by an expression position) allow a regex.
			scanner.setRegexOK()
			i++
		}
	}
	return i
}

func isJavaScriptSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// javascriptRegexKeyword reports whether an identifier word is a keyword after
// which a regex literal may start.
func javascriptRegexKeyword(word string) bool {
	switch word {
	case "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
		"throw", "case", "do", "else", "yield", "await":
		return true
	}
	return false
}

// javascriptControlKeyword reports whether a word opens a control header whose
// closing ')' is followed by a statement (where a regex literal may start).
func javascriptControlKeyword(word string) bool {
	switch word {
	case "if", "while", "for", "with", "switch", "catch":
		return true
	}
	return false
}

func isJavaScriptIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c >= 0x80
}

func readJavaScriptIdent(out []byte, i int) (string, int) {
	start := i
	for i < len(out) && isJavaScriptIdentPart(out[i]) {
		i++
	}
	return string(out[start:i]), i
}

func isJavaScriptIdentPart(c byte) bool {
	return isJavaScriptIdentStart(c) || (c >= '0' && c <= '9')
}

// readJavaScriptNumber consumes a numeric literal (digits, dots, exponents,
// radix prefixes and bigint suffix letters) so member access and division
// after it see a value position.
func readJavaScriptNumber(out []byte, i int) int {
	for i < len(out) {
		c := out[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			c == '.' || c == '_' {
			i++
			continue
		}
		if (c == '+' || c == '-') && i > 0 && (out[i-1] == 'e' || out[i-1] == 'E') {
			i++
			continue
		}
		break
	}
	return i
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
// ${...} expressions. Each interpolation is scanned by scanJavaScript so
// regex literals, division, strings, nested templates and comments inside it
// follow the same lexical rules as top-level code.
func skipJavaScriptTemplate(out []byte, i int) int {
	for ; i < len(out); i++ {
		switch out[i] {
		case '\\':
			i++
		case '`':
			return i + 1
		case '$':
			if i+1 < len(out) && out[i+1] == '{' {
				i = scanJavaScript(out, i+2, true) - 1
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
