// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// ErrorCode is the bounded, machine-readable code of a tool error. Tool results
// never carry provider or operating-system text as a code; the code is part of
// the tool's compiled error schema.
type ErrorCode string

const (
	// CodeUnknownTool refuses a call whose name is not in the compiled table.
	CodeUnknownTool ErrorCode = "unknown_tool"
	// CodeInvalidArguments refuses a call whose parameters do not validate.
	CodeInvalidArguments ErrorCode = "invalid_arguments"
	// CodePathOutsideRoot refuses an absolute, drive-prefixed or ".." path.
	CodePathOutsideRoot ErrorCode = "path_outside_root"
	// CodeSymlinkEscape refuses a path whose resolved real path leaves the root.
	CodeSymlinkEscape ErrorCode = "symlink_escape"
	// CodeSecretPath refuses a path matched by the secret hard-exclude policy.
	CodeSecretPath ErrorCode = "secret_path"
	// CodeIgnoredPath refuses a path matched by the ignored-tree policy.
	CodeIgnoredPath ErrorCode = "ignored_path"
	// CodeNotFound reports a path that does not exist.
	CodeNotFound ErrorCode = "not_found"
	// CodeNotAFile reports a path that is not a regular file.
	CodeNotAFile ErrorCode = "not_a_file"
	// CodeNotADirectory reports a path that is not a directory.
	CodeNotADirectory ErrorCode = "not_a_directory"
	// CodeNotText reports a file that is not valid UTF-8 text.
	CodeNotText ErrorCode = "not_text"
	// CodeReadFailed reports a failure that is not a policy refusal; the
	// operating-system text stays out of the canonical message.
	CodeReadFailed ErrorCode = "read_failed"
	// CodeOutputNotCanonical refuses to return an output that does not validate
	// against the tool's declared output schema.
	CodeOutputNotCanonical ErrorCode = "output_not_canonical"
)

// ErrRootInvalid is returned when the host injects a workspace root that is not
// an absolute existing directory. It is a host configuration error, not a tool
// result: a tool table cannot exist without a valid root.
var ErrRootInvalid = errors.New("tools: workspace root must be an absolute existing directory")

// maxErrorMessageBytes bounds every canonical error message.
const maxErrorMessageBytes = 200

// ToolError is the canonical, bounded error payload of one tool call. Message is
// deterministic text produced by this package; it never includes the absolute
// workspace root or operating-system error text.
type ToolError struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

// Error implements error.
func (e *ToolError) Error() string {
	if e == nil {
		return "tools: <nil>"
	}
	return string(e.Code) + ": " + e.Message
}

// newToolError builds a bounded canonical error.
func newToolError(code ErrorCode, format string, args ...any) *ToolError {
	return &ToolError{Code: code, Message: boundedMessage(fmt.Sprintf(format, args...))}
}

// boundedMessage strips control characters and bounds the length of a canonical
// message so a tool result stays inspectable.
func boundedMessage(message string) string {
	bounded := boundToken(message, maxErrorMessageBytes)
	if bounded == "" {
		return "tool call failed"
	}
	return bounded
}

// boundToken keeps at most maxBytes bytes of printable text. It is the one
// bounding helper for model-influenced strings that become canonical fields.
func boundToken(text string, maxBytes int) string {
	bounded := make([]rune, 0, maxBytes)
	used := 0
	for _, character := range text {
		if character == '\n' || character == '\r' || character == '\t' {
			character = ' '
		}
		if character < 0x20 || character == 0x7f {
			continue
		}
		size := utf8.RuneLen(character)
		if used+size > maxBytes {
			break
		}
		bounded = append(bounded, character)
		used += size
	}
	return string(bounded)
}
