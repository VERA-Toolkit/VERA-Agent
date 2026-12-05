// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"bytes"
	"errors"
	"io"
	"os"
	"unicode/utf8"
)

// readFileSpec is the compiled description of read_file: one bounded UTF-8 text
// chunk at a byte offset, never a whole unbounded file.
func readFileSpec() toolSpec {
	info := ToolInfo{
		Name:        "read_file",
		Version:     toolVersion,
		Description: "Read one bounded UTF-8 text chunk of a regular file inside the fixed workspace root. Offset and size are byte based. truncated=true means more bytes remain.",
		Params: Schema{Kind: KindObject, Fields: []Field{
			{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
			{Name: "offset_bytes", Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(0), Maximum: int64Ptr(maxReadOffset)}},
			{Name: "max_bytes", Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(1), Maximum: int64Ptr(maxReadBytes)}},
		}},
		Output: Schema{Kind: KindObject, Fields: []Field{
			{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
			{Name: "content", Required: true, Schema: Schema{Kind: KindString, MaxLength: intPtr(maxReadBytes)}},
			{Name: "truncated", Required: true, Schema: Schema{Kind: KindBoolean}},
		}},
		Errors: []ErrorCode{
			CodeInvalidArguments, CodePathOutsideRoot, CodeSymlinkEscape,
			CodeSecretPath, CodeIgnoredPath, CodeNotFound, CodeNotAFile, CodeNotText, CodeReadFailed,
			CodeOutputNotCanonical,
		},
	}
	return toolSpec{info: info, run: runReadFile}
}

// readFileOutput is the canonical read_file output.
type readFileOutput struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}

func runReadFile(root Root, params map[string]any) (any, *ToolError) {
	input, _ := paramString(params, "path")
	offset := int64(0)
	if value, present := paramInt(params, "offset_bytes"); present {
		offset = int64(value)
	}
	maxBytes := int64(defaultReadBytes)
	if value, present := paramInt(params, "max_bytes"); present {
		maxBytes = int64(value)
	}
	realPath, rel, terr := root.resolvePath(input)
	if terr != nil {
		return nil, terr
	}
	info, err := os.Stat(realPath)
	if err != nil {
		return nil, newToolError(CodeReadFailed, "path could not be inspected")
	}
	if info.IsDir() {
		return nil, newToolError(CodeNotAFile, "path is a directory")
	}
	if !info.Mode().IsRegular() {
		return nil, newToolError(CodeNotAFile, "path is not a regular file")
	}
	file, err := os.Open(realPath)
	if err != nil {
		return nil, newToolError(CodeReadFailed, "path could not be opened")
	}
	defer file.Close()
	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			return nil, newToolError(CodeReadFailed, "offset could not be read")
		}
	}
	buffer := make([]byte, int(maxBytes)+1)
	read, err := io.ReadFull(file, buffer)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, newToolError(CodeReadFailed, "file could not be read")
	}
	buffer = buffer[:read]
	truncated := int64(len(buffer)) > maxBytes
	if truncated {
		buffer = buffer[:maxBytes]
		buffer = trimIncompleteUTF8Suffix(buffer)
	}
	if !utf8.Valid(buffer) {
		return nil, newToolError(CodeNotText, "file content is not valid UTF-8 text")
	}
	if bytes.IndexByte(buffer, 0) >= 0 {
		return nil, newToolError(CodeNotText, "file content is binary")
	}
	return readFileOutput{Path: rel, Content: string(buffer), Truncated: truncated}, nil
}

// trimIncompleteUTF8Suffix drops at most a trailing partial UTF-8 sequence that
// a byte cap cut in the middle of a rune. Genuinely invalid content is left
// intact so the caller refuses it as non-text.
func trimIncompleteUTF8Suffix(buffer []byte) []byte {
	if utf8.Valid(buffer) {
		return buffer
	}
	for dropped := 1; dropped <= utf8.UTFMax && dropped <= len(buffer); dropped++ {
		candidate := buffer[:len(buffer)-dropped]
		if utf8.Valid(candidate) {
			return candidate
		}
	}
	return buffer
}
