// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

const (
	// versionTokenPrefix matches the M3 write table's canonical content token.
	versionTokenPrefix = "sha256:"
	// versionTokenLength is "sha256:" plus 64 lowercase hex digits.
	versionTokenLength = len(versionTokenPrefix) + sha256.Size*2
)

// readFileSpec is the compiled description of read_file: one bounded UTF-8 text
// chunk at a byte offset, never a whole unbounded file.
func readFileSpec() toolSpec {
	info := ToolInfo{
		Name:        "read_file",
		Version:     toolVersion,
		Description: "Read one bounded UTF-8 text chunk of a regular file inside the fixed workspace root. Offset and size are byte based. truncated=true means more bytes remain. For a regular file whose observed size is at most 16 MiB, version is the sha256:<hex> content token of the complete file snapshot read; offset and truncation affect only content, not version; pass version unchanged as expected_version to patch_file or delete_file. A versioned read may read and hash up to 16 MiB even when returning a smaller chunk. Version presence is based on the observed file size and is best effort under concurrent size changes; readers must tolerate absence. Files observed above 16 MiB remain readable by offset with legacy bounded-chunk semantics and return no version; read_file does not issue a version token for them, while M3 write tools still require expected_version.",
		Params: Schema{Kind: KindObject, Fields: []Field{
			{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
			{Name: "offset_bytes", Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(0), Maximum: int64Ptr(maxReadOffset)}},
			{Name: "max_bytes", Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(1), Maximum: int64Ptr(maxReadBytes)}},
		}},
		Output: Schema{Kind: KindObject, Fields: []Field{
			{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
			{Name: "content", Required: true, Schema: Schema{Kind: KindString, MaxLength: intPtr(maxReadBytes)}},
			{Name: "truncated", Required: true, Schema: Schema{Kind: KindBoolean}},
			{Name: "version", Required: false, Schema: Schema{Kind: KindString, MinLength: intPtr(versionTokenLength), MaxLength: intPtr(versionTokenLength)}},
		}},
		Errors: []ErrorCode{
			CodeInvalidArguments, CodePathOutsideRoot, CodeSymlinkEscape,
			CodeSecretPath, CodeIgnoredPath, CodeNotFound, CodeNotAFile, CodeNotText, CodeReadFailed,
			CodeOutputNotCanonical,
		},
	}
	return toolSpec{info: info, run: runReadFile}
}

// readFileOutput is the canonical read_file output. Version is present only
// for the versioned (<=16 MiB) read path.
type readFileOutput struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
	Version   string `json:"version,omitempty"`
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
	return readOpenedFile(rel, file, info.Size(), offset, maxBytes)
}

// readOpenedFile applies the observed-size choice to one already-open regular
// file. observedSize is the size observed before this call; keeping it explicit
// makes the no-version growth fallback deterministically testable without
// weakening the production Stat-to-Open-to-read path.
func readOpenedFile(rel string, file *os.File, observedSize, offset, maxBytes int64) (any, *ToolError) {
	if observedSize > maxVersionedFileBytes {
		return runLegacyReadFile(rel, file, offset, maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxVersionedFileBytes+1))
	if err != nil {
		return nil, newToolError(CodeReadFailed, "file could not be read")
	}
	if len(raw) > maxVersionedFileBytes {
		// The file grew after Stat. Keep the >16 MiB read available without
		// returning an incomplete token by falling back to the legacy window.
		if _, seekErr := file.Seek(0, io.SeekStart); seekErr != nil {
			return nil, newToolError(CodeReadFailed, "file could not be read")
		}
		return runLegacyReadFile(rel, file, offset, maxBytes)
	}
	// The version covers exactly the complete snapshot bytes from which this
	// call slices content. Offset and truncation never change the token.
	sum := sha256.Sum256(raw)
	version := fmt.Sprintf("%s%x", versionTokenPrefix, sum)
	size := int64(len(raw))
	start := offset
	if start > size {
		start = size
	}
	remaining := size - start
	truncated := remaining > maxBytes
	end := start + maxBytes
	if end > size {
		end = size
	}
	buffer := raw[int(start):int(end)]
	if truncated {
		buffer = trimIncompleteUTF8Suffix(buffer)
	}
	if !utf8.Valid(buffer) {
		return nil, newToolError(CodeNotText, "file content is not valid UTF-8 text")
	}
	if bytes.IndexByte(buffer, 0) >= 0 {
		return nil, newToolError(CodeNotText, "file content is binary")
	}
	return readFileOutput{Path: rel, Content: string(buffer), Truncated: truncated, Version: version}, nil
}

// runLegacyReadFile is the pre-versioning bounded-offset read used for files
// above maxVersionedFileBytes. It reads at most maxBytes+1 bytes from the
// requested offset and never buffers or hashes the whole large file.
func runLegacyReadFile(rel string, file *os.File, offset, maxBytes int64) (any, *ToolError) {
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
