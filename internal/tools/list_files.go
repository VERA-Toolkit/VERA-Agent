// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"io/fs"
	"os"
	"path"
)

// listFilesSpec is the compiled description of list_files: one directory, one
// bounded page of direct entries, no recursion.
func listFilesSpec() toolSpec {
	entrySchema := Schema{Kind: KindObject, Fields: []Field{
		{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
		{Name: "kind", Required: true, Schema: Schema{Kind: KindString, Enum: []string{"file", "dir", "link"}}},
	}}
	info := ToolInfo{
		Name:        "list_files",
		Version:     toolVersion,
		Description: "List the direct entries of one directory inside the fixed workspace root. Secret and ignored entries are excluded. The page is bounded; truncated=true means the entry limit stopped it.",
		Params: Schema{Kind: KindObject, Fields: []Field{
			{Name: "path", Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
			{Name: "limit", Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(1), Maximum: int64Ptr(maxListLimit)}},
		}},
		Output: Schema{Kind: KindObject, Fields: []Field{
			{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
			{Name: "entries", Required: true, Schema: Schema{Kind: KindArray, Items: &entrySchema}},
			{Name: "truncated", Required: true, Schema: Schema{Kind: KindBoolean}},
		}},
		Errors: []ErrorCode{
			CodeInvalidArguments, CodePathOutsideRoot, CodeSymlinkEscape,
			CodeSecretPath, CodeIgnoredPath, CodeNotFound, CodeNotADirectory, CodeReadFailed,
			CodeOutputNotCanonical,
		},
	}
	return toolSpec{info: info, run: runListFiles}
}

// listFilesOutput is the canonical list_files output.
type listFilesOutput struct {
	Path      string           `json:"path"`
	Entries   []listFilesEntry `json:"entries"`
	Truncated bool             `json:"truncated"`
}

type listFilesEntry struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

func runListFiles(root Root, params map[string]any) (any, *ToolError) {
	input := "."
	if value, present := paramString(params, "path"); present {
		input = value
	}
	limit := defaultListLimit
	if value, present := paramInt(params, "limit"); present {
		limit = value
	}
	realPath, rel, terr := root.resolvePath(input)
	if terr != nil {
		return nil, terr
	}
	info, err := os.Stat(realPath)
	if err != nil {
		return nil, newToolError(CodeReadFailed, "path could not be inspected")
	}
	if !info.IsDir() {
		return nil, newToolError(CodeNotADirectory, "path is not a directory")
	}
	entries, err := os.ReadDir(realPath)
	if err != nil {
		return nil, newToolError(CodeReadFailed, "directory could not be listed")
	}
	output := listFilesOutput{Path: rel, Entries: make([]listFilesEntry, 0, min(limit, len(entries)))}
	for _, entry := range entries {
		childRel := path.Join(rel, entry.Name())
		if _, denied := denyCheck(childRel); denied {
			continue
		}
		if len(output.Entries) == limit {
			output.Truncated = true
			break
		}
		kind := "file"
		switch {
		case entry.IsDir():
			kind = "dir"
		case entry.Type()&fs.ModeSymlink != 0:
			kind = "link"
		}
		output.Entries = append(output.Entries, listFilesEntry{Path: childRel, Kind: kind})
	}
	return output, nil
}
