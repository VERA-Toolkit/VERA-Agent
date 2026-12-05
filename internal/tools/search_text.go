// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// searchTextSpec is the compiled description of search_text: a literal,
// case-sensitive substring search over UTF-8 text files under one root path.
func searchTextSpec() toolSpec {
	matchSchema := Schema{Kind: KindObject, Fields: []Field{
		{Name: "path", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
		{Name: "line", Required: true, Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(1)}},
		{Name: "text", Required: true, Schema: Schema{Kind: KindString, MaxLength: intPtr(maxSearchLineBytes)}},
	}}
	info := ToolInfo{
		Name:        "search_text",
		Version:     toolVersion,
		Description: "Search a literal, case-sensitive substring in UTF-8 text files under one path inside the fixed workspace root. Binary files are not searched. Matches are bounded; truncated=true means a cap or an unreadable/oversized file stopped the search.",
		Params: Schema{Kind: KindObject, Fields: []Field{
			{Name: "query", Required: true, Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxSearchQueryBytes)}},
			{Name: "path", Schema: Schema{Kind: KindString, MinLength: intPtr(1), MaxLength: intPtr(maxRelativePathBytes)}},
			{Name: "max_matches", Schema: Schema{Kind: KindInteger, Minimum: int64Ptr(1), Maximum: int64Ptr(maxSearchMatches)}},
		}},
		Output: Schema{Kind: KindObject, Fields: []Field{
			{Name: "matches", Required: true, Schema: Schema{Kind: KindArray, Items: &matchSchema}},
			{Name: "truncated", Required: true, Schema: Schema{Kind: KindBoolean}},
		}},
		Errors: []ErrorCode{
			CodeInvalidArguments, CodePathOutsideRoot, CodeSymlinkEscape,
			CodeSecretPath, CodeIgnoredPath, CodeNotFound, CodeNotAFile, CodeReadFailed,
			CodeOutputNotCanonical,
		},
	}
	return toolSpec{info: info, run: runSearchText}
}

// searchTextOutput is the canonical search_text output.
type searchTextOutput struct {
	Matches   []searchTextMatch `json:"matches"`
	Truncated bool              `json:"truncated"`
}

type searchTextMatch struct {
	Path string `json:"path"`
	Line int64  `json:"line"`
	Text string `json:"text"`
}

func runSearchText(root Root, params map[string]any) (any, *ToolError) {
	query, _ := paramString(params, "query")
	input := "."
	if value, present := paramString(params, "path"); present {
		input = value
	}
	maxMatches := defaultSearchMatches
	if value, present := paramInt(params, "max_matches"); present {
		maxMatches = value
	}
	realPath, rel, terr := root.resolvePath(input)
	if terr != nil {
		return nil, terr
	}
	info, err := os.Stat(realPath)
	if err != nil {
		return nil, newToolError(CodeReadFailed, "path could not be inspected")
	}
	scan := &textScan{
		root:       root,
		query:      query,
		maxMatches: maxMatches,
		matches:    make([]searchTextMatch, 0),
		visited:    make(map[string]bool),
	}
	switch {
	case info.IsDir():
		scan.walkDirectory(realPath, rel)
	case info.Mode().IsRegular():
		scan.searchFile(realPath, rel)
	default:
		return nil, newToolError(CodeNotAFile, "path is neither a directory nor a regular file")
	}
	return searchTextOutput{Matches: scan.matches, Truncated: scan.truncated || scan.stopped}, nil
}

// textScan is one bounded traversal. truncated records incompleteness that must
// be reported; stopped means the match cap proved there are more matches, so
// traversal ends immediately.
type textScan struct {
	root       Root
	query      string
	maxMatches int
	matches    []searchTextMatch
	visited    map[string]bool
	walked     int
	truncated  bool
	stopped    bool
}

func (s *textScan) walkDirectory(realDir, relDir string) {
	if s.stopped {
		return
	}
	s.walked++
	if s.walked > maxSearchEntries {
		s.truncated = true
		s.stopped = true
		return
	}
	if s.visited[realDir] {
		return
	}
	s.visited[realDir] = true
	entries, err := os.ReadDir(realDir)
	if err != nil {
		s.truncated = true
		return
	}
	for _, entry := range entries {
		if s.stopped {
			return
		}
		s.walked++
		if s.walked > maxSearchEntries {
			s.truncated = true
			s.stopped = true
			return
		}
		childRel := path.Join(relDir, entry.Name())
		if _, denied := denyCheck(childRel); denied {
			continue
		}
		childReal := filepath.Join(realDir, entry.Name())
		switch {
		case entry.Type()&os.ModeSymlink != 0:
			s.walkSymlink(childReal, childRel)
		case entry.IsDir():
			s.walkDirectory(childReal, childRel)
		default:
			entryInfo, err := entry.Info()
			if err != nil {
				s.truncated = true
				continue
			}
			if !entryInfo.Mode().IsRegular() {
				continue
			}
			s.searchFile(childReal, childRel)
		}
	}
}

// walkSymlink follows a symlink only when its real path stays inside the root
// and inside the hard-exclude policy; otherwise the target is outside the
// searchable scope and is skipped.
func (s *textScan) walkSymlink(linkReal, linkRel string) {
	resolved, err := filepath.EvalSymlinks(linkReal)
	if err != nil {
		s.truncated = true
		return
	}
	rel, err := filepath.Rel(s.root.real, resolved)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return
	}
	if _, denied := denyCheck(filepath.ToSlash(rel)); denied {
		return
	}
	info, err := os.Stat(resolved)
	if err != nil {
		s.truncated = true
		return
	}
	switch {
	case info.IsDir():
		s.walkDirectory(resolved, linkRel)
	case info.Mode().IsRegular():
		s.searchFile(resolved, linkRel)
	}
}

func (s *textScan) searchFile(realFile, shownRel string) {
	if s.stopped {
		return
	}
	info, err := os.Stat(realFile)
	if err != nil || !info.Mode().IsRegular() {
		s.truncated = true
		return
	}
	if info.Size() > maxSearchFileBytes {
		s.truncated = true
		return
	}
	file, err := os.Open(realFile)
	if err != nil {
		s.truncated = true
		return
	}
	defer file.Close()
	buffer := make([]byte, maxSearchFileBytes+1)
	read, err := io.ReadFull(file, buffer)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		s.truncated = true
		return
	}
	buffer = buffer[:read]
	if len(buffer) > maxSearchFileBytes {
		buffer = buffer[:maxSearchFileBytes]
		s.truncated = true
	}
	if bytes.IndexByte(buffer, 0) >= 0 {
		return
	}
	if !utf8.Valid(buffer) {
		s.truncated = true
		return
	}
	for index, line := range splitLines(string(buffer)) {
		if !strings.Contains(line, s.query) {
			continue
		}
		text := line
		if len(text) > maxSearchLineBytes {
			text = truncateUTF8(text, maxSearchLineBytes)
			s.truncated = true
		}
		if len(s.matches) == s.maxMatches {
			s.truncated = true
			s.stopped = true
			return
		}
		s.matches = append(s.matches, searchTextMatch{Path: shownRel, Line: int64(index + 1), Text: text})
	}
}

// splitLines splits one file body into lines, dropping the empty element after
// a trailing newline and a CR before each line break.
func splitLines(body string) []string {
	if body == "" {
		return nil
	}
	lines := strings.Split(body, "\n")
	if last := len(lines) - 1; last >= 0 && lines[last] == "" {
		lines = lines[:last]
	}
	for index, line := range lines {
		if strings.HasSuffix(line, "\r") {
			lines[index] = line[:len(line)-1]
		}
	}
	return lines
}

// truncateUTF8 cuts text to at most limit bytes without splitting a rune.
func truncateUTF8(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.ValidString(text[:cut]) {
		cut--
	}
	return text[:cut]
}
