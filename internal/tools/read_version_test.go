// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func snapshotToken(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("sha256:%x", sum)
}

func TestReadFileWholeSnapshotVersion(t *testing.T) {
	table, root := newTestTable(t)
	writeTestFile(t, root, "ten.txt", "0123456789")
	writeTestFile(t, root, "empty.txt", "")
	writeTestFile(t, root, "utf8.txt", strings.Repeat("é", 100))

	full := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "ten.txt"}))
	if full.Version != snapshotToken([]byte("0123456789")) || len(full.Version) != versionTokenLength {
		t.Fatalf("full version = %q, want whole-file token", full.Version)
	}
	if full.Content != "0123456789" || full.Truncated {
		t.Fatalf("full read = %+v", full)
	}

	limited := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "ten.txt", "max_bytes": 4}))
	if limited.Content != "0123" || !limited.Truncated || limited.Version != full.Version {
		t.Fatalf("truncated version must be complete snapshot token: %+v want %q", limited, full.Version)
	}
	if limited.Version == snapshotToken([]byte(limited.Content)) {
		t.Fatal("truncated read returned the chunk hash instead of the complete snapshot token")
	}

	offset := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "ten.txt", "offset_bytes": 6, "max_bytes": 100}))
	if offset.Content != "6789" || offset.Truncated || offset.Version != full.Version {
		t.Fatalf("offset read = %+v want complete token %q", offset, full.Version)
	}
	past := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "ten.txt", "offset_bytes": 20}))
	if past.Content != "" || past.Truncated || past.Version != full.Version {
		t.Fatalf("offset past EOF = %+v want complete token %q", past, full.Version)
	}
	empty := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "empty.txt"}))
	if empty.Content != "" || empty.Truncated || empty.Version != snapshotToken(nil) {
		t.Fatalf("empty read = %+v want hash of empty bytes", empty)
	}
	runeCut := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "utf8.txt", "max_bytes": 5}))
	wholeUTF8 := []byte(strings.Repeat("é", 100))
	if !runeCut.Truncated || !utf8.ValidString(runeCut.Content) || runeCut.Version != snapshotToken(wholeUTF8) {
		t.Fatalf("utf8 truncation = %+v, want whole-file token", runeCut)
	}
}

func TestReadFileLargeFileLegacyAtBound(t *testing.T) {
	table, root := newTestTable(t)
	const oldBound = 16 << 20
	atBound := strings.Repeat("A", oldBound)
	writeTestFile(t, root, "at-bound.txt", atBound)
	atBoundRead := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "at-bound.txt"}))
	if !atBoundRead.Truncated || len(atBoundRead.Content) != defaultReadBytes || atBoundRead.Version != snapshotToken([]byte(atBound)) {
		t.Fatalf("exact 16 MiB read: truncated=%v content=%d version_match=%v", atBoundRead.Truncated, len(atBoundRead.Content), atBoundRead.Version == snapshotToken([]byte(atBound)))
	}

	large := strings.Repeat("A", oldBound) + strings.Repeat("B", 8192)
	writeTestFile(t, root, "large.txt", large)

	full := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "large.txt"}))
	if !full.Truncated || len(full.Content) != defaultReadBytes || full.Version != "" {
		t.Fatalf("large full read: truncated=%v content=%d version=%q", full.Truncated, len(full.Content), full.Version)
	}

	// Files above the versioned bound return to the legacy bounded-offset path:
	// same content/truncated semantics as the pre-versioning tool, with no version.
	atOldBound := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "large.txt", "offset_bytes": oldBound, "max_bytes": 8192}))
	if atOldBound.Content != strings.Repeat("B", 8192) || atOldBound.Truncated || atOldBound.Version != "" {
		t.Fatalf("large offset read at old bound: truncated=%v content=%q version=%q", atOldBound.Truncated, atOldBound.Content, atOldBound.Version)
	}

	clamped := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "large.txt", "offset_bytes": oldBound, "max_bytes": 64}))
	if clamped.Content != strings.Repeat("B", 64) || !clamped.Truncated || clamped.Version != "" {
		t.Fatalf("large offset truncated read at old bound: truncated=%v content_len=%d version=%q", clamped.Truncated, len(clamped.Content), clamped.Version)
	}

	cross := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "large.txt", "offset_bytes": oldBound - 16, "max_bytes": 32}))
	if cross.Content != strings.Repeat("A", 16)+strings.Repeat("B", 16) || !cross.Truncated || cross.Version != "" {
		t.Fatalf("large offset read crossing old bound: truncated=%v content=%q version=%q", cross.Truncated, cross.Content, cross.Version)
	}

	past := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "large.txt", "offset_bytes": len(large) + 10}))
	if past.Content != "" || past.Truncated || past.Version != "" {
		t.Fatalf("large offset past EOF: truncated=%v content=%q version=%q", past.Truncated, past.Content, past.Version)
	}
}

func TestReadFileGrowthFallbackLegacy(t *testing.T) {
	table, root := newTestTable(t)
	const bound = 16 << 20

	// Exactly one byte above the versioned bound and output key omission.
	plusOne := strings.Repeat("A", bound+1)
	writeTestFile(t, root, "plus-one.txt", plusOne)
	raw := callTool(t, table, "read_file", map[string]any{"path": "plus-one.txt"})
	requireToolSuccess(t, raw)
	if strings.Contains(string(raw.Output), `"version"`) {
		t.Fatalf("large-file output must omit version key: %s", raw.Output)
	}
	out := decodeToolOutput[readFileOutput](t, raw)
	if !out.Truncated || len(out.Content) != defaultReadBytes || out.Version != "" {
		t.Fatalf("16MiB+1 read: truncated=%v content=%d version=%q", out.Truncated, len(out.Content), out.Version)
	}

	// Legacy path keeps the baseline's non-text refusals.
	prefix := strings.Repeat("A", bound)
	writeTestFile(t, root, "badutf8.txt", prefix+string([]byte{0xff, 0xfe}))
	writeTestFile(t, root, "binary.txt", prefix+"B\x00C")
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "badutf8.txt", "offset_bytes": bound, "max_bytes": 8}), CodeNotText)
	requireToolError(t, callTool(t, table, "read_file", map[string]any{"path": "binary.txt", "offset_bytes": bound, "max_bytes": 8}), CodeNotText)

	// Legacy rune-boundary trimming and max_bytes+1 read semantics.
	writeTestFile(t, root, "utf8-large.txt", prefix+"éé")
	runeCut := decodeToolOutput[readFileOutput](t, callTool(t, table, "read_file", map[string]any{"path": "utf8-large.txt", "offset_bytes": bound, "max_bytes": 3}))
	if runeCut.Content != "é" || !runeCut.Truncated || runeCut.Version != "" {
		t.Fatalf("large rune cut: content=%q truncated=%v version=%q", runeCut.Content, runeCut.Truncated, runeCut.Version)
	}

	// Deterministic Stat-to-read growth fallback: observedSize <= bound, while
	// the open file actually exceeds the bound. readOpenedFile must Seek(0) and
	// use legacy offset semantics without returning a partial-snapshot token.
	growthPath := filepath.Join(root, "growth.txt")
	growthPrefix := "FIRST32-" + strings.Repeat("P", 24)
	growthData := []byte(growthPrefix + strings.Repeat("G", bound+4096-len(growthPrefix)))
	if err := os.WriteFile(growthPath, growthData, 0o644); err != nil {
		t.Fatalf("write growth fixture: %v", err)
	}
	file, err := os.Open(growthPath)
	if err != nil {
		t.Fatalf("open growth fixture: %v", err)
	}
	defer file.Close()
	value, terr := readOpenedFile("growth.txt", file, bound, bound, 32)
	if terr != nil {
		t.Fatalf("growth fallback refused: %+v", terr)
	}
	growth, ok := value.(readFileOutput)
	if !ok || growth.Content != strings.Repeat("G", 32) || !growth.Truncated || growth.Version != "" {
		t.Fatalf("growth fallback = %#v, want 32 G bytes, truncated, no version", value)
	}
	// offset=0 is the only case that detects a missing Seek(0): the versioned
	// ReadAll leaves the handle at bound+1, while a correct reset reads the
	// distinct first 32 bytes of the file through the legacy window.
	zeroFile, err := os.Open(growthPath)
	if err != nil {
		t.Fatalf("open growth fixture for offset zero: %v", err)
	}
	defer zeroFile.Close()
	zeroValue, zeroErr := readOpenedFile("growth.txt", zeroFile, bound, 0, 32)
	if zeroErr != nil {
		t.Fatalf("growth fallback at offset zero refused: %+v", zeroErr)
	}
	zeroGrowth, ok := zeroValue.(readFileOutput)
	if !ok || zeroGrowth.Content != growthPrefix || !zeroGrowth.Truncated || zeroGrowth.Version != "" {
		t.Fatalf("growth fallback at offset zero = %#v, want distinct first 32 bytes, truncated, no version", zeroValue)
	}
}
