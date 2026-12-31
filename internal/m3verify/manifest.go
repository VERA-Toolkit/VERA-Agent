// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrManifestInvalid reports a malformed host verification manifest.
var ErrManifestInvalid = errors.New("m3verify: verification manifest is invalid")

// Entry kinds. A task-level manifest carries exactly one check_script entry and
// at most one target_test entry.
const (
	// EntryKindCheckScript runs the target repository check script. It is the
	// mandatory entry of every verification manifest (D5).
	EntryKindCheckScript = "check_script"
	// EntryKindTargetTest runs an optional target test command inside the
	// candidate worktree.
	EntryKindTargetTest = "target_test"
)

const (
	// maxEntries bounds the manifest entries to the intended check + target test.
	maxEntries = 2
	// maxEntryNameBytes bounds one entry name.
	maxEntryNameBytes = 32
	// maxEntryArgs bounds one argument vector.
	maxEntryArgs = 16
	// maxEntryArgBytes bounds one argument.
	maxEntryArgBytes = 1024
	// maxEntryEnv bounds one explicit environment list.
	maxEntryEnv = 32
	// minEntryTimeout and maxEntryTimeout bound one entry timeout.
	minEntryTimeout = time.Second
	maxEntryTimeout = 10 * time.Minute
	// maxRequireFileBytes bounds the entry guard path.
	maxRequireFileBytes = 4096
	// maxRequireStdoutMarkers and maxRequireStdoutMarkerBytes bound the
	// optional host-pinned stdout postconditions.
	maxRequireStdoutMarkers     = 16
	maxRequireStdoutMarkerBytes = 512
)

// Entry is one host-pinned verification command. Every field is host
// configuration: a model or a request can never supply or widen it.
type Entry struct {
	// Name identifies the entry inside the result document.
	Name string `json:"name"`
	// Kind is check_script or target_test.
	Kind string `json:"kind"`
	// Program is the absolute executable path. It is never resolved through a
	// shell and never inherited from the model.
	Program string `json:"program"`
	// Args is the fixed argument vector.
	Args []string `json:"args,omitempty"`
	// Cwd is the worktree-relative working directory; "." is the worktree root.
	Cwd string `json:"cwd"`
	// Env is the exact KEY=VALUE environment. The child inherits nothing else
	// except the compiled offline/host baseline.
	Env []string `json:"env,omitempty"`
	// Timeout bounds the entry run.
	Timeout time.Duration `json:"timeout"`
	// RequireFile, when set, is a worktree-relative file that must exist before
	// the program starts. A missing entry is recorded as not_run and nothing is
	// started (D5: 缺入口或保护不启动).
	RequireFile string `json:"require_file,omitempty"`
	// RequireStdout lists literal markers that must each occur in the captured
	// stdout for a zero exit to pass. It is host configuration only; empty keeps
	// the existing exit-code-only contract. This is a generic output
	// postcondition, not an interpreter-specific rule.
	RequireStdout []string `json:"require_stdout,omitempty"`
}

// Manifest is the task-level fixed verification configuration.
type Manifest struct {
	Entries []Entry `json:"entries"`
}

// reservedEnvKeys are the compiled environment keys the host pins. A manifest may
// not set them, so a target repository cannot silently widen the offline stance.
var reservedEnvKeys = map[string]bool{
	"GOPROXY":             true,
	"GOSUMDB":             true,
	"GOTOOLCHAIN":         true,
	"HTTP_PROXY":          true,
	"HTTPS_PROXY":         true,
	"ALL_PROXY":           true,
	"NO_PROXY":            true,
	"GIT_TERMINAL_PROMPT": true,
	"SYSTEMROOT":          true,
	"WINDIR":              true,
}

// Validate refuses a malformed manifest. It is a host configuration error, never
// a model tool result.
func (m Manifest) Validate() error {
	if len(m.Entries) > maxEntries {
		return fmt.Errorf("%w: at most %d entries are allowed", ErrManifestInvalid, maxEntries)
	}
	names := make(map[string]bool, len(m.Entries))
	checkEntries, targetEntries := 0, 0
	for _, entry := range m.Entries {
		if err := entry.validate(); err != nil {
			return err
		}
		if names[entry.Name] {
			return fmt.Errorf("%w: duplicate entry name %q", ErrManifestInvalid, entry.Name)
		}
		names[entry.Name] = true
		switch entry.Kind {
		case EntryKindCheckScript:
			checkEntries++
		case EntryKindTargetTest:
			targetEntries++
		default:
			return fmt.Errorf("%w: unknown entry kind %q", ErrManifestInvalid, entry.Kind)
		}
	}
	if checkEntries > 1 || targetEntries > 1 {
		return fmt.Errorf("%w: at most one check_script and one target_test entry", ErrManifestInvalid)
	}
	return nil
}

// validate refuses one malformed entry.
func (e Entry) validate() error {
	if e.Name == "" || len(e.Name) > maxEntryNameBytes || !validToken(e.Name) {
		return fmt.Errorf("%w: entry name must be 1-%d characters of [a-z0-9_-]", ErrManifestInvalid, maxEntryNameBytes)
	}
	if e.Kind != EntryKindCheckScript && e.Kind != EntryKindTargetTest {
		return fmt.Errorf("%w: entry %q has an unknown kind", ErrManifestInvalid, e.Name)
	}
	if e.Program == "" || !filepath.IsAbs(e.Program) || strings.ContainsRune(e.Program, 0) {
		return fmt.Errorf("%w: entry %q program must be an absolute path", ErrManifestInvalid, e.Name)
	}
	if len(e.Args) > maxEntryArgs {
		return fmt.Errorf("%w: entry %q has too many arguments", ErrManifestInvalid, e.Name)
	}
	for _, argument := range e.Args {
		if len(argument) > maxEntryArgBytes || strings.ContainsRune(argument, 0) {
			return fmt.Errorf("%w: entry %q has a malformed argument", ErrManifestInvalid, e.Name)
		}
	}
	if e.Cwd == "" {
		return fmt.Errorf("%w: entry %q cwd is empty", ErrManifestInvalid, e.Name)
	}
	cleaned, err := cleanRelativePath(e.Cwd)
	if err != nil {
		return fmt.Errorf("%w: entry %q cwd: %v", ErrManifestInvalid, e.Name, err)
	}
	if cleaned != e.Cwd {
		return fmt.Errorf("%w: entry %q cwd is not canonical", ErrManifestInvalid, e.Name)
	}
	if len(e.Env) > maxEntryEnv {
		return fmt.Errorf("%w: entry %q has too many environment entries", ErrManifestInvalid, e.Name)
	}
	seen := make(map[string]bool, len(e.Env))
	for _, kv := range e.Env {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || !validEnvKey(key) {
			return fmt.Errorf("%w: entry %q has a malformed environment entry", ErrManifestInvalid, e.Name)
		}
		if seen[key] {
			return fmt.Errorf("%w: entry %q has a duplicate environment key", ErrManifestInvalid, e.Name)
		}
		seen[key] = true
		if reservedEnvKeys[key] {
			return fmt.Errorf("%w: entry %q sets the host-reserved environment key %q", ErrManifestInvalid, e.Name, key)
		}
	}
	if e.Timeout < minEntryTimeout || e.Timeout > maxEntryTimeout {
		return fmt.Errorf("%w: entry %q timeout must be between %s and %s", ErrManifestInvalid, e.Name, minEntryTimeout, maxEntryTimeout)
	}
	if len(e.RequireFile) > maxRequireFileBytes {
		return fmt.Errorf("%w: entry %q require_file is too long", ErrManifestInvalid, e.Name)
	}
	if len(e.RequireStdout) > maxRequireStdoutMarkers {
		return fmt.Errorf("%w: entry %q has too many require_stdout markers", ErrManifestInvalid, e.Name)
	}
	for _, marker := range e.RequireStdout {
		if marker == "" || len(marker) > maxRequireStdoutMarkerBytes || strings.ContainsRune(marker, 0) || !utf8.ValidString(marker) {
			return fmt.Errorf("%w: entry %q has a malformed require_stdout marker", ErrManifestInvalid, e.Name)
		}
	}
	if e.RequireFile != "" {
		if cleaned, err := cleanRelativePath(e.RequireFile); err != nil || cleaned != e.RequireFile {
			return fmt.Errorf("%w: entry %q require_file must be a canonical worktree-relative path", ErrManifestInvalid, e.Name)
		}
	}
	return nil
}

// CheckEntry returns the mandatory check_script entry.
func (m Manifest) CheckEntry() (Entry, bool) {
	for _, entry := range m.Entries {
		if entry.Kind == EntryKindCheckScript {
			return entry, true
		}
	}
	return Entry{}, false
}

// OrderedEntries returns the entries in run order: the check script first, the
// optional target test second.
func (m Manifest) OrderedEntries() []Entry {
	ordered := make([]Entry, 0, len(m.Entries))
	if check, ok := m.CheckEntry(); ok {
		ordered = append(ordered, check)
	}
	for _, entry := range m.Entries {
		if entry.Kind == EntryKindTargetTest {
			ordered = append(ordered, entry)
		}
	}
	return ordered
}

// Digest returns the versioned digest of the manifest document. A result bound to
// a different digest does not describe this verification configuration.
func (m Manifest) Digest() string {
	body, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// validToken accepts the entry-name and attempt-id shape.
func validToken(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= '0' && character <= '9':
		case character == '.', character == '_', character == '-':
		default:
			return false
		}
	}
	return true
}

// validEnvKey accepts a portable environment variable name.
func validEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for index, character := range key {
		switch {
		case character >= 'A' && character <= 'Z':
		case character >= 'a' && character <= 'z':
		case character == '_':
		case character >= '0' && character <= '9' && index > 0:
		default:
			return false
		}
	}
	return true
}

// cleanRelativePath validates and canonicalizes one worktree-relative slash path.
func cleanRelativePath(value string) (string, error) {
	if value == "" || len(value) > maxRequireFileBytes || strings.ContainsRune(value, 0) {
		return "", fmt.Errorf("path is empty, too long or contains NUL")
	}
	slashed := strings.ReplaceAll(value, "\\", "/")
	if strings.HasPrefix(slashed, "/") || isDrivePath(slashed) {
		return "", fmt.Errorf("path must be relative")
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(slashed)))
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned == "." && value != "." {
		return "", fmt.Errorf("path must stay inside the worktree")
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", fmt.Errorf("path must not contain ':'")
	}
	return cleaned, nil
}

// isDrivePath catches a Windows drive-letter or UNC prefix on every host.
func isDrivePath(value string) bool {
	if strings.HasPrefix(value, "//") {
		return true
	}
	return len(value) >= 2 && value[1] == ':' && ((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z'))
}

// sortEnv returns a canonicalized, sorted environment list.
func sortEnv(env []string) []string {
	sorted := append([]string(nil), env...)
	sort.Slice(sorted, func(a, b int) bool {
		leftKey, _, _ := strings.Cut(sorted[a], "=")
		rightKey, _, _ := strings.Cut(sorted[b], "=")
		return leftKey < rightKey
	})
	return sorted
}
