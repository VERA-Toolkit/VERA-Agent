// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Root is the single, host-injected workspace root of a tool Table. It is
// resolved to a real absolute directory once, at construction time; neither the
// model nor a tool call can replace or extend it.
type Root struct {
	real string
}

// NewRoot validates and resolves the host-injected workspace directory. It
// refuses an empty, relative, missing or non-directory path.
func NewRoot(directory string) (Root, error) {
	if strings.TrimSpace(directory) == "" {
		return Root{}, fmt.Errorf("%w: empty path", ErrRootInvalid)
	}
	if !filepath.IsAbs(directory) {
		return Root{}, fmt.Errorf("%w: path is not absolute", ErrRootInvalid)
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return Root{}, fmt.Errorf("%w: path cannot be resolved", ErrRootInvalid)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return Root{}, fmt.Errorf("%w: path cannot be inspected", ErrRootInvalid)
	}
	if !info.IsDir() {
		return Root{}, fmt.Errorf("%w: path is not a directory", ErrRootInvalid)
	}
	return Root{real: filepath.Clean(resolved)}, nil
}

// secretDirNames are directory components that are never readable or
// searchable, at any depth.
var secretDirNames = map[string]bool{
	".ssh":     true,
	".gnupg":   true,
	".aws":     true,
	".kube":    true,
	".secrets": true,
}

// ignoredDirNames are ignored-tree components (VCS metadata, dependency and
// generated trees) that are never readable or searchable, at any depth.
var ignoredDirNames = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	"node_modules": true,
	".venv":        true,
	"__pycache__":  true,
}

// secretFileNames are exact base names that are always refused.
var secretFileNames = map[string]bool{
	".env":             true,
	".envrc":           true,
	".netrc":           true,
	".pgpass":          true,
	".git-credentials": true,
	".npmrc":           true,
	".pypirc":          true,
	"credentials":      true,
	"id_rsa":           true,
	"id_ed25519":       true,
}

// secretFilePrefixes and secretFileSuffixes extend the hard-exclude policy to
// common credential file families.
var (
	secretFilePrefixes = []string{".env."}
	secretFileSuffixes = []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".kdbx"}
)

// denyCheck applies the compiled hard-exclude policy to a cleaned, slash-form,
// root-relative path. Every component is checked; the policy is applied both to
// the requested path and, after symlink resolution, to the real path.
func denyCheck(rel string) (ErrorCode, bool) {
	for _, component := range strings.Split(rel, "/") {
		lower := strings.ToLower(component)
		if secretDirNames[lower] || secretFileName(lower) {
			return CodeSecretPath, true
		}
		if ignoredDirNames[lower] {
			return CodeIgnoredPath, true
		}
	}
	return "", false
}

func secretFileName(lower string) bool {
	if secretFileNames[lower] {
		return true
	}
	for _, prefix := range secretFilePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, suffix := range secretFileSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// isWindowsDrivePath catches drive-letter paths on every host so a Windows-style
// absolute path is refused consistently instead of being treated as a relative
// file name on a non-Windows host.
func isWindowsDrivePath(slashed string) bool {
	if len(slashed) < 2 || slashed[1] != ':' {
		return false
	}
	letter := slashed[0]
	return (letter >= 'a' && letter <= 'z') || (letter >= 'A' && letter <= 'Z')
}

// normalizeRelative validates one model-supplied path and returns its cleaned,
// slash-separated, root-relative form.
func normalizeRelative(input string) (string, *ToolError) {
	if input == "" {
		return "", newToolError(CodeInvalidArguments, "path must not be empty")
	}
	if len(input) > maxRelativePathBytes {
		return "", newToolError(CodeInvalidArguments, "path is too long")
	}
	if strings.ContainsRune(input, 0) {
		return "", newToolError(CodeInvalidArguments, "path must not contain NUL")
	}
	slashed := strings.ReplaceAll(input, "\\", "/")
	if strings.HasPrefix(slashed, "/") || isWindowsDrivePath(slashed) {
		return "", newToolError(CodePathOutsideRoot, "path must be relative to the workspace root")
	}
	cleaned := path.Clean(slashed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", newToolError(CodePathOutsideRoot, "path must stay inside the workspace root")
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", newToolError(CodeInvalidArguments, "path must not contain ':'")
	}
	return cleaned, nil
}

// resolvePath applies the full M2-A path boundary: relative-shape validation,
// the lexical pre-resolution containment check, the real-path symlink check and
// the secret/ignored policy on both forms. It returns the real on-disk path and
// the canonical root-relative slash form.
func (r Root) resolvePath(input string) (string, string, *ToolError) {
	cleaned, terr := normalizeRelative(input)
	if terr != nil {
		return "", "", terr
	}
	// Lexical (pre-resolution) containment check: cleaned cannot be absolute or
	// contain "..", so joining it under the real root stays lexically inside.
	if code, denied := denyCheck(cleaned); denied {
		return "", "", newToolError(code, "path is excluded by the host security policy")
	}
	candidate := filepath.Join(r.real, filepath.FromSlash(cleaned))
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", "", newToolError(CodeNotFound, "path does not exist")
		case errors.Is(err, fs.ErrPermission):
			return "", "", newToolError(CodeReadFailed, "path is not accessible")
		default:
			return "", "", newToolError(CodeReadFailed, "path could not be resolved")
		}
	}
	// Real-path (post-resolution) containment check: a symlink inside the root
	// must not point outside it.
	rel, err := filepath.Rel(r.real, resolved)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", newToolError(CodeSymlinkEscape, "path resolves outside the workspace root")
	}
	relSlash := filepath.ToSlash(rel)
	if code, denied := denyCheck(relSlash); denied {
		return "", "", newToolError(code, "path is excluded by the host security policy")
	}
	return resolved, relSlash, nil
}
