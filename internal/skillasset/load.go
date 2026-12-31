// SPDX-License-Identifier: Apache-2.0

package skillasset

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// BuildInput is the asset identity supplied by the caller when a directory is
// turned into a manifest. The release key (type:skill, id, version) carries
// the same name and version; the manifest binds both into the digest.
type BuildInput struct {
	Name    string
	Version string
}

// LoadDir reads a skill asset directory, applies every frozen layout rule
// (SKILL.md required, only references/ and scripts/ subtrees allowed, no
// symbolic links, no duplicate or unsafe paths, size/count/depth limits,
// UTF-8 text only) and returns the validated Bundle with its canonical digest.
func LoadDir(root string, in BuildInput) (Bundle, error) {
	if err := ValidateName(in.Name); err != nil {
		return Bundle{}, err
	}
	if err := ValidateVersion(in.Version); err != nil {
		return Bundle{}, err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: %v", ErrSourceInvalid, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Bundle{}, fmt.Errorf("%w: source root is a symbolic link", ErrSymlinkNotAllowed)
	}
	if !info.IsDir() {
		return Bundle{}, fmt.Errorf("%w: source root is not a directory", ErrSourceInvalid)
	}
	paths, err := collectPaths(root)
	if err != nil {
		return Bundle{}, err
	}
	files := make([]File, 0, len(paths))
	contents := make(map[string][]byte, len(paths))
	var total int64
	for _, rel := range paths {
		content, err := readAssetFile(root, rel)
		if err != nil {
			return Bundle{}, err
		}
		total += int64(len(content))
		if total > MaxTotalBytes {
			return Bundle{}, fmt.Errorf("%w: total content exceeds %d bytes", ErrLimitExceeded, MaxTotalBytes)
		}
		files = append(files, File{Path: rel, SHA256: DigestOf(content), Bytes: int64(len(content))})
		contents[rel] = content
	}
	manifest := Manifest{Name: in.Name, Version: in.Version, Files: files}
	return NewBundle(manifest, contents)
}

// collectPaths walks the asset directory and returns the sorted, validated
// relative paths of every file. It refuses symbolic links, non-regular
// entries, unexpected top-level entries, duplicates (case-insensitively),
// unsafe paths and over-limit counts.
func collectPaths(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("%w: read source root: %v", ErrSourceInvalid, err)
	}
	seen := make(map[string]string)
	paths := make([]string, 0, len(entries))
	entryFound := false
	for _, entry := range entries {
		name := entry.Name()
		if !utf8.ValidString(name) {
			return nil, fmt.Errorf("%w: source entry name is not valid UTF-8", ErrPathInvalid)
		}
		if err := rejectSymlink(entry); err != nil {
			return nil, err
		}
		mode := entry.Type()
		switch {
		case name == EntryFile && mode.IsRegular():
			entryFound = true
			if err := addPath(&paths, seen, name); err != nil {
				return nil, err
			}
		case (name == ReferencesDir || name == ScriptsDir) && mode.IsDir():
			if err := walkSubtree(root, name, &paths, seen); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%w: top-level entry %q", ErrUnexpectedEntry, name)
		}
	}
	if !entryFound {
		return nil, fmt.Errorf("%w: %s", ErrMissingEntry, EntryFile)
	}
	sort.Strings(paths)
	return paths, nil
}

// rejectSymlink refuses any symbolic link entry (an escaping link is the
// special case of this rule; the asset never follows links).
func rejectSymlink(entry os.DirEntry) error {
	if entry.Type()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q", ErrSymlinkNotAllowed, entry.Name())
	}
	return nil
}

// walkSubtree recurses into references/ or scripts/ and records every file.
func walkSubtree(root, rel string, paths *[]string, seen map[string]string) error {
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return fmt.Errorf("%w: read %q: %v", ErrSourceInvalid, rel, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !utf8.ValidString(name) {
			return fmt.Errorf("%w: entry name under %q is not valid UTF-8", ErrPathInvalid, rel)
		}
		if err := rejectSymlink(entry); err != nil {
			return fmt.Errorf("%s/%s: %w", rel, name, err)
		}
		child := rel + "/" + name
		switch mode := entry.Type(); {
		case mode.IsDir():
			if err := walkSubtree(root, child, paths, seen); err != nil {
				return err
			}
		case mode.IsRegular():
			if err := addPath(paths, seen, child); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: %q is not a regular file or directory", ErrUnexpectedEntry, child)
		}
	}
	return nil
}

// addPath validates one candidate path and records it, enforcing the layout,
// the file count limit and case-insensitive uniqueness.
func addPath(paths *[]string, seen map[string]string, rel string) error {
	if err := ValidatePath(rel); err != nil {
		return err
	}
	if err := validateLayout(rel); err != nil {
		return err
	}
	if len(*paths) >= MaxFiles {
		return fmt.Errorf("%w: more than %d files", ErrLimitExceeded, MaxFiles)
	}
	key := strings.ToLower(rel)
	if previous, duplicate := seen[key]; duplicate {
		return fmt.Errorf("%w: %q collides with %q", ErrDuplicatePath, rel, previous)
	}
	seen[key] = rel
	*paths = append(*paths, rel)
	return nil
}

// readAssetFile reads one file with the per-file size limit and the text
// rules (valid UTF-8, no NUL byte).
func readAssetFile(root, rel string) ([]byte, error) {
	handle, err := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return nil, fmt.Errorf("%w: open %q: %v", ErrSourceInvalid, rel, err)
	}
	defer handle.Close()
	content, err := io.ReadAll(io.LimitReader(handle, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %q: %v", ErrSourceInvalid, rel, err)
	}
	if len(content) > MaxFileBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrLimitExceeded, rel, MaxFileBytes)
	}
	if err := ValidateText(content); err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	return content, nil
}
