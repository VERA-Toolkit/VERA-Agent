// SPDX-License-Identifier: Apache-2.0

package skillasset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Frozen layout names and limits of one skill asset release. Changing any of
// these values changes the format: treat it as a rule-set change that needs
// independent review, and bump the rule-set identifiers of the checkers.
const (
	// EntryFile is the mandatory entry document at the asset root.
	EntryFile = "SKILL.md"
	// ReferencesDir and ScriptsDir are the only optional top-level subtrees.
	ReferencesDir = "references"
	ScriptsDir    = "scripts"

	// DigestPrefix names the only content digest algorithm.
	DigestPrefix = "sha256:"
	digestHexLen = 64

	// MaxNameBytes and MaxVersionBytes bound the asset name and version.
	MaxNameBytes    = 64
	MaxVersionBytes = 64
	// MaxPathBytes bounds one relative asset path in bytes.
	MaxPathBytes = 255
	// MaxPathSegments bounds the number of slash-separated path segments.
	MaxPathSegments = 8
	// MaxFiles bounds the number of files in one asset.
	MaxFiles = 256
	// MaxFileBytes bounds one file's size in bytes (1 MiB).
	MaxFileBytes = 1 << 20
	// MaxTotalBytes bounds the total content size in bytes (4 MiB).
	MaxTotalBytes = 4 << 20
	// MaxManifestBytes bounds an on-disk manifest.json in bytes.
	MaxManifestBytes = 1 << 20
)

// Package-level refusal identities. Callers classify with errors.Is; the
// wrapped detail text is not the contract.
var (
	// ErrManifestInvalid reports a manifest whose shape or limits are invalid.
	ErrManifestInvalid = errors.New("skillasset: manifest is invalid")
	// ErrSourceInvalid reports an unreadable or non-directory asset source.
	ErrSourceInvalid = errors.New("skillasset: source directory is invalid")
	// ErrPathInvalid reports a path that is not a normalized relative asset path.
	ErrPathInvalid = errors.New("skillasset: path is not a normalized relative asset path")
	// ErrDuplicatePath reports two files whose paths collide (case-insensitively).
	ErrDuplicatePath = errors.New("skillasset: duplicate asset path")
	// ErrSymlinkNotAllowed reports a symbolic link anywhere in the asset tree.
	ErrSymlinkNotAllowed = errors.New("skillasset: symbolic links are not allowed in a skill asset")
	// ErrUnexpectedEntry reports an entry outside the frozen asset layout.
	ErrUnexpectedEntry = errors.New("skillasset: entry is outside the allowed skill asset layout")
	// ErrLimitExceeded reports a file, total size, count or path over a limit.
	ErrLimitExceeded = errors.New("skillasset: skill asset limit exceeded")
	// ErrNotUTF8 reports file content that is not valid UTF-8 text.
	ErrNotUTF8 = errors.New("skillasset: file content is not valid UTF-8 text")
	// ErrBinaryContent reports file content that contains a NUL byte.
	ErrBinaryContent = errors.New("skillasset: file content is binary and not allowed")
	// ErrMissingEntry reports that the mandatory SKILL.md entry is absent.
	ErrMissingEntry = errors.New("skillasset: SKILL.md entry file is missing")
	// ErrDigestInvalid reports a malformed digest argument.
	ErrDigestInvalid = errors.New("skillasset: digest is malformed")
	// ErrDigestMismatch reports stored or supplied content that does not match
	// the requested digest or its manifest.
	ErrDigestMismatch = errors.New("skillasset: content does not match the digest")
	// ErrAssetNotFound reports a digest the store does not hold.
	ErrAssetNotFound = errors.New("skillasset: asset not found in the store")
	// ErrStoreUnreachable reports an unreachable store root. Retrieval fails
	// closed and never falls back to any other copy.
	ErrStoreUnreachable = errors.New("skillasset: asset store is unreachable")
)

var (
	namePattern    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

// reservedSegments are Windows device names refused on every platform so the
// same asset round-trips everywhere.
var reservedSegments = map[string]struct{}{
	"con": {}, "prn": {}, "aux": {}, "nul": {},
	"com1": {}, "com2": {}, "com3": {}, "com4": {}, "com5": {},
	"com6": {}, "com7": {}, "com8": {}, "com9": {},
	"lpt1": {}, "lpt2": {}, "lpt3": {}, "lpt4": {}, "lpt5": {},
	"lpt6": {}, "lpt7": {}, "lpt8": {}, "lpt9": {},
}

// File is one immutable manifest entry: normalized relative path, content
// digest and exact byte size.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// Manifest is the canonical, sorted description of one skill asset. Name and
// Version are the asset identity bound into the digest; Files are sorted by
// Path in ascending byte order.
type Manifest struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Files   []File `json:"files"`
}

// Bundle is a validated manifest together with the exact file contents and the
// computed asset digest.
type Bundle struct {
	Manifest Manifest
	Files    map[string][]byte
	Digest   string
}

// ValidateName checks the frozen skill name syntax.
func ValidateName(name string) error {
	if name == "" || len(name) > MaxNameBytes || !namePattern.MatchString(name) {
		return fmt.Errorf("%w: name must match %s and be at most %d bytes",
			ErrManifestInvalid, namePattern.String(), MaxNameBytes)
	}
	return nil
}

// ValidateVersion checks the frozen skill version syntax.
func ValidateVersion(version string) error {
	if version == "" || len(version) > MaxVersionBytes || !versionPattern.MatchString(version) {
		return fmt.Errorf("%w: version must match %s and be at most %d bytes",
			ErrManifestInvalid, versionPattern.String(), MaxVersionBytes)
	}
	return nil
}

// ParseDigest validates a digest argument and returns its lowercase hex body.
func ParseDigest(digest string) (string, error) {
	if !strings.HasPrefix(digest, DigestPrefix) {
		return "", fmt.Errorf("%w: missing %q prefix", ErrDigestInvalid, DigestPrefix)
	}
	body := digest[len(DigestPrefix):]
	if len(body) != digestHexLen {
		return "", fmt.Errorf("%w: want %d hex characters", ErrDigestInvalid, digestHexLen)
	}
	if _, err := hex.DecodeString(body); err != nil || strings.ToLower(body) != body {
		return "", fmt.Errorf("%w: want lowercase hex", ErrDigestInvalid)
	}
	return body, nil
}

// DigestOf returns the content digest of raw bytes.
func DigestOf(content []byte) string {
	sum := sha256.Sum256(content)
	return DigestPrefix + hex.EncodeToString(sum[:])
}

// ValidatePath checks the frozen relative-path rules: forward slashes,
// UTF-8, no control characters, no empty, "." or ".." segments, no hidden
// segments (leading dot), no trailing dot or space, no colon (drive letters),
// no reserved device names, and within the path length and depth limits.
func ValidatePath(p string) error {
	if p == "" {
		return fmt.Errorf("%w: empty path", ErrPathInvalid)
	}
	if len(p) > MaxPathBytes {
		return fmt.Errorf("%w: %q exceeds %d bytes", ErrLimitExceeded, p, MaxPathBytes)
	}
	if !utf8.ValidString(p) || strings.ContainsAny(p, "\\:\x00") {
		return fmt.Errorf("%w: %q contains a forbidden character", ErrPathInvalid, p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %q contains a control character", ErrPathInvalid, p)
		}
	}
	segments := strings.Split(p, "/")
	if len(segments) > MaxPathSegments {
		return fmt.Errorf("%w: %q has more than %d segments", ErrLimitExceeded, p, MaxPathSegments)
	}
	for _, segment := range segments {
		if err := validateSegment(p, segment); err != nil {
			return err
		}
	}
	return nil
}

func validateSegment(p, segment string) error {
	if segment == "" || segment == "." || segment == ".." {
		return fmt.Errorf("%w: %q has an empty or relative segment", ErrPathInvalid, p)
	}
	if strings.HasPrefix(segment, ".") {
		return fmt.Errorf("%w: %q has a hidden segment", ErrPathInvalid, p)
	}
	if strings.HasSuffix(segment, ".") || strings.HasSuffix(segment, " ") {
		return fmt.Errorf("%w: %q has a segment ending in dot or space", ErrPathInvalid, p)
	}
	base := strings.ToLower(segment)
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	if _, reserved := reservedSegments[base]; reserved {
		return fmt.Errorf("%w: %q uses a reserved device name", ErrPathInvalid, p)
	}
	return nil
}

// validateLayout restricts a path to the frozen asset layout: SKILL.md at the
// root, or a file below references/ or scripts/.
func validateLayout(p string) error {
	if p == EntryFile {
		return nil
	}
	if strings.HasPrefix(p, ReferencesDir+"/") && len(p) > len(ReferencesDir)+1 {
		return nil
	}
	if strings.HasPrefix(p, ScriptsDir+"/") && len(p) > len(ScriptsDir)+1 {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrUnexpectedEntry, p)
}

// Validate checks the manifest shape, limits and ordering.
func (m Manifest) Validate() error {
	if err := ValidateName(m.Name); err != nil {
		return err
	}
	if err := ValidateVersion(m.Version); err != nil {
		return err
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("%w: files must not be empty", ErrManifestInvalid)
	}
	if len(m.Files) > MaxFiles {
		return fmt.Errorf("%w: %d files exceeds %d", ErrLimitExceeded, len(m.Files), MaxFiles)
	}
	var total int64
	previous := ""
	seenFolded := make(map[string]string, len(m.Files))
	entryFound := false
	for index, file := range m.Files {
		if err := validateFileEntry(index, file, previous); err != nil {
			return err
		}
		previous = file.Path
		folded := strings.ToLower(file.Path)
		if previousPath, duplicate := seenFolded[folded]; duplicate {
			return fmt.Errorf("%w: %q collides with %q", ErrDuplicatePath, file.Path, previousPath)
		}
		seenFolded[folded] = file.Path
		total += file.Bytes
		if file.Path == EntryFile {
			entryFound = true
		}
	}
	if total > MaxTotalBytes {
		return fmt.Errorf("%w: total %d bytes exceeds %d", ErrLimitExceeded, total, MaxTotalBytes)
	}
	if !entryFound {
		return fmt.Errorf("%w: %s", ErrMissingEntry, EntryFile)
	}
	return nil
}

func validateFileEntry(index int, file File, previous string) error {
	field := fmt.Sprintf("files[%d]", index)
	if err := ValidatePath(file.Path); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if err := validateLayout(file.Path); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	if previous != "" && file.Path <= previous {
		return fmt.Errorf("%w: %s.path %q is not strictly after %q",
			ErrManifestInvalid, field, file.Path, previous)
	}
	if _, err := ParseDigest(file.SHA256); err != nil {
		return fmt.Errorf("%w: %s.sha256: %v", ErrManifestInvalid, field, err)
	}
	if file.Bytes < 0 || file.Bytes > MaxFileBytes {
		return fmt.Errorf("%w: %s.bytes %d outside 0..%d",
			ErrLimitExceeded, field, file.Bytes, MaxFileBytes)
	}
	return nil
}

// CanonicalJSON returns the frozen canonical encoding of the manifest: compact
// JSON with fixed field order (name, version, files; each file: path, sha256,
// bytes), files sorted by path, no HTML escaping and no trailing newline.
func (m Manifest) CanonicalJSON() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(m); err != nil {
		return nil, fmt.Errorf("%w: encode: %v", ErrManifestInvalid, err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Digest returns the asset digest: "sha256:" plus the hex SHA-256 of the
// canonical manifest encoding.
func (m Manifest) Digest() (string, error) {
	canonical, err := m.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return DigestOf(canonical), nil
}

// DecodeManifest parses one strict manifest document (unknown fields and
// trailing data are rejected) and validates it.
func DecodeManifest(data []byte) (Manifest, error) {
	if err := checkDuplicateJSONKeys(data); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	var m Manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: decode: %v", ErrManifestInvalid, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Manifest{}, fmt.Errorf("%w: trailing data after manifest", ErrManifestInvalid)
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// NewBundle validates the manifest and the supplied contents against each
// other and computes the asset digest. Every manifest entry must have exactly
// one content entry with the recorded size and SHA-256 digest; no extra
// content entries are allowed.
func NewBundle(m Manifest, files map[string][]byte) (Bundle, error) {
	if err := m.Validate(); err != nil {
		return Bundle{}, err
	}
	if len(files) != len(m.Files) {
		return Bundle{}, fmt.Errorf("%w: manifest lists %d files, content has %d",
			ErrManifestInvalid, len(m.Files), len(files))
	}
	out := make(map[string][]byte, len(files))
	for _, file := range m.Files {
		content, ok := files[file.Path]
		if !ok {
			return Bundle{}, fmt.Errorf("%w: missing content for %q", ErrDigestMismatch, file.Path)
		}
		if err := checkContent(file, content); err != nil {
			return Bundle{}, err
		}
		out[file.Path] = content
	}
	digest, err := m.Digest()
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{Manifest: m, Files: out, Digest: digest}, nil
}

// checkContent verifies one file's text rules, byte size and SHA-256 digest.
func checkContent(file File, content []byte) error {
	if err := ValidateText(content); err != nil {
		return fmt.Errorf("%s: %w", file.Path, err)
	}
	if int64(len(content)) != file.Bytes {
		return fmt.Errorf("%w: %s is %d bytes, manifest records %d",
			ErrDigestMismatch, file.Path, len(content), file.Bytes)
	}
	if DigestOf(content) != file.SHA256 {
		return fmt.Errorf("%w: %s content digest differs from manifest",
			ErrDigestMismatch, file.Path)
	}
	return nil
}

// ValidateText enforces the frozen text rules for asset files: valid UTF-8
// with no NUL byte.
func ValidateText(content []byte) error {
	if !utf8.Valid(content) {
		return ErrNotUTF8
	}
	if bytes.IndexByte(content, 0) >= 0 {
		return ErrBinaryContent
	}
	return nil
}

// File returns the content recorded for path and whether it exists.
func (b Bundle) File(path string) ([]byte, bool) {
	content, ok := b.Files[path]
	return content, ok
}

// HasScripts reports whether the manifest contains at least one file below
// scripts/.
func (b Bundle) HasScripts() bool {
	for _, file := range b.Manifest.Files {
		if strings.HasPrefix(file.Path, ScriptsDir+"/") {
			return true
		}
	}
	return false
}

// SortFiles sorts manifest entries by path and returns them.
func SortFiles(files []File) []File {
	sorted := append([]File(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	return sorted
}

// checkDuplicateJSONKeys walks the JSON token stream and rejects any object
// that repeats a key at the same nesting level. encoding/json silently keeps
// the last duplicate, which would let a manifest carry two different values
// for one field depending on the reader.
func checkDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := walkJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after manifest")
	}
	return nil
}

func walkJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, _ := keyToken.(string)
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := walkJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	}
	return nil
}
