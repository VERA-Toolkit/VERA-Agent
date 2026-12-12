// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"path"
	"sort"
	"strings"
)

// WriteSet is the per-task write-set manifest bound to one detached worktree and
// its baseline commit (grill decision D2). Allow holds the paths and globs the
// task may write; Exclude holds additional refusals. The compiled default
// exclusions (generated and cache trees) apply on top of Exclude unless an
// explicit exact path is allowed. The hard secret policy can never be overridden.
//
// A pattern is a worktree-relative slash path:
//
//   - an exact path matches itself;
//   - a trailing "/" matches the directory and everything below it;
//   - "*" matches any run of characters except "/", "?" matches one such
//     character, and a whole "**" segment matches any number of segments;
//   - any other segment is matched by path.Match rules.
type WriteSet struct {
	// Allow is the non-empty set of allowed path patterns.
	Allow []string `json:"allow"`
	// Exclude is the additional set of refused path patterns. Exclusions win
	// over allow rules; only the compiled default exclusions can be overridden
	// by an explicit exact allow path.
	Exclude []string `json:"exclude,omitempty"`
}

// defaultExcludedRules are the compiled generated/cache exclusions. They are
// applied to every write-set and can only be overridden by an explicit exact
// allow path (never by a glob), so a broad "**" allow rule cannot silently
// open build output, caches or local scratch trees.
var defaultExcludedRules = []string{
	".git/", ".hg/", ".svn/",
	".scratch/", ".cache/", "__pycache__/",
	"bin/", "build/", "dist/", "target/", "node_modules/", "vendor/",
	"*.exe", "**/*.exe",
	"*.test", "**/*.test",
	"*.out", "**/*.out",
	"*.log", "**/*.log",
}

// vcsDirNames are VCS metadata directories, always refused.
var vcsDirNames = map[string]bool{".git": true, ".hg": true, ".svn": true}

// secretDirNames are directory components that are never writable at any depth.
var secretDirNames = map[string]bool{
	".ssh":     true,
	".gnupg":   true,
	".aws":     true,
	".kube":    true,
	".secrets": true,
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

// secretFilePrefixes and secretFileSuffixes extend the hard secret policy.
var (
	secretFilePrefixes = []string{".env."}
	secretFileSuffixes = []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".kdbx"}
)

const (
	// maxWriteSetPatternBytes bounds one manifest pattern.
	maxWriteSetPatternBytes = 4096
	// writeSetDigestPrefix versions the write-set digest domain.
	writeSetDigestPrefix = "vera-m3-writeset-v1\x00"
)

// Validate refuses an empty or malformed manifest. It is a host configuration
// error: a task cannot be opened with an invalid write set.
func (w WriteSet) Validate() error {
	if len(w.Allow) == 0 {
		return fmt.Errorf("%w: allow list is empty", ErrWriteSetInvalid)
	}
	for _, pattern := range w.Allow {
		if _, err := normalizePattern(pattern); err != nil {
			return fmt.Errorf("%w: allow pattern %q: %v", ErrWriteSetInvalid, pattern, err)
		}
	}
	for _, pattern := range w.Exclude {
		if _, err := normalizePattern(pattern); err != nil {
			return fmt.Errorf("%w: exclude pattern %q: %v", ErrWriteSetInvalid, pattern, err)
		}
	}
	return nil
}

// Clone returns a detached copy of the manifest so a caller cannot mutate the
// rules a live task enforces.
func (w WriteSet) Clone() WriteSet {
	return WriteSet{
		Allow:   append([]string(nil), w.Allow...),
		Exclude: append([]string(nil), w.Exclude...),
	}
}

// Denial classifies one worktree-relative slash path. It returns the empty code
// when the path is writable. The precedence is the enforcement order: hard
// secret/VCS policy, manifest exclusions, allow rules, compiled default
// exclusions (with explicit-exact overrides).
func (w WriteSet) Denial(rel string) (ErrorCode, string) {
	if rel == "" || rel == "." {
		return CodeInvalidArguments, "path must name a file"
	}
	if code, message, denied := hardDenyCheck(rel); denied {
		return code, message
	}
	if matchesAnyRule(w.Exclude, rel) {
		return CodeExcludedPath, "path is excluded by the task write-set exclusions"
	}
	allowed := false
	for _, pattern := range w.Allow {
		normalized, err := normalizePattern(pattern)
		if err != nil {
			continue
		}
		if ruleMatches(normalized, rel) {
			allowed = true
			break
		}
	}
	if !allowed {
		return CodeWriteSetViolation, "path is not inside the task write set"
	}
	if matchesAnyRule(defaultExcludedRules, rel) && !w.explicitlyAllowed(rel) {
		return CodeExcludedPath, "path is a default-excluded generated or cache path"
	}
	return "", ""
}

// Allows reports whether rel is writable under the manifest.
func (w WriteSet) Allows(rel string) bool {
	code, _ := w.Denial(rel)
	return code == ""
}

// explicitlyAllowed reports whether an exact, glob-free allow rule names rel.
// Only such an explicit entry may override the compiled default exclusions.
func (w WriteSet) explicitlyAllowed(rel string) bool {
	for _, pattern := range w.Allow {
		normalized, err := normalizePattern(pattern)
		if err != nil {
			continue
		}
		if normalized == rel && !strings.ContainsAny(normalized, "*?[") && !strings.HasSuffix(normalized, "/") {
			return true
		}
	}
	return false
}

// CoversSubtree reports whether every path under the worktree-relative
// directory rel is inside an allow rule of the write set. A directory can be
// used as a sandbox bind-mount write domain only when one allow rule grants the
// whole subtree: the whole-tree "**" rule, a trailing-slash directory rule
// ("src/") or its "src/**" spelling, at or above the domain. The check is
// deliberately conservative: a rule that only happens to match the directory
// path (an exact file rule, or an exotic pattern) does not grant a subtree, so
// the shell write domain fails closed instead of receiving a wider domain than
// the task contract allows.
//
// Per-file exclusions cannot be enforced inside a mounted directory; that is
// recorded as an execution partial, not as a full promise.
func (w WriteSet) CoversSubtree(rel string) (bool, string) {
	domain, err := normalizeSubtreeDomain(rel)
	if err != nil {
		return false, err.Error()
	}
	for _, pattern := range w.Allow {
		normalized, err := normalizePattern(pattern)
		if err != nil {
			continue
		}
		if patternCoversSubtree(normalized, domain) {
			return true, ""
		}
	}
	return false, "the granted write domain is not covered by a directory rule of the task write set"
}

// normalizeSubtreeDomain validates one worktree-relative directory path. "."
// means the whole worktree and is allowed.
func normalizeSubtreeDomain(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("%w: the write domain is empty", ErrWriteSetInvalid)
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", fmt.Errorf("%w: the write domain must not contain NUL", ErrWriteSetInvalid)
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(slashed, "/") || isWindowsDrivePath(slashed) {
		return "", fmt.Errorf("%w: the write domain must be relative to the worktree root", ErrWriteSetInvalid)
	}
	cleaned := path.Clean(slashed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: the write domain must stay inside the worktree root", ErrWriteSetInvalid)
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", fmt.Errorf("%w: the write domain must not contain ':'", ErrWriteSetInvalid)
	}
	return cleaned, nil
}

// patternCoversSubtree reports whether one normalized allow pattern grants every
// path under domain.
func patternCoversSubtree(pattern, domain string) bool {
	if pattern == "**" {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		base := strings.TrimSuffix(pattern, "/**")
		return base != "" && (base == domain || strings.HasPrefix(domain, base+"/"))
	}
	if strings.HasSuffix(pattern, "/") {
		base := strings.TrimSuffix(pattern, "/")
		return base != "" && (base == domain || strings.HasPrefix(domain, base+"/"))
	}
	return false
}

// Digest returns a stable, versioned digest of the manifest and the compiled
// default exclusions. A different digest means a different write-set contract,
// so an approval or candidate bound to the old digest does not apply.
func (w WriteSet) Digest() string {
	h := sha256.New()
	io.WriteString(h, writeSetDigestPrefix)
	writeSortedDigest(h, "allow", w.Allow)
	writeSortedDigest(h, "exclude", w.Exclude)
	writeSortedDigest(h, "default-exclude", defaultExcludedRules)
	io.WriteString(h, "hard-deny-v1")
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func writeSortedDigest(h hash.Hash, section string, values []string) {
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	io.WriteString(h, section+"\x00")
	for _, value := range sorted {
		io.WriteString(h, value+"\x00")
	}
}

// normalizePattern validates and canonicalizes one manifest pattern.
func normalizePattern(pattern string) (string, error) {
	if pattern == "" {
		return "", fmt.Errorf("pattern must not be empty")
	}
	if len(pattern) > maxWriteSetPatternBytes {
		return "", fmt.Errorf("pattern is too long")
	}
	if strings.ContainsRune(pattern, 0) {
		return "", fmt.Errorf("pattern must not contain NUL")
	}
	slashed := strings.ReplaceAll(pattern, "\\", "/")
	if strings.HasPrefix(slashed, "/") || isWindowsDrivePath(slashed) {
		return "", fmt.Errorf("pattern must be relative to the worktree root")
	}
	cleaned := path.Clean(slashed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("pattern must stay inside the worktree root")
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", fmt.Errorf("pattern must not contain ':'")
	}
	trailingSlash := strings.HasSuffix(slashed, "/") && cleaned != ""
	if trailingSlash {
		cleaned += "/"
	}
	for _, segment := range strings.Split(strings.TrimSuffix(cleaned, "/"), "/") {
		if segment == "**" {
			continue
		}
		if segment == "" {
			return "", fmt.Errorf("pattern has an empty segment")
		}
		if _, err := path.Match(segment, "x"); err != nil {
			return "", fmt.Errorf("pattern has a malformed glob segment")
		}
	}
	return cleaned, nil
}

// ruleMatches applies one normalized pattern to one normalized path.
func ruleMatches(pattern, rel string) bool {
	patternSegments := strings.Split(pattern, "/")
	if strings.HasSuffix(pattern, "/") {
		patternSegments = append(patternSegments[:len(patternSegments)-1], "**")
	}
	return matchSegments(patternSegments, strings.Split(rel, "/"))
}

func matchSegments(pattern, name []string) bool {
	if len(pattern) == 0 {
		return len(name) == 0
	}
	if pattern[0] == "**" {
		if matchSegments(pattern[1:], name) {
			return true
		}
		for index := 0; index < len(name); index++ {
			if matchSegments(pattern[1:], name[index+1:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	ok, err := path.Match(pattern[0], name[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(pattern[1:], name[1:])
}

func matchesAnyRule(patterns []string, rel string) bool {
	for _, pattern := range patterns {
		normalized, err := normalizePattern(pattern)
		if err != nil {
			continue
		}
		if ruleMatches(normalized, rel) {
			return true
		}
	}
	return false
}

// hardDenyCheck refuses VCS metadata and secret paths at any depth. It is never
// overridable by a manifest rule.
func hardDenyCheck(rel string) (ErrorCode, string, bool) {
	for _, component := range strings.Split(rel, "/") {
		lower := strings.ToLower(component)
		if vcsDirNames[lower] {
			return CodeExcludedPath, "path is inside VCS metadata", true
		}
		if secretDirNames[lower] || secretFileName(lower) {
			return CodeSecretPath, "path is excluded by the hard secret policy", true
		}
	}
	return "", "", false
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
