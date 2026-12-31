// SPDX-License-Identifier: Apache-2.0

package skillasset

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	manifestFileName = "manifest.json"
	filesDirName     = "files"
)

// Frozen refusal reason codes recorded with Rejection.Reason. The set is
// documented in the format freeze annex; adding or renaming a code is a format
// change. Reasons always describe metadata only, never content.
const (
	ReasonDigestInvalid             = "digest_invalid"
	ReasonStoreUnreachable          = "store_unreachable"
	ReasonAssetNotFound             = "asset_not_found"
	ReasonManifestMissing           = "manifest_missing"
	ReasonManifestNotRegular        = "manifest_not_regular"
	ReasonManifestTooLarge          = "manifest_too_large"
	ReasonManifestUnreadable        = "manifest_unreadable"
	ReasonManifestInvalid           = "manifest_invalid"
	ReasonManifestDigestMismatch    = "manifest_digest_mismatch"
	ReasonFilesDirectoryMissing     = "files_directory_missing"
	ReasonFilesUnreadable           = "files_unreadable"
	ReasonFileMissing               = "file_missing"
	ReasonFileUnexpected            = "file_unexpected"
	ReasonFileSymlink               = "file_symlink"
	ReasonFileNotRegular            = "file_not_regular"
	ReasonFileUnreadable            = "file_unreadable"
	ReasonSizeMismatch              = "size_mismatch"
	ReasonTextInvalid               = "text_invalid"
	ReasonSHA256Mismatch            = "sha256_mismatch"
	ReasonExistingAssetUnverifiable = "existing_asset_unverifiable"
	ReasonVerificationFailed        = "verification_failed"
)

// ReasonCodes returns the frozen refusal reason code list. Tests pin this list
// so a new code cannot be emitted without updating the frozen table.
func ReasonCodes() []string {
	return []string{
		ReasonDigestInvalid,
		ReasonStoreUnreachable,
		ReasonAssetNotFound,
		ReasonManifestMissing,
		ReasonManifestNotRegular,
		ReasonManifestTooLarge,
		ReasonManifestUnreadable,
		ReasonManifestInvalid,
		ReasonManifestDigestMismatch,
		ReasonFilesDirectoryMissing,
		ReasonFilesUnreadable,
		ReasonFileMissing,
		ReasonFileUnexpected,
		ReasonFileSymlink,
		ReasonFileNotRegular,
		ReasonFileUnreadable,
		ReasonSizeMismatch,
		ReasonTextInvalid,
		ReasonSHA256Mismatch,
		ReasonExistingAssetUnverifiable,
		ReasonVerificationFailed,
	}
}

// Rejection is one metadata-only refusal record. It never carries body text:
// only the operation, the requested digest, the offending relative path (if
// any), a stable reason code and the detection time.
type Rejection struct {
	Operation string    `json:"operation"`
	Digest    string    `json:"digest,omitempty"`
	Path      string    `json:"path,omitempty"`
	Reason    string    `json:"reason"`
	At        time.Time `json:"at"`
}

// RejectionRecorder receives every store refusal. The assembly layer wires the
// audit sink; a nil recorder leaves refusals unrecorded but still refused.
type RejectionRecorder interface {
	RecordRejection(Rejection) error
}

// Option configures a Store.
type Option func(*Store)

// WithRejectionRecorder wires the refusal recorder.
func WithRejectionRecorder(recorder RejectionRecorder) Option {
	return func(s *Store) { s.recorder = recorder }
}

// WithClock overrides the clock used for refusal timestamps (tests).
func WithClock(now func() time.Time) Option {
	return func(s *Store) { s.now = now }
}

// Store is a content-addressed local asset store. Its root directory is
// configured by the assembly layer (it is never derived from a repository
// path). Layout: <root>/sha256/<hex[0:2]>/<hex>/manifest.json and
// <root>/.../files/<asset relative paths>.
type Store struct {
	root     string
	recorder RejectionRecorder
	now      func() time.Time
}

// NewStore validates the configured absolute root path. The root may not
// exist yet; Put creates it. Get fails closed while the root is unreachable.
func NewStore(root string, opts ...Option) (*Store, error) {
	if strings.TrimSpace(root) == "" || !filepath.IsAbs(root) {
		return nil, fmt.Errorf("%w: store root must be an absolute path configured by the assembly layer",
			ErrSourceInvalid)
	}
	store := &Store{root: filepath.Clean(root), now: time.Now}
	for _, opt := range opts {
		opt(store)
	}
	return store, nil
}

// Root returns the configured store root.
func (s *Store) Root() string { return s.root }

// Put writes a validated bundle under its content digest and returns the
// digest. Re-putting the same bundle is idempotent; if the store already holds
// content for the digest that fails verification, Put refuses and records the
// refusal.
func (s *Store) Put(bundle Bundle) (string, error) {
	verified, err := NewBundle(bundle.Manifest, bundle.Files)
	if err != nil {
		return "", err
	}
	hexBody, err := ParseDigest(verified.Digest)
	if err != nil {
		return "", err
	}
	dir := assetDir(s.root, hexBody)
	if _, statErr := os.Lstat(dir); statErr == nil {
		if _, loadErr := s.load(verified.Digest); loadErr == nil {
			return verified.Digest, nil
		} else if recErr := s.record("put", verified.Digest, "", ReasonExistingAssetUnverifiable); recErr != nil {
			return "", recErr
		}
		return "", fmt.Errorf("%w: store already holds content for %s that fails verification",
			ErrDigestMismatch, verified.Digest)
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: inspect asset directory: %v", ErrStoreUnreachable, statErr)
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return "", fmt.Errorf("%w: create store root: %v", ErrStoreUnreachable, err)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".tmp-"+hexBody[:8]+"-")
	if err != nil {
		return "", fmt.Errorf("%w: create staging directory: %v", ErrStoreUnreachable, err)
	}
	if err := writeAssetDir(tmp, verified); err != nil {
		_ = os.RemoveAll(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		_ = os.RemoveAll(tmp)
		// A concurrent writer may have published the same digest first.
		if _, loadErr := s.load(verified.Digest); loadErr == nil {
			return verified.Digest, nil
		}
		return "", fmt.Errorf("%w: publish asset: %v", ErrStoreUnreachable, err)
	}
	return verified.Digest, nil
}

// Get retrieves the asset for digest and verifies it: the stored manifest must
// hash to the requested digest, the stored file set must equal the manifest
// file set, and every file must match its recorded size, SHA-256 digest and
// text rules. Any mismatch or unreachable store is refused (fail-closed, no
// fallback copy is read) and recorded through the rejection recorder.
func (s *Store) Get(digest string) (Bundle, error) {
	bundle, err := s.load(digest)
	if err == nil {
		return bundle, nil
	}
	path, reason := classifyRefusal(err)
	if recErr := s.record("get", digest, path, reason); recErr != nil {
		return Bundle{}, errors.Join(err, recErr)
	}
	return Bundle{}, err
}

// classifyRefusal maps a load error to the stable metadata-only reason code
// recorded with the refusal.
func classifyRefusal(err error) (path, reason string) {
	var ref *refusal
	if errors.As(err, &ref) {
		return ref.path, ref.reason
	}
	switch {
	case errors.Is(err, ErrDigestInvalid):
		return "", ReasonDigestInvalid
	case errors.Is(err, ErrStoreUnreachable):
		return "", ReasonStoreUnreachable
	case errors.Is(err, ErrAssetNotFound):
		return "", ReasonAssetNotFound
	default:
		return "", ReasonVerificationFailed
	}
}

// record sends one metadata-only refusal to the recorder, if configured.
func (s *Store) record(operation, digest, path, reason string) error {
	if s.recorder == nil {
		return nil
	}
	return s.recorder.RecordRejection(Rejection{
		Operation: operation,
		Digest:    digest,
		Path:      path,
		Reason:    reason,
		At:        s.now().UTC(),
	})
}

// refusal decorates an error with the offending relative path and the stable
// reason code recorded with a refusal.
type refusal struct {
	path   string
	reason string
	err    error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

func refuse(path, reason string, err error) error {
	return &refusal{path: path, reason: reason, err: err}
}

func assetDir(root, hexBody string) string {
	return filepath.Join(root, DigestPrefix[:len(DigestPrefix)-1], hexBody[:2], hexBody)
}

// load performs the verified retrieval without recording the refusal.
func (s *Store) load(digest string) (Bundle, error) {
	hexBody, err := ParseDigest(digest)
	if err != nil {
		return Bundle{}, err
	}
	rootInfo, err := os.Stat(s.root)
	if err != nil || !rootInfo.IsDir() {
		return Bundle{}, fmt.Errorf("%w: store root %q is not an accessible directory",
			ErrStoreUnreachable, s.root)
	}
	dir := assetDir(s.root, hexBody)
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Bundle{}, fmt.Errorf("%w: %s", ErrAssetNotFound, digest)
		}
		return Bundle{}, fmt.Errorf("%w: %v", ErrStoreUnreachable, err)
	}
	if !info.IsDir() {
		return Bundle{}, fmt.Errorf("%w: asset path is not a directory", ErrStoreUnreachable)
	}
	manifest, err := readStoredManifest(filepath.Join(dir, manifestFileName))
	if err != nil {
		return Bundle{}, err
	}
	computed, err := manifest.Digest()
	if err != nil {
		return Bundle{}, refuse("", ReasonManifestInvalid, fmt.Errorf("%w: %v", ErrDigestMismatch, err))
	}
	if computed != digest {
		return Bundle{}, refuse("", ReasonManifestDigestMismatch, fmt.Errorf(
			"%w: stored manifest hashes to %s, requested %s", ErrDigestMismatch, computed, digest))
	}
	files, err := readStoredFiles(filepath.Join(dir, filesDirName), manifest)
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{Manifest: manifest, Files: files, Digest: computed}, nil
}

// readStoredManifest reads and strictly decodes manifest.json, refusing a
// symbolic link, an oversized file or any shape error.
func readStoredManifest(path string) (Manifest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Manifest{}, refuse("", ReasonManifestMissing, fmt.Errorf("%w: read manifest: %v", ErrDigestMismatch, err))
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return Manifest{}, refuse("", ReasonManifestNotRegular, fmt.Errorf("%w: manifest is not a regular file", ErrDigestMismatch))
	}
	if info.Size() > MaxManifestBytes {
		return Manifest{}, refuse("", ReasonManifestTooLarge, fmt.Errorf("%w: manifest exceeds %d bytes", ErrDigestMismatch, MaxManifestBytes))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, refuse("", ReasonManifestUnreadable, fmt.Errorf("%w: read manifest: %v", ErrDigestMismatch, err))
	}
	manifest, err := DecodeManifest(data)
	if err != nil {
		return Manifest{}, refuse("", ReasonManifestInvalid, fmt.Errorf("%w: %v", ErrDigestMismatch, err))
	}
	return manifest, nil
}

// readStoredFiles verifies the stored file set and every stored file against
// the manifest.
func readStoredFiles(filesRoot string, manifest Manifest) (map[string][]byte, error) {
	info, err := os.Lstat(filesRoot)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, refuse("", ReasonFilesDirectoryMissing,
			fmt.Errorf("%w: stored files directory is missing or not a directory", ErrDigestMismatch))
	}
	walked, err := collectStoredPaths(filesRoot)
	if err != nil {
		return nil, err
	}
	expected := make(map[string]struct{}, len(manifest.Files))
	for _, file := range manifest.Files {
		expected[file.Path] = struct{}{}
		if _, ok := walked[file.Path]; !ok {
			return nil, refuse(file.Path, ReasonFileMissing,
				fmt.Errorf("%w: stored asset is missing %q", ErrDigestMismatch, file.Path))
		}
	}
	for path := range walked {
		if _, ok := expected[path]; !ok {
			return nil, refuse(path, ReasonFileUnexpected,
				fmt.Errorf("%w: stored asset has unexpected file %q", ErrDigestMismatch, path))
		}
	}
	out := make(map[string][]byte, len(manifest.Files))
	for _, file := range manifest.Files {
		content, err := readStoredFile(filesRoot, file)
		if err != nil {
			return nil, err
		}
		out[file.Path] = content
	}
	return out, nil
}

// collectStoredPaths walks the stored files tree and returns the set of
// relative paths, refusing symbolic links and non-regular entries.
func collectStoredPaths(filesRoot string) (map[string]struct{}, error) {
	paths := make(map[string]struct{})
	err := filepath.WalkDir(filesRoot, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return refuse("", ReasonFilesUnreadable, fmt.Errorf("%w: walk stored files: %v", ErrDigestMismatch, walkErr))
		}
		if current == filesRoot {
			return nil
		}
		rel, err := filepath.Rel(filesRoot, current)
		if err != nil {
			return refuse("", ReasonFilesUnreadable, fmt.Errorf("%w: relative path: %v", ErrDigestMismatch, err))
		}
		rel = filepath.ToSlash(rel)
		if entry.Type()&os.ModeSymlink != 0 {
			return refuse(rel, ReasonFileSymlink, fmt.Errorf("%w: stored entry %q is a symbolic link", ErrDigestMismatch, rel))
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return refuse(rel, ReasonFileNotRegular, fmt.Errorf("%w: stored entry %q is not a regular file", ErrDigestMismatch, rel))
		}
		paths[rel] = struct{}{}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return paths, nil
}

// readStoredFile reads one stored file and verifies its size, SHA-256 digest
// and text rules.
func readStoredFile(filesRoot string, file File) ([]byte, error) {
	full := filepath.Join(filesRoot, filepath.FromSlash(file.Path))
	handle, err := os.Open(full)
	if err != nil {
		return nil, refuse(file.Path, ReasonFileUnreadable, fmt.Errorf("%w: open %q: %v", ErrDigestMismatch, file.Path, err))
	}
	defer handle.Close()
	content, err := io.ReadAll(io.LimitReader(handle, MaxFileBytes+1))
	if err != nil {
		return nil, refuse(file.Path, ReasonFileUnreadable, fmt.Errorf("%w: read %q: %v", ErrDigestMismatch, file.Path, err))
	}
	if int64(len(content)) != file.Bytes {
		return nil, refuse(file.Path, ReasonSizeMismatch, fmt.Errorf("%w: %q is %d bytes, manifest records %d",
			ErrDigestMismatch, file.Path, len(content), file.Bytes))
	}
	if err := ValidateText(content); err != nil {
		return nil, refuse(file.Path, ReasonTextInvalid, fmt.Errorf("%w: %q: %v", ErrDigestMismatch, file.Path, err))
	}
	if DigestOf(content) != file.SHA256 {
		return nil, refuse(file.Path, ReasonSHA256Mismatch, fmt.Errorf("%w: %q content digest differs from manifest", ErrDigestMismatch, file.Path))
	}
	return content, nil
}

// writeAssetDir writes the canonical manifest and every file into dir.
func writeAssetDir(dir string, bundle Bundle) error {
	canonical, err := bundle.Manifest.CanonicalJSON()
	if err != nil {
		return err
	}
	manifestPath := filepath.Join(dir, manifestFileName)
	if err := os.WriteFile(manifestPath, append(canonical, '\n'), 0o644); err != nil {
		return fmt.Errorf("%w: write manifest: %v", ErrStoreUnreachable, err)
	}
	filesRoot := filepath.Join(dir, filesDirName)
	for _, file := range bundle.Manifest.Files {
		target := filepath.Join(filesRoot, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("%w: create %q: %v", ErrStoreUnreachable, file.Path, err)
		}
		if err := os.WriteFile(target, bundle.Files[file.Path], 0o644); err != nil {
			return fmt.Errorf("%w: write %q: %v", ErrStoreUnreachable, file.Path, err)
		}
	}
	return nil
}
