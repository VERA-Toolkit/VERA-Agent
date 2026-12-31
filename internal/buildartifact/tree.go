// SPDX-License-Identifier: Apache-2.0

package buildartifact

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// scanTree hashes every regular file below root using slash-separated relative
// paths. It never follows symlinks or special files and ignores .git metadata.
func scanTree(root string) (map[string]string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("%w: tree path is invalid", ErrUnsafeTree)
	}
	info, err := os.Stat(rootAbs)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: tree root is not a directory", ErrUnsafeTree)
	}
	files := make(map[string]string)
	err = filepath.WalkDir(rootAbs, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == rootAbs {
			return nil
		}
		rel, err := filepath.Rel(rootAbs, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink %s", ErrUnsafeTree, relSlash)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: non-regular entry %s", ErrUnsafeTree, relSlash)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[relSlash] = sha256HexBytes(data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// treeDigest computes the candidate source-tree digest used by the existing
// build evidence: sha256 over (relative path + NUL + raw sha256(file bytes)
// + LF), in case-insensitive path order (the Python WindowsPath ordering used
// by the existing build evidence), with the exact path as a deterministic tie-break.
func treeDigest(files map[string]string) string {
	keys := make([]string, 0, len(files))
	for rel := range files {
		keys = append(keys, rel)
	}
	sort.Slice(keys, func(i, j int) bool {
		left, right := strings.ToLower(keys[i]), strings.ToLower(keys[j])
		if left != right {
			return left < right
		}
		return keys[i] < keys[j]
	})
	h := sha256.New()
	for _, rel := range keys {
		raw, err := hex.DecodeString(files[rel])
		if err != nil {
			continue
		}
		h.Write([]byte(rel))
		h.Write([]byte{0})
		h.Write(raw)
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// extractBaselineArchive materializes only tracked files of the clean baseline
// commit into a fresh source directory; it never writes to the baseline repo.
func extractBaselineArchive(ctx context.Context, repo, baseline, dest string) error {
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "archive", "--format=tar", baseline)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	archive, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("%w: baseline archive cannot be produced: %s", ErrBaselineInvalid, boundedOutput(stderr.Bytes()))
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		return fmt.Errorf("%w: source directory cannot be created", ErrInvalidInput)
	}
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			return fmt.Errorf("%w: baseline archive is malformed", ErrUnsafeTree)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		target, rel, nameErr := archiveTarget(dest, hdr.Name)
		if nameErr != nil {
			return nameErr
		}
		if rel == "" {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return fmt.Errorf("%w: archive directory %s cannot be created", ErrUnsafeTree, rel)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := writeArchiveFile(target, rel, hdr.FileInfo().Mode().Perm(), tr); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unsupported archive entry %s", ErrUnsafeTree, rel)
		}
	}
	return nil
}

func archiveTarget(dest, rawName string) (string, string, error) {
	name := path.Clean(rawName)
	if name == "." || name == "" {
		return "", "", nil
	}
	if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, "\\") {
		return "", "", fmt.Errorf("%w: archive path escapes the tree", ErrUnsafeTree)
	}
	target := filepath.Join(dest, filepath.FromSlash(name))
	if !sameOrWithin(dest, target) || target == dest {
		return "", "", fmt.Errorf("%w: archive path escapes the tree", ErrUnsafeTree)
	}
	return target, name, nil
}

func writeArchiveFile(target, rel string, perm fs.FileMode, reader io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("%w: archive directory for %s cannot be created", ErrUnsafeTree, rel)
	}
	if perm == 0 {
		perm = 0o600
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("%w: archive file %s cannot be created", ErrUnsafeTree, rel)
	}
	if _, err := io.Copy(file, reader); err != nil {
		_ = file.Close()
		return fmt.Errorf("%w: archive file %s cannot be written", ErrUnsafeTree, rel)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("%w: archive file %s cannot be closed", ErrUnsafeTree, rel)
	}
	return nil
}

func applyDiff(ctx context.Context, sourceDir string, diff []byte) error {
	cmd := exec.CommandContext(ctx, "git", "-c", "core.autocrlf=false", "-c", "core.safecrlf=false", "apply", "--whitespace=nowarn", "-")
	cmd.Dir = sourceDir
	cmd.Env = gitApplyEnvironment(sourceDir)
	cmd.Stdin = bytes.NewReader(diff)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", ErrApplyFailed, boundedOutput(output.Bytes()))
	}
	return nil
}

// gitApplyEnvironment prevents a materialized tree nested under an unrelated
// enclosing Git work tree (for example a project scratch directory) from
// redirecting git apply away from the isolated source directory.
func gitApplyEnvironment(sourceDir string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(key, "GIT_") && key != "GIT_CONFIG_NOSYSTEM" && key != "GIT_CONFIG_GLOBAL" {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "GIT_CEILING_DIRECTORIES="+filepath.Dir(sourceDir))
	return env
}

// verifyTreeAgainstManifest proves that the diff-derived result tree changed
// exactly the files, statuses and content versions bound by the manifest.
func verifyTreeAgainstManifest(baselineFiles, resultFiles map[string]string, manifest m3workspace.CandidateManifest) error {
	changed := make(map[string]bool)
	for rel, before := range baselineFiles {
		if after, ok := resultFiles[rel]; !ok || after != before {
			changed[rel] = true
		}
	}
	for rel := range resultFiles {
		if _, ok := baselineFiles[rel]; !ok {
			changed[rel] = true
		}
	}
	if len(changed) != len(manifest.Files) {
		return fmt.Errorf("%w: changed-file count differs from the manifest", ErrManifestMismatch)
	}
	seen := make(map[string]bool, len(manifest.Files))
	for _, entry := range manifest.Files {
		if entry.Path == "" || seen[entry.Path] {
			return fmt.Errorf("%w: manifest file entry is empty or duplicated", ErrManifestMismatch)
		}
		seen[entry.Path] = true
		if !changed[entry.Path] {
			return fmt.Errorf("%w: manifest lists an unchanged or missing path %s", ErrManifestMismatch, entry.Path)
		}
		before, beforeOK := baselineFiles[entry.Path]
		after, afterOK := resultFiles[entry.Path]
		wantStatus, wantVersion := candidateChange(before, beforeOK, after, afterOK)
		if entry.Status != wantStatus || entry.Version != wantVersion {
			return fmt.Errorf("%w: manifest entry %s status/version differs from result tree", ErrManifestMismatch, entry.Path)
		}
	}
	return nil
}

func candidateChange(before string, beforeOK bool, after string, afterOK bool) (string, string) {
	switch {
	case !beforeOK && afterOK:
		return "added", "sha256:" + after
	case beforeOK && !afterOK:
		return "deleted", "absent"
	case beforeOK && afterOK && before != after:
		return "modified", "sha256:" + after
	default:
		return "", ""
	}
}

// verifyManifestVersions checks the manifest file entries that are observable
// from a persisted result tree alone (without a baseline).
func verifyManifestVersions(files map[string]string, manifest m3workspace.CandidateManifest) error {
	seen := make(map[string]bool, len(manifest.Files))
	for _, entry := range manifest.Files {
		if entry.Path == "" || seen[entry.Path] {
			return fmt.Errorf("%w: manifest file entry is empty or duplicated", ErrManifestMismatch)
		}
		seen[entry.Path] = true
		hash, ok := files[entry.Path]
		switch entry.Status {
		case "deleted":
			if ok || entry.Version != "absent" {
				return fmt.Errorf("%w: deleted entry %s is present or without absent version", ErrManifestMismatch, entry.Path)
			}
		case "added", "modified":
			if !ok || entry.Version != "sha256:"+hash {
				return fmt.Errorf("%w: entry %s version differs from source tree", ErrManifestMismatch, entry.Path)
			}
		default:
			return fmt.Errorf("%w: unknown file status for %s", ErrManifestMismatch, entry.Path)
		}
	}
	return nil
}
