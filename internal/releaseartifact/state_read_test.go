// SPDX-License-Identifier: Apache-2.0

package releaseartifact_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

func rootFileDigests(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("walk root: %v", err)
	}
	return out
}

// TestReadStateIsReadOnlyAndNeedsNoAuthority proves a fresh caller can read the
// persisted active pointer with its own root-only API, without any trusted
// authority or scope, while the root bytes stay unchanged.
func TestReadStateIsReadOnlyAndNeedsNoAuthority(t *testing.T) {
	root, _, _, _, store := prepareActiveA(t)
	want := stateActive(t, store)
	before := rootFileDigests(t, root)

	got, err := releaseartifact.ReadState(root)
	if err != nil {
		t.Fatalf("ReadState: %v", err)
	}
	if got.Active == nil || want.Active == nil || *got.Active != *want.Active || got.Previous != nil || got.SchemaVersion != want.SchemaVersion {
		t.Fatalf("ReadState = %+v; want %+v", got, want)
	}
	after := rootFileDigests(t, root)
	if len(before) != len(after) {
		t.Fatalf("root file count changed: before=%d after=%d", len(before), len(after))
	}
	for rel, digest := range before {
		if after[rel] != digest {
			t.Fatalf("ReadState changed %s: before=%s after=%s", rel, digest, after[rel])
		}
	}
}

func TestReadStateRefusesForeignRootsAndInvalidState(t *testing.T) {
	empty := t.TempDir()
	state, err := releaseartifact.ReadState(empty)
	if err != nil {
		t.Fatalf("ReadState(empty) error = %v", err)
	}
	if state.Active != nil || state.Previous != nil {
		t.Fatalf("ReadState(empty) = %+v; want no active pointer", state)
	}
	if _, err := releaseartifact.ReadState("relative-root"); !errors.Is(err, releaseartifact.ErrReleaseRootInvalid) {
		t.Fatalf("ReadState(relative) error = %v; want ErrReleaseRootInvalid", err)
	}
	foreign := t.TempDir()
	if err := os.WriteFile(filepath.Join(foreign, "unrelated.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := releaseartifact.ReadState(foreign); !errors.Is(err, releaseartifact.ErrRootNotIsolated) {
		t.Fatalf("ReadState(foreign) error = %v; want ErrRootNotIsolated", err)
	}

	root, _, _, _, _ := prepareActiveA(t)
	if err := os.WriteFile(filepath.Join(root, "active.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := releaseartifact.ReadState(root); !errors.Is(err, releaseartifact.ErrStateInvalid) {
		t.Fatalf("ReadState(corrupt active) error = %v; want ErrStateInvalid", err)
	}
}
