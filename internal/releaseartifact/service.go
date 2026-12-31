// SPDX-License-Identifier: Apache-2.0

package releaseartifact

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const (
	schemaVersion    = 1
	rootMarkerName   = "release-root.json"
	rootMarkerFormat = "vera-release-root"
	SlotsDirName     = "slots"
	tmpDirName       = "tmp"
	activeStateName  = "active.json"
	SlotBinaryName   = "artifact.exe"
	slotMetaName     = "slot.json"
)

type rootMarker struct {
	SchemaVersion int    `json:"schema_version"`
	Format        string `json:"format"`
}

type slotMetadata struct {
	SchemaVersion int     `json:"schema_version"`
	Slot          SlotRef `json:"slot"`
	BinaryBytes   int64   `json:"binary_bytes"`
}

// Store is the explicit-root release slot state machine. Every filesystem
// access inside the root goes through os.Root, which refuses path traversal
// and symlink/reparse escapes outside the root directory.
type Store struct {
	rootPath     string
	root         *os.Root
	authority    TrustedAuthority
	trustedScope sessioninput.Scope
}

// Open opens one explicit isolated release root. It refuses before any write
// when no trusted authority is injected, or when the independently injected
// trusted review scope is absent. An empty directory is allowed for a first
// stage; a non-empty directory must already be a valid release root marker with
// only the known top-level entries.
func Open(root string, authority TrustedAuthority, trustedScope sessioninput.Scope) (*Store, error) {
	if authority == nil {
		return nil, ErrNoTrustedAuthority
	}
	if strings.TrimSpace(string(trustedScope)) == "" {
		return nil, ErrTrustedScopeRequired
	}
	abs, rootHandle, err := openValidatedRoot(root)
	if err != nil {
		return nil, err
	}
	return &Store{rootPath: abs, root: rootHandle, authority: authority, trustedScope: trustedScope}, nil
}

// openValidatedRoot validates one explicit release root and returns its opened
// handle. It is shared by the authority-gated Open and the read-only ReadState
// so both apply the same isolation checks.
func openValidatedRoot(root string) (string, *os.Root, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", nil, fmt.Errorf("%w: root must be an absolute path", ErrReleaseRootInvalid)
	}
	abs := filepath.Clean(root)
	info, err := os.Lstat(abs)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("%w: root must be an existing real directory", ErrReleaseRootInvalid)
	}
	rootHandle, err := os.OpenRoot(abs)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrReleaseRootInvalid, err)
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		_ = rootHandle.Close()
		return "", nil, fmt.Errorf("%w: %w", ErrReleaseRootInvalid, err)
	}
	if len(entries) > 0 {
		if err := validateRootMarker(rootHandle); err != nil {
			_ = rootHandle.Close()
			return "", nil, err
		}
		for _, entry := range entries {
			switch entry.Name() {
			case rootMarkerName, SlotsDirName, tmpDirName, activeStateName:
			default:
				_ = rootHandle.Close()
				return "", nil, fmt.Errorf("%w: unexpected top-level entry %q", ErrRootNotIsolated, entry.Name())
			}
		}
	}
	return abs, rootHandle, nil
}

// ReadState reads the durable active/previous pointer of one explicit isolated
// release root without requiring or granting any authority. It is strictly
// read-only: the temporary handle is closed before returning and no store is
// exposed, so no caller can stage, activate or roll back a slot through it.
func ReadState(root string) (State, error) {
	abs, handle, err := openValidatedRoot(root)
	if err != nil {
		return State{}, err
	}
	store := &Store{rootPath: abs, root: handle}
	state, readErr := store.readState()
	closeErr := store.Close()
	if readErr != nil {
		return State{}, readErr
	}
	if closeErr != nil {
		return State{}, closeErr
	}
	return state, nil
}

func validateRootMarker(root *os.Root) error {
	info, err := root.Lstat(rootMarkerName)
	if err != nil {
		return fmt.Errorf("%w: missing %s", ErrRootNotIsolated, rootMarkerName)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: marker is not a regular file", ErrUnsafePath)
	}
	raw, err := root.ReadFile(rootMarkerName)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRootNotIsolated, err)
	}
	var marker rootMarker
	if err := json.Unmarshal(raw, &marker); err != nil || marker.SchemaVersion != schemaVersion || marker.Format != rootMarkerFormat {
		return fmt.Errorf("%w: invalid %s", ErrRootNotIsolated, rootMarkerName)
	}
	return nil
}

// Close releases the root directory handle.
func (s *Store) Close() error {
	if s == nil || s.root == nil {
		return nil
	}
	err := s.root.Close()
	s.root = nil
	return err
}

func (s *Store) ensureDir(name string) error {
	info, err := s.root.Lstat(name)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a reparse point", ErrUnsafePath, name)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: %s exists and is not a directory", ErrUnsafePath, name)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if err := s.root.Mkdir(name, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	info, err = s.root.Lstat(name)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: %s is not a plain directory", ErrUnsafePath, name)
	}
	return nil
}

func (s *Store) initialized() (bool, error) {
	_, err := s.root.Lstat(rootMarkerName)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, validateRootMarker(s.root)
}

func (s *Store) ensureInitialized() error {
	ok, err := s.initialized()
	if err != nil {
		return err
	}
	if !ok {
		marker, _ := json.MarshalIndent(rootMarker{SchemaVersion: schemaVersion, Format: rootMarkerFormat}, "", "  ")
		marker = append(marker, '\n')
		file, openErr := s.root.OpenFile(rootMarkerName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr == nil {
			_, writeErr := file.Write(marker)
			syncErr := file.Sync()
			closeErr := file.Close()
			if writeErr != nil {
				_ = s.root.Remove(rootMarkerName)
				return writeErr
			}
			if syncErr != nil {
				return syncErr
			}
			if closeErr != nil {
				return closeErr
			}
		} else if os.IsExist(openErr) {
			if err := validateRootMarker(s.root); err != nil {
				return err
			}
		} else {
			return openErr
		}
	}
	if err := s.ensureDir(SlotsDirName); err != nil {
		return err
	}
	return s.ensureDir(tmpDirName)
}

func (s *Store) readState() (State, error) {
	info, err := s.root.Lstat(activeStateName)
	if os.IsNotExist(err) {
		return State{SchemaVersion: schemaVersion}, nil
	}
	if err != nil {
		return State{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return State{}, fmt.Errorf("%w: active state is not a regular file", ErrUnsafePath)
	}
	raw, err := s.root.ReadFile(activeStateName)
	if err != nil {
		return State{}, fmt.Errorf("%w: %w", ErrStateInvalid, err)
	}
	var state State
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil || state.SchemaVersion != schemaVersion {
		return State{}, fmt.Errorf("%w: active state cannot be decoded", ErrStateInvalid)
	}
	if state.Previous != nil && state.Active == nil {
		return State{}, fmt.Errorf("%w: previous without active", ErrStateInvalid)
	}
	if state.Active != nil {
		if err := validateSlotRef(state.Active); err != nil {
			return State{}, err
		}
	}
	if state.Previous != nil {
		if err := validateSlotRef(state.Previous); err != nil {
			return State{}, err
		}
	}
	return state, nil
}

func randomTempName(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return tmpDirName + "/" + prefix + hex.EncodeToString(raw[:]), nil
}

func (s *Store) writeState(state State) error {
	state.SchemaVersion = schemaVersion
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := s.ensureDir(tmpDirName); err != nil {
		return err
	}
	name, err := randomTempName("state-")
	if err != nil {
		return err
	}
	file, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = s.root.Remove(name)
		}
	}()
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := s.root.Rename(name, activeStateName); err != nil {
		return err
	}
	committed = true
	return nil
}

// State returns the durable active/previous pointer without modifying the root.
func (s *Store) State() (State, error) {
	if s == nil || s.root == nil {
		return State{}, fmt.Errorf("%w: store is closed", ErrReleaseRootInvalid)
	}
	return s.readState()
}

func (s *Store) lookupSlot(slotID string) (slotMetadata, bool, error) {
	if !slotIDPattern.MatchString(slotID) {
		return slotMetadata{}, false, fmt.Errorf("%w: malformed slot id", ErrUnsafePath)
	}
	dir := SlotsDirName + "/" + slotID
	info, err := s.root.Lstat(dir)
	if os.IsNotExist(err) {
		return slotMetadata{}, false, nil
	}
	if err != nil {
		return slotMetadata{}, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return slotMetadata{}, false, fmt.Errorf("%w: slot path is not a plain directory", ErrUnsafePath)
	}
	metaInfo, err := s.root.Lstat(dir + "/" + slotMetaName)
	if err != nil {
		if os.IsNotExist(err) {
			return slotMetadata{}, false, fmt.Errorf("%w: slot metadata is missing", ErrSlotConflict)
		}
		return slotMetadata{}, false, err
	}
	if metaInfo.Mode()&os.ModeSymlink != 0 || !metaInfo.Mode().IsRegular() {
		return slotMetadata{}, false, fmt.Errorf("%w: slot metadata is not a regular file", ErrUnsafePath)
	}
	raw, err := s.root.ReadFile(dir + "/" + slotMetaName)
	if err != nil {
		return slotMetadata{}, false, err
	}
	var meta slotMetadata
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&meta); err != nil || meta.SchemaVersion != schemaVersion || meta.BinaryBytes <= 0 {
		return slotMetadata{}, false, fmt.Errorf("%w: slot metadata is invalid", ErrSlotConflict)
	}
	if err := validateSlotRef(&meta.Slot); err != nil {
		return slotMetadata{}, false, fmt.Errorf("%w: %w", ErrSlotConflict, err)
	}
	if meta.Slot.SlotID != slotID {
		return slotMetadata{}, false, fmt.Errorf("%w: slot metadata id mismatch", ErrSlotConflict)
	}
	return meta, true, nil
}

func (s *Store) hashRootFile(name string, expectedBytes int64) (string, int64, error) {
	info, err := s.root.Lstat(name)
	if err != nil {
		if os.IsNotExist(err) {
			return "", 0, fmt.Errorf("%w: slot binary is missing", ErrSlotConflict)
		}
		return "", 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%w: slot binary is not a regular file", ErrUnsafePath)
	}
	file, err := s.root.Open(name)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	digest, written, err := hashRegularFile(file, expectedBytes)
	if err != nil {
		return "", 0, fmt.Errorf("%w: %w", ErrArtifactHash, err)
	}
	return digest, written, nil
}

func (s *Store) rootFilePath(name string) string {
	return filepath.Join(s.rootPath, filepath.FromSlash(name))
}

func (s *Store) verifySlotMatches(ctx context.Context, meta slotMetadata, want SlotRef, expectedBytes int64) error {
	if meta.Slot != want || meta.BinaryBytes != expectedBytes {
		return fmt.Errorf("%w: existing slot identity differs", ErrSlotConflict)
	}
	digest, _, err := s.hashRootFile(SlotsDirName+"/"+meta.Slot.SlotID+"/"+SlotBinaryName, expectedBytes)
	if err != nil {
		return err
	}
	if digest != want.BinarySHA256 {
		return fmt.Errorf("%w: slot binary digest differs", ErrSlotConflict)
	}
	if err := probeVersion(ctx, s.rootFilePath(SlotsDirName+"/"+meta.Slot.SlotID+"/"+SlotBinaryName), buildRecordFromRef(want, expectedBytes)); err != nil {
		return fmt.Errorf("%w: %w", ErrSlotConflict, err)
	}
	return nil
}

// Verify is read-only: it checks the trusted decision/build binding and the
// artifact bytes before executing only the bounded -version probe.
func (s *Store) Verify(ctx context.Context, manifestPath, artifactPath string) (VerifyResult, error) {
	key, _, err := loadCandidateManifest(manifestPath)
	if err != nil {
		return VerifyResult{}, err
	}
	build, err := s.trustedBinding(ctx, key)
	if err != nil {
		return VerifyResult{}, err
	}
	file, err := os.Open(artifactPath)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("%w: artifact cannot be opened: %w", ErrArtifactHash, err)
	}
	digest, written, hashErr := hashRegularFile(file, build.BinaryBytes)
	_ = file.Close()
	if hashErr != nil || digest != build.BinarySHA256 || written != build.BinaryBytes {
		return VerifyResult{}, fmt.Errorf("%w: artifact digest or byte length differs from trusted build record", ErrArtifactHash)
	}
	if err := probeVersion(ctx, artifactPath, build); err != nil {
		return VerifyResult{}, err
	}
	state, err := s.readState()
	if err != nil {
		return VerifyResult{}, err
	}
	result := VerifyResult{Identity: identityFor(build)}
	if state.Active != nil {
		result.ActiveSlot = state.Active.SlotID
	}
	return result, nil
}

// Stage requires the trusted accepted review source, the independent build
// record and a fresh trusted fixed-verification pass bound to the same
// candidate. It then copies the hash-verified artifact into a new immutable
// slot and probes only that verified private copy. The active pointer is
// never modified. Every refusal occurs before the artifact is opened or the
// root is initialized.
func (s *Store) Stage(ctx context.Context, manifestPath, artifactPath string) (StageResult, error) {
	key, _, err := loadCandidateManifest(manifestPath)
	if err != nil {
		return StageResult{}, err
	}
	build, err := s.trustedBinding(ctx, key)
	if err != nil {
		return StageResult{}, err
	}
	if err := s.trustedFixedVerification(ctx, key); err != nil {
		return StageResult{}, err
	}
	// Verify the input bytes against the trusted build record before creating
	// any temporary executable. This prevents executing an unverified path.
	source, err := openVerifiedArtifact(artifactPath, build)
	if err != nil {
		return StageResult{}, err
	}
	defer source.Close()

	if err := s.ensureInitialized(); err != nil {
		return StageResult{}, err
	}
	identity := identityFor(build)
	if existing, exists, lookupErr := s.lookupSlot(identity.SlotID); lookupErr != nil {
		return StageResult{}, lookupErr
	} else if exists {
		if err := s.verifySlotMatches(ctx, existing, identity.slotRef(), build.BinaryBytes); err != nil {
			return StageResult{}, err
		}
		return StageResult{Identity: identity, Created: false}, nil
	}
	return s.publishStage(ctx, source, build, identity)
}

// openVerifiedArtifact opens the input artifact and checks its exact digest and
// byte length against the trusted build record, then rewinds it for copying.
func openVerifiedArtifact(artifactPath string, build BuildRecord) (*os.File, error) {
	source, err := os.Open(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("%w: artifact cannot be opened: %w", ErrArtifactHash, err)
	}
	digest, written, hashErr := hashRegularFile(source, build.BinaryBytes)
	if hashErr != nil || digest != build.BinarySHA256 || written != build.BinaryBytes {
		_ = source.Close()
		return nil, fmt.Errorf("%w: artifact digest or byte length differs from trusted build record", ErrArtifactHash)
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		_ = source.Close()
		return nil, fmt.Errorf("%w: artifact cannot be rewound: %w", ErrArtifactHash, err)
	}
	return source, nil
}

// publishStage materialises one immutable slot from the verified source: copy
// and hash the bytes, write metadata, probe the private copy, then rename it
// into place. A concurrent identical publication is an idempotent non-create.
func (s *Store) publishStage(ctx context.Context, source *os.File, build BuildRecord, identity Identity) (StageResult, error) {
	tempName, err := randomTempName("slot-")
	if err != nil {
		return StageResult{}, err
	}
	if err := s.root.Mkdir(tempName, 0o700); err != nil {
		return StageResult{}, err
	}
	published := false
	defer func() {
		if !published {
			_ = s.root.RemoveAll(tempName)
		}
	}()
	tempBinaryName := tempName + "/" + SlotBinaryName
	if err := s.copyStageBinary(source, build, tempBinaryName); err != nil {
		return StageResult{}, err
	}
	if err := s.writeSlotMetadata(tempName, identity, build); err != nil {
		return StageResult{}, err
	}
	if err := probeVersion(ctx, s.rootFilePath(tempBinaryName), build); err != nil {
		return StageResult{}, err
	}
	if err := s.root.Rename(tempName, SlotsDirName+"/"+identity.SlotID); err != nil {
		if existing, exists, lookupErr := s.lookupSlot(identity.SlotID); lookupErr == nil && exists {
			if verifyErr := s.verifySlotMatches(ctx, existing, identity.slotRef(), build.BinaryBytes); verifyErr == nil {
				return StageResult{Identity: identity, Created: false}, nil
			}
		}
		return StageResult{}, err
	}
	published = true
	return StageResult{Identity: identity, Created: true}, nil
}

// copyStageBinary copies the verified source into the temporary slot binary,
// syncing and closing it, and re-checks the copied bytes against the record.
func (s *Store) copyStageBinary(source *os.File, build BuildRecord, tempBinaryName string) error {
	destination, err := s.root.OpenFile(tempBinaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	hasher := sha256.New()
	writtenCopy, copyErr := io.Copy(io.MultiWriter(destination, hasher), source)
	syncErr := destination.Sync()
	closeErr := destination.Close()
	if copyErr != nil || writtenCopy != build.BinaryBytes || hex.EncodeToString(hasher.Sum(nil)) != build.BinarySHA256 {
		return fmt.Errorf("%w: copied artifact bytes do not match trusted build record", ErrArtifactHash)
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// writeSlotMetadata writes the slot description beside the private copy and
// joins every write/sync/close failure while keeping its identity.
func (s *Store) writeSlotMetadata(tempName string, identity Identity, build BuildRecord) error {
	meta := slotMetadata{SchemaVersion: schemaVersion, Slot: identity.slotRef(), BinaryBytes: build.BinaryBytes}
	metaRaw, _ := json.MarshalIndent(meta, "", "  ")
	metaRaw = append(metaRaw, '\n')
	metaFile, err := s.root.OpenFile(tempName+"/"+slotMetaName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := metaFile.Write(metaRaw)
	syncMetaErr := metaFile.Sync()
	closeMetaErr := metaFile.Close()
	if err := errors.Join(writeErr, syncMetaErr, closeMetaErr); err != nil {
		return fmt.Errorf("write slot metadata failed: %w", err)
	}
	return nil
}

// Activate re-queries the trusted review source, build record and fixed
// verification result (all three are read again, so a pass used for staging
// does not substitute for activation evidence), verifies the immutable slot's
// bytes, probes it, then atomically swaps active.json. Every refusal leaves
// the previous active pointer untouched.
func (s *Store) Activate(ctx context.Context, manifestPath string) (ActivateResult, error) {
	key, _, err := loadCandidateManifest(manifestPath)
	if err != nil {
		return ActivateResult{}, err
	}
	build, err := s.trustedBinding(ctx, key)
	if err != nil {
		return ActivateResult{}, err
	}
	// Re-read the trusted fixed-verification source on every activation. A
	// pass that was sufficient to stage a slot is not a durable license to
	// activate it after the evidence changes.
	if err := s.trustedFixedVerification(ctx, key); err != nil {
		return ActivateResult{}, err
	}
	identity := identityFor(build)
	if ok, initErr := s.initialized(); initErr != nil {
		return ActivateResult{}, initErr
	} else if !ok {
		return ActivateResult{}, fmt.Errorf("%w: release root is not initialized", ErrStateInvalid)
	}
	meta, exists, err := s.lookupSlot(identity.SlotID)
	if err != nil {
		return ActivateResult{}, err
	}
	if !exists {
		return ActivateResult{}, ErrSlotMissing
	}
	want := identity.slotRef()
	if meta.Slot != want || meta.BinaryBytes != build.BinaryBytes {
		return ActivateResult{}, fmt.Errorf("%w: slot identity differs from trusted build record", ErrSlotConflict)
	}
	digest, _, err := s.hashRootFile(SlotsDirName+"/"+identity.SlotID+"/"+SlotBinaryName, build.BinaryBytes)
	if err != nil {
		return ActivateResult{}, err
	}
	if digest != build.BinarySHA256 {
		return ActivateResult{}, fmt.Errorf("%w: slot binary digest differs", ErrArtifactHash)
	}
	if err := probeVersion(ctx, s.rootFilePath(SlotsDirName+"/"+identity.SlotID+"/"+SlotBinaryName), build); err != nil {
		return ActivateResult{}, err
	}
	state, err := s.readState()
	if err != nil {
		return ActivateResult{}, err
	}
	if state.Active != nil && *state.Active == want {
		return ActivateResult{Active: want, Previous: state.Previous, Changed: false}, nil
	}
	next := State{SchemaVersion: schemaVersion, Active: &want}
	if state.Active != nil {
		previous := *state.Active
		next.Previous = &previous
	}
	if err := s.writeState(next); err != nil {
		return ActivateResult{}, err
	}
	return ActivateResult{Active: want, Previous: next.Previous, Changed: true}, nil
}

// Rollback restores the retained previous slot without consulting mutable
// candidate state or the fixed-verification authority, so a known-good
// previous release remains available for emergency rollback after current
// evidence changes. Only slots that passed the Stage and Activate predicates
// can enter that history. Rollback re-verifies the restored binary's recorded
// hash and version probe before atomically replacing active.json.
func (s *Store) Rollback(ctx context.Context) (ActivateResult, error) {
	state, err := s.readState()
	if err != nil {
		return ActivateResult{}, err
	}
	if state.Previous == nil {
		return ActivateResult{}, ErrNothingToRollback
	}
	previous := *state.Previous
	meta, exists, err := s.lookupSlot(previous.SlotID)
	if err != nil {
		return ActivateResult{}, err
	}
	if !exists {
		return ActivateResult{}, fmt.Errorf("%w: previous slot is missing", ErrSlotMissing)
	}
	if meta.Slot != previous || meta.BinaryBytes <= 0 {
		return ActivateResult{}, fmt.Errorf("%w: previous slot metadata differs from active history", ErrStateInvalid)
	}
	digest, _, err := s.hashRootFile(SlotsDirName+"/"+previous.SlotID+"/"+SlotBinaryName, meta.BinaryBytes)
	if err != nil {
		return ActivateResult{}, err
	}
	if digest != previous.BinarySHA256 {
		return ActivateResult{}, fmt.Errorf("%w: previous slot binary digest differs", ErrArtifactHash)
	}
	build := buildRecordFromRef(previous, meta.BinaryBytes)
	if err := probeVersion(ctx, s.rootFilePath(SlotsDirName+"/"+previous.SlotID+"/"+SlotBinaryName), build); err != nil {
		return ActivateResult{}, err
	}
	next := State{SchemaVersion: schemaVersion, Active: &previous}
	if err := s.writeState(next); err != nil {
		return ActivateResult{}, err
	}
	return ActivateResult{Active: previous, Previous: nil, Changed: true}, nil
}
