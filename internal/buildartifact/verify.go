// SPDX-License-Identifier: Apache-2.0

package buildartifact

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

// ReadOnlyVerify verifies one persisted BuildRecord against the manifest, the
// already-materialized source tree and the built artifact. It performs only
// reads and opens no task, review, store or network surface. It proves internal
// mechanical consistency, not trusted producer identity or approval.
func ReadOnlyVerify(opts VerifyOptions) (releaseartifact.BuildRecord, error) {
	if strings.TrimSpace(opts.RecordPath) == "" || strings.TrimSpace(opts.ManifestPath) == "" ||
		strings.TrimSpace(opts.ArtifactPath) == "" || strings.TrimSpace(opts.SourceTreeDir) == "" {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: all verification paths are required", ErrInvalidInput)
	}
	record, err := LoadRecord(opts.RecordPath)
	if err != nil {
		return releaseartifact.BuildRecord{}, err
	}
	loaded, err := loadManifest(opts.ManifestPath)
	if err != nil {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: %v", ErrRecordInvalid, err)
	}
	if record.CandidateManifestSHA256 != loaded.SHA256 || record.SourceRevision != loaded.Manifest.BaselineCommit {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: record does not bind this manifest baseline", ErrRecordInvalid)
	}
	files, err := scanTree(opts.SourceTreeDir)
	if err != nil {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: %v", ErrTreeMismatch, err)
	}
	if treeDigest(files) != record.SourceTreeSHA256 {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: source tree digest differs from the record", ErrTreeMismatch)
	}
	if err := verifyManifestVersions(files, loaded.Manifest); err != nil {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: %v", ErrTreeMismatch, err)
	}
	if err := verifyArtifactRecord(record, opts.ArtifactPath); err != nil {
		return releaseartifact.BuildRecord{}, err
	}
	return record, nil
}

// LoadRecord reads and structurally validates one persisted build record. It
// reuses the same strict single-object decoding and field constraints as
// ReadOnlyVerify without consulting a manifest, source tree or artifact. A
// missing file is ErrRecordMissing; malformed or unsupported content is
// ErrRecordInvalid. Loading a record proves mechanical shape only, never
// trusted producer identity or approval.
func LoadRecord(path string) (releaseartifact.BuildRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return releaseartifact.BuildRecord{}, fmt.Errorf("%w: %v", ErrRecordMissing, err)
		}
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: record cannot be read", ErrRecordInvalid)
	}
	record, err := decodeRecord(raw)
	if err != nil {
		return releaseartifact.BuildRecord{}, err
	}
	return record, nil
}

func decodeRecord(raw []byte) (releaseartifact.BuildRecord, error) {
	if len(raw) == 0 {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: record is empty", ErrRecordInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var record releaseartifact.BuildRecord
	if err := dec.Decode(&record); err != nil {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: record cannot be decoded", ErrRecordInvalid)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: record must be exactly one JSON object", ErrRecordInvalid)
	}
	if record.SchemaVersion != SchemaVersion {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: unsupported schema version", ErrRecordInvalid)
	}
	if !isLowerHexSHA256(record.CandidateManifestSHA256) || !sourceRevisionPattern.MatchString(record.SourceRevision) ||
		!isLowerHexSHA256(record.SourceTreeSHA256) || !goVersionPattern.MatchString(record.GoVersion) ||
		!isLowerHexSHA256(record.BinarySHA256) || record.BinaryBytes <= 0 {
		return releaseartifact.BuildRecord{}, fmt.Errorf("%w: record contains an invalid or missing field", ErrRecordInvalid)
	}
	return record, nil
}

func verifyArtifactRecord(record releaseartifact.BuildRecord, artifactPath string) error {
	data, err := os.ReadFile(artifactPath)
	if err != nil {
		return fmt.Errorf("%w: artifact cannot be read", ErrArtifactMismatch)
	}
	if int64(len(data)) != record.BinaryBytes || sha256HexBytes(data) != record.BinarySHA256 {
		return fmt.Errorf("%w: artifact digest or byte length differs from the record", ErrArtifactMismatch)
	}
	measured, err := measureArtifact(artifactPath, record.SourceRevision, record.SourceTreeSHA256)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrArtifactMismatch, err)
	}
	if measured.SHA256 != record.BinarySHA256 || measured.Bytes != record.BinaryBytes || measured.GoVersion != record.GoVersion {
		return fmt.Errorf("%w: measured artifact identity differs from the record", ErrArtifactMismatch)
	}
	return nil
}
