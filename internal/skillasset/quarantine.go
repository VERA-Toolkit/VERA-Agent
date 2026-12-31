// SPDX-License-Identifier: Apache-2.0

package skillasset

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ErrQuarantineInvalid reports a malformed quarantine record.
var ErrQuarantineInvalid = errors.New("skillasset: quarantine record is invalid")

// ErrQuarantineConflict reports a second quarantine record for the same digest
// with different metadata.
var ErrQuarantineConflict = errors.New("skillasset: quarantine record already exists with different content")

// QuarantineRecord is the metadata-only record of one pack held back from
// context. It stores the asset digest and rule identifiers, never body text
// and never matched content.
type QuarantineRecord struct {
	Digest      string    `json:"digest"`
	Name        string    `json:"name,omitempty"`
	Version     string    `json:"version,omitempty"`
	SourceLevel string    `json:"source_level"`
	RuleVersion string    `json:"rule_version"`
	Reasons     []string  `json:"reasons"`
	RecordedAt  time.Time `json:"recorded_at"`
}

// QuarantineStore keeps quarantine records under an absolute root directory
// configured by the assembly layer, outside the asset store and outside any
// context assembly path. The pack itself is not copied into the asset store
// and is not silently dropped: the metadata record is the durable trace.
type QuarantineStore struct {
	root string
	now  func() time.Time
}

// NewQuarantineStore validates the configured absolute root path.
func NewQuarantineStore(root string) (*QuarantineStore, error) {
	if strings.TrimSpace(root) == "" || !filepath.IsAbs(root) {
		return nil, fmt.Errorf("%w: quarantine root must be an absolute path configured by the assembly layer",
			ErrSourceInvalid)
	}
	return &QuarantineStore{root: filepath.Clean(root), now: time.Now}, nil
}

// Record writes the quarantine record atomically and returns its file path.
// Recording the same digest with identical metadata is idempotent; different
// metadata for an already recorded digest is a conflict.
func (q *QuarantineStore) Record(record QuarantineRecord) (string, error) {
	hexBody, err := ParseDigest(record.Digest)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrQuarantineInvalid, err)
	}
	if err := validateQuarantineRecord(record); err != nil {
		return "", err
	}
	if record.RecordedAt.IsZero() {
		record.RecordedAt = q.now().UTC()
	} else {
		record.RecordedAt = record.RecordedAt.UTC()
	}
	record.Reasons = append([]string(nil), record.Reasons...)
	if err := os.MkdirAll(q.root, 0o755); err != nil {
		return "", fmt.Errorf("%w: create quarantine root: %v", ErrStoreUnreachable, err)
	}
	target := filepath.Join(q.root, hexBody+".json")
	if existing, found, err := q.Load(record.Digest); err != nil {
		return "", err
	} else if found {
		if quarantineMatches(existing, record) {
			return target, nil
		}
		return "", fmt.Errorf("%w: %s", ErrQuarantineConflict, record.Digest)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return "", fmt.Errorf("%w: encode: %v", ErrQuarantineInvalid, err)
	}
	tmp, err := os.CreateTemp(q.root, ".tmp-quarantine-")
	if err != nil {
		return "", fmt.Errorf("%w: stage quarantine record: %v", ErrStoreUnreachable, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("%w: write quarantine record: %v", ErrStoreUnreachable, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("%w: close quarantine record: %v", ErrStoreUnreachable, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		if _, found, loadErr := q.Load(record.Digest); loadErr == nil && found {
			return target, nil
		}
		return "", fmt.Errorf("%w: publish quarantine record: %v", ErrStoreUnreachable, err)
	}
	return target, nil
}

// Load reads the quarantine record for digest, if one exists.
func (q *QuarantineStore) Load(digest string) (QuarantineRecord, bool, error) {
	hexBody, err := ParseDigest(digest)
	if err != nil {
		return QuarantineRecord{}, false, fmt.Errorf("%w: %v", ErrQuarantineInvalid, err)
	}
	data, err := os.ReadFile(filepath.Join(q.root, hexBody+".json"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return QuarantineRecord{}, false, nil
		}
		return QuarantineRecord{}, false, fmt.Errorf("%w: read quarantine record: %v", ErrStoreUnreachable, err)
	}
	var record QuarantineRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return QuarantineRecord{}, false, fmt.Errorf("%w: decode: %v", ErrQuarantineInvalid, err)
	}
	if err := validateQuarantineRecord(record); err != nil {
		return QuarantineRecord{}, false, err
	}
	return record, true, nil
}

func validateQuarantineRecord(record QuarantineRecord) error {
	if _, err := ParseDigest(record.Digest); err != nil {
		return fmt.Errorf("%w: %v", ErrQuarantineInvalid, err)
	}
	if strings.TrimSpace(record.RuleVersion) == "" {
		return fmt.Errorf("%w: rule_version is required", ErrQuarantineInvalid)
	}
	if strings.TrimSpace(record.SourceLevel) == "" {
		return fmt.Errorf("%w: source_level is required", ErrQuarantineInvalid)
	}
	if len(record.Reasons) == 0 {
		return fmt.Errorf("%w: at least one reason is required", ErrQuarantineInvalid)
	}
	for _, reason := range record.Reasons {
		if strings.TrimSpace(reason) == "" {
			return fmt.Errorf("%w: reasons must not contain blank entries", ErrQuarantineInvalid)
		}
	}
	return nil
}

func quarantineMatches(a, b QuarantineRecord) bool {
	return a.Digest == b.Digest &&
		a.Name == b.Name &&
		a.Version == b.Version &&
		a.SourceLevel == b.SourceLevel &&
		a.RuleVersion == b.RuleVersion &&
		slices.Equal(a.Reasons, b.Reasons)
}
