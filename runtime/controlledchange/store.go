// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// JournalSchemaVersion is the compiled schema version of a journal record.
const JournalSchemaVersion = 1

// EventKind is the closed vocabulary of durable lifecycle events. The store is
// append-only: there is no update or delete operation, so evidence and review
// bindings can never be rewritten in place.
type EventKind string

// Durable lifecycle event kinds.
const (
	EventTaskOpened       EventKind = "task.opened"
	EventTaskClosed       EventKind = "task.closed"
	EventGateChanged      EventKind = "gate.changed"
	EventEvidenceAppended EventKind = "evidence.appended"
	EventReviewPrepared   EventKind = "review.prepared"
	EventReviewBound      EventKind = "review.bound"
)

// JournalRecord is one durable append-only lifecycle event. RecordSHA256 is the
// digest of the record without that field; PrevSHA256 chains it to the previous
// record, so replay detects a reordered, dropped or rewritten record.
type JournalRecord struct {
	SchemaVersion int             `json:"schema_version"`
	Sequence      int64           `json:"sequence"`
	Kind          EventKind       `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	PrevSHA256    string          `json:"prev_sha256"`
	RecordSHA256  string          `json:"record_sha256"`
}

// digest is the canonical digest of the record without its own digest field.
func (r JournalRecord) digest() string {
	doc := r
	doc.RecordSHA256 = ""
	body, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// clone returns a deep copy of the record's payload. Stores and the service
// never share mutable payload slices with callers.
func (r JournalRecord) clone() JournalRecord {
	r.Payload = append(json.RawMessage(nil), r.Payload...)
	return r
}

// Store is the durable append-only persistence seam owned by the module. The
// module never rewrites a journal record; an implementation only appends and
// replays complete, hash-chained records.
type Store interface {
	Append(ctx context.Context, record JournalRecord) error
	Replay(ctx context.Context) ([]JournalRecord, error)
}

// newJournalRecord builds one chained record at sequence after previous.
func newJournalRecord(sequence int64, previous string, kind EventKind, payload any) (JournalRecord, error) {
	if kind == "" {
		return JournalRecord{}, fmt.Errorf("%w: event kind is empty", ErrStoreInvalid)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return JournalRecord{}, fmt.Errorf("controlledchange: encode journal payload: %w", err)
	}
	record := JournalRecord{
		SchemaVersion: JournalSchemaVersion,
		Sequence:      sequence,
		Kind:          kind,
		Payload:       raw,
		PrevSHA256:    previous,
	}
	record.RecordSHA256 = record.digest()
	return record, nil
}

// validateJournalAppend checks the chain position and integrity of one record.
func validateJournalAppend(record JournalRecord, previous *JournalRecord) error {
	if record.SchemaVersion != JournalSchemaVersion {
		return fmt.Errorf("%w: unsupported journal schema version %d", ErrStoreInvalid, record.SchemaVersion)
	}
	expectedSequence := int64(1)
	expectedPrevious := ""
	if previous != nil {
		expectedSequence = previous.Sequence + 1
		expectedPrevious = previous.RecordSHA256
	}
	if record.Sequence != expectedSequence {
		return fmt.Errorf("%w: journal sequence %d, want %d", ErrStoreInvalid, record.Sequence, expectedSequence)
	}
	if record.PrevSHA256 != expectedPrevious {
		return fmt.Errorf("%w: journal record does not chain to the previous record", ErrStoreInvalid)
	}
	if len(record.Payload) == 0 || !json.Valid(record.Payload) {
		return fmt.Errorf("%w: journal payload is not valid JSON", ErrStoreInvalid)
	}
	if record.Kind == "" {
		return fmt.Errorf("%w: journal event kind is empty", ErrStoreInvalid)
	}
	if got := record.digest(); got == "" || record.RecordSHA256 != got {
		return fmt.Errorf("%w: journal record digest does not match the record", ErrStoreInvalid)
	}
	return nil
}

// MemoryStore is the process-local Store used when no durable path is
// configured and by adapter tests. It enforces the same append-only chain as
// FileStore but does not survive a process restart.
type MemoryStore struct {
	mu      sync.Mutex
	records []JournalRecord
}

// NewMemoryStore returns an empty process-local store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

// Append validates and appends one record to the in-memory chain.
func (s *MemoryStore) Append(_ context.Context, record JournalRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var previous *JournalRecord
	if n := len(s.records); n > 0 {
		previous = &s.records[n-1]
	}
	if err := validateJournalAppend(record, previous); err != nil {
		return err
	}
	s.records = append(s.records, record.clone())
	return nil
}

// Replay returns a copy of the in-memory journal.
func (s *MemoryStore) Replay(_ context.Context) ([]JournalRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]JournalRecord, len(s.records))
	for i := range s.records {
		out[i] = s.records[i].clone()
	}
	return out, nil
}

// FileStore is the durable append-only JSONL store. Every Append writes one
// complete line and fsyncs it before returning; Open replays and verifies the
// hash chain, truncating only an incomplete trailing line left by a crash. A
// complete line that does not verify is ErrStoreCorrupt and is never skipped.
type FileStore struct {
	mu       sync.Mutex
	path     string
	lockPath string
	records  []JournalRecord
	closed   bool
	poisoned bool
}

// OpenFileStore opens or creates the append-only journal at path and replays
// its existing records. It refuses a journal whose complete records do not form
// one valid chain.
func OpenFileStore(path string) (*FileStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: journal path is empty", ErrStoreInvalid)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("controlledchange: create journal directory: %w", err)
		}
	}
	lockPath, err := acquireStoreLock(path)
	if err != nil {
		return nil, err
	}
	releaseLock := func() { _ = releaseStoreLock(lockPath) }
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		releaseLock()
		return nil, fmt.Errorf("controlledchange: open journal: %w", err)
	}
	data, err := io.ReadAll(file)
	if err != nil {
		file.Close()
		releaseLock()
		return nil, fmt.Errorf("controlledchange: read journal: %w", err)
	}
	data, err = trimIncompleteTail(file, data)
	if err != nil {
		file.Close()
		releaseLock()
		return nil, err
	}
	if err := file.Close(); err != nil {
		releaseLock()
		return nil, fmt.Errorf("controlledchange: close journal after replay: %w", err)
	}
	records, err := parseJournal(data)
	if err != nil {
		releaseLock()
		return nil, err
	}
	return &FileStore{path: path, lockPath: lockPath, records: records}, nil
}

// acquireStoreLock creates the sibling exclusive lock file. O_EXCL makes the
// claim atomic across processes on a local filesystem. The file carries the
// owner pid for diagnosis; a crash leaves it behind (stale), and it must be
// removed by the operator only after confirming no writer is alive.
func acquireStoreLock(path string) (string, error) {
	lockPath := path + ".lock"
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return "", fmt.Errorf("%w: lock file %q exists (stale after an unclean exit; remove it only after confirming no writer is alive)", ErrStoreLocked, lockPath)
		}
		return "", fmt.Errorf("controlledchange: acquire journal lock: %w", err)
	}
	_, _ = fmt.Fprintf(file, "pid=%d\n", os.Getpid())
	if err := file.Close(); err != nil {
		_ = os.Remove(lockPath)
		return "", fmt.Errorf("controlledchange: close journal lock: %w", err)
	}
	return lockPath, nil
}

// releaseStoreLock removes the lock file owned by this store instance.
func releaseStoreLock(lockPath string) error {
	if lockPath == "" {
		return nil
	}
	if err := os.Remove(lockPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("controlledchange: release journal lock: %w", err)
	}
	return nil
}

// trimIncompleteTail drops only a partial final line (no newline) left by a
// crash between write and fsync, then truncates the file to the last complete
// record. A complete invalid line is never trimmed.
func trimIncompleteTail(file *os.File, data []byte) ([]byte, error) {
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return data, nil
	}
	keep := bytes.LastIndexByte(data, '\n') + 1
	if err := file.Truncate(int64(keep)); err != nil {
		return nil, fmt.Errorf("controlledchange: truncate incomplete journal tail: %w", err)
	}
	if err := file.Sync(); err != nil {
		return nil, fmt.Errorf("controlledchange: sync trimmed journal: %w", err)
	}
	return data[:keep], nil
}

// parseJournal decodes and verifies every complete line as one chain.
func parseJournal(data []byte) ([]JournalRecord, error) {
	records := make([]JournalRecord, 0)
	for len(data) > 0 {
		index := bytes.IndexByte(data, '\n')
		if index < 0 {
			return nil, fmt.Errorf("%w: journal contains an unterminated record", ErrStoreCorrupt)
		}
		line := data[:index]
		data = data[index+1:]
		var record JournalRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return nil, fmt.Errorf("%w: journal record cannot be decoded", ErrStoreCorrupt)
		}
		var previous *JournalRecord
		if n := len(records); n > 0 {
			previous = &records[n-1]
		}
		if err := validateJournalAppend(record, previous); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrStoreCorrupt, err)
		}
		records = append(records, record.clone())
	}
	return records, nil
}

// Append writes one complete JSON line and fsyncs it before returning. The file
// is opened for the append and closed again, so a store never holds an open
// handle that would block a Windows temp-directory cleanup. Pure local
// validation/encoding refusals happen before any write and do not poison the
// store. Any I/O failure after attempting the append (open/write/sync/close)
// leaves the on-disk sequence uncertain and poisons the store, so the caller
// must Close and reopen instead of writing another record with the same
// in-memory sequence.
func (s *FileStore) Append(_ context.Context, record JournalRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("controlledchange: file store is closed")
	}
	if s.poisoned {
		return ErrStorePoisoned
	}
	var previous *JournalRecord
	if n := len(s.records); n > 0 {
		previous = &s.records[n-1]
	}
	if err := validateJournalAppend(record, previous); err != nil {
		return err
	}
	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("controlledchange: encode journal record: %w", err)
	}
	line = append(line, '\n')
	file, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		s.poisoned = true
		return fmt.Errorf("controlledchange: open journal for append: %w", err)
	}
	if _, err := file.Write(line); err != nil {
		_ = file.Close()
		s.poisoned = true
		return fmt.Errorf("controlledchange: append journal record: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		s.poisoned = true
		return fmt.Errorf("controlledchange: sync journal: %w", err)
	}
	if err := file.Close(); err != nil {
		s.poisoned = true
		return fmt.Errorf("controlledchange: close journal after append: %w", err)
	}
	s.records = append(s.records, record.clone())
	return nil
}

// Replay returns a copy of every verified record.
func (s *FileStore) Replay(_ context.Context) ([]JournalRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return nil, ErrStorePoisoned
	}
	out := make([]JournalRecord, len(s.records))
	for i := range s.records {
		out[i] = s.records[i].clone()
	}
	return out, nil
}

// Close marks the store closed and releases the exclusive writer lock. Every
// Append already closed its file handle; the store is not usable after Close.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if err := releaseStoreLock(s.lockPath); err != nil {
		return err
	}
	s.lockPath = ""
	s.closed = true
	return nil
}
