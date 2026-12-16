// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
)

func TestFileStoreDurableAppendOnlyAndReplay(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	store, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	f := newFixture(t, store)
	openTestTask(t, f.service)
	f.prechecker.result = &m3precheck.Result{Outcome: m3precheck.OutcomeFailed, ResultSHA256: "sha256:" + strings.Repeat("01", 32)}
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("first Precheck: %v", err)
	}
	f.prechecker.result = nil
	if _, err := f.service.Precheck(ctx, "task-1"); err != nil {
		t.Fatalf("second Precheck: %v", err)
	}
	if _, err := f.service.Verify(ctx, "task-1", "attempt-1", "agent-host"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	records, err := f.service.EvidenceRecords(ctx, "task-1")
	if err != nil || len(records) != 3 {
		t.Fatalf("evidence records = %d, %v; want 3", len(records), err)
	}
	if records[0].Digest == records[1].Digest || records[1].PrevSHA256 != records[0].RecordSHA256 ||
		records[2].PrevSHA256 != records[1].RecordSHA256 {
		t.Fatalf("evidence chain = %+v", records)
	}
	firstDigest := records[0].RecordSHA256
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	reopenedStore, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("reopen file store: %v", err)
	}
	t.Cleanup(func() { _ = reopenedStore.Close() })
	replayed := newFixture(t, reopenedStore)
	restored, err := replayed.service.Get(ctx, "task-1")
	if err != nil || !restored.Recovered || restored.TaskID != "task-1" {
		t.Fatalf("restored task = %+v, %v", restored, err)
	}
	replayedRecords, err := replayed.service.EvidenceRecords(ctx, "task-1")
	if err != nil || len(replayedRecords) != 3 || replayedRecords[0].RecordSHA256 != firstDigest {
		t.Fatalf("replayed evidence = %+v, %v", replayedRecords, err)
	}
}

func TestFileStoreDetectsTamperingAndTruncatesIncompleteTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	store, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	f := newFixture(t, store)
	openTestTask(t, f.service)
	if _, err := f.service.Precheck(context.Background(), "task-1"); err != nil {
		t.Fatalf("Precheck: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	// An incomplete trailing line is crash residue and is truncated.
	partial := append(append([]byte(nil), valid...), []byte(`{"schema_version":1,"sequence":`)...)
	if err := os.WriteFile(path, partial, 0o644); err != nil {
		t.Fatalf("write partial journal: %v", err)
	}
	trimmed, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("reopen with incomplete tail: %v", err)
	}
	records, _ := trimmed.Replay(context.Background())
	if len(records) != 2 {
		t.Fatalf("records after trimming tail = %d; want 2", len(records))
	}
	_ = trimmed.Close()
	// A complete line whose bytes were rewritten is corrupt, never skipped.
	tampered := bytes.Replace(valid, []byte(`"sequence":1`), []byte(`"sequence":9`), 1)
	if err := os.WriteFile(path, tampered, 0o644); err != nil {
		t.Fatalf("write tampered journal: %v", err)
	}
	if _, err := OpenFileStore(path); !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("tampered journal = %v; want ErrStoreCorrupt", err)
	}
	if _, err := os.Stat(path + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("failed OpenFileStore left its writer lock behind: %v", err)
	}
	// Reordering complete records breaks the hash chain as well.
	lines := bytes.Split(bytes.TrimSuffix(valid, []byte("\n")), []byte("\n"))
	if len(lines) < 2 {
		t.Fatalf("fixture journal has %d lines; want at least two events", len(lines))
	}
	reordered := append(append(append([]byte(nil), lines[1]...), '\n'), lines[0]...)
	reordered = append(reordered, '\n')
	if err := os.WriteFile(path, reordered, 0o644); err != nil {
		t.Fatalf("write reordered journal: %v", err)
	}
	if _, err := OpenFileStore(path); !errors.Is(err, ErrStoreCorrupt) {
		t.Fatalf("reordered journal = %v; want ErrStoreCorrupt", err)
	}
}

func TestFileStoreExclusiveWriterLockAndRelease(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	first, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore first: %v", err)
	}
	record, err := newJournalRecord(1, "", EventTaskClosed, taskClosedEvent{
		TaskID: "task-1", Generation: 1, ClosedAt: "2026-12-16T09:00:00Z",
	})
	if err != nil {
		t.Fatalf("newJournalRecord: %v", err)
	}
	if err := first.Append(ctx, record); err != nil {
		t.Fatalf("first append: %v", err)
	}
	if second, err := OpenFileStore(path); !errors.Is(err, ErrStoreLocked) || second != nil {
		t.Fatalf("second OpenFileStore = %v, %v; want nil, ErrStoreLocked", second, err)
	}
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatalf("lock file missing while first writer open: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	second, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore after Close: %v", err)
	}
	replayed, err := second.Replay(ctx)
	if err != nil || len(replayed) != 1 || replayed[0].RecordSHA256 != record.RecordSHA256 {
		t.Fatalf("second replay = %+v, %v", replayed, err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := os.Stat(path + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("Close did not release the lock file: %v", err)
	}
	// A lock file left by an unclean exit is reported as locked with a stale
	// hint; removing it only after confirming no writer is alive unblocks open.
	if err := os.WriteFile(path+".lock", []byte("pid=999999\n"), 0o644); err != nil {
		t.Fatalf("write stale lock: %v", err)
	}
	if _, err := OpenFileStore(path); !errors.Is(err, ErrStoreLocked) {
		t.Fatalf("stale lock open = %v; want ErrStoreLocked", err)
	}
	if err := os.Remove(path + ".lock"); err != nil {
		t.Fatalf("remove stale lock: %v", err)
	}
	third, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore after stale lock removal: %v", err)
	}
	_ = third.Close()
}

func TestFileStorePoisonsAfterAppendFailureAndRequiresReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	store, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	first, err := newJournalRecord(1, "", EventTaskClosed, taskClosedEvent{
		TaskID: "task-1", Generation: 1, ClosedAt: "2026-12-16T09:00:00Z",
	})
	if err != nil {
		t.Fatalf("newJournalRecord first: %v", err)
	}
	if err := store.Append(ctx, first); err != nil {
		t.Fatalf("first Append: %v", err)
	}
	// Force the next append to fail: the journal path becomes a directory.
	backup := path + ".bak"
	if err := os.Rename(path, backup); err != nil {
		t.Fatalf("move journal aside: %v", err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatalf("create blocking directory: %v", err)
	}
	second, err := newJournalRecord(2, first.RecordSHA256, EventTaskClosed, taskClosedEvent{
		TaskID: "task-2", Generation: 2, ClosedAt: "2026-12-16T09:00:01Z",
	})
	if err != nil {
		t.Fatalf("newJournalRecord second: %v", err)
	}
	if err := store.Append(ctx, second); err == nil {
		t.Fatal("Append to a directory journal path succeeded")
	}
	// The failed store is poisoned: neither another append with the same
	// in-memory sequence nor a replay may proceed without reopening.
	if err := store.Append(ctx, second); !errors.Is(err, ErrStorePoisoned) {
		t.Fatalf("Append after failure = %v; want ErrStorePoisoned", err)
	}
	if _, err := store.Replay(ctx); !errors.Is(err, ErrStorePoisoned) {
		t.Fatalf("Replay after failure = %v; want ErrStorePoisoned", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close poisoned store: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove blocking directory: %v", err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatalf("restore journal: %v", err)
	}
	reopened, err := OpenFileStore(path)
	if err != nil {
		t.Fatalf("reopen after failure: %v", err)
	}
	defer reopened.Close()
	records, err := reopened.Replay(ctx)
	if err != nil || len(records) != 1 {
		t.Fatalf("reopened replay = %+v, %v; want one committed record", records, err)
	}
	if err := reopened.Append(ctx, second); err != nil {
		t.Fatalf("append after reopen: %v", err)
	}
}

func TestStoreRejectsOutOfSequenceAppend(t *testing.T) {
	ctx := context.Background()
	memory := NewMemoryStore()
	record, err := newJournalRecord(2, "", EventTaskClosed, taskClosedEvent{TaskID: "task-1", Generation: 1})
	if err != nil {
		t.Fatalf("newJournalRecord: %v", err)
	}
	if err := memory.Append(ctx, record); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("out-of-sequence memory append = %v; want ErrStoreInvalid", err)
	}
	store, err := OpenFileStore(filepath.Join(t.TempDir(), "journal.jsonl"))
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Append(ctx, record); !errors.Is(err, ErrStoreInvalid) {
		t.Fatalf("out-of-sequence file append = %v; want ErrStoreInvalid", err)
	}
	// S2: a pure local validation failure has not attempted a write and must
	// not poison the healthy store; the correct next sequence still appends.
	valid, err := newJournalRecord(1, "", EventTaskClosed, taskClosedEvent{
		TaskID: "task-1", Generation: 1, ClosedAt: "2026-12-16T09:00:00Z",
	})
	if err != nil {
		t.Fatalf("newJournalRecord valid: %v", err)
	}
	if err := store.Append(ctx, valid); err != nil {
		t.Fatalf("append after local validation refusal = %v; healthy store was poisoned", err)
	}
}
