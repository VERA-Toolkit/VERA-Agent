// SPDX-License-Identifier: Apache-2.0

package devhttp

// Wire-level proof that M3HostConfig.JournalPath wires the ControlledChange
// durable FileStore into the devhost: opening a task and recording evidence
// append hash-chained records to the journal, and an unusable path fails
// startup closed.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

func TestM3HostJournalPathPersistsLifecycleEvents(t *testing.T) {
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	journalPath := filepath.Join(t.TempDir(), "controlled-change", "journal.jsonl")
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Reviews = newFakeReviewStore()
	cfg.M3 = &M3HostConfig{
		Host:           host,
		TargetRepo:     repo,
		Verifier:       m3verify.New(nil),
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:       m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept),
		JournalPath:    journalPath,
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	m3HostOpen(t, handler, "", "task-journal", baseline, []string{"readme.txt"})
	if rec := do(t, handler, http.MethodPost, "/m3/tasks/task-journal/precheck", "{}"); rec.Code != http.StatusOK {
		t.Fatalf("precheck status = %d; body=%s", rec.Code, rec.Body.String())
	}
	data, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	text := string(data)
	for _, want := range []string{`"kind":"task.opened"`, `"kind":"evidence.appended"`, `"record_sha256":"sha256:`} {
		if !strings.Contains(text, want) {
			t.Fatalf("journal missing %s: %s", want, text)
		}
	}
	closer, ok := handler.(interface{ Close() error })
	if !ok {
		t.Fatal("NewHandler result does not expose Close for the owned journal")
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("handler Close: %v", err)
	}
	if reopened, err := controlledchange.OpenFileStore(journalPath); err != nil {
		t.Fatalf("journal lock was not released by handler Close: %v", err)
	} else {
		_ = reopened.Close()
	}
	badCfg := cfg
	m3Copy := *cfg.M3
	m3Copy.JournalPath = t.TempDir() // a directory cannot be opened as the journal file
	badCfg.M3 = &m3Copy
	if _, err := NewHandler(badCfg); err == nil {
		t.Fatal("NewHandler accepted a directory as the journal path")
	}
}

// writeReplayInvalidJournal writes one hash-chain-valid journal record whose
// payload cannot replay as a valid task.opened event (the store accepts the
// chain; NewService replay rejects the semantics).
func writeReplayInvalidJournal(t *testing.T, path string) {
	t.Helper()
	record := controlledchange.JournalRecord{
		SchemaVersion: controlledchange.JournalSchemaVersion,
		Sequence:      1,
		Kind:          controlledchange.EventTaskOpened,
		Payload:       json.RawMessage(`{}`),
	}
	doc := record
	doc.RecordSHA256 = ""
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal probe journal record: %v", err)
	}
	sum := sha256.Sum256(body)
	record.RecordSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	line, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal probe journal line: %v", err)
	}
	if err := os.WriteFile(path, append(line, '\n'), 0o644); err != nil {
		t.Fatalf("write probe journal: %v", err)
	}
}

// I2/B: OpenFileStore succeeds on a chain-valid but semantically invalid
// journal; NewService replay failure must close the store and release its
// writer lock so the next NewHandler returns the same replay error, not locked.
func TestM3NewHandlerReleasesJournalLockOnServiceReplayFailure(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), "journal.jsonl")
	writeReplayInvalidJournal(t, journalPath)
	host, err := m3workspace.NewHost(t.TempDir())
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.M3 = &M3HostConfig{
		Host: host, TargetRepo: t.TempDir(), Verifier: m3verify.New(nil), JournalPath: journalPath,
	}
	if _, err := NewHandler(cfg); !errors.Is(err, controlledchange.ErrStoreCorrupt) {
		t.Fatalf("first NewHandler = %v; want ErrStoreCorrupt", err)
	}
	if _, err := os.Stat(journalPath + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("journal lock leaked after NewService replay failure: %v", err)
	}
	if _, err := NewHandler(cfg); !errors.Is(err, controlledchange.ErrStoreCorrupt) ||
		errors.Is(err, controlledchange.ErrStoreLocked) {
		t.Fatalf("second NewHandler = %v; want same ErrStoreCorrupt, not ErrStoreLocked", err)
	}
}
