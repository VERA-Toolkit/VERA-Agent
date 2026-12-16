// SPDX-License-Identifier: Apache-2.0

package devhttp

// Wire-level proof that M3HostConfig.JournalPath wires the ControlledChange
// durable FileStore into the devhost: opening a task and recording evidence
// append hash-chained records to the journal, and an unusable path fails
// startup closed.

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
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
	badCfg := cfg
	m3Copy := *cfg.M3
	m3Copy.JournalPath = t.TempDir() // a directory cannot be opened as the journal file
	badCfg.M3 = &m3Copy
	if _, err := NewHandler(badCfg); err == nil {
		t.Fatal("NewHandler accepted a directory as the journal path")
	}
}
