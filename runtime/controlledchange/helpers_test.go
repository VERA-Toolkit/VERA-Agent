// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

const testScope = sessioninput.Scope("scope-a")

func fixedNow() time.Time { return time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC) }

func testCandidate(taskID, diffSeed string) *m3workspace.Candidate {
	sum := sha256.Sum256([]byte(diffSeed))
	manifest := m3workspace.CandidateManifest{
		SchemaVersion:       1,
		TaskID:              taskID,
		RepoRef:             "vera-agent",
		BaselineCommit:      "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
		SingleRepo:          true,
		GitlinkBumpIncluded: false,
		WriteSetDigest:      "sha256:" + strings.Repeat("ab", 32),
		WriteSetAllow:       []string{"internal/**"},
		DefaultExcluded:     []string{"build/**"},
		Files: []m3workspace.CandidateFile{{
			Path: "internal/x.go", Status: "modified", Version: "sha256:" + strings.Repeat("cd", 32),
		}},
		DiffSHA256: hex.EncodeToString(sum[:]),
		DiffBytes:  len(diffSeed),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		panic(err)
	}
	return &m3workspace.Candidate{
		TaskID:         taskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		Files:          manifest.Files,
		Diff:           diffSeed,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   raw,
	}
}

// fakeWorkspace is a process-local worktree adapter double. Its tasks map is
// the live-handle presence table so a second Service over the same store can
// replay a task whose handle is still live, or discover a missing handle.
type fakeWorkspace struct {
	mu           sync.Mutex
	tasks        map[string]*fakeHandle
	candidate    *m3workspace.Candidate
	candidateErr error
	openErr      error
	closeErr     error
	closeErrOnce bool
	openCalls    int
	closeCalls   int
	closeStarted chan struct{}
	closeGate    chan struct{}
}

type fakeHandle struct {
	taskID string
}

func (h *fakeHandle) HandleTaskID() string { return h.taskID }

func newFakeWorkspace(taskID string) *fakeWorkspace {
	return &fakeWorkspace{tasks: map[string]*fakeHandle{}, candidate: testCandidate(taskID, "diff-one\n")}
}

func (f *fakeWorkspace) OpenTask(_ context.Context, spec TaskSpec) (WorkspaceHandle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openCalls++
	if f.openErr != nil {
		return nil, f.openErr
	}
	if f.tasks[spec.TaskID] != nil {
		return nil, fmt.Errorf("fake workspace: live handle already exists for task %q", spec.TaskID)
	}
	handle := &fakeHandle{taskID: spec.TaskID}
	f.tasks[spec.TaskID] = handle
	return handle, nil
}

func (f *fakeWorkspace) CloseTask(_ context.Context, taskID string, handle WorkspaceHandle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closeCalls++
	if f.closeErr != nil {
		err := f.closeErr
		if f.closeErrOnce {
			f.closeErr = nil
		}
		return err
	}
	if f.closeStarted != nil {
		f.closeStarted <- struct{}{}
	}
	if f.closeGate != nil {
		<-f.closeGate
	}
	current := f.tasks[taskID]
	if current == nil {
		return nil
	}
	if handle == nil || current != handle {
		return fmt.Errorf("fake workspace: close handle does not match the live handle for task %q", taskID)
	}
	delete(f.tasks, taskID)
	return nil
}

func (f *fakeWorkspace) Candidate(_ context.Context, taskID string) (*m3workspace.Candidate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.candidateErr != nil {
		return nil, f.candidateErr
	}
	if f.tasks[taskID] == nil {
		return nil, m3workspace.ErrTaskClosed
	}
	if f.candidate == nil {
		return nil, m3workspace.ErrCandidateInvalid
	}
	return f.candidate, nil
}

func (f *fakeWorkspace) HasTask(taskID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tasks[taskID] != nil
}

func (f *fakeWorkspace) LookupTaskHandle(taskID string) WorkspaceHandle {
	f.mu.Lock()
	defer f.mu.Unlock()
	if handle := f.tasks[taskID]; handle != nil {
		return handle
	}
	return nil
}

type fakePrechecker struct {
	mu        sync.Mutex
	result    *m3precheck.Result
	err       error
	calls     int
	lastKey   CandidateKey
	started   chan struct{}
	release   chan struct{}
	rawResult bool
}

func (f *fakePrechecker) Precheck(_ context.Context, taskID string, candidate *m3workspace.Candidate) (*m3precheck.Result, error) {
	f.mu.Lock()
	f.calls++
	var key CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	f.lastKey = key
	err := f.err
	result := f.result
	started := f.started
	release := f.release
	rawResult := f.rawResult
	f.mu.Unlock()
	if started != nil {
		started <- struct{}{}
	}
	if release != nil {
		<-release
	}
	if err != nil {
		return nil, err
	}
	if result != nil {
		copied := *result
		if !rawResult && copied.TaskID == "" {
			copied.TaskID = taskID
		}
		if !rawResult && copied.Candidate.Zero() {
			copied.Candidate = key
		}
		if !rawResult && copied.ResultSHA256 == "" {
			copied.ResultSHA256 = "sha256:" + strings.Repeat("11", 32)
		}
		return &copied, nil
	}
	return &m3precheck.Result{
		SchemaVersion: 1,
		TaskID:        taskID,
		Candidate:     key,
		Outcome:       m3precheck.OutcomePassed,
		EvaluatedAt:   "2026-12-16T09:00:00Z",
		ResultSHA256:  "sha256:" + strings.Repeat("11", 32),
	}, nil
}

type fakeVerifier struct {
	mu         sync.Mutex
	result     *m3verify.Result
	err        error
	calls      int
	attemptIDs []string
	unresolved []m3verify.Unresolved
	rawResult  bool
}

func (f *fakeVerifier) Verify(_ context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, owner string) (*m3verify.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.attemptIDs = append(f.attemptIDs, attemptID)
	if f.err != nil {
		return nil, f.err
	}
	var key CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	if f.result != nil {
		result := *f.result
		if !f.rawResult && result.TaskID == "" {
			result.TaskID = taskID
		}
		if !f.rawResult && result.Candidate.Zero() {
			result.Candidate = key
		}
		if !f.rawResult && result.ResultSHA256 == "" {
			result.ResultSHA256 = "sha256:" + strings.Repeat("22", 32)
		}
		return &result, nil
	}
	return &m3verify.Result{
		SchemaVersion:         1,
		TaskID:                taskID,
		Candidate:             key,
		AttemptID:             attemptID,
		Outcome:               m3verify.OutcomePassed,
		CandidateStillCurrent: true,
		ResultSHA256:          "sha256:" + strings.Repeat("22", 32),
	}, nil
}

func (f *fakeVerifier) Unresolved(taskID string) []m3verify.Unresolved {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unresolved != nil {
		return append([]m3verify.Unresolved(nil), f.unresolved...)
	}
	return []m3verify.Unresolved{{
		ID: "unresolved-1", TaskID: taskID, Reason: "test", Owner: "host", Status: m3verify.UnresolvedOpen,
		Cleanup: m3verify.CleanupNotStarted,
	}}
}

type memoryReviewStore struct {
	mu      sync.Mutex
	entries map[string]m3review.Record
	calls   int
}

func newMemoryReviewStore() *memoryReviewStore {
	return &memoryReviewStore{entries: map[string]m3review.Record{}}
}

func (m *memoryReviewStore) CreateDecision(_ context.Context, scope sessioninput.Scope, record m3review.Record) (m3review.Record, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	key := string(scope) + "|" + record.OperationID
	if existing, ok := m.entries[key]; ok {
		if existing.RequestSHA256 != record.RequestSHA256 {
			return m3review.Record{}, false, m3review.ErrConflict
		}
		return existing, true, nil
	}
	m.entries[key] = record
	return record, false, nil
}

func (m *memoryReviewStore) LatestDecisionByCandidate(_ context.Context, scope sessioninput.Scope, taskID, manifestSHA256 string) (m3review.Record, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	found := false
	var newest m3review.Record
	for key, record := range m.entries {
		if !strings.HasPrefix(key, string(scope)+"|") || record.Candidate.TaskID != taskID ||
			record.Candidate.ManifestSHA256 != manifestSHA256 {
			continue
		}
		if !found || record.DecidedAt > newest.DecidedAt {
			newest = record
			found = true
		}
	}
	return newest, found, nil
}

func (m *memoryReviewStore) ListDecisionsByTask(_ context.Context, scope sessioninput.Scope, taskID string, limit int) ([]m3review.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	records := make([]m3review.Record, 0)
	for key, record := range m.entries {
		if strings.HasPrefix(key, string(scope)+"|") && record.Candidate.TaskID == taskID {
			records = append(records, record)
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].DecidedAt > records[j].DecidedAt })
	bounded, err := m3review.NormalizeListLimit(limit)
	if err != nil {
		return nil, err
	}
	if len(records) > bounded {
		records = records[:bounded]
	}
	return records, nil
}

type fixture struct {
	store      Store
	workspace  *fakeWorkspace
	prechecker *fakePrechecker
	verifier   *fakeVerifier
	reviews    *memoryReviewStore
	service    *Service
}

func newFixture(t *testing.T, store Store) *fixture {
	t.Helper()
	if store == nil {
		store = NewMemoryStore()
	}
	workspace := newFakeWorkspace("task-1")
	f := &fixture{
		store:      store,
		workspace:  workspace,
		prechecker: &fakePrechecker{},
		verifier:   &fakeVerifier{},
		reviews:    newMemoryReviewStore(),
	}
	f.service = f.newService(t)
	return f
}

func (f *fixture) newService(t *testing.T) *Service {
	t.Helper()
	service, err := NewService(f.config())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return service
}

func (f *fixture) config() Config {
	return Config{
		Store:          f.store,
		Workspace:      f.workspace,
		Prechecker:     f.prechecker,
		Verifier:       f.verifier,
		Reviews:        f.reviews,
		VerifyManifest: m3verify.Manifest{},
		Now:            fixedNow,
	}
}

func openRequest(taskID, baseline string) OpenRequest {
	return OpenRequest{
		TaskID:         taskID,
		Scope:          testScope,
		TargetRepo:     testTargetRepo(),
		BaselineCommit: baseline,
		WriteSet:       m3workspace.WriteSet{Allow: []string{"readme.txt"}},
		Tiers:          "read-only,none,shared-host",
	}
}

// testTargetRepo returns a stable absolute path whose basename is target-repo
// on every platform (Linux /tmp/... and Windows <temp>\...), so the same tests
// validate the module's filepath.IsAbs check cross-platform.
func testTargetRepo() string {
	return filepath.Join(os.TempDir(), "vera-controlled-change-tests", "target-repo")
}

func openTestTask(t *testing.T, service *Service) Task {
	t.Helper()
	task, err := service.Open(context.Background(), openRequest("task-1", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return task
}

func fiveReviewEvidence() []m3review.EvidenceRef {
	refs := make([]m3review.EvidenceRef, 0, len(m3review.EvidenceKinds()))
	for _, kind := range m3review.EvidenceKinds() {
		refs = append(refs, m3review.EvidenceRef{Kind: kind, Ref: "caller/" + string(kind), Content: "caller content"})
	}
	return refs
}

func countJournalEvents(t *testing.T, store Store, kind EventKind) int {
	t.Helper()
	records, err := store.Replay(context.Background())
	if err != nil {
		t.Fatalf("Replay journal: %v", err)
	}
	count := 0
	for _, record := range records {
		if record.Kind == kind {
			count++
		}
	}
	return count
}

// failKindStore wraps a Store and fails the next remaining Append calls for one
// event kind, so tests can inject a durable-write failure at an exact step.
type failKindStore struct {
	Store
	mu        sync.Mutex
	failKind  EventKind
	remaining int
}

func (f *failKindStore) Append(ctx context.Context, record JournalRecord) error {
	f.mu.Lock()
	if record.Kind == f.failKind && f.remaining > 0 {
		f.remaining--
		f.mu.Unlock()
		return errors.New("injected journal append failure")
	}
	f.mu.Unlock()
	return f.Store.Append(ctx, record)
}

func (f *failKindStore) Replay(ctx context.Context) ([]JournalRecord, error) {
	return f.Store.Replay(ctx)
}

// ctxCheckingStore models a future Store that refuses a cancelled context; the
// module must detach critical evidence writes from the cancelled request.
type ctxCheckingStore struct {
	Store
}

func (c *ctxCheckingStore) Append(ctx context.Context, record JournalRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Store.Append(ctx, record)
}
