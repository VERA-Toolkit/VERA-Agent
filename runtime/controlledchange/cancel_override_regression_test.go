// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// Direct regression for the durable-store path where a live verification
// is cancelled after the verifier returned its cancelled result. The evidence
// record must override the previous passed attempt and both durable reads and
// appends must receive a live, bounded context.
type cancelEvidenceCtxObservation struct {
	err         error
	hasDeadline bool
	remaining   time.Duration
}

func observeCancelEvidenceCtx(ctx context.Context) cancelEvidenceCtxObservation {
	observed := cancelEvidenceCtxObservation{err: ctx.Err()}
	if deadline, ok := ctx.Deadline(); ok {
		observed.hasDeadline = true
		observed.remaining = time.Until(deadline)
	}
	return observed
}

// cancelCtxSpyStore is an interface-level ctx spy over MemoryStore. It records
// the ctx received by CommittedEvidence and Append and rejects a cancelled ctx;
// it proves nothing about durable persistence or real PostgreSQL drivers. The
// real PG-backed per-call capture lives in internal/pgstore integration tests.
type cancelCtxSpyStore struct {
	*MemoryStore
	mu        sync.Mutex
	committed []cancelEvidenceCtxObservation
	appended  []cancelEvidenceCtxObservation
}

func (s *cancelCtxSpyStore) CommittedEvidence(ctx context.Context, _ string, _ int64) ([]EvidenceRecord, bool, error) {
	observed := observeCancelEvidenceCtx(ctx)
	s.mu.Lock()
	s.committed = append(s.committed, observed)
	s.mu.Unlock()
	if observed.err != nil {
		return nil, false, observed.err
	}
	return nil, false, nil
}

func (s *cancelCtxSpyStore) Append(ctx context.Context, record JournalRecord) error {
	observed := observeCancelEvidenceCtx(ctx)
	s.mu.Lock()
	s.appended = append(s.appended, observed)
	s.mu.Unlock()
	if observed.err != nil {
		return observed.err
	}
	return s.MemoryStore.Append(ctx, record)
}

func (s *cancelCtxSpyStore) takeObserved() (committed, appended []cancelEvidenceCtxObservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	committed = append([]cancelEvidenceCtxObservation(nil), s.committed...)
	appended = append([]cancelEvidenceCtxObservation(nil), s.appended...)
	s.committed = nil
	s.appended = nil
	return committed, appended
}

// priorPassThenLiveCancelVerifier produces one prior passed attempt, then cancels its
// request context and returns a cancelled result for the second attempt.
type priorPassThenLiveCancelVerifier struct {
	mu     sync.Mutex
	calls  int
	cancel context.CancelFunc
}

func (v *priorPassThenLiveCancelVerifier) Verify(_ context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, _ string) (*m3verify.Result, error) {
	v.mu.Lock()
	v.calls++
	call := v.calls
	cancel := v.cancel
	v.mu.Unlock()

	var key m3workspace.CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	if call == 1 {
		return &m3verify.Result{
			SchemaVersion:         1,
			TaskID:                taskID,
			Candidate:             key,
			AttemptID:             attemptID,
			Outcome:               m3verify.OutcomePassed,
			CandidateStillCurrent: true,
			ResultSHA256:          "sha256:" + strings.Repeat("44", 32),
		}, nil
	}
	cancel()
	return &m3verify.Result{
		SchemaVersion:         1,
		TaskID:                taskID,
		Candidate:             key,
		AttemptID:             attemptID,
		Outcome:               m3verify.OutcomeCancelled,
		Reasons:               []string{"host_cancelled"},
		CandidateStillCurrent: true,
		ResultSHA256:          "sha256:" + strings.Repeat("55", 32),
	}, nil
}

func (v *priorPassThenLiveCancelVerifier) Unresolved(string) []m3verify.Unresolved { return nil }

func TestLiveCancelledVerifyOverridesPriorPassedWithBoundedEvidenceWrite(t *testing.T) {
	store := &cancelCtxSpyStore{MemoryStore: NewMemoryStore()}
	workspace := newFakeWorkspace("task-1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	verifier := &priorPassThenLiveCancelVerifier{cancel: cancel}
	service, err := NewService(Config{
		Store:          store,
		Workspace:      workspace,
		Prechecker:     &fakePrechecker{},
		Verifier:       verifier,
		Reviews:        newMemoryReviewStore(),
		VerifyManifest: m3verify.Manifest{},
		Now:            fixedNow,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := service.Open(context.Background(), openRequest("task-1", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1")); err != nil {
		t.Fatalf("Open: %v", err)
	}
	prior, err := service.Verify(context.Background(), "task-1", "attempt-passed", "host")
	if err != nil || prior == nil || prior.Outcome != m3verify.OutcomePassed {
		t.Fatalf("prior live Verify = %+v, %v; want passed baseline", prior, err)
	}
	store.takeObserved()

	latest, err := service.Verify(ctx, "task-1", "attempt-cancelled", "host")
	if err != nil {
		t.Fatalf("live cancelled Verify must still record its result: %v", err)
	}
	if latest == nil || latest.Outcome != m3verify.OutcomeCancelled || latest.AttemptID != "attempt-cancelled" {
		t.Fatalf("live cancelled Verify = %+v; want cancelled attempt-cancelled", latest)
	}
	records, err := service.EvidenceRecords(context.Background(), "task-1")
	if err != nil || len(records) != 2 {
		t.Fatalf("evidence records = %+v, %v; want prior passed and latest cancelled", records, err)
	}
	var committedPrior, committedLatest m3verify.Result
	if err := json.Unmarshal(records[0].Document, &committedPrior); err != nil {
		t.Fatalf("decode prior evidence: %v", err)
	}
	if err := json.Unmarshal(records[1].Document, &committedLatest); err != nil {
		t.Fatalf("decode latest evidence: %v", err)
	}
	if committedPrior.Outcome != m3verify.OutcomePassed || committedPrior.AttemptID != "attempt-passed" {
		t.Fatalf("prior evidence = %+v; want the earlier passed attempt preserved", committedPrior)
	}
	if committedLatest.Outcome != m3verify.OutcomeCancelled || committedLatest.AttemptID != "attempt-cancelled" {
		t.Fatalf("latest evidence = %+v; cancelled must override the earlier passed attempt", committedLatest)
	}

	committedObserved, appendedObserved := store.takeObserved()
	if len(committedObserved) == 0 {
		t.Fatal("durable evidence reader was not exercised for the cancelled result")
	}
	if len(appendedObserved) == 0 {
		t.Fatal("durable journal append was not exercised for the cancelled result")
	}
	checkBounded := func(name string, observations []cancelEvidenceCtxObservation) {
		for i, observed := range observations {
			if observed.err != nil {
				t.Fatalf("%s[%d] received cancelled context: %v", name, i, observed.err)
			}
			if !observed.hasDeadline {
				t.Fatalf("%s[%d] has no deadline; cancelled evidence write must be bounded", name, i)
			}
			if observed.remaining <= 0 || observed.remaining > evidenceWriteTimeout+time.Second {
				t.Fatalf("%s[%d] remaining = %s; want a live deadline bounded by evidenceWriteTimeout (%s)", name, i, observed.remaining, evidenceWriteTimeout)
			}
		}
	}
	checkBounded("CommittedEvidence", committedObserved)
	checkBounded("Append", appendedObserved)
}
