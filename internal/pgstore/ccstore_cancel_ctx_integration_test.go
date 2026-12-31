// SPDX-License-Identifier: Apache-2.0

package pgstore

// Real PostgreSQL evidence for the cancelled-verification evidence write.
//
// Observation layers, stated explicitly:
//   - ctx capture: ccCtxRecordingStore decorates the real *ChangeStore at the
//     controlledchange.Store / controlledchange.EvidenceReader interface boundary.
//     For each CommittedEvidence and Append call it records ctx.Err(), whether
//     a deadline exists and the remaining time, then delegates to the real
//     PostgreSQL ChangeStore with that same ctx. It does not claim a pgx
//     wire-driver hook; the driver-level proof is the durable state below.
//   - durability: the same store executes the real SQL transactions against an
//     isolated PostgreSQL database. The test reads the rows back with direct
//     SQL over agent.cc_evidence and the correlated evidence.recorded journal
//     facts, and independently through the real ChangeStore.CommittedEvidence.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// ccEvidenceWriteBudget is the documented upper bound of the detached evidence
// write (controlledchange evidenceWriteTimeout = 15s); one second of tolerance
// mirrors the unit regression assertion.
const ccEvidenceWriteBudget = 15*time.Second + time.Second

// ccCtxObservation is one interface-boundary observation of a store call.
type ccCtxObservation struct {
	Call        string `json:"call"`
	TaskID      string `json:"task_id,omitempty"`
	Generation  int64  `json:"generation,omitempty"`
	RecordKind  string `json:"record_kind,omitempty"`
	Sequence    int64  `json:"sequence,omitempty"`
	Err         string `json:"err,omitempty"`
	HasDeadline bool   `json:"has_deadline"`
	RemainingMS int64  `json:"remaining_ms"`
}

func observeCCCtx(ctx context.Context, call string) ccCtxObservation {
	obs := ccCtxObservation{Call: call}
	if err := ctx.Err(); err != nil {
		obs.Err = err.Error()
	}
	if deadline, ok := ctx.Deadline(); ok {
		obs.HasDeadline = true
		obs.RemainingMS = time.Until(deadline).Milliseconds()
	}
	return obs
}

// ccCtxRecordingStore is an observation decorator over the real PG ChangeStore.
type ccCtxRecordingStore struct {
	*ChangeStore
	mu        sync.Mutex
	committed []ccCtxObservation
	appended  []ccCtxObservation
}

func (s *ccCtxRecordingStore) CommittedEvidence(ctx context.Context, taskID string, generation int64) ([]controlledchange.EvidenceRecord, bool, error) {
	obs := observeCCCtx(ctx, "CommittedEvidence")
	obs.TaskID, obs.Generation = taskID, generation
	s.mu.Lock()
	s.committed = append(s.committed, obs)
	s.mu.Unlock()
	return s.ChangeStore.CommittedEvidence(ctx, taskID, generation)
}

func (s *ccCtxRecordingStore) Append(ctx context.Context, record controlledchange.JournalRecord) error {
	obs := observeCCCtx(ctx, "Append")
	obs.RecordKind, obs.Sequence = string(record.Kind), record.Sequence
	s.mu.Lock()
	s.appended = append(s.appended, obs)
	s.mu.Unlock()
	return s.ChangeStore.Append(ctx, record)
}

func (s *ccCtxRecordingStore) takeObserved() (committed, appended []ccCtxObservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	committed = append([]ccCtxObservation(nil), s.committed...)
	appended = append([]ccCtxObservation(nil), s.appended...)
	s.committed, s.appended = nil, nil
	return committed, appended
}

// ccCancelOnSecondVerify makes one prior attempt pass, then cancels the request
// context from inside the second Verify and returns a cancelled result.
type ccCancelOnSecondVerify struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	calls  int
	active bool
}

func (v *ccCancelOnSecondVerify) arm(cancel context.CancelFunc) {
	v.mu.Lock()
	v.cancel, v.active = cancel, true
	v.mu.Unlock()
}

func (v *ccCancelOnSecondVerify) Verify(_ context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, _ string) (*m3verify.Result, error) {
	v.mu.Lock()
	v.calls++
	call, cancel := v.calls, v.cancel
	v.mu.Unlock()
	key := candidate.Key()
	if call == 1 {
		return &m3verify.Result{
			SchemaVersion: 1, TaskID: taskID, Candidate: key, AttemptID: attemptID,
			Outcome: m3verify.OutcomePassed, CandidateStillCurrent: true,
			StartedAt: "2026-12-26T09:00:00Z", FinishedAt: "2026-12-26T09:00:01Z",
			ResultSHA256: "sha256:" + strings.Repeat("44", 32),
		}, nil
	}
	cancel()
	return &m3verify.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key, AttemptID: attemptID,
		Outcome: m3verify.OutcomeCancelled, Reasons: []string{"host_cancelled"},
		CandidateStillCurrent: true, ResultSHA256: "sha256:" + strings.Repeat("55", 32),
	}, nil
}

func (v *ccCancelOnSecondVerify) Unresolved(string) []m3verify.Unresolved { return nil }

// ccCancelOnCandidateWorkspace cancels the request and fails the candidate read
// once armed, driving recordCancelledVerify (the second detached write branch).
type ccCancelOnCandidateWorkspace struct {
	*ccTestWorkspace
	mu     sync.Mutex
	cancel context.CancelFunc
	armed  bool
}

func (w *ccCancelOnCandidateWorkspace) arm(cancel context.CancelFunc) {
	w.mu.Lock()
	w.cancel, w.armed = cancel, true
	w.mu.Unlock()
}

func (w *ccCancelOnCandidateWorkspace) Candidate(ctx context.Context, taskID string) (*m3workspace.Candidate, error) {
	w.mu.Lock()
	cancel, armed := w.cancel, w.armed
	w.mu.Unlock()
	if armed {
		cancel()
		return nil, ctx.Err()
	}
	return w.ccTestWorkspace.Candidate(ctx, taskID)
}

// ccCancelHarness binds one isolated PG-backed Service to a real ChangeStore.
type ccCancelHarness struct {
	t         *testing.T
	ctx       context.Context
	p         *Pool
	store     *ChangeStore
	recorder  *ccCtxRecordingStore
	service   *controlledchange.Service
	task      controlledchange.Task
	taskID    string
	scope     string
	workspace controlledchange.Workspace
}

func newCCCancelHarness(t *testing.T, verifier controlledchange.Verifier, wrap func(*ccTestWorkspace) controlledchange.Workspace) *ccCancelHarness {
	t.Helper()
	ctx := context.Background()
	p, js, clock := ej1Setup(t)
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	realStore, err := NewChangeStore(p, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	realStore.WithClock(clock.Now)
	recorder := &ccCtxRecordingStore{ChangeStore: realStore}
	taskID := "task-cancel-" + ej1UUID(t)[:8]
	candidate := ccTestCandidate(taskID, "diff-cancel-ctx\n")
	var workspace controlledchange.Workspace = &ccTestWorkspace{tasks: map[string]*ccTestHandle{}, candidate: candidate}
	if wrap != nil {
		workspace = wrap(workspace.(*ccTestWorkspace))
	}
	service, err := controlledchange.NewService(controlledchange.Config{
		Store: recorder, Workspace: workspace, Prechecker: ccTestPrechecker{}, Verifier: verifier,
		Reviews: p.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("controlledchange.NewService: %v", err)
	}
	task, err := service.Open(context.Background(), controlledchange.OpenRequest{
		TaskID: taskID, Scope: sessioninput.Scope(scope), TargetRepo: t.TempDir(),
		BaselineCommit: candidate.BaselineCommit, WriteSet: m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers: execpolicy.TaskContractTiers().String(), TraceID: ccNewUUID(t),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return &ccCancelHarness{t: t, ctx: ctx, p: p, store: realStore, recorder: recorder, service: service, task: task, taskID: taskID, scope: scope, workspace: workspace}
}

func (h *ccCancelHarness) priorPassed() *m3verify.Result {
	h.t.Helper()
	prior, err := h.service.Verify(h.ctx, h.taskID, "attempt-passed", "host")
	if err != nil || prior == nil || prior.Outcome != m3verify.OutcomePassed {
		h.t.Fatalf("prior live Verify = %+v, %v; want passed baseline", prior, err)
	}
	h.recorder.takeObserved()
	return prior
}

func (h *ccCancelHarness) requireLiveBounded(committed, appended []ccCtxObservation) {
	h.t.Helper()
	if len(committed) == 0 {
		h.t.Fatal("CommittedEvidence was not called during the cancelled attempt")
	}
	if len(appended) == 0 {
		h.t.Fatal("Append was not called during the cancelled attempt")
	}
	sawEvidence := false
	check := func(observations []ccCtxObservation) {
		for i, obs := range observations {
			if obs.Err != "" {
				h.t.Fatalf("%s[%d] received a cancelled context: %s", obs.Call, i, obs.Err)
			}
			if !obs.HasDeadline {
				h.t.Fatalf("%s[%d] has no deadline; the evidence write must be bounded", obs.Call, i)
			}
			remaining := time.Duration(obs.RemainingMS) * time.Millisecond
			if remaining <= 0 || remaining > ccEvidenceWriteBudget {
				h.t.Fatalf("%s[%d] remaining = %s; want live deadline within the evidence write budget (%s)", obs.Call, i, remaining, ccEvidenceWriteBudget)
			}
		}
	}
	check(committed)
	check(appended)
	for _, obs := range appended {
		if obs.RecordKind == string(controlledchange.EventEvidenceAppended) {
			sawEvidence = true
		}
	}
	if !sawEvidence {
		h.t.Fatalf("no evidence.appended record reached the real PostgreSQL store: %+v", appended)
	}
}

// ccPersistedEvidence is one decoded cc_evidence row read back by direct SQL.
type ccPersistedEvidence struct {
	Sequence      int64  `json:"sequence"`
	Kind          string `json:"kind"`
	RecordSHA256  string `json:"record_sha256"`
	Outcome       string `json:"outcome"`
	AttemptID     string `json:"attempt_id"`
	ResultSHA256  string `json:"result_sha256"`
	CandidateZero bool   `json:"candidate_zero"`
}

func (h *ccCancelHarness) readCommittedRows() []ccPersistedEvidence {
	h.t.Helper()
	rows, err := h.p.pool.Query(h.ctx, `SELECT sequence, kind, record_sha256, record::text
		FROM agent.cc_evidence WHERE scope = $1 AND task_id = $2 AND generation = $3 ORDER BY sequence ASC`,
		h.scope, h.taskID, h.task.Generation)
	if err != nil {
		h.t.Fatalf("direct SQL read cc_evidence: %v", err)
	}
	defer rows.Close()
	out := make([]ccPersistedEvidence, 0, 2)
	for rows.Next() {
		var sequence int64
		var kind, columnSHA, raw string
		if err := rows.Scan(&sequence, &kind, &columnSHA, &raw); err != nil {
			h.t.Fatalf("scan cc_evidence row: %v", err)
		}
		var record controlledchange.EvidenceRecord
		if err := json.Unmarshal([]byte(raw), &record); err != nil {
			h.t.Fatalf("decode persisted evidence record: %v", err)
		}
		if columnSHA == "" || columnSHA != record.RecordSHA256 {
			h.t.Fatalf("cc_evidence record_sha256 column %q differs from record digest %q", columnSHA, record.RecordSHA256)
		}
		var result m3verify.Result
		if err := json.Unmarshal(record.Document, &result); err != nil {
			h.t.Fatalf("decode persisted verification document: %v", err)
		}
		if record.Digest != result.ResultSHA256 {
			h.t.Fatalf("persisted evidence digest %q differs from document result_sha256 %q", record.Digest, result.ResultSHA256)
		}
		out = append(out, ccPersistedEvidence{
			Sequence: sequence, Kind: kind, RecordSHA256: record.RecordSHA256, Outcome: string(result.Outcome),
			AttemptID: result.AttemptID, ResultSHA256: result.ResultSHA256, CandidateZero: result.Candidate == (m3workspace.CandidateKey{}),
		})
	}
	if err := rows.Err(); err != nil {
		h.t.Fatalf("iterate cc_evidence rows: %v", err)
	}
	return out
}

// evidenceFactSeqs reads the evidence.recorded journal facts correlated with
// the task generation's case stream (the transaction writes both the row and
// the fact).
func (h *ccCancelHarness) evidenceFactSeqs() []int64 {
	h.t.Helper()
	rows, err := h.p.pool.Query(h.ctx, `SELECT f.seq
		FROM agent.journal_streams s JOIN agent.journal_facts f ON f.stream_id = s.stream_id
		WHERE s.kind = 'case' AND s.scope = $1 AND s.external_key = $2 AND f.kind = 'evidence.recorded'
		ORDER BY f.seq ASC`, h.scope, journal.TaskCaseExternalKey(h.taskID, h.task.Generation))
	if err != nil {
		h.t.Fatalf("direct SQL read correlated journal facts: %v", err)
	}
	defer rows.Close()
	var seqs []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			h.t.Fatalf("scan journal fact seq: %v", err)
		}
		seqs = append(seqs, seq)
	}
	if err := rows.Err(); err != nil {
		h.t.Fatalf("iterate journal fact rows: %v", err)
	}
	return seqs
}

func (h *ccCancelHarness) logEvidence(name string, committed, appended []ccCtxObservation, rows []ccPersistedEvidence, factSeqs []int64) {
	h.t.Helper()
	payload, err := json.Marshal(map[string]any{
		"scenario": name, "task_id": h.taskID, "generation": h.task.Generation,
		"interface_capture": map[string]any{"layer": "controlledchange.Store/EvidenceReader decorator over real *pgstore.ChangeStore", "committed_evidence": committed, "append": appended},
		"sql_readback":      map[string]any{"query": "SELECT sequence, kind, record_sha256, record::text FROM agent.cc_evidence WHERE scope=$1 AND task_id=$2 AND generation=$3 ORDER BY sequence ASC", "rows": rows},
		"correlated_facts":  map[string]any{"query": "SELECT f.seq FROM agent.journal_streams s JOIN agent.journal_facts f ON f.stream_id=s.stream_id WHERE s.kind='case' AND s.external_key=$1 AND f.kind='evidence.recorded' ORDER BY f.seq ASC", "external_key": journal.TaskCaseExternalKey(h.taskID, h.task.Generation), "seqs": factSeqs},
	})
	if err != nil {
		h.t.Fatalf("encode evidence log: %v", err)
	}
	h.t.Logf("CC_CANCEL_CTX_EVIDENCE %s", payload)
}

// TestCCStoreCancelledVerifyCapturesPerCallContextAndPersists drives branch 1:
// a live verification is cancelled by the verifier after it returns a cancelled
// result. The real PG adapter must commit the cancelled attempt over the prior
// passed one, and every CommittedEvidence/Append call on the way must receive a
// live, bounded ctx at the Store interface boundary over the real PostgreSQL
// store.
func TestCCStoreCancelledVerifyCapturesPerCallContextAndPersists(t *testing.T) {
	verifier := &ccCancelOnSecondVerify{}
	h := newCCCancelHarness(t, verifier, nil)
	h.priorPassed()
	requestCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	verifier.arm(cancel)

	latest, err := h.service.Verify(requestCtx, h.taskID, "attempt-cancelled", "host")
	if err != nil {
		t.Fatalf("cancelled Verify must still record its result: %v", err)
	}
	if latest == nil || latest.Outcome != m3verify.OutcomeCancelled || latest.AttemptID != "attempt-cancelled" {
		t.Fatalf("cancelled Verify = %+v; want cancelled attempt-cancelled", latest)
	}
	if requestCtx.Err() == nil {
		t.Fatal("request context was not cancelled; the scenario did not exercise the detached write")
	}
	committed, appended := h.recorder.takeObserved()
	h.requireLiveBounded(committed, appended)

	rows := h.readCommittedRows()
	facts := h.evidenceFactSeqs()
	if len(rows) != 2 || len(facts) != 2 {
		t.Fatalf("persisted evidence rows=%d correlated evidence.recorded facts=%d; want 2 and 2", len(rows), len(facts))
	}
	if rows[0].Outcome != string(m3verify.OutcomePassed) || rows[0].AttemptID != "attempt-passed" || rows[0].CandidateZero {
		t.Fatalf("row 1 = %+v; want the earlier passed attempt preserved for a bound candidate", rows[0])
	}
	if rows[1].Outcome != string(m3verify.OutcomeCancelled) || rows[1].AttemptID != "attempt-cancelled" || rows[1].CandidateZero {
		t.Fatalf("row 2 = %+v; want the latest cancelled attempt bound to the candidate", rows[1])
	}
	if rows[1].ResultSHA256 != latest.ResultSHA256 {
		t.Fatalf("persisted cancelled result_sha256 = %q; returned %q", rows[1].ResultSHA256, latest.ResultSHA256)
	}

	// Independent readback through the real ChangeStore (not the decorator).
	durable, found, err := h.store.CommittedEvidence(h.ctx, h.taskID, h.task.Generation)
	if err != nil || !found || len(durable) != 2 {
		t.Fatalf("real ChangeStore.CommittedEvidence = %d rows, found=%v, err=%v; want 2", len(durable), found, err)
	}
	if durable[1].RecordSHA256 != rows[1].RecordSHA256 || durable[1].Digest != rows[1].ResultSHA256 {
		t.Fatalf("real readback record %+v does not match SQL row %+v", durable[1], rows[1])
	}
	h.logEvidence("verifier-returned-cancelled", committed, appended, rows, facts)
}

// TestCCStoreCancelledCandidateReadRecordsNotRunWithBoundedWrite drives branch 2:
// the host cancels while the candidate is being read, so no verifier result
// exists. recordCancelledVerify must still persist the zero-binding not_run
// attempt through live, bounded CommittedEvidence/Append calls on the real PG
// store and return ErrRequestCancelled.
func TestCCStoreCancelledCandidateReadRecordsNotRunWithBoundedWrite(t *testing.T) {
	verifier := &ccCancelOnSecondVerify{}
	var cancelWorkspace *ccCancelOnCandidateWorkspace
	h := newCCCancelHarness(t, verifier, func(base *ccTestWorkspace) controlledchange.Workspace {
		cancelWorkspace = &ccCancelOnCandidateWorkspace{ccTestWorkspace: base}
		return cancelWorkspace
	})
	h.priorPassed()
	requestCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancelWorkspace.arm(cancel)

	latest, err := h.service.Verify(requestCtx, h.taskID, "attempt-cancel-before-read", "host")
	if !errors.Is(err, controlledchange.ErrRequestCancelled) {
		t.Fatalf("candidate-read cancelled Verify error = %v; want ErrRequestCancelled", err)
	}
	if latest == nil || latest.Outcome != m3verify.OutcomeNotRun || latest.AttemptID != "attempt-cancel-before-read" {
		t.Fatalf("recordCancelledVerify result = %+v; want not_run attempt-cancel-before-read", latest)
	}
	if latest.Candidate != (m3workspace.CandidateKey{}) {
		t.Fatalf("not_run attempt carried a candidate binding: %+v", latest.Candidate)
	}
	committed, appended := h.recorder.takeObserved()
	h.requireLiveBounded(committed, appended)

	rows := h.readCommittedRows()
	facts := h.evidenceFactSeqs()
	if len(rows) != 2 || len(facts) != 2 {
		t.Fatalf("persisted evidence rows=%d correlated evidence.recorded facts=%d; want 2 and 2", len(rows), len(facts))
	}
	if rows[0].Outcome != string(m3verify.OutcomePassed) || rows[0].AttemptID != "attempt-passed" {
		t.Fatalf("row 1 = %+v; want the earlier passed attempt preserved", rows[0])
	}
	if rows[1].Outcome != string(m3verify.OutcomeNotRun) || rows[1].AttemptID != "attempt-cancel-before-read" || !rows[1].CandidateZero {
		t.Fatalf("row 2 = %+v; want the latest not_run attempt with a zero candidate binding", rows[1])
	}
	if rows[1].ResultSHA256 != latest.ResultSHA256 {
		t.Fatalf("persisted not_run result_sha256 = %q; returned %q", rows[1].ResultSHA256, latest.ResultSHA256)
	}
	durable, found, err := h.store.CommittedEvidence(h.ctx, h.taskID, h.task.Generation)
	if err != nil || !found || len(durable) != 2 || durable[1].RecordSHA256 != rows[1].RecordSHA256 {
		t.Fatalf("real ChangeStore.CommittedEvidence = %d rows, found=%v, err=%v; want 2 matching the SQL row", len(durable), found, err)
	}
	h.logEvidence("candidate-read-cancelled", committed, appended, rows, facts)
}
