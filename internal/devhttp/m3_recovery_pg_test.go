// SPDX-License-Identifier: Apache-2.0

package devhttp

// PostgreSQL + real git worktree acceptance proofs for the C4 minimal run
// recovery: a new owner epoch reattaches open tasks, a recovered task GET is
// side-effect free, an explicit continue creates a successor run whose next
// model request replays the predecessor's controlled history, and an
// unrecoverable task stays open with an explicit recovery_unavailable gap.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/journalaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// recoveryStubModel is a deterministic model seam that records every request it
// receives (including the complete replayed tool-batch history).
type recoveryStubModel struct {
	mu       sync.Mutex
	calls    int
	generate func(call int, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error)
	requests []runflow.GenerateRequest
	identity *runflow.ModelIdentity
}

func (m *recoveryStubModel) Generate(ctx context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.mu.Lock()
	call := m.calls
	m.calls++
	copied := req
	copied.ToolBatches = append([]runflow.ToolBatchSummary(nil), req.ToolBatches...)
	m.requests = append(m.requests, copied)
	fn := m.generate
	m.mu.Unlock()
	if fn == nil {
		return runflow.GenerateResult{}, errors.New("recoveryStubModel: no generate function")
	}
	return fn(call, req, emit)
}

// ModelIdentity gives the recovery stub the transport identity required for a
// journal-backed controlled run binding.
func (m *recoveryStubModel) ModelIdentity() runflow.ModelIdentity {
	if m.identity != nil {
		return *m.identity
	}
	return runflow.ModelIdentity{RequestedModel: "recovery-test-model", Protocol: runflow.ModelProtocolOpenAIChat}
}

var _ runflow.ModelIdentitySource = (*recoveryStubModel)(nil)

func (m *recoveryStubModel) snapshot() (calls int, requests []runflow.GenerateRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls, append([]runflow.GenerateRequest(nil), m.requests...)
}

// recoveryCrashJournal simulates a lost journal connection at the exact clean
// checkpoint: the second model.dispatched fact (and every later Record) fails
// before it is written, so the stream ends at its settled tool batch with no
// in-flight dispatch and no terminal fact. The new owner's RecoverOpen later
// closes it as unknown(interrupted).
type recoveryCrashJournal struct {
	journal.Journal
	delegate *pgstore.JournalStore
	failed   atomic.Bool
}

func (j *recoveryCrashJournal) RunStream(ctx context.Context, scope sessioninput.Scope, runID runflow.RunID) (journal.StreamRef, error) {
	return j.delegate.RunStream(ctx, scope, runID)
}

func (j *recoveryCrashJournal) FinishUnknown(ctx context.Context, fence journal.OwnerFence, stream journal.StreamRef, out journal.Outcome) (journal.FinishResult, error) {
	return j.delegate.FinishUnknown(ctx, fence, stream, out)
}

func (j *recoveryCrashJournal) Record(ctx context.Context, fence journal.OwnerFence, stream journal.StreamRef, op journal.OpKey, facts ...journal.FactDraft) (journal.CommitResult, error) {
	if j.failed.Load() {
		return journal.CommitResult{}, errors.New("injected lost journal connection")
	}
	for _, fact := range facts {
		if fact.Kind != journal.FactModelDispatched {
			continue
		}
		if payload, ok := fact.Payload.(map[string]any); ok {
			if attempt, _ := payload["attempt"].(int); attempt >= 2 {
				j.failed.Store(true)
				return journal.CommitResult{}, errors.New("injected lost journal connection before the second dispatch")
			}
		}
	}
	return j.delegate.Record(ctx, fence, stream, op, facts...)
}

// thinkingToolCallModel returns one controlled reasoning tool-call round.
func thinkingToolCallModel(t *testing.T) *recoveryStubModel {
	t.Helper()
	return &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if call == 0 {
			if err := emit("checking the readme"); err != nil {
				return runflow.GenerateResult{}, err
			}
			return runflow.GenerateResult{
				Text: "checking the readme", FinishReason: "tool_calls",
				ToolCalls: []runflow.ToolCall{{
					ToolCallID: "call-rec-1", Tool: "read_file",
					Arguments: json.RawMessage(`{"path":"readme.txt"}`),
				}},
				ReasoningContent: "recovery reasoning one", ReasoningPresent: true,
				ReasoningProvenance: runflow.ReasoningProvenanceProvider,
			}, nil
		}
		return runflow.GenerateResult{}, errors.New("thinkingToolCallModel: unexpected second model call")
	}}
}

// finalReasoningModel records the request of the successor run and completes it
// with a final controlled reasoning reply.
func finalReasoningModel() *recoveryStubModel {
	return &recoveryStubModel{generate: func(_ int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if err := emit("continued after recovery"); err != nil {
			return runflow.GenerateResult{}, err
		}
		return runflow.GenerateResult{
			Text: "continued after recovery", FinishReason: "stop",
			ReasoningContent: "recovery reasoning two", ReasoningPresent: true,
			ReasoningProvenance: runflow.ReasoningProvenanceProvider,
		}, nil
	}}
}

// blockingAfterToolModel returns one controlled reasoning tool-call round and
// then blocks inside the second model call, so model.dispatched(attempt=2) is
// already committed without a reply: the unclean in-flight-dispatch checkpoint.
func blockingAfterToolModel(block <-chan struct{}) *recoveryStubModel {
	return &recoveryStubModel{generate: func(call int, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
		if call == 0 {
			return runflow.GenerateResult{
				Text: "checking the readme", FinishReason: "tool_calls",
				ToolCalls: []runflow.ToolCall{{
					ToolCallID: "call-rec-1", Tool: "read_file",
					Arguments: json.RawMessage(`{"path":"readme.txt"}`),
				}},
				ReasoningContent: "recovery reasoning one", ReasoningPresent: true,
				ReasoningProvenance: runflow.ReasoningProvenanceProvider,
			}, nil
		}
		<-block
		return runflow.GenerateResult{}, errors.New("blocked model released")
	}}
}

// newM3RecoveryPGEnv builds one enabled M3 host over the shared real PostgreSQL
// authority and an existing real repository/worktree base, mimicking a new
// process of the same scope: it acquires the next owner epoch, runs the same
// RecoverOpen the binary does before NewHandler, then builds the handler.
// m3RecoveryHost keeps the concrete handler of one simulated host process so a
// test can reach the task-bound run service (to exercise the kernel API) in
// addition to the HTTP surface.
type m3RecoveryHost struct {
	*m3JournalPGContext
	h   *handler
	cap *fixtureCapabilityAuthorizer
}

func newM3RecoveryPGEnv(t *testing.T, model runflow.Model, scope sessioninput.Scope,
	repo, baseline, base string, thinking runflow.ThinkingSnapshot, counters *atomic.Int64, crashAtSecondDispatch bool,
) *m3RecoveryHost {
	t.Helper()
	dsn := m3JournalPGSkip(t)
	ctx := context.Background()
	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		t.Fatalf("pgstore.NewPool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Connect(ctx); err != nil {
		t.Fatalf("pgstore Connect: %v", err)
	}
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("pgstore Migrate: %v", err)
	}
	raw, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(raw.Close)
	ensureM3JournalPartition(t, raw, time.Now().UTC())
	projector := &switchableJournalProjector{inner: journalaudit.New(signallog.NewWriter(pool))}
	js := pgstore.NewJournal(pool,
		pgstore.WithProjector(projector),
		pgstore.WithLegacyMirror(),
		pgstore.WithOwnerHealthInterval(20*time.Millisecond),
		pgstore.WithOutboxBackoff(func(int) time.Duration { return 0 }),
	)
	// The test explicitly closes the previous host's journal before building
	// this one; this cleanup is idempotent.
	t.Cleanup(func() { _ = js.Close() })
	fence, err := js.AcquireOwner(ctx, string(scope))
	if err != nil {
		t.Fatalf("AcquireOwner(access scope): %v", err)
	}
	hostFence, err := js.AcquireOwner(ctx, M3PolicyHostScope)
	if err != nil {
		t.Fatalf("AcquireOwner(host scope): %v", err)
	}
	// Production startup order: buildRunService calls runService.Recover ->
	// journal.RecoverOpen before the M3 handler is built.
	if _, err := js.RecoverOpen(ctx, fence, time.Now().UTC()); err != nil {
		t.Fatalf("RecoverOpen: %v", err)
	}
	changeStore, err := pgstore.NewChangeStore(pool, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	reader := pool.NewStore()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	verifier := m3verify.New(nil)
	reviewer := m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept)
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, scope, time.Now().Add(time.Hour)))
	cfg.Reviews = reader
	var runJournal journal.Journal = js
	if crashAtSecondDispatch {
		runJournal = &recoveryCrashJournal{Journal: js, delegate: js}
	}
	var toolCalls *atomic.Int64
	if counters != nil {
		toolCalls = counters
	} else {
		toolCalls = &atomic.Int64{}
	}
	capability := &fixtureCapabilityAuthorizer{}
	cfg.M3 = &M3HostConfig{
		Host: host, TargetRepo: repo, Verifier: verifier,
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:       reviewer, RunModel: model, Thinking: thinking,
		RunCounters:      runflow.Counters{ToolCalls: toolCalls},
		Capability:       capability,
		CapabilityCaller: testTrustedCaller(),
		Journal: &M3JournalConfig{
			Journal: runJournal, Store: changeStore, RunReader: reader, CaseStreams: js,
			EnsureCaseStream: changeStore, Fence: fence, HostFence: hostFence,
			EnsureRunSession: changeStore.EnsureRunSession,
		},
	}
	impl, httpHandler, err := newHandlerRuntime(cfg)
	if err != nil {
		t.Fatalf("NewHandler(recovery host): %v", err)
	}
	env := &m3TestEnv{handler: httpHandler, repo: repo, baseline: baseline, base: base, verifier: verifier, reviewer: reviewer}
	return &m3RecoveryHost{cap: capability, m3JournalPGContext: &m3JournalPGContext{
		pool: pool, raw: raw, js: js, store: changeStore, reader: reader, project: projector,
		scope: scope, fence: fence, hostFence: hostFence, env: env, cfg: cfg,
	}, h: impl}
}

// waitRecoveryRunFact waits until a run stream of the scope has a committed fact
// of kind.
func waitRecoveryRunFact(t *testing.T, raw *pgxpool.Pool, scope, kind string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := raw.QueryRow(context.Background(), `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id = f.stream_id
			WHERE s.kind = 'run' AND s.scope = $1 AND f.kind = $2`, scope, kind).Scan(&n); err == nil && n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("run fact %s was not committed in time", kind)
}

// recoveryRunFactsSnapshot returns the exact committed facts of one run stream.
func recoveryRunFactsSnapshot(t *testing.T, raw *pgxpool.Pool, streamID string) string {
	t.Helper()
	rows, err := raw.Query(context.Background(), `SELECT seq || ':' || kind || ':' || payload::text
		FROM agent.journal_facts WHERE stream_id = $1::uuid ORDER BY seq ASC`, streamID)
	if err != nil {
		t.Fatalf("snapshot run facts: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatalf("scan run fact snapshot: %v", err)
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// TestJournalPGM3RecoveryContinueAfterRestart proves the core C4 flow on real
// PostgreSQL and a real git worktree: open task -> controlled reasoning tool
// round at a clean checkpoint -> owner epoch advances (new host) -> recovered
// task GET is found without any task.closed write -> explicit continue creates
// a new-epoch successor run whose next model request replays the predecessor's
// complete reasoning_content, tool calls and paired tool results -> old stream
// is byte-for-byte unchanged.
func TestJournalPGM3RecoveryContinueAfterRestart(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("ej3-recover-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}

	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, thinking, nil, true)
	taskID := fmt.Sprintf("recover-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	started := m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme")
	oldRunID := runIDOf(t, started)
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	var oldStreamID, oldTraceID string
	if err := pgA.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind='run' AND run_id=$1::uuid`, oldRunID).Scan(&oldStreamID, &oldTraceID); err != nil {
		t.Fatalf("read old run stream: %v", err)
	}
	epochA := pgA.fence.Epoch
	// Simulate the old process disappearing at the clean checkpoint: release the
	// owner session lock; the blocked model goroutine never writes again.
	pgA.close()

	modelB := finalReasoningModel()
	var toolCallsB atomic.Int64
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, &toolCallsB, false)
	if pgB.fence.Epoch != epochA+1 {
		t.Fatalf("new owner epoch = %d; want %d", pgB.fence.Epoch, epochA+1)
	}
	// The old active run stream was closed by the system RecoverOpen path and
	// stays owned by the old epoch.
	var state string
	var oldEpoch int64
	if err := pgB.raw.QueryRow(ctx, `SELECT state, owner_epoch FROM agent.journal_streams WHERE stream_id=$1::uuid`, oldStreamID).Scan(&state, &oldEpoch); err != nil {
		t.Fatalf("read recovered old run: %v", err)
	}
	if state != string(journal.StateUnknown) || oldEpoch != epochA {
		t.Fatalf("old run state/epoch = %s/%d; want unknown/%d", state, oldEpoch, epochA)
	}
	// RecoverOpen appended the terminal run.unknown(interrupted) to the old
	// stream. From here on the old stream must never change again.
	oldFacts := recoveryRunFactsSnapshot(t, pgB.raw, oldStreamID)
	// Expected binding (not self-compared): the controlled input.accepted fact
	// pins the recovery stub's requested model + protocol, thinking mode/effort,
	// host tool-definition digest and prompt version, and its digest matches.
	oldFactViews := loadM3PGFacts(t, pgB.raw, oldStreamID)
	inputAccepted := m3PGFactByKind(t, oldFactViews, string(journal.FactInputAccepted))
	if len(inputAccepted) != 1 {
		t.Fatalf("input.accepted facts = %d; want 1", len(inputAccepted))
	}
	accepted := inputAccepted[0].Payload
	toolDigest, _ := accepted["tool_defs_digest"].(string)
	expectedBinding := runflow.ModelBinding{
		RequestedModel: "recovery-test-model", Protocol: runflow.ModelProtocolOpenAIChat,
		ThinkingMode: runflow.ThinkingEnabled, ReasoningEffort: runflow.ReasoningEffortHigh,
		ToolDefinitionsDigest: toolDigest, PromptVersion: runflow.ModelPromptVersionV1,
	}
	if err := expectedBinding.Validate(); err != nil {
		t.Fatalf("expected binding is invalid: %v (tool digest %q)", err, toolDigest)
	}
	if accepted["model"] != expectedBinding.RequestedModel || accepted["protocol_version"] != expectedBinding.Protocol ||
		accepted["thinking_mode"] != string(expectedBinding.ThinkingMode) ||
		accepted["reasoning_effort"] != string(expectedBinding.ReasoningEffort) ||
		accepted["prompt_version"] != expectedBinding.PromptVersion || toolDigest == "" ||
		accepted["binding_digest"] != expectedBinding.Digest() {
		t.Fatalf("input.accepted binding = %v; want the expected recovery model binding (digest %s)", accepted, expectedBinding.Digest())
	}
	// Recovered task GET is found and writes nothing durable.
	closedBefore := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_facts WHERE kind='task.closed'`)
	rec := do(t, pgB.env.handler, http.MethodGet, "/m3/tasks/"+taskID, "")
	assertStatus(t, rec, http.StatusOK)
	if body := decodeBody(t, rec); body["outcome"] != "found" {
		t.Fatalf("recovered GET outcome = %v; want found", body["outcome"])
	}
	if closedAfter := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_facts WHERE kind='task.closed'`); closedAfter != closedBefore {
		t.Fatalf("recovered GET wrote task.closed: %d -> %d", closedBefore, closedAfter)
	}
	// Explicit continue creates the successor run in the new epoch.
	cont := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-1"}`)
	assertStatus(t, cont, http.StatusCreated)
	contBody := decodeBody(t, cont)
	newRunID := runIDOf(t, contBody)
	if newRunID == oldRunID || newRunID == "" {
		t.Fatalf("successor run id = %q; want a new run id distinct from %q", newRunID, oldRunID)
	}
	// Retrying the same operation_id after LatestRunID has already moved to the
	// successor must replay the exact same successor (200 replayed), not fail
	// with not_latest_run and not create a second run stream.
	retry := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-1"}`)
	assertStatus(t, retry, http.StatusOK)
	retryBody := decodeBody(t, retry)
	if retryBody["outcome"] != "replayed" || runIDOf(t, retryBody) != newRunID {
		t.Fatalf("continue retry = %v; want outcome replayed with the same successor %s", retryBody, newRunID)
	}
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); n != 2 {
		t.Fatalf("run streams after idempotent continue retry = %d; want 2 (predecessor + one successor)", n)
	}
	if handle := pgB.h.m3live.handle(taskID); handle == nil || handle.run == nil || handle.run.watcherCount() != 1 {
		t.Fatalf("continue replay registered a duplicate watcher (handle=%v)", handle)
	}
	// Wait for the successor to complete.
	deadline := time.Now().Add(30 * time.Second)
	for {
		var st string
		if err := pgB.raw.QueryRow(ctx, `SELECT state FROM agent.journal_streams WHERE kind='run' AND run_id=$1::uuid`, newRunID).Scan(&st); err == nil &&
			(st == string(journal.StateCompleted) || st == string(journal.StateFailed) || st == string(journal.StateStopped) || st == string(journal.StateUnknown)) {
			if st != string(journal.StateCompleted) {
				t.Fatalf("successor terminal state = %s; want completed", st)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("successor run did not reach a terminal state in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The next model request carried the predecessor's complete controlled
	// history: assistant text, verbatim reasoning_content and paired tool results.
	calls, requests := modelB.snapshot()
	if calls != 1 || len(requests) != 1 {
		t.Fatalf("successor model calls = %d; want 1", calls)
	}
	req := requests[0]
	if req.Round != 1 {
		t.Fatalf("successor model round = %d; want 1 (continued after predecessor round 0)", req.Round)
	}
	if len(req.ToolBatches) != 1 {
		t.Fatalf("successor model ToolBatches = %d; want 1 predecessor batch", len(req.ToolBatches))
	}
	batch := req.ToolBatches[0]
	if batch.Text != "checking the readme" || batch.ReasoningContent != "recovery reasoning one" ||
		!batch.ReasoningPresent || batch.ReasoningProvenance != runflow.ReasoningProvenanceProvider {
		t.Fatalf("successor model batch = %+v; want predecessor text + verbatim reasoning", batch)
	}
	if len(batch.Calls) != 1 || batch.Calls[0].ToolCallID != "call-rec-1" || batch.Calls[0].Tool != "read_file" ||
		string(batch.Calls[0].Arguments) != `{"path":"readme.txt"}` ||
		len(batch.Results) != 1 || batch.Results[0].ToolCallID != "call-rec-1" {
		t.Fatalf("successor model batch calls/results = %+v / %+v; want the pair preserved", batch.Calls, batch.Results)
	}
	if got := toolCallsB.Load(); got != 0 {
		t.Fatalf("successor executed %d tool calls; settled predecessor tools must not be re-executed", got)
	}
	// Old stream facts are byte-for-byte unchanged; the successor is a separate
	// run stream with run.resumed lineage in the new owner epoch.
	if after := recoveryRunFactsSnapshot(t, pgB.raw, oldStreamID); after != oldFacts {
		t.Fatalf("continue modified the old run stream facts")
	}
	var newStreamID, newTraceID string
	var newEpoch int64
	if err := pgB.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text, owner_epoch FROM agent.journal_streams
		WHERE kind='run' AND run_id=$1::uuid`, newRunID).Scan(&newStreamID, &newTraceID, &newEpoch); err != nil {
		t.Fatalf("read successor run stream: %v", err)
	}
	if newStreamID == oldStreamID || newEpoch != pgB.fence.Epoch {
		t.Fatalf("successor stream=%s epoch=%d; want a new stream of epoch %d", newStreamID, newEpoch, pgB.fence.Epoch)
	}
	newFacts := loadM3PGFacts(t, pgB.raw, newStreamID)
	resumed := m3PGFactByKind(t, newFacts, string(journal.FactRunResumed))
	if len(resumed) != 1 || resumed[0].Payload["from_run_id"] != oldRunID ||
		resumed[0].Payload["from_stream_id"] != oldStreamID ||
		resumed[0].Payload["from_rounds"] != float64(1) {
		t.Fatalf("run.resumed lineage = %+v; want predecessor run/stream/rounds", resumed)
	}
	if newTraceID == oldTraceID {
		t.Fatalf("successor joined the old trace %s; want a current-epoch trace", oldTraceID)
	}
	// The current-epoch continuation trace's first outbox signal inherits the
	// previous trace's last outbox signal through v13 parent_signal_id.
	var parent0, lastOld string
	if err := pgB.raw.QueryRow(ctx, `SELECT COALESCE(parent_signal_id::text,'') FROM agent.journal_outbox
		WHERE trace_id=$1::uuid ORDER BY ordinal ASC LIMIT 1`, newTraceID).Scan(&parent0); err != nil {
		t.Fatalf("read successor trace first outbox parent: %v", err)
	}
	if err := pgB.raw.QueryRow(ctx, `SELECT COALESCE((SELECT signal_id::text FROM agent.journal_outbox
		WHERE trace_id=$1::uuid ORDER BY ordinal DESC LIMIT 1), '')`, oldTraceID).Scan(&lastOld); err != nil {
		t.Fatalf("read old trace last outbox signal: %v", err)
	}
	if lastOld != "" && parent0 == "" {
		t.Fatalf("successor trace first outbox row has no cross-epoch parent; want old trace tail %s", lastOld)
	}
}

// TestJournalPGM3RecoveryUnavailableWithoutAbandon proves an unrecoverable open
// task (worktree removed while the task was open) stays open, reports the
// explicit recovery_unavailable gap with no task.closed write, and is not
// continued.
func TestJournalPGM3RecoveryUnavailableWithoutAbandon(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("ej3-recover-miss-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingDisabled}
	pgA := newM3RecoveryPGEnv(t, runflow.NewFakeModel(), scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("recover-miss-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	var worktree, sessionID string
	if err := pgA.raw.QueryRow(ctx, `SELECT payload->>'worktree_dir', payload->>'run_session_id' FROM agent.journal_facts
		WHERE kind='task.opened' AND payload->>'task_id'=$1 ORDER BY at DESC LIMIT 1`, taskID).Scan(&worktree, &sessionID); err != nil {
		t.Fatalf("read persisted task locator: %v", err)
	}
	if worktree == "" || sessionID == "" {
		t.Fatalf("task.opened locator worktree=%q session=%q; want both persisted", worktree, sessionID)
	}
	pgA.close()
	if err := os.RemoveAll(worktree); err != nil {
		t.Fatalf("remove worktree for the unavailable arm: %v", err)
	}
	closedBefore := m3PGCount(t, pgA.raw, `SELECT count(*) FROM agent.journal_facts WHERE kind='task.closed'`)
	pgB := newM3RecoveryPGEnv(t, finalReasoningModel(), scope, repo, baseline, base, thinking, nil, false)
	rec := do(t, pgB.env.handler, http.MethodGet, "/m3/tasks/"+taskID, "")
	assertStatus(t, rec, http.StatusServiceUnavailable)
	body := decodeBody(t, rec)
	gap := object(t, body, "gap")
	if body["outcome"] != "gap" || gap["reason"] != "recovery_unavailable" || gap["detail"] != "worktree_missing" {
		t.Fatalf("unrecoverable task GET body = %v; want gap recovery_unavailable/worktree_missing", body)
	}
	if closedAfter := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_facts WHERE kind='task.closed'`); closedAfter != closedBefore {
		t.Fatalf("recovery_unavailable GET wrote task.closed: %d -> %d", closedBefore, closedAfter)
	}
	if n := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.cc_tasks WHERE scope=$1 AND task_id=$2 AND state='open'`, string(scope), taskID); n != 1 {
		t.Fatalf("unrecoverable task open rows = %d; want 1 (durable facts untouched)", n)
	}
}

// TestJournalPGM3ContinueRejectsUncleanCheckpoint proves a predecessor whose
// clean boundary has an in-flight model dispatch (dispatched without a reply)
// is refused with the closed unclean_checkpoint class: no successor stream is
// created and the successor model is never called.
func TestJournalPGM3ContinueRejectsUncleanCheckpoint(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	scope := sessioninput.Scope(fmt.Sprintf("ej3-unclean-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	thinking := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	pgA := newM3RecoveryPGEnv(t, blockingAfterToolModel(block), scope, repo, baseline, base, thinking, nil, false)
	taskID := fmt.Sprintf("unclean-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	deadline := time.Now().Add(30 * time.Second)
	for {
		var n int
		if err := pgA.raw.QueryRow(ctx, `SELECT count(*) FROM agent.journal_facts f
			JOIN agent.journal_streams s ON s.stream_id=f.stream_id
			WHERE s.kind='run' AND s.scope=$1 AND f.kind=$2`, string(scope), string(journal.FactModelDispatched)).Scan(&n); err == nil && n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second model.dispatched fact was not committed in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
	pgA.close()
	modelB := finalReasoningModel()
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, thinking, nil, false)
	runsBefore := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	rec := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-unclean"}`)
	assertStatus(t, rec, http.StatusConflict)
	if refusal := object(t, decodeBody(t, rec), "refusal"); refusal["reason"] != "unclean_checkpoint" {
		t.Fatalf("unclean continue refusal = %v; want reason unclean_checkpoint", refusal)
	}
	if runsAfter := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); runsAfter != runsBefore {
		t.Fatalf("unclean continue created run streams: %d -> %d", runsBefore, runsAfter)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("unclean continue called the successor model %d times; want 0", calls)
	}
}

// TestJournalPGM3ContinueRejectsBindingMismatch proves a successor host whose
// model/thinking binding differs from the persisted history is refused with
// binding_mismatch: the old reasoning is never replayed under a disabled or
// otherwise changed configuration and no successor stream is created.
func TestJournalPGM3ContinueRejectsBindingMismatch(t *testing.T) {
	m3JournalPGSkip(t)
	scope := sessioninput.Scope(fmt.Sprintf("ej3-bind-%d", time.Now().UnixNano()))
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	enabled := runflow.ThinkingSnapshot{Mode: runflow.ThinkingEnabled, Effort: runflow.ReasoningEffortHigh}
	pgA := newM3RecoveryPGEnv(t, thinkingToolCallModel(t), scope, repo, baseline, base, enabled, nil, true)
	taskID := fmt.Sprintf("binding-task-%x", time.Now().UnixNano())
	m3HostOpen(t, pgA.env.handler, "", taskID, baseline, []string{"readme.txt"})
	oldRunID := runIDOf(t, m3RunStart(t, pgA.env.handler, taskID, "turn-op-1", "inspect the readme"))
	waitRecoveryRunFact(t, pgA.raw, string(scope), string(journal.FactToolBatchSettled))
	pgA.close()
	disabled := runflow.ThinkingSnapshot{Mode: runflow.ThinkingDisabled}
	modelB := finalReasoningModel()
	pgB := newM3RecoveryPGEnv(t, modelB, scope, repo, baseline, base, disabled, nil, false)
	runsBefore := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope))
	rec := do(t, pgB.env.handler, http.MethodPost, "/m3/tasks/"+taskID+"/runs/"+oldRunID+"/continue", `{"operation_id":"continue-op-bind"}`)
	assertStatus(t, rec, http.StatusConflict)
	if refusal := object(t, decodeBody(t, rec), "refusal"); refusal["reason"] != "binding_mismatch" {
		t.Fatalf("binding mismatch refusal = %v; want reason binding_mismatch", refusal)
	}
	if runsAfter := m3PGCount(t, pgB.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(scope)); runsAfter != runsBefore {
		t.Fatalf("binding mismatch continue created run streams: %d -> %d", runsBefore, runsAfter)
	}
	if calls, _ := modelB.snapshot(); calls != 0 {
		t.Fatalf("binding mismatch continue called the successor model %d times; want 0", calls)
	}
}
