// SPDX-License-Identifier: Apache-2.0

package devhttp

// PostgreSQL-gated EJ-3 acceptance proofs. Each test opens its own scope in
// the test PostgreSQL database, migrates to schema v12 and drives the real
// M3 host with the ExecutionJournal-backed assembly (no MemoryStore, no m3audit
// writer, no file journal). Without VERA_TEST_PG_DSN every test SKIPs
// explicitly and never reports PASS.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/journalaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/signallog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// switchableJournalProjector lets a test keep the real signal_log projector
// off (audit gap) and turn it on later to prove the outbox retries the same
// fixed Signal and never rewrites the committed gate/review state.
type switchableJournalProjector struct {
	inner journal.Projector
	mu    sync.Mutex
	fail  bool
	calls int
}

func (p *switchableJournalProjector) Project(ctx context.Context, row journal.OutboxRow) error {
	p.mu.Lock()
	p.calls++
	fail := p.fail
	p.mu.Unlock()
	if fail {
		return errors.New("ej3 injected audit projection failure")
	}
	return p.inner.Project(ctx, row)
}

func (p *switchableJournalProjector) setFail(fail bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail = fail
}

// m3JournalPGContext is the real-PG fixture shared by the EJ-3 tests.
type m3JournalPGContext struct {
	pool      *pgstore.Pool
	raw       *pgxpool.Pool
	js        *pgstore.JournalStore
	store     *pgstore.ChangeStore
	reader    *pgstore.Store
	project   *switchableJournalProjector
	scope     sessioninput.Scope
	fence     journal.OwnerFence
	hostFence journal.OwnerFence
	env       *m3TestEnv
	cfg       Config
}

// close releases the fixture's journal ownership (and its dedicated owner
// connections) early, so another host in the same test can acquire the
// process-global vera-agent-host scope.
func (c *m3JournalPGContext) close() {
	if c != nil && c.js != nil {
		_ = c.js.Close()
	}
}

func m3JournalPGSkip(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("VERA_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SKIP (ExecutionJournal EJ-3 M3 PostgreSQL): VERA_TEST_PG_DSN is not set")
	}
	return dsn
}

// ensureM3JournalPartition creates the current-month signal_log partition the
// journal projection requires. It is idempotent and shares the database.
func ensureM3JournalPartition(t *testing.T, raw *pgxpool.Pool, at time.Time) {
	t.Helper()
	u := at.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	name := fmt.Sprintf("signal_log_%04d_%02d", start.Year(), int(start.Month()))
	ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS signal.%s PARTITION OF signal.signal_log
		FOR VALUES FROM ('%s') TO ('%s')`, name, start.Format(time.RFC3339), end.Format(time.RFC3339))
	if _, err := raw.Exec(context.Background(), ddl); err != nil {
		t.Fatalf("ensure signal partition %s: %v", name, err)
	}
}

// newM3JournalPGEnv builds one enabled M3 host over the real PostgreSQL
// ExecutionJournal: journal-backed ControlledChange store, run host, policy
// face and tier declarations.
func newM3JournalPGEnv(t *testing.T, model runflow.Model, tiers *execpolicy.Tiers, verdict m3precheck.Verdict) *m3JournalPGContext {
	t.Helper()
	return newM3JournalPGEnvWith(t, model, tiers, verdict, m3JournalPGSkip(t),
		&fixtureCapabilityAuthorizer{}, testTrustedCaller(),
		sessioninput.Scope(fmt.Sprintf("ej3-%d", time.Now().UnixNano())))
}

// newM3JournalPGEnvWith is newM3JournalPGEnv with an explicit DSN, trusted
// capability authority/caller and scope. The CA-4 journal-backed combination
// test uses it to pin real capability authority on the same PostgreSQL database
// as the ExecutionJournal.
func newM3JournalPGEnvWith(t *testing.T, model runflow.Model, tiers *execpolicy.Tiers, verdict m3precheck.Verdict, dsn string,
	capability contracts.CapabilityAuthorizer, caller contracts.TrustedCaller, scope sessioninput.Scope) *m3JournalPGContext {
	t.Helper()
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
	t.Cleanup(func() { _ = js.Close() })
	fence, err := js.AcquireOwner(ctx, string(scope))
	if err != nil {
		t.Fatalf("AcquireOwner(access scope): %v", err)
	}
	hostFence, err := js.AcquireOwner(ctx, M3PolicyHostScope)
	if err != nil {
		t.Fatalf("AcquireOwner(host scope): %v", err)
	}
	changeStore, err := pgstore.NewChangeStore(pool, js, fence)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	reader := pool.NewStore()

	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	verifier := m3verify.New(nil)
	reviewer := m3precheck.NewFakeSemanticModel(verdict)
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, scope, time.Now().Add(time.Hour)))
	cfg.Reviews = reader
	cfg.M3 = &M3HostConfig{
		Host:             host,
		TargetRepo:       repo,
		Verifier:         verifier,
		VerifyManifest:   m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:         reviewer,
		RunModel:         model,
		Capability:       capability,
		CapabilityCaller: caller,
		Tiers:            tiers,
		Journal: &M3JournalConfig{
			Journal: js, Store: changeStore,
			RunReader: reader, CaseStreams: js,
			EnsureCaseStream: changeStore,
			Fence:            fence, HostFence: hostFence,
			EnsureRunSession: changeStore.EnsureRunSession,
		},
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler (journal M3): %v", err)
	}
	env := &m3TestEnv{handler: handler, repo: repo, baseline: baseline, base: base, verifier: verifier, reviewer: reviewer}
	return &m3JournalPGContext{
		pool: pool, raw: raw, js: js, store: changeStore, reader: reader, project: projector,
		scope: scope, fence: fence, hostFence: hostFence, env: env, cfg: cfg,
	}
}

// m3PGFact is one decoded journal fact row.
type m3PGFact struct {
	Seq      int64
	Kind     string
	Payload  map[string]any
	Raw      string
	Evidence []journal.EvidenceRef
}

func loadM3PGFacts(t *testing.T, raw *pgxpool.Pool, streamID string) []m3PGFact {
	t.Helper()
	rows, err := raw.Query(context.Background(), `SELECT seq, kind, payload::text, evidence::text
		FROM agent.journal_facts WHERE stream_id = $1::uuid ORDER BY seq ASC`, streamID)
	if err != nil {
		t.Fatalf("query journal facts: %v", err)
	}
	defer rows.Close()
	var out []m3PGFact
	for rows.Next() {
		var f m3PGFact
		var payload, evidence string
		if err := rows.Scan(&f.Seq, &f.Kind, &payload, &evidence); err != nil {
			t.Fatalf("scan journal fact: %v", err)
		}
		if err := json.Unmarshal([]byte(payload), &f.Payload); err != nil {
			t.Fatalf("decode payload of %s: %v", f.Kind, err)
		}
		if err := json.Unmarshal([]byte(evidence), &f.Evidence); err != nil {
			t.Fatalf("decode evidence of %s: %v", f.Kind, err)
		}
		f.Raw = payload
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate journal facts: %v", err)
	}
	return out
}

func m3PGStreamIDs(t *testing.T, raw *pgxpool.Pool, scope string) (taskStreamID, taskTraceID, runStreamID, runTraceID string) {
	t.Helper()
	ctx := context.Background()
	err := raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind = 'case' AND scope = $1 AND left(external_key, 5) = 'task:'
		ORDER BY created_at ASC LIMIT 1`, scope).Scan(&taskStreamID, &taskTraceID)
	if err != nil {
		t.Fatalf("query task case stream: %v", err)
	}
	err = raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind = 'run' AND scope = $1 ORDER BY created_at ASC LIMIT 1`, scope).Scan(&runStreamID, &runTraceID)
	if err != nil {
		t.Fatalf("query run stream: %v", err)
	}
	return
}

// signalRowForAuditID reads the projected signal.signal_log row of one
// journal-generated audit event id.
func signalRowForAuditID(t *testing.T, raw *pgxpool.Pool, auditID string) (traceID string, traceSeq int32, payload map[string]any, found bool) {
	t.Helper()
	var rawPayload string
	err := raw.QueryRow(context.Background(), `SELECT trace_id::text, trace_seq, convert_from(payload, 'UTF8')
		FROM signal.signal_log WHERE signal_id = $1::uuid`, auditID).Scan(&traceID, &traceSeq, &rawPayload)
	if err != nil {
		return "", 0, nil, false
	}
	if err := json.Unmarshal([]byte(rawPayload), &payload); err != nil {
		t.Fatalf("decode projected signal payload: %v", err)
	}
	return traceID, traceSeq, payload, true
}

func m3PGCount(t *testing.T, raw *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := raw.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count query failed: %v", err)
	}
	return n
}

func m3PGFactByKind(t *testing.T, facts []m3PGFact, kind string) []m3PGFact {
	t.Helper()
	var out []m3PGFact
	for _, f := range facts {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

// drainM3Journal drains the outbox until no due head remains. A single Drain
// processes at most one outbox head per trace (the chain is per-trace), so the
// production background dispatcher ticks repeatedly; tests must loop the same
// way.
func drainM3Journal(t *testing.T, js *pgstore.JournalStore, ctx context.Context) error {
	t.Helper()
	for i := 0; i < 100; i++ {
		report, err := js.Drain(ctx, 100)
		if err != nil {
			return err
		}
		if report.Attempted == 0 {
			return nil
		}
		if report.Delivered == 0 && report.Duplicates == 0 {
			return fmt.Errorf("drain made no progress: %+v", report)
		}
	}
	return errors.New("drain did not converge")
}

// TestJournalPGM3SingleChain is the EJ-3 acceptance chain on real PostgreSQL:
// host startup tier declaration -> task open (task tier declaration first) ->
// journal-backed run with allow and deny policy decisions -> terminal run ->
// automatic precheck + fixed verification evidence -> awaiting_review gate ->
// human review decision bound to module evidence. All of the task's run and
// case streams share ONE trace, the domain rows and case facts are in the same
// PostgreSQL transaction, policy/tier audit ids are journal-generated and the
// outbox projects them to signal_log.
func TestJournalPGM3SingleChain(t *testing.T) {
	m3JournalPGSkip(t)
	calls := []runflow.ToolCall{
		m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"}),
		m3ToolCall(t, "call-create", m3workspace.ToolCreateFile, map[string]string{
			"path": "artifact.txt", "content": "artifact\n", "expected_version": "absent",
		}),
		m3ToolCall(t, "call-deny", m3workspace.ToolCreateFile, map[string]string{
			"path": "outside.txt", "content": "x", "expected_version": "absent",
		}),
	}
	model := m3RunToolModel(t, calls, "edited")
	pg := newM3JournalPGEnv(t, model, nil, m3precheck.VerdictAccept)
	taskID := fmt.Sprintf("ej3-chain-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, []string{"readme.txt", "artifact.txt"})
	started := m3RunStart(t, pg.env.handler, taskID, "turn-1", "edit the artifact")
	runID := runIDOf(t, started)
	awaiting := waitM3RunGate(t, pg.env.handler, taskID, runID)
	gate := m3GateOf(t, awaiting)
	if got := m3StringField(t, gate, "status"); got != m3GateAwaitingReview {
		t.Fatalf("gate status = %q; want %q", got, m3GateAwaitingReview)
	}
	if got := m3StringField(t, awaiting, "state"); got != "completed" {
		t.Fatalf("run state = %q; want completed", got)
	}
	if got := m3StringField(t, gate, "verification"); got != string(m3verify.OutcomePassed) {
		t.Fatalf("gate verification = %q; want passed", got)
	}

	// Review decision through the wire: module-built five-class packet.
	manifest, manifestSHA := m3EvidenceManifest(t, pg.env.handler, taskID)
	payload := map[string]any{
		"operation_id":       "op-chain-1",
		"candidate_manifest": json.RawMessage(manifest),
		"decision":           "accept",
		"reason":             "reviewed the journal-backed module evidence",
	}
	created := do(t, pg.env.handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, created, http.StatusCreated)
	createdBody := decodeBody(t, created)
	if createdBody["bound"] != true || createdBody["evidence_source"] != "module" {
		t.Fatalf("review binding = bound %v source %v; want true/module", createdBody["bound"], createdBody["evidence_source"])
	}
	decision := object(t, createdBody, "decision")
	decisionID := m3StringField(t, decision, "decision_id")
	if decisionID == "" {
		t.Fatalf("review decision = %v; want a decision id", decision)
	}
	// Operation-id replay returns the original decision and writes no new fact.
	replay := do(t, pg.env.handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, replay, http.StatusOK)
	if got := decodeBody(t, replay)["outcome"]; got != "replayed" {
		t.Fatalf("review replay outcome = %v; want replayed", got)
	}

	ctx := context.Background()
	taskStreamID, taskTraceID, _, runTraceID := m3PGStreamIDs(t, pg.raw, string(pg.scope))
	if taskTraceID == "" || taskTraceID != runTraceID {
		t.Fatalf("task case trace = %q, run trace = %q; want the same task trace", taskTraceID, runTraceID)
	}
	// One task case stream only: the chain did not split traces or streams.
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='case' AND scope=$1 AND left(external_key,5)='task:'`, string(pg.scope)); n != 1 {
		t.Fatalf("task case streams = %d; want 1", n)
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(pg.scope)); n != 1 {
		t.Fatalf("run streams = %d; want 1", n)
	}

	// Task case facts: tier declaration first, then task.opened, running gate,
	// allow/deny policy decisions, awaiting_review gate, two evidence records and
	// the review decision last. No legacy audit event kind exists as a fact.
	facts := loadM3PGFacts(t, pg.raw, taskStreamID)
	if len(facts) < 8 {
		t.Fatalf("task case facts = %d; want the full chain", len(facts))
	}
	if facts[0].Kind != string(journal.FactPolicyTierDeclared) || facts[1].Kind != string(journal.FactTaskOpened) {
		t.Fatalf("first task facts = %s, %s; want policy.tier_declared then task.opened", facts[0].Kind, facts[1].Kind)
	}
	if facts[0].Payload["scope"] != "m3-task/"+taskID || facts[0].Payload["tiers"] == "" {
		t.Fatalf("task tier declaration payload = %v", facts[0].Payload)
	}
	if got := facts[len(facts)-1].Kind; got != string(journal.FactReviewDecided) {
		t.Fatalf("last task fact = %s; want review.decided", got)
	}
	reviewFact := facts[len(facts)-1]
	if reviewFact.Payload["decision_id"] != decisionID || reviewFact.Payload["decision"] != "accept" {
		t.Fatalf("review.decided payload = %v; want decision %s accept", reviewFact.Payload, decisionID)
	}
	if len(reviewFact.Evidence) == 0 || reviewFact.Evidence[0].Ref == "" {
		t.Fatalf("review.decided evidence refs = %v; want the bound evidence refs", reviewFact.Evidence)
	}
	if got, _ := reviewFact.Payload["evidence_refs"].([]any); len(got) != 5 {
		t.Fatalf("review.decided evidence_refs = %v; want five class refs", reviewFact.Payload["evidence_refs"])
	}

	decisions := m3PGFactByKind(t, facts, string(journal.FactPolicyDecision))
	if len(decisions) < 3 {
		t.Fatalf("policy.decision facts = %d; want allow(read) + allow(create) + deny(create outside)", len(decisions))
	}
	seenDecision := map[string]bool{}
	for _, d := range decisions {
		dec := fmt.Sprint(d.Payload["decision"])
		seenDecision[dec] = true
		auditID, _ := d.Payload["audit_event_id"].(string)
		if auditID == "" {
			t.Fatalf("policy.decision seq %d has no journal-injected audit_event_id", d.Seq)
		}
		if d.Payload["capability_ref"] == nil || d.Payload["tool"] == "" || d.Payload["tiers"] == "" {
			t.Fatalf("policy.decision seq %d payload incomplete: %v", d.Seq, d.Payload)
		}
		var outboxSignal string
		err := pg.raw.QueryRow(ctx, `SELECT signal_id::text FROM agent.journal_outbox
			WHERE stream_id = $1::uuid AND fact_seq = $2`, taskStreamID, d.Seq).Scan(&outboxSignal)
		if err != nil {
			t.Fatalf("policy.decision seq %d has no outbox row: %v", d.Seq, err)
		}
		if outboxSignal != auditID {
			t.Fatalf("policy.decision audit_event_id = %q; outbox signal_id = %q; want the same committed id", auditID, outboxSignal)
		}
	}
	if !seenDecision["allow"] || !seenDecision["deny"] {
		t.Fatalf("policy decisions seen = %v; want both allow and deny", seenDecision)
	}
	tierFacts := m3PGFactByKind(t, facts, string(journal.FactPolicyTierDeclared))
	if len(tierFacts) != 1 {
		t.Fatalf("task policy.tier_declared facts = %d; want 1", len(tierFacts))
	}
	if tierFacts[0].Seq >= decisions[0].Seq {
		t.Fatalf("task tier declaration seq = %d, first decision seq = %d; want declaration before the first decision", tierFacts[0].Seq, decisions[0].Seq)
	}
	tierAuditID, _ := tierFacts[0].Payload["audit_event_id"].(string)
	var tierOutbox string
	if err := pg.raw.QueryRow(ctx, `SELECT signal_id::text FROM agent.journal_outbox WHERE stream_id = $1::uuid AND fact_seq = $2`, taskStreamID, tierFacts[0].Seq).Scan(&tierOutbox); err != nil || tierOutbox != tierAuditID || tierAuditID == "" {
		t.Fatalf("task tier declaration outbox/audit id mismatch: outbox=%q audit=%q err=%v", tierOutbox, tierAuditID, err)
	}

	gates := m3PGFactByKind(t, facts, string(journal.FactGateTransitioned))
	if len(gates) != 2 || gates[0].Payload["gate"].(map[string]any)["status"] != "running" ||
		gates[1].Payload["gate"].(map[string]any)["status"] != "awaiting_review" {
		t.Fatalf("gate.transitioned facts = %v; want running then awaiting_review", gates)
	}
	evidenceFacts := m3PGFactByKind(t, facts, string(journal.FactEvidenceRecorded))
	if len(evidenceFacts) != 2 {
		t.Fatalf("evidence.recorded facts = %d; want precheck + verification", len(evidenceFacts))
	}
	kinds := []string{fmt.Sprint(evidenceFacts[0].Payload["kind"]), fmt.Sprint(evidenceFacts[1].Payload["kind"])}
	if !((kinds[0] == "precheck" && kinds[1] == "verification") || (kinds[0] == "verification" && kinds[1] == "precheck")) {
		t.Fatalf("evidence kinds = %v; want precheck and verification", kinds)
	}
	for _, ef := range evidenceFacts {
		if len(ef.Evidence) == 0 || strings.Contains(ef.Raw, "document") {
			t.Fatalf("evidence.recorded seq %d must carry opaque refs only (no document body): %s", ef.Seq, ef.Raw)
		}
		var one int
		if err := pg.raw.QueryRow(ctx, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1 AND generation=$2 AND sequence=$3 AND record_sha256=$4`,
			taskID, int64(ef.Payload["generation"].(float64)), int64(ef.Payload["sequence"].(float64)), ef.Payload["record_sha256"]).Scan(&one); err != nil || one != 1 {
			t.Fatalf("cc_evidence row for evidence.recorded seq %d = %d err=%v; want the same-transaction domain row", ef.Seq, one, err)
		}
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.cc_evidence WHERE task_id=$1`, taskID); n != 2 {
		t.Fatalf("cc_evidence rows = %d; want 2", n)
	}

	// Host startup declaration: its OWN host case stream and trace, never the
	// task trace, with the same journal-generated audit id contract.
	var hostStreamID, hostTraceID string
	if err := pg.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND left(external_key, 5)='host:' ORDER BY created_at DESC LIMIT 1`,
		M3PolicyHostScope).Scan(&hostStreamID, &hostTraceID); err != nil {
		t.Fatalf("query host case stream: %v", err)
	}
	if hostTraceID == taskTraceID || hostTraceID == runTraceID {
		t.Fatalf("host trace %q must be its own trace, not the task trace %q", hostTraceID, taskTraceID)
	}
	hostFacts := loadM3PGFacts(t, pg.raw, hostStreamID)
	if len(hostFacts) != 1 || hostFacts[0].Kind != string(journal.FactPolicyTierDeclared) {
		t.Fatalf("host case facts = %v; want one policy.tier_declared", hostFacts)
	}
	if hostFacts[0].Payload["scope"] != M3PolicyHostScope || hostFacts[0].Payload["tiers"] == "" {
		t.Fatalf("host tier declaration payload = %v", hostFacts[0].Payload)
	}
	hostAuditID, _ := hostFacts[0].Payload["audit_event_id"].(string)

	// Domain rows committed in the same transactions.
	var gateJSON, taskState string
	if err := pg.raw.QueryRow(ctx, `SELECT gate::text, state FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskID).Scan(&gateJSON, &taskState); err != nil {
		t.Fatalf("cc_tasks row: %v", err)
	}
	if !strings.Contains(gateJSON, `"status": "awaiting_review"`) && !strings.Contains(gateJSON, `"status":"awaiting_review"`) {
		t.Fatalf("cc_tasks gate = %s; want awaiting_review", gateJSON)
	}
	var bindingRecordSHA string
	var bindingRaw string
	if err := pg.raw.QueryRow(ctx, `SELECT record_sha256, binding::text FROM agent.cc_review_bindings WHERE decision_id=$1::uuid`, decisionID).Scan(&bindingRecordSHA, &bindingRaw); err != nil {
		t.Fatalf("cc_review_bindings row: %v", err)
	}
	if bindingRecordSHA != m3StringField(t, decision, "record_sha256") {
		t.Fatalf("review binding record sha = %q; want the review record sha", bindingRecordSHA)
	}
	if !strings.Contains(bindingRaw, decisionID) {
		t.Fatalf("review binding row does not name decision %s: %s", decisionID, bindingRaw)
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.review_decisions WHERE scope=$1 AND operation_id='op-chain-1' AND decision_id=$2::uuid`, string(pg.scope), decisionID); n != 1 {
		t.Fatalf("agent.review_decisions rows = %d; want 1 in the task scope", n)
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_facts WHERE stream_id=$1::uuid AND kind='review.decided'`, taskStreamID); n != 1 {
		t.Fatalf("review.decided facts = %d; want 1 after operation replay", n)
	}

	// Project the outbox through the real signal_log writer: both the host and
	// task tier declarations plus every policy.decision row land in signal_log
	// with matching ids, trace and payload shape.
	if err := drainM3Journal(t, pg.js, ctx); err != nil {
		t.Fatalf("Drain outbox: %v", err)
	}
	hostTrace, hostSeq, hostPayload, found := signalRowForAuditID(t, pg.raw, hostAuditID)
	if !found || hostTrace != hostTraceID || hostSeq != 1 ||
		hostPayload["event"] != "execution_policy_tier_declared" || hostPayload["status"] != "declared" ||
		hostPayload["scope"] != M3PolicyHostScope || hostPayload["audit_event_id"] != hostAuditID {
		t.Fatalf("host declaration signal row = trace %q seq %d payload %v found %v", hostTrace, hostSeq, hostPayload, found)
	}
	for _, d := range decisions {
		auditID := d.Payload["audit_event_id"].(string)
		trace, _, sigPayload, ok := signalRowForAuditID(t, pg.raw, auditID)
		if !ok || trace != taskTraceID {
			t.Fatalf("policy.decision signal row trace=%q found=%v; want task trace %q", trace, ok, taskTraceID)
		}
		if sigPayload["event"] != "execution_policy_decision" || sigPayload["decision"] != d.Payload["decision"] ||
			sigPayload["status"] != d.Payload["decision"] || sigPayload["scope"] != d.Payload["scope"] ||
			sigPayload["audit_event_id"] != auditID {
			t.Fatalf("policy.decision signal payload = %v; want decision %v on scope %v", sigPayload, d.Payload["decision"], d.Payload["scope"])
		}
		if _, leaked := sigPayload["capability_ref"]; leaked {
			t.Fatalf("capability_ref leaked into the audit projection: %v", sigPayload)
		}
	}
	// The task trace outbox is one linear causal chain: ordinals 1..N without
	// gaps, parent_signal_id of each row equals the previous committed signal id
	// (the task tier declaration first, then run facts and policy decisions).
	chainRows, err := pg.raw.Query(ctx, `SELECT ordinal, signal_id::text, COALESCE(parent_signal_id::text, '')
		FROM agent.journal_outbox WHERE trace_id=$1::uuid ORDER BY ordinal ASC`, taskTraceID)
	if err != nil {
		t.Fatalf("query task trace outbox chain: %v", err)
	}
	var chainSignals []string
	expectedOrdinal := int64(1)
	prevSignal := ""
	for chainRows.Next() {
		var ordinal int64
		var signalID, parentID string
		if err := chainRows.Scan(&ordinal, &signalID, &parentID); err != nil {
			chainRows.Close()
			t.Fatalf("scan task trace outbox row: %v", err)
		}
		if ordinal != expectedOrdinal {
			chainRows.Close()
			t.Fatalf("task trace outbox ordinal = %d; want %d (gap/duplicate)", ordinal, expectedOrdinal)
		}
		if parentID != prevSignal {
			chainRows.Close()
			t.Fatalf("task trace outbox ordinal %d parent = %q; want previous committed signal %q", ordinal, parentID, prevSignal)
		}
		prevSignal = signalID
		chainSignals = append(chainSignals, signalID)
		expectedOrdinal++
	}
	if err := chainRows.Err(); err != nil {
		chainRows.Close()
		t.Fatalf("iterate task trace outbox chain: %v", err)
	}
	chainRows.Close()
	if len(chainSignals) < 5 || chainSignals[0] != tierAuditID {
		t.Fatalf("task trace chain signals = %d first=%q; want the task tier declaration first and the run/policy rows in the same chain", len(chainSignals), chainSignals[0])
	}
	chainSet := make(map[string]bool, len(chainSignals))
	for _, id := range chainSignals {
		chainSet[id] = true
	}
	for _, d := range decisions {
		if !chainSet[d.Payload["audit_event_id"].(string)] {
			t.Fatalf("policy decision %v is not in the task trace causal chain", d.Payload["audit_event_id"])
		}
	}
	var traceNextOrdinal int64
	if err := pg.raw.QueryRow(ctx, `SELECT next_ordinal FROM agent.journal_traces WHERE trace_id=$1::uuid`, taskTraceID).Scan(&traceNextOrdinal); err != nil {
		t.Fatalf("read task trace next_ordinal: %v", err)
	}
	if traceNextOrdinal-1 != int64(len(chainSignals)) {
		t.Fatalf("task trace next_ordinal = %d with %d outbox rows; want contiguous ordinals", traceNextOrdinal, len(chainSignals))
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid AND delivered_at IS NULL`, taskStreamID); n != 0 {
		t.Fatalf("pending outbox rows on the task stream = %d; want 0 after drain", n)
	}
	var gap journal.GapView
	gap, err = pg.js.Gap(ctx, journal.TraceID(taskTraceID))
	if err != nil {
		t.Fatalf("Gap: %v", err)
	}
	if gap.PendingCount != 0 {
		t.Fatalf("task trace gap after drain = %+v; want zero pending", gap)
	}
	_ = manifestSHA
}

// TestJournalPGM3PolicySuspendAndCommitFailure drives the two remaining D6
// decision arms on real PostgreSQL:
//   - a read-only task proposes a write: the policy SUSPENDs (APPROVAL_REQUIRED)
//     and the suspend fact is committed with a journal audit id before the
//     refusal is reported to the model;
//   - a task whose policy.decision fact commit fails (injected PostgreSQL
//     trigger): the allow never executes (the worktree candidate stays empty),
//     the run fails with policy_decision_unrecorded and is never completed.
func TestJournalPGM3PolicySuspendAndCommitFailure(t *testing.T) {
	m3JournalPGSkip(t)

	// --- suspend arm: read-only tiers, a write proposal is refused at the policy face.
	writeCall := m3ToolCall(t, "call-write-ro", m3workspace.ToolCreateFile, map[string]string{
		"path": "artifact.txt", "content": "x", "expected_version": "absent",
	})
	readOnly := execpolicy.DefaultTiers()
	model := m3RunToolModel(t, []runflow.ToolCall{writeCall}, "done")
	pg := newM3JournalPGEnv(t, model, &readOnly, m3precheck.VerdictAccept)
	taskID := fmt.Sprintf("ej3-suspend-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, []string{"artifact.txt"})
	started := m3RunStart(t, pg.env.handler, taskID, "turn-1", "write without a grant")
	runID := runIDOf(t, started)
	waitM3RunGate(t, pg.env.handler, taskID, runID)
	ctx := context.Background()
	taskStreamID, _, _, _ := m3PGStreamIDs(t, pg.raw, string(pg.scope))
	facts := loadM3PGFacts(t, pg.raw, taskStreamID)
	decisions := m3PGFactByKind(t, facts, string(journal.FactPolicyDecision))
	if len(decisions) == 0 {
		t.Fatal("no policy.decision fact for the read-only write proposal")
	}
	foundSuspend := false
	for _, d := range decisions {
		if d.Payload["decision"] == "suspend" {
			foundSuspend = true
			if d.Payload["code"] != "APPROVAL_REQUIRED" || d.Payload["axis"] != "policy" {
				t.Fatalf("suspend decision = %v; want APPROVAL_REQUIRED on the policy axis", d.Payload)
			}
			if id, _ := d.Payload["audit_event_id"].(string); id == "" {
				t.Fatal("suspend decision has no journal-generated audit_event_id")
			}
		}
		if d.Payload["decision"] == "allow" {
			t.Fatalf("read-only write proposal produced an allow decision: %v", d.Payload)
		}
	}
	if !foundSuspend {
		t.Fatalf("policy.decision decisions = %v; want a suspend", decisions)
	}
	// The refused write never executed: the candidate is empty.
	candRec := do(t, pg.env.handler, http.MethodGet, "/m3/tasks/"+taskID+"/candidate", "")
	assertStatus(t, candRec, http.StatusOK)
	cand := decodeBody(t, candRec)
	if files, _ := object(t, cand, "candidate")["files"].([]any); len(files) != 0 {
		t.Fatalf("read-only candidate files = %v; want no executed write", files)
	}
	pg.close()

	// --- commit failure arm: inject a PostgreSQL trigger that rejects any
	// policy.decision fact insert for a fresh task/scope.
	failWrite := m3ToolCall(t, "call-write-fail", m3workspace.ToolCreateFile, map[string]string{
		"path": "artifact.txt", "content": "must-not-exist\n", "expected_version": "absent",
	})
	model2 := m3RunToolModel(t, []runflow.ToolCall{failWrite}, "done")
	pg2 := newM3JournalPGEnv(t, model2, nil, m3precheck.VerdictAccept)
	if _, err := pg2.raw.Exec(ctx, `CREATE OR REPLACE FUNCTION agent.ej3_fail_policy_fact() RETURNS trigger AS $$
		BEGIN
			IF NEW.kind = 'policy.decision' THEN
				RAISE EXCEPTION 'ej3 injected policy fact failure';
			END IF;
			RETURN NEW;
		END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatalf("create fault function: %v", err)
	}
	if _, err := pg2.raw.Exec(ctx, `CREATE TRIGGER ej3_fail_policy_fact BEFORE INSERT ON agent.journal_facts
		FOR EACH ROW EXECUTE FUNCTION agent.ej3_fail_policy_fact()`); err != nil {
		t.Fatalf("create fault trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg2.raw.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej3_fail_policy_fact ON agent.journal_facts`)
	})
	taskID2 := fmt.Sprintf("ej3-fail-%x", time.Now().UnixNano())
	m3HostOpen(t, pg2.env.handler, "", taskID2, pg2.env.baseline, []string{"artifact.txt"})
	started2 := m3RunStart(t, pg2.env.handler, taskID2, "turn-1", "write under a failing journal")
	runID2 := runIDOf(t, started2)
	final := waitM3RunGate(t, pg2.env.handler, taskID2, runID2)
	state := m3StringField(t, final, "state")
	if state == "completed" {
		t.Fatalf("run with an uncommitted allow decision is completed: %v", final)
	}
	if state != "failed" {
		t.Fatalf("run state = %q; want failed (policy_decision_unrecorded)", state)
	}
	gate2 := m3GateOf(t, final)
	if got := m3StringField(t, gate2, "status"); got != m3GateRunFailed {
		t.Fatalf("gate status after policy commit failure = %q; want %q", got, m3GateRunFailed)
	}
	// No policy.decision fact and no execution of the denied allow.
	taskStream2, _, _, _ := m3PGStreamIDs(t, pg2.raw, string(pg2.scope))
	facts2 := loadM3PGFacts(t, pg2.raw, taskStream2)
	if got := m3PGFactByKind(t, facts2, string(journal.FactPolicyDecision)); len(got) != 0 {
		t.Fatalf("policy.decision facts = %d after the injected failure; want 0", len(got))
	}
	candRec2 := do(t, pg2.env.handler, http.MethodGet, "/m3/tasks/"+taskID2+"/candidate", "")
	assertStatus(t, candRec2, http.StatusOK)
	cand2 := decodeBody(t, candRec2)
	if files, _ := object(t, cand2, "candidate")["files"].([]any); len(files) != 0 {
		t.Fatalf("candidate files = %v; the allow tool must not execute when its decision fact fails", files)
	}
	// The run terminal fact is failed, never completed.
	var runState string
	if err := pg2.raw.QueryRow(ctx, `SELECT state FROM agent.journal_streams WHERE kind='run' AND scope=$1`, string(pg2.scope)).Scan(&runState); err != nil {
		t.Fatalf("run stream state: %v", err)
	}
	if runState != "failed" {
		t.Fatalf("run stream state = %q; want failed", runState)
	}
}

// TestJournalPGM3AuditGapKeepsState proves the audit projection gap semantics on
// the full M3 chain: with the projector failing, the run completes, the gate
// reaches awaiting_review, evidence and the review decision commit, policy and
// tier facts have durable outbox rows, and the gap is visible; enabling the
// projector later delivers each committed Signal exactly once without changing
// any gate or review state.
func TestJournalPGM3AuditGapKeepsState(t *testing.T) {
	m3JournalPGSkip(t)
	call := m3ToolCall(t, "call-create", m3workspace.ToolCreateFile, map[string]string{
		"path": "artifact.txt", "content": "artifact\n", "expected_version": "absent",
	})
	model := m3RunToolModel(t, []runflow.ToolCall{call}, "edited")
	pg := newM3JournalPGEnv(t, model, nil, m3precheck.VerdictAccept)
	pg.project.setFail(true)
	taskID := fmt.Sprintf("ej3-gap-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, []string{"artifact.txt"})
	started := m3RunStart(t, pg.env.handler, taskID, "turn-1", "edit under an audit gap")
	runID := runIDOf(t, started)
	awaiting := waitM3RunGate(t, pg.env.handler, taskID, runID)
	if got := m3StringField(t, m3GateOf(t, awaiting), "status"); got != m3GateAwaitingReview {
		t.Fatalf("gate status under audit gap = %q; want %q", got, m3GateAwaitingReview)
	}
	manifest, _ := m3EvidenceManifest(t, pg.env.handler, taskID)
	payload := map[string]any{
		"operation_id": "op-gap-1", "candidate_manifest": json.RawMessage(manifest),
		"decision": "accept", "reason": "accepted while the projector is down",
	}
	created := do(t, pg.env.handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, created, http.StatusCreated)
	decisionID := m3StringField(t, decodeBody(t, created)["decision"].(map[string]any), "decision_id")

	ctx := context.Background()
	taskStreamID, traceID, _, _ := m3PGStreamIDs(t, pg.raw, string(pg.scope))
	if report, err := pg.js.Drain(ctx, 100); err == nil && report.Failed == 0 {
		t.Fatalf("Drain report under the failing projector = %+v; want at least one failed projection", report)
	}
	gap, err := pg.js.Gap(ctx, journal.TraceID(traceID))
	if err != nil {
		t.Fatalf("Gap: %v", err)
	}
	if gap.PendingCount == 0 || gap.LastErrorClass == "" {
		t.Fatalf("gap under failing projector = %+v; want pending rows with an error class", gap)
	}
	pending := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid AND delivered_at IS NULL`, taskStreamID)
	if pending == 0 {
		t.Fatal("no pending outbox row on the task stream under the audit gap")
	}
	// Terminal state, gate rows and the review binding are unchanged.
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1 AND state='open' AND gate->>'status'='awaiting_review'`, taskID); n != 1 {
		t.Fatal("audit gap changed the committed gate/task row")
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.cc_review_bindings WHERE decision_id=$1::uuid`, decisionID); n != 1 {
		t.Fatal("audit gap changed the committed review binding")
	}
	run := object(t, m3RunGet(t, pg.env.handler, taskID, runID), "run")
	if got := m3StringField(t, run, "state"); got != "completed" {
		t.Fatalf("run state under audit gap = %q; want completed", got)
	}

	// Recover the projector: the same fixed Signal is delivered once and the
	// gap closes without touching the state.
	pg.project.setFail(false)
	if err := drainM3Journal(t, pg.js, ctx); err != nil {
		t.Fatalf("Drain after projector recovery: %v", err)
	}
	gap, err = pg.js.Gap(ctx, journal.TraceID(traceID))
	if err != nil || gap.PendingCount != 0 {
		t.Fatalf("gap after recovery = %+v err=%v; want 0 pending", gap, err)
	}
	after := object(t, m3RunGet(t, pg.env.handler, taskID, runID), "run")
	if got := m3StringField(t, after, "state"); got != "completed" {
		t.Fatalf("run state after projection recovery = %q; want completed", got)
	}
	if got := m3StringField(t, m3GateOf(t, after), "status"); got != m3GateAwaitingReview {
		t.Fatalf("gate after projection recovery = %q; want %q", got, m3GateAwaitingReview)
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.cc_review_bindings WHERE decision_id=$1::uuid`, decisionID); n != 1 {
		t.Fatal("projection recovery changed the review binding")
	}
	// Every audited fact of the task stream has exactly one signal_log row with
	// the fixed outbox signal id (no second signal, no duplicated terminal).
	rows, err := pg.raw.Query(ctx, `SELECT o.signal_id::text, (SELECT count(*) FROM signal.signal_log s WHERE s.signal_id = o.signal_id AND s.timestamp = o.signal_ts)
		FROM agent.journal_outbox o WHERE o.stream_id = $1::uuid`, taskStreamID)
	if err != nil {
		t.Fatalf("query projected signals: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var count int
		if err := rows.Scan(&id, &count); err != nil {
			t.Fatalf("scan projected signal: %v", err)
		}
		if count != 1 {
			t.Fatalf("signal %s projected %d times; want exactly once", id, count)
		}
	}
}

// latestM3HostStream returns the newest host-scope case stream (the
// vera-agent-host scope's startup declarations are append-only: a restart adds a
// new stream and never rewrites an old row).
func latestM3HostStream(t *testing.T, raw *pgxpool.Pool) (streamID, traceID, externalKey string, epoch int64) {
	t.Helper()
	err := raw.QueryRow(context.Background(), `SELECT stream_id::text, trace_id::text, external_key, owner_epoch
		FROM agent.journal_streams WHERE kind='case' AND scope=$1 AND left(external_key, 5)='host:'
		ORDER BY created_at DESC, stream_id DESC LIMIT 1`, M3PolicyHostScope).Scan(&streamID, &traceID, &externalKey, &epoch)
	if err != nil {
		t.Fatalf("query latest host case stream: %v", err)
	}
	return
}

// TestJournalPGPolicyTierDeclarations covers M6 on the journal-backed M3 path
// with real PostgreSQL: the host startup declaration lives on its own host case
// stream/trace (scope vera-agent-host); the task declaration is the first fact
// of the task case stream and precedes the first policy.decision; a restart
// keeps the old declarations readable and writes a NEW host stream/trace; a
// declaration fact commit failure fails host startup / task open closed; and a
// projection failure only leaves a visible gap.
func TestJournalPGPolicyTierDeclarations(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	readCall := m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"})
	pg1 := newM3JournalPGEnv(t, m3RunToolModel(t, []runflow.ToolCall{readCall}, "done"), nil, m3precheck.VerdictAccept)
	hostID1, hostTrace1, hostKey1, hostEpoch1 := latestM3HostStream(t, pg1.raw)
	if hostEpoch1 != pg1.hostFence.Epoch {
		t.Fatalf("host stream owner epoch = %d; want %d", hostEpoch1, pg1.hostFence.Epoch)
	}
	if !strings.HasPrefix(hostKey1, "host:"+testInstance+":") {
		t.Fatalf("host stream external key = %q; want host:<instance>:<startup token>", hostKey1)
	}
	hostFacts1 := loadM3PGFacts(t, pg1.raw, hostID1)
	if len(hostFacts1) != 1 || hostFacts1[0].Kind != string(journal.FactPolicyTierDeclared) || hostFacts1[0].Seq != 1 {
		t.Fatalf("host declaration facts = %v; want one policy.tier_declared at seq 1", hostFacts1)
	}
	hostAudit1, _ := hostFacts1[0].Payload["audit_event_id"].(string)
	if hostAudit1 == "" {
		t.Fatal("host declaration has no journal-generated audit_event_id")
	}
	taskID := fmt.Sprintf("ej3-tier-%x", time.Now().UnixNano())
	m3HostOpen(t, pg1.env.handler, "", taskID, pg1.env.baseline, []string{"readme.txt"})
	started := m3RunStart(t, pg1.env.handler, taskID, "turn-1", "read the file")
	runID := runIDOf(t, started)
	waitM3RunGate(t, pg1.env.handler, taskID, runID)
	taskStream1, taskTrace1, _, runTrace1 := m3PGStreamIDs(t, pg1.raw, string(pg1.scope))
	if taskTrace1 != runTrace1 || taskTrace1 == hostTrace1 {
		t.Fatalf("task trace %q / run trace %q / host trace %q: task and run must share one trace distinct from the host trace", taskTrace1, runTrace1, hostTrace1)
	}
	taskFacts1 := loadM3PGFacts(t, pg1.raw, taskStream1)
	if taskFacts1[0].Kind != string(journal.FactPolicyTierDeclared) {
		t.Fatalf("first task fact = %s; want policy.tier_declared", taskFacts1[0].Kind)
	}
	var firstDecisionSeq int64
	for _, f := range taskFacts1 {
		if f.Kind == string(journal.FactPolicyDecision) {
			firstDecisionSeq = f.Seq
			break
		}
	}
	if firstDecisionSeq == 0 || taskFacts1[0].Seq >= firstDecisionSeq {
		t.Fatalf("task tier declaration seq = %d, first decision seq = %d; want the declaration first", taskFacts1[0].Seq, firstDecisionSeq)
	}
	var taskTierAudit string
	taskTierAudit, _ = taskFacts1[0].Payload["audit_event_id"].(string)
	if taskTierAudit == "" || taskFacts1[0].Payload["scope"] != "m3-task/"+taskID {
		t.Fatalf("task tier declaration payload = %v", taskFacts1[0].Payload)
	}
	if n := m3PGCount(t, pg1.raw, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid AND fact_seq=$2 AND signal_id=$3::uuid`, taskStream1, taskFacts1[0].Seq, taskTierAudit); n != 1 {
		t.Fatalf("task tier declaration outbox rows matching its audit id = %d; want 1", n)
	}
	if n := m3PGCount(t, pg1.raw, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid AND fact_seq=$2 AND signal_id=$3::uuid`, hostID1, int64(1), hostAudit1); n != 1 {
		t.Fatalf("host tier declaration outbox rows matching its audit id = %d; want 1", n)
	}
	// Drain and assert the projected payload shape of both declarations.
	if err := drainM3Journal(t, pg1.js, ctx); err != nil {
		t.Fatalf("drain tier declarations: %v", err)
	}
	for _, tc := range []struct{ name, auditID, traceID, scope string }{
		{"host", hostAudit1, hostTrace1, M3PolicyHostScope},
		{"task", taskTierAudit, taskTrace1, "m3-task/" + taskID},
	} {
		trace, seq, payload, found := signalRowForAuditID(t, pg1.raw, tc.auditID)
		if !found || trace != tc.traceID || seq != 1 {
			t.Fatalf("%s declaration signal row trace=%q seq=%d found=%v; want trace %q seq 1", tc.name, trace, seq, found, tc.traceID)
		}
		wantKeys := map[string]bool{"event": true, "status": true, "scope": true, "audit_event_id": true, "tiers": true}
		if len(payload) != len(wantKeys) {
			t.Fatalf("%s declaration payload = %v; want exactly event/status/scope/audit_event_id/tiers", tc.name, payload)
		}
		for k, v := range payload {
			if !wantKeys[k] {
				t.Fatalf("%s declaration payload has unexpected key %q: %v", tc.name, k, payload)
			}
			if k == "event" && v != "execution_policy_tier_declared" {
				t.Fatalf("%s declaration event = %v", tc.name, v)
			}
			if k == "status" && v != "declared" {
				t.Fatalf("%s declaration status = %v", tc.name, v)
			}
			if k == "scope" && v != tc.scope {
				t.Fatalf("%s declaration scope = %v; want %s", tc.name, v, tc.scope)
			}
			if k == "audit_event_id" && v != tc.auditID {
				t.Fatalf("%s declaration audit_event_id = %v; want %s", tc.name, v, tc.auditID)
			}
			if k == "tiers" && v == "" {
				t.Fatalf("%s declaration tiers empty", tc.name)
			}
		}
	}

	// ---- restart: a new host process writes a NEW host stream/trace; old rows stay. ----
	oldHostStreamID, oldHostTrace := hostID1, hostTrace1
	oldTaskFacts := len(taskFacts1)
	pg1.close()
	pg2 := newM3JournalPGEnv(t, m3RunToolModel(t, []runflow.ToolCall{readCall}, "done"), nil, m3precheck.VerdictAccept)
	if pg2.hostFence.Epoch != pg1.hostFence.Epoch+1 {
		t.Fatalf("restart host epoch = %d; want %d", pg2.hostFence.Epoch, pg1.hostFence.Epoch+1)
	}
	hostID2, hostTrace2, _, _ := latestM3HostStream(t, pg2.raw)
	if hostID2 == oldHostStreamID || hostTrace2 == oldHostTrace {
		t.Fatalf("restart host stream/trace = %s/%s; want a NEW host case stream with its own trace", hostID2, hostTrace2)
	}
	if again := loadM3PGFacts(t, pg2.raw, oldHostStreamID); len(again) != 1 || again[0].Payload["audit_event_id"] != hostAudit1 {
		t.Fatalf("old host declaration changed across restart: %v", again)
	}
	if got := loadM3PGFacts(t, pg2.raw, taskStream1); len(got) != oldTaskFacts {
		t.Fatalf("old task declaration/facts changed across restart: %d -> %d", oldTaskFacts, len(got))
	}
	if n := m3PGCount(t, pg2.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='case' AND scope=$1 AND left(external_key,5)='host:'`, M3PolicyHostScope); n < 2 {
		t.Fatalf("host case streams after restart = %d; want at least the old and new stream", n)
	}

	// ---- declaration fact commit failure: task open fails closed, zero rows. ----
	if _, err := pg2.raw.Exec(ctx, `CREATE OR REPLACE FUNCTION agent.ej3_fail_tier_fact() RETURNS trigger AS $$
		BEGIN
			RAISE EXCEPTION 'ej3 injected tier declaration failure';
		END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatalf("create tier fault function: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg2.raw.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej3_fail_tier_fact ON agent.journal_facts`)
		_, _ = pg2.raw.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej3_fail_host_tier_fact ON agent.journal_facts`)
	})
	// Host startup declaration failure.
	if _, err := pg2.raw.Exec(ctx, `CREATE TRIGGER ej3_fail_host_tier_fact BEFORE INSERT ON agent.journal_facts
		FOR EACH ROW WHEN (NEW.kind = 'policy.tier_declared' AND NEW.payload->>'scope' = '`+M3PolicyHostScope+`')
		EXECUTE FUNCTION agent.ej3_fail_tier_fact()`); err != nil {
		t.Fatalf("create host tier fault trigger: %v", err)
	}
	if _, err := NewHandler(pg2.cfg); err == nil {
		t.Fatal("NewHandler succeeded while the host tier declaration fact commit failed; startup must fail closed")
	}
	if _, err := pg2.raw.Exec(ctx, `DROP TRIGGER IF EXISTS ej3_fail_host_tier_fact ON agent.journal_facts`); err != nil {
		t.Fatalf("drop host tier fault trigger: %v", err)
	}
	// Task open declaration failure.
	if _, err := pg2.raw.Exec(ctx, `CREATE TRIGGER ej3_fail_tier_fact BEFORE INSERT ON agent.journal_facts
		FOR EACH ROW WHEN (NEW.kind = 'policy.tier_declared')
		EXECUTE FUNCTION agent.ej3_fail_tier_fact()`); err != nil {
		t.Fatalf("create task tier fault trigger: %v", err)
	}
	failedTaskID := fmt.Sprintf("ej3-tier-fail-%x", time.Now().UnixNano())
	openRec := do(t, pg2.env.handler, http.MethodPost, "/m3/tasks", m3HostOpenBody(t, failedTaskID, pg2.env.baseline, []string{"readme.txt"}))
	if openRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("task open status with a failing tier declaration fact = %d; want 503 fail-closed (body %s)", openRec.Code, openRec.Body.String())
	}
	if n := m3PGCount(t, pg2.raw, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1`, failedTaskID); n != 0 {
		t.Fatalf("cc_tasks rows after failed task open = %d; want 0 (rolled back)", n)
	}
	if n := m3PGCount(t, pg2.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='case' AND scope=$1 AND external_key=$2`, string(pg2.scope), "task:"+failedTaskID+":gen:1"); n != 0 {
		t.Fatalf("task case streams after failed task open = %d; want 0 (same-transaction rollback)", n)
	}
	if _, err := pg2.raw.Exec(ctx, `DROP TRIGGER IF EXISTS ej3_fail_tier_fact ON agent.journal_facts`); err != nil {
		t.Fatalf("drop task tier fault trigger: %v", err)
	}
	// The same task id opens cleanly once the declaration commit succeeds.
	m3HostOpen(t, pg2.env.handler, "", failedTaskID, pg2.env.baseline, []string{"readme.txt"})
	if n := m3PGCount(t, pg2.raw, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, failedTaskID); n != 1 {
		t.Fatalf("task row after recovered open = %d; want 1", n)
	}

	// ---- projection failure only leaves a visible gap: the declaration fact is
	// already committed and readable; the projector later delivers the fixed Signal.
	pg2.project.setFail(true)
	gapTaskID := fmt.Sprintf("ej3-tier-gap-%x", time.Now().UnixNano())
	m3HostOpen(t, pg2.env.handler, "", gapTaskID, pg2.env.baseline, []string{"readme.txt"})
	if report, err := pg2.js.Drain(ctx, 100); err == nil && report.Failed == 0 {
		t.Fatalf("Drain under a failing projector = %+v; want a failed projection (gap)", report)
	}
	var gapGen int64
	if err := pg2.raw.QueryRow(ctx, `SELECT generation FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, gapTaskID).Scan(&gapGen); err != nil {
		t.Fatalf("gap task generation: %v", err)
	}
	var gapStreamID, gapTraceID string
	if err := pg2.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND external_key=$2`, string(pg2.scope), fmt.Sprintf("task:%s:gen:%d", gapTaskID, gapGen)).Scan(&gapStreamID, &gapTraceID); err != nil {
		t.Fatalf("task stream with a projected declaration under audit gap: %v", err)
	}
	gapFacts := loadM3PGFacts(t, pg2.raw, gapStreamID)
	if len(gapFacts) < 1 || gapFacts[0].Kind != string(journal.FactPolicyTierDeclared) {
		t.Fatalf("task facts under audit gap = %v; want the committed tier declaration", gapFacts)
	}
	gapAuditID, _ := gapFacts[0].Payload["audit_event_id"].(string)
	if n := m3PGCount(t, pg2.raw, `SELECT count(*) FROM agent.journal_outbox WHERE stream_id=$1::uuid AND fact_seq=1 AND delivered_at IS NULL`, gapStreamID); n != 1 {
		t.Fatalf("pending outbox rows under audit gap = %d; want 1", n)
	}
	gap, err := pg2.js.Gap(ctx, journal.TraceID(gapTraceID))
	if err != nil || gap.PendingCount == 0 || gap.LastErrorClass == "" {
		t.Fatalf("gap under failing projector = %+v, %v; want pending rows with an error class", gap, err)
	}
	pg2.project.setFail(false)
	if err := drainM3Journal(t, pg2.js, ctx); err != nil {
		t.Fatalf("drain after projector recovery: %v", err)
	}
	if trace, seq, payload, found := signalRowForAuditID(t, pg2.raw, gapAuditID); !found || trace != gapTraceID || seq != 1 ||
		payload["event"] != "execution_policy_tier_declared" || payload["audit_event_id"] != gapAuditID {
		t.Fatalf("delivered declaration signal = trace %q seq %d payload %v found %v", trace, seq, payload, found)
	}
	if n := m3PGCount(t, pg2.raw, `SELECT count(*) FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, gapTaskID); n != 1 {
		t.Fatal("audit gap changed the committed task row")
	}
}

// TestJournalPGM3PolicyDecisionCommitFailures covers the D6 deny/suspend arms
// when their policy.decision fact cannot be committed (PostgreSQL trigger on
// the real m3JournalPolicy path): the refusal is not reported as recorded and
// the run fails closed with policy_decision_unrecorded — never completed, no
// tool executed, no policy.decision fact durable, gate run_failed.
func TestJournalPGM3PolicyDecisionCommitFailures(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	readOnly := execpolicy.DefaultTiers()
	arms := []struct {
		name     string
		decision string
		tiers    *execpolicy.Tiers
		writeSet []string
		call     runflow.ToolCall
		wantCode string
	}{
		{
			name: "deny", decision: "deny", tiers: nil, writeSet: []string{"artifact.txt"},
			call: m3ToolCall(t, "call-deny-fail", m3workspace.ToolCreateFile, map[string]string{
				"path": "outside.txt", "content": "x", "expected_version": "absent",
			}),
			wantCode: "FORBIDDEN_WRITE_DOMAIN",
		},
		{
			name: "suspend", decision: "suspend", tiers: &readOnly, writeSet: []string{"artifact.txt"},
			call: m3ToolCall(t, "call-suspend-fail", m3workspace.ToolCreateFile, map[string]string{
				"path": "artifact.txt", "content": "x", "expected_version": "absent",
			}),
			wantCode: "APPROVAL_REQUIRED",
		},
	}
	for _, arm := range arms {
		t.Run(arm.name, func(t *testing.T) {
			model := m3RunToolModel(t, []runflow.ToolCall{arm.call}, "done")
			pg := newM3JournalPGEnv(t, model, arm.tiers, m3precheck.VerdictAccept)
			if _, err := pg.raw.Exec(ctx, `CREATE OR REPLACE FUNCTION agent.ej3_fail_policy_decision() RETURNS trigger AS $$
				BEGIN
					IF NEW.kind = 'policy.decision' AND NEW.payload->>'decision' = '`+arm.decision+`' THEN
						RAISE EXCEPTION 'ej3 injected `+arm.decision+` policy decision failure';
					END IF;
					RETURN NEW;
				END $$ LANGUAGE plpgsql`); err != nil {
				t.Fatalf("create policy decision fault function: %v", err)
			}
			trigger := "ej3_fail_policy_" + arm.name
			if _, err := pg.raw.Exec(ctx, `DROP TRIGGER IF EXISTS `+trigger+` ON agent.journal_facts`); err != nil {
				t.Fatalf("drop stale policy fault trigger: %v", err)
			}
			if _, err := pg.raw.Exec(ctx, `CREATE TRIGGER `+trigger+` BEFORE INSERT ON agent.journal_facts
				FOR EACH ROW EXECUTE FUNCTION agent.ej3_fail_policy_decision()`); err != nil {
				t.Fatalf("create policy decision fault trigger: %v", err)
			}
			t.Cleanup(func() {
				_, _ = pg.raw.Exec(context.Background(), `DROP TRIGGER IF EXISTS `+trigger+` ON agent.journal_facts`)
			})
			taskID := fmt.Sprintf("ej3-%s-fail-%x", arm.name, time.Now().UnixNano())
			m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, arm.writeSet)
			started := m3RunStart(t, pg.env.handler, taskID, "turn-1", "propose a "+arm.name+" tool call")
			runID := runIDOf(t, started)
			final := waitM3RunGate(t, pg.env.handler, taskID, runID)
			if got := m3StringField(t, final, "state"); got != "failed" {
				t.Fatalf("run state = %q; want failed (policy_decision_unrecorded) after %s fact commit failure", got, arm.decision)
			}
			if got := m3StringField(t, m3GateOf(t, final), "status"); got != m3GateRunFailed {
				t.Fatalf("gate status = %q; want %q", got, m3GateRunFailed)
			}
			taskStreamID, _, _, _ := m3PGStreamIDs(t, pg.raw, string(pg.scope))
			facts := loadM3PGFacts(t, pg.raw, taskStreamID)
			if got := m3PGFactByKind(t, facts, string(journal.FactPolicyDecision)); len(got) != 0 {
				t.Fatalf("policy.decision facts = %d after the injected %s commit failure; want 0", len(got), arm.decision)
			}
			var runState string
			if err := pg.raw.QueryRow(ctx, `SELECT state FROM agent.journal_streams WHERE kind='run' AND scope=$1`,
				string(pg.scope)).Scan(&runState); err != nil {
				t.Fatalf("read run stream state: %v", err)
			}
			if runState != "failed" {
				t.Fatalf("run stream state = %q; want failed", runState)
			}
			var dbGate string
			if err := pg.raw.QueryRow(ctx, `SELECT COALESCE(gate->>'status','') FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskID).Scan(&dbGate); err != nil {
				t.Fatalf("read cc_tasks gate: %v", err)
			}
			if dbGate != m3GateRunFailed {
				t.Fatalf("DB gate status = %q; want %q", dbGate, m3GateRunFailed)
			}
			candRec := do(t, pg.env.handler, http.MethodGet, "/m3/tasks/"+taskID+"/candidate", "")
			assertStatus(t, candRec, http.StatusOK)
			cand := decodeBody(t, candRec)
			if files, _ := object(t, cand, "candidate")["files"].([]any); len(files) != 0 {
				t.Fatalf("candidate files = %v; the %s tool must not execute when its decision fact fails", files, arm.decision)
			}
			_ = arm.wantCode
		})
	}
}

// m3RestartStubHandle / m3RestartStubWorkspace are the minimal ControlledChange
// workspace adapters of the continuation-policy test: the recovered task just
// needs a live handle from LookupTaskHandle so the service exposes its replayed
// state; no worktree operation is performed.
type m3RestartStubHandle struct{ id string }

func (h *m3RestartStubHandle) HandleTaskID() string { return h.id }

type m3RestartStubWorkspace struct {
	handles map[string]*m3RestartStubHandle
}

func (w *m3RestartStubWorkspace) OpenTask(context.Context, controlledchange.TaskSpec) (controlledchange.WorkspaceHandle, error) {
	return nil, errors.New("m3RestartStubWorkspace: OpenTask not used")
}

func (w *m3RestartStubWorkspace) CloseTask(context.Context, string, controlledchange.WorkspaceHandle) error {
	return nil
}

func (w *m3RestartStubWorkspace) Candidate(context.Context, string) (*m3workspace.Candidate, error) {
	return nil, m3workspace.ErrTaskClosed
}

func (w *m3RestartStubWorkspace) LookupTaskHandle(taskID string) controlledchange.WorkspaceHandle {
	if h := w.handles[taskID]; h != nil {
		return h
	}
	return nil
}

type m3RestartStubVerifier struct{}

func (m3RestartStubVerifier) Verify(context.Context, string, *m3workspace.Candidate, string, string) (*m3verify.Result, error) {
	return nil, errors.New("m3RestartStubVerifier: Verify not used")
}

func (m3RestartStubVerifier) Unresolved(string) []m3verify.Unresolved { return nil }

// TestJournalPGM3ContinuationPolicyStream proves P1c on real PostgreSQL: after
// the owner epoch advances, the ControlledChange adapter writes on a new-epoch
// continuation case stream (task:<id>:gen:<g>:epoch:<E>); the M3 policy face
// must resolve that current-epoch stream (not the fenced initial stream) and a
// real policy.decision fact (journal-injected audit id + outbox row) records
// successfully on it. Writing the old-epoch stream with the new fence is
// refused with ErrFenced.
func TestJournalPGM3ContinuationPolicyStream(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	pg := newM3JournalPGEnv(t, runflow.NewFakeModel(), nil, m3precheck.VerdictAccept)
	taskID := fmt.Sprintf("ej3-cont-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, []string{"readme.txt"})
	var generation int64
	if err := pg.raw.QueryRow(ctx, `SELECT generation FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskID).Scan(&generation); err != nil {
		t.Fatalf("read task generation: %v", err)
	}
	var initialStreamID, initialTraceID string
	if err := pg.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND external_key=$2`,
		string(pg.scope), journal.TaskCaseExternalKey(taskID, generation)).Scan(&initialStreamID, &initialTraceID); err != nil {
		t.Fatalf("read initial task case stream: %v", err)
	}
	epochA := pg.fence.Epoch
	pg.close()

	jsB := pgstore.NewJournal(pg.pool,
		pgstore.WithProjector(pg.project), pgstore.WithLegacyMirror(),
		pgstore.WithOwnerHealthInterval(20*time.Millisecond),
		pgstore.WithOutboxBackoff(func(int) time.Duration { return 0 }),
	)
	t.Cleanup(func() { _ = jsB.Close() })
	fenceB, err := jsB.AcquireOwner(ctx, string(pg.scope))
	if err != nil {
		t.Fatalf("AcquireOwner(epoch B): %v", err)
	}
	if fenceB.Epoch != epochA+1 {
		t.Fatalf("new owner epoch = %d; want %d", fenceB.Epoch, epochA+1)
	}
	csB, err := pgstore.NewChangeStore(pg.pool, jsB, fenceB)
	if err != nil {
		t.Fatalf("NewChangeStore(B): %v", err)
	}
	// A new-epoch ControlledChange gate event makes the adapter open the
	// continuation case stream (old-epoch stream is fenced under D8).
	gatePayload, err := json.Marshal(map[string]any{
		"task_id": taskID, "generation": generation, "run_id": newPGTestUUID(t),
		"operation_id": "op-cont-turn",
		"gate":         map[string]any{"status": "running", "verification": "not_run"},
		"at":           time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatalf("marshal gate event: %v", err)
	}
	if err := csB.Append(ctx, controlledchange.JournalRecord{
		SchemaVersion: controlledchange.JournalSchemaVersion, Sequence: 1,
		Kind: controlledchange.EventGateChanged, Payload: gatePayload,
	}); err != nil {
		t.Fatalf("ChangeStore.Append(gate.changed) under epoch B: %v", err)
	}
	contKey := fmt.Sprintf("task:%s:gen:%d:epoch:%d", taskID, generation, fenceB.Epoch)
	var contID, contTrace string
	var contEpoch int64
	if err := pg.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text, owner_epoch FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND external_key=$2`, string(pg.scope), contKey).Scan(&contID, &contTrace, &contEpoch); err != nil {
		t.Fatalf("read continuation case stream: %v", err)
	}
	if contID == initialStreamID || contTrace == initialTraceID || contEpoch != fenceB.Epoch {
		t.Fatalf("continuation stream = %s trace %s epoch %d; want new stream/trace of epoch %d", contID, contTrace, contEpoch, fenceB.Epoch)
	}
	// Recovered task service over the new epoch (canonical facts replayed).
	svcB, err := controlledchange.NewService(controlledchange.Config{
		Store: csB,
		Workspace: &m3RestartStubWorkspace{handles: map[string]*m3RestartStubHandle{
			taskID: {id: taskID},
		}},
		Verifier: m3RestartStubVerifier{}, Reviews: pg.reader, VerifyManifest: m3verify.Manifest{}, Now: time.Now,
	})
	if err != nil {
		t.Fatalf("NewService(B): %v", err)
	}
	h := &handler{cc: svcB, cfg: Config{M3: &M3HostConfig{Journal: &M3JournalConfig{
		Journal: jsB, Store: csB, CaseStreams: jsB, EnsureCaseStream: csB, Fence: fenceB, HostFence: pg.hostFence,
	}}}}
	// The policy face resolves the current-epoch continuation stream.
	ref, err := h.m3TaskCaseStream(ctx, taskID)
	if err != nil {
		t.Fatalf("m3TaskCaseStream after restart = %v; want the current-epoch continuation stream", err)
	}
	if ref.Kind != journal.KindCase || ref.ID != contID {
		t.Fatalf("m3TaskCaseStream resolved %+v; want continuation stream %s", ref, contID)
	}
	// The new fence cannot write the old-epoch stream.
	if _, err := jsB.Record(ctx, fenceB, journal.StreamRef{Kind: journal.KindCase, ID: initialStreamID}, "",
		journal.FactDraft{Kind: journal.FactGateTransitioned, At: time.Now().UTC(),
			Payload: map[string]any{"task_id": taskID, "generation": generation, "run_id": newPGTestUUID(t),
				"gate": map[string]any{"status": "running"}, "at": time.Now().UTC().Format(time.RFC3339Nano)}}); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("new-epoch write to initial case stream = %v; want ErrFenced", err)
	}
	// Record a real policy.decision fact on the resolved continuation stream.
	event := execpolicy.AuditEvent{
		Action: "read_file", Scope: "m3-task/" + taskID, Decision: execpolicy.DecisionAllow,
		Tiers: execpolicy.DefaultTiers(), Enforcement: execpolicy.EnforcementStatement(execpolicy.DefaultTiers(), false),
		At: time.Now().UTC(),
	}
	payload, err := policyDecisionFactPayload(event)
	if err != nil {
		t.Fatalf("policyDecisionFactPayload: %v", err)
	}
	res, err := jsB.Record(ctx, fenceB, ref, "", journal.FactDraft{
		Kind: journal.FactPolicyDecision, At: event.At, Payload: payload,
	})
	if err != nil {
		t.Fatalf("record policy.decision on continuation stream = %v; want success under the current epoch", err)
	}
	if res.AuditEventID == "" || res.Replayed {
		t.Fatalf("policy.decision commit result = %+v; want a fresh journal-generated audit id", res)
	}
	facts, err := jsB.Facts(ctx, ref, 0)
	if err != nil {
		t.Fatalf("read continuation facts: %v", err)
	}
	foundDecision := false
	for _, f := range facts {
		if f.Kind != journal.FactPolicyDecision {
			continue
		}
		foundDecision = true
		var stored map[string]any
		if err := json.Unmarshal(f.Payload, &stored); err != nil {
			t.Fatalf("decode policy.decision payload: %v", err)
		}
		if stored["audit_event_id"] != res.AuditEventID {
			t.Fatalf("stored audit_event_id = %v; want journal-generated %s", stored["audit_event_id"], res.AuditEventID)
		}
	}
	if !foundDecision || len(facts) < 2 {
		t.Fatalf("continuation facts = %v; want gate.transitioned + policy.decision", facts)
	}
	var outboxSignal string
	if err := pg.raw.QueryRow(ctx, `SELECT signal_id::text FROM agent.journal_outbox
		WHERE stream_id=$1::uuid AND fact_seq=$2`, contID, facts[len(facts)-1].Seq).Scan(&outboxSignal); err != nil {
		t.Fatalf("policy.decision outbox row on continuation stream: %v", err)
	}
	if outboxSignal != res.AuditEventID {
		t.Fatalf("outbox signal_id = %q; want audit id %q", outboxSignal, res.AuditEventID)
	}
	if err := drainM3Journal(t, jsB, ctx); err != nil {
		t.Fatalf("drain continuation policy outbox: %v", err)
	}
	if trace, _, _, found := signalRowForAuditID(t, pg.raw, res.AuditEventID); !found || trace != contTrace {
		t.Fatalf("projected continuation policy signal trace=%q found=%v; want continuation trace %q", trace, found, contTrace)
	}
	// The initial old-epoch stream still holds only its opening facts.
	initialFacts, err := jsB.Facts(ctx, journal.StreamRef{Kind: journal.KindCase, ID: initialStreamID}, 0)
	if err != nil {
		t.Fatalf("read initial facts: %v", err)
	}
	if len(initialFacts) != 2 {
		t.Fatalf("initial stream facts = %d; want 2 (tier declaration + task.opened, untouched by the new epoch)", len(initialFacts))
	}
	for _, f := range initialFacts {
		if f.Kind == journal.FactPolicyDecision {
			t.Fatal("policy.decision landed on the old-epoch initial stream")
		}
	}
}

// TestJournalPGM3ContinuationPolicyFirstWrite proves R1 on real PostgreSQL: the
// FIRST write of the new owner epoch is a policy.decision emitted by the real
// m3JournalPolicy (the exact RecordedToolPolicy used by runflow), with no prior
// gate/ControlledChange write and no pre-existing continuation stream. The
// policy face lazily ensures the current-epoch continuation stream
// (ChangeStore.EnsureTaskCaseStream) instead of resolving only existing streams
// and failing with ErrFenced on the old-epoch stream.
func TestJournalPGM3ContinuationPolicyFirstWrite(t *testing.T) {
	m3JournalPGSkip(t)
	ctx := context.Background()
	pg := newM3JournalPGEnv(t, runflow.NewFakeModel(), nil, m3precheck.VerdictAccept)
	taskID := fmt.Sprintf("ej3-polfirst-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, []string{"readme.txt"})
	var generation int64
	if err := pg.raw.QueryRow(ctx, `SELECT generation FROM agent.cc_tasks WHERE task_id=$1 AND state='open'`, taskID).Scan(&generation); err != nil {
		t.Fatalf("read task generation: %v", err)
	}
	var initialStreamID, initialTraceID string
	if err := pg.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND external_key=$2`,
		string(pg.scope), journal.TaskCaseExternalKey(taskID, generation)).Scan(&initialStreamID, &initialTraceID); err != nil {
		t.Fatalf("read initial task case stream: %v", err)
	}
	epochA := pg.fence.Epoch
	pg.close()

	jsB := pgstore.NewJournal(pg.pool,
		pgstore.WithProjector(pg.project), pgstore.WithLegacyMirror(),
		pgstore.WithOwnerHealthInterval(20*time.Millisecond),
		pgstore.WithOutboxBackoff(func(int) time.Duration { return 0 }),
	)
	t.Cleanup(func() { _ = jsB.Close() })
	fenceB, err := jsB.AcquireOwner(ctx, string(pg.scope))
	if err != nil {
		t.Fatalf("AcquireOwner(epoch B): %v", err)
	}
	if fenceB.Epoch != epochA+1 {
		t.Fatalf("new owner epoch = %d; want %d", fenceB.Epoch, epochA+1)
	}
	csB, err := pgstore.NewChangeStore(pg.pool, jsB, fenceB)
	if err != nil {
		t.Fatalf("NewChangeStore(B): %v", err)
	}
	svcB, err := controlledchange.NewService(controlledchange.Config{
		Store: csB,
		Workspace: &m3RestartStubWorkspace{handles: map[string]*m3RestartStubHandle{
			taskID: {id: taskID},
		}},
		Verifier: m3RestartStubVerifier{}, Reviews: pg.reader, VerifyManifest: m3verify.Manifest{}, Now: time.Now,
	})
	if err != nil {
		t.Fatalf("NewService(B): %v", err)
	}
	h := &handler{cc: svcB, cfg: Config{M3: &M3HostConfig{Journal: &M3JournalConfig{
		Journal: jsB, Store: csB, CaseStreams: jsB, EnsureCaseStream: csB,
		Fence: fenceB, HostFence: pg.hostFence,
	}}}}
	contKey := fmt.Sprintf("task:%s:gen:%d:epoch:%d", taskID, generation, fenceB.Epoch)
	// No continuation stream exists yet: the first epoch-B write is the policy.
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='case' AND scope=$1 AND external_key=$2`,
		string(pg.scope), contKey); n != 0 {
		t.Fatalf("continuation streams before the policy-first write = %d; want 0", n)
	}
	policy := newM3JournalToolPolicy(
		execpolicy.DefaultTiers(),
		m3WriteContract{set: m3workspace.WriteSet{Allow: []string{"readme.txt"}}},
		"m3-task/"+taskID, nil, []string{"read_file"}, nil,
		jsB, fenceB,
		func(callCtx context.Context) (journal.StreamRef, error) {
			return h.m3TaskCaseStream(callCtx, taskID)
		},
	)
	proposal := runflow.ToolProposal{Tool: "read_file", Arguments: json.RawMessage(`{"path":"readme.txt"}`)}
	refusal, err := policy.DecideRecorded(ctx, proposal)
	if err != nil || refusal != nil {
		t.Fatalf("policy-first DecideRecorded after restart = (%v, %v); want allow committed on a lazily ensured continuation stream", refusal, err)
	}
	// The continuation stream was created lazily by the policy write itself.
	var contID, contTrace string
	var contEpoch int64
	if err := pg.raw.QueryRow(ctx, `SELECT stream_id::text, trace_id::text, owner_epoch FROM agent.journal_streams
		WHERE kind='case' AND scope=$1 AND external_key=$2`, string(pg.scope), contKey).Scan(&contID, &contTrace, &contEpoch); err != nil {
		t.Fatalf("read continuation case stream after policy-first write: %v", err)
	}
	if contID == initialStreamID || contTrace == initialTraceID || contEpoch != fenceB.Epoch {
		t.Fatalf("continuation stream = %s trace %s epoch %d; want new stream/trace of epoch %d", contID, contTrace, contEpoch, fenceB.Epoch)
	}
	contFacts, err := jsB.Facts(ctx, journal.StreamRef{Kind: journal.KindCase, ID: contID}, 0)
	if err != nil {
		t.Fatalf("read continuation facts: %v", err)
	}
	if len(contFacts) != 1 || contFacts[0].Kind != journal.FactPolicyDecision {
		t.Fatalf("continuation facts after policy-first write = %v; want exactly one policy.decision (no gate first)", contFacts)
	}
	var storedPolicy struct {
		AuditEventID string `json:"audit_event_id"`
		Decision     string `json:"decision"`
	}
	if err := json.Unmarshal(contFacts[0].Payload, &storedPolicy); err != nil {
		t.Fatalf("decode policy.decision payload: %v", err)
	}
	if storedPolicy.AuditEventID == "" || storedPolicy.Decision != "allow" {
		t.Fatalf("policy.decision payload = %+v; want allow with journal-generated audit_event_id", storedPolicy)
	}
	var outboxSignal string
	if err := pg.raw.QueryRow(ctx, `SELECT signal_id::text FROM agent.journal_outbox
		WHERE stream_id=$1::uuid AND fact_seq=$2`, contID, contFacts[0].Seq).Scan(&outboxSignal); err != nil {
		t.Fatalf("policy.decision outbox row on continuation stream: %v", err)
	}
	if outboxSignal != storedPolicy.AuditEventID {
		t.Fatalf("outbox signal_id = %q; want stored audit_event_id %q", outboxSignal, storedPolicy.AuditEventID)
	}
	if err := drainM3Journal(t, jsB, ctx); err != nil {
		t.Fatalf("drain policy-first continuation outbox: %v", err)
	}
	if trace, _, _, found := signalRowForAuditID(t, pg.raw, storedPolicy.AuditEventID); !found || trace != contTrace {
		t.Fatalf("projected policy-first signal trace=%q found=%v; want continuation trace %q", trace, found, contTrace)
	}
	// A second policy decision in the same epoch reuses the ensured stream.
	if refusal, err := policy.DecideRecorded(ctx, proposal); err != nil || refusal != nil {
		t.Fatalf("second policy decision = (%v, %v); want allow", refusal, err)
	}
	if n := m3PGCount(t, pg.raw, `SELECT count(*) FROM agent.journal_streams WHERE kind='case' AND scope=$1 AND left(external_key, length($2))=$2`,
		string(pg.scope), fmt.Sprintf("task:%s:gen:%d", taskID, generation)); n != 2 {
		t.Fatalf("task case streams after two policy decisions = %d; want initial + one continuation", n)
	}
	contFacts, err = jsB.Facts(ctx, journal.StreamRef{Kind: journal.KindCase, ID: contID}, 0)
	if err != nil {
		t.Fatalf("read continuation facts after second decision: %v", err)
	}
	if len(contFacts) != 2 || contFacts[0].Kind != journal.FactPolicyDecision || contFacts[1].Kind != journal.FactPolicyDecision {
		t.Fatalf("continuation facts after second decision = %v; want two policy.decision facts", contFacts)
	}
	// The old-epoch initial stream is untouched (tier declaration + task.opened only).
	initialFacts, err := jsB.Facts(ctx, journal.StreamRef{Kind: journal.KindCase, ID: initialStreamID}, 0)
	if err != nil {
		t.Fatalf("read initial facts: %v", err)
	}
	if len(initialFacts) != 2 {
		t.Fatalf("initial stream facts = %d; want 2 (untouched)", len(initialFacts))
	}
}
