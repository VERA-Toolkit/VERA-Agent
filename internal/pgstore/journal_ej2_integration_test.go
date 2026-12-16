// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// ej2Setup builds a journal adapter with the legacy mirror and the real audit
// projector for one fresh scope. Each test uses its own scope and sessions.
func ej2Setup(t *testing.T) (*Pool, *JournalStore, *ej1Clock, journal.OwnerFence, string) {
	t.Helper()
	dsn := testDSN(t)
	p := connectPool(t, dsn)
	if err := p.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	clock := &ej1Clock{now: time.Now().UTC().Truncate(time.Second)}
	ensureJournalPartition(t, p, clock.Now())
	js := NewJournal(p,
		WithJournalClock(clock.Now),
		WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }),
		WithLegacyMirror(),
		WithProjector(realAuditProjector(p)),
	)
	t.Cleanup(func() { _ = js.Close() })
	scope := "ej2-" + ej1UUID(t)
	fence := mustAcquire(t, js, scope)
	return p, js, clock, fence, scope
}

// ej2SeedSession inserts the legacy session row the mirrored turn references.
func ej2SeedSession(t *testing.T, p *Pool, scope string) sessioninput.SessionRef {
	t.Helper()
	id := ej1UUID(t)
	raw, err := parseUUID(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.pool.Exec(context.Background(), `INSERT INTO agent.sessions
		(session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at)
		VALUES ($1::uuid, $2, $3, $4, 'server', 0, now())`,
		id, "session-op-"+id, scope, "Session "+id[:8]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	_ = raw
	return sessioninput.SessionRef(id)
}

func ej2AdmittedInput(t *testing.T, scope sessioninput.Scope, session sessioninput.SessionRef,
	operationID string,
) runflow.AdmittedInput {
	t.Helper()
	content, err := sessioninput.BodyContent("admitted input text")
	if err != nil {
		t.Fatal(err)
	}
	return runflow.AdmittedInput{OperationID: operationID, Scope: scope, Session: session, Content: content}
}

func ej2WaitTerminal(t *testing.T, svc *runflow.Service, scope sessioninput.Scope, runID runflow.RunID) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		view, err := svc.GetRun(context.Background(), scope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State.Terminal() {
			return view
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("run %s did not reach a terminal state", runID)
	return runflow.TurnView{}
}

func ej2WaitState(t *testing.T, svc *runflow.Service, scope sessioninput.Scope, runID runflow.RunID, want runflow.State) runflow.TurnView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		view, err := svc.GetRun(context.Background(), scope, runID)
		if err != nil {
			t.Fatalf("GetRun: %v", err)
		}
		if view.Turn.State == want {
			return view
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("run %s did not reach state %s", runID, want)
	return runflow.TurnView{}
}

func ej2Facts(t *testing.T, js *JournalStore, ref journal.StreamRef) []journal.Fact {
	t.Helper()
	facts, err := js.Facts(context.Background(), ref, 0)
	if err != nil {
		t.Fatalf("Facts: %v", err)
	}
	return facts
}

func ej2RunRefs(t *testing.T, p *Pool, scope string) []string {
	t.Helper()
	rows, err := p.pool.Query(context.Background(), `SELECT stream_id::text FROM agent.journal_streams
		WHERE scope = $1 AND kind = 'run' ORDER BY created_at ASC, stream_id ASC`, scope)
	if err != nil {
		t.Fatalf("list run streams: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

func ej2RunRefByID(t *testing.T, p *Pool, runID string) journal.StreamRef {
	t.Helper()
	var id string
	if err := p.pool.QueryRow(context.Background(), `SELECT stream_id::text FROM agent.journal_streams
		WHERE kind = 'run' AND run_id = $1::uuid`, runID).Scan(&id); err != nil {
		t.Fatalf("find run stream %s: %v", runID, err)
	}
	return journal.StreamRef{Kind: journal.KindRun, ID: id}
}

// ej2Faults gates injected journal_facts insert failures by kind (and optionally
// the policy decision value). The trigger refuses the insert inside the journal
// transaction, so the whole journal write (fact, outbox, stream update, mirror)
// rolls back atomically.
type ej2Faults struct {
	t *testing.T
	p *Pool
}

func ej2InstallFaults(t *testing.T, p *Pool) *ej2Faults {
	t.Helper()
	ctx := context.Background()
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS agent.ej2_faults (kind text NOT NULL, decision text NOT NULL DEFAULT '')`,
		`TRUNCATE agent.ej2_faults`,
		// A sequence advances outside transaction rollback, so it is a durable
		// test-visible witness that the armed trigger actually refused an insert
		// (even though the refused write's transaction aborts).
		`CREATE SEQUENCE IF NOT EXISTS agent.ej2_fault_hits`,
		`CREATE OR REPLACE FUNCTION agent.ej2_fail_fact_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS (SELECT 1 FROM agent.ej2_faults f
				WHERE f.kind = NEW.kind AND (f.decision = '' OR f.decision = COALESCE(NEW.payload->>'decision', ''))) THEN
				PERFORM nextval('agent.ej2_fault_hits');
				RAISE EXCEPTION 'ej2 injected fact insert failure for kind %', NEW.kind;
			END IF;
			RETURN NEW;
		END $$`,
		`DROP TRIGGER IF EXISTS ej2_fail_fact_insert ON agent.journal_facts`,
		`CREATE TRIGGER ej2_fail_fact_insert BEFORE INSERT ON agent.journal_facts
			FOR EACH ROW EXECUTE FUNCTION agent.ej2_fail_fact_insert()`,
	}
	for _, stmt := range stmts {
		if _, err := p.pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("install fault trigger: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = p.pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ej2_fail_fact_insert ON agent.journal_facts`)
		_, _ = p.pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS agent.ej2_fail_fact_insert()`)
		_, _ = p.pool.Exec(context.Background(), `DROP TABLE IF EXISTS agent.ej2_faults`)
		_, _ = p.pool.Exec(context.Background(), `DROP SEQUENCE IF EXISTS agent.ej2_fault_hits`)
	})
	return &ej2Faults{t: t, p: p}
}

func (f *ej2Faults) arm(kind, decision string) {
	f.t.Helper()
	if _, err := f.p.pool.Exec(context.Background(), `INSERT INTO agent.ej2_faults (kind, decision) VALUES ($1, $2)`, kind, decision); err != nil {
		f.t.Fatalf("arm fault %s/%s: %v", kind, decision, err)
	}
}

func (f *ej2Faults) disarm(kind, decision string) {
	f.t.Helper()
	if _, err := f.p.pool.Exec(context.Background(), `DELETE FROM agent.ej2_faults WHERE kind = $1 AND decision = $2`, kind, decision); err != nil {
		f.t.Fatalf("disarm fault %s/%s: %v", kind, decision, err)
	}
}

func (f *ej2Faults) clear() {
	f.t.Helper()
	if _, err := f.p.pool.Exec(context.Background(), `TRUNCATE agent.ej2_faults`); err != nil {
		f.t.Fatalf("clear faults: %v", err)
	}
}

// hits reports how many armed fact inserts the trigger has actually refused.
// The witness sequence is non-transactional, so a refusal remains visible even
// though the refused write's transaction rolled back.
func (f *ej2Faults) hits() int64 {
	f.t.Helper()
	var last int64
	var called bool
	if err := f.p.pool.QueryRow(context.Background(),
		`SELECT last_value, is_called FROM agent.ej2_fault_hits`).Scan(&last, &called); err != nil {
		f.t.Fatalf("read fault hit witness: %v", err)
	}
	if !called {
		return 0
	}
	return last
}

// ej2Policy implements runflow.RecordedToolPolicy over a real journal case
// stream: the policy.decision fact must commit before the decision takes
// effect; its journal-injected AuditEventID is returned on the refusal.
type ej2Policy struct {
	decision string
	scope    string
	js       *JournalStore
	fence    journal.OwnerFence
	ref      journal.StreamRef
	clock    *ej1Clock
	calls    atomic.Int64
	// Optional deterministic barrier before the policy.decision commit, used by
	// the fatal-vs-Stop ordering test.
	blockStarted chan struct{}
	blockRelease chan struct{}
	blockOnce    sync.Once
	// observedCommitted is called after a successful Record and lets a test
	// observe the committed fact from another connection.
	afterRecord func()
}

func (p *ej2Policy) Decide(_ context.Context, proposal runflow.ToolProposal) *runflow.ToolRefusal {
	refusal, _ := p.DecideRecorded(context.Background(), proposal)
	return refusal
}

func (p *ej2Policy) DecideRecorded(ctx context.Context, proposal runflow.ToolProposal) (*runflow.ToolRefusal, error) {
	n := p.calls.Add(1)
	if p.blockStarted != nil {
		p.blockOnce.Do(func() { close(p.blockStarted) })
		<-p.blockRelease
	}
	payload := map[string]any{
		"decision_id": fmt.Sprintf("dec-%s-%d", p.decision, n),
		"capability_ref": map[string]any{
			"server_id": "builtin", "version": "1", "tool_name": proposal.Tool, "digest": "cap-digest",
		},
		"capability_digest": "cap-digest",
		"tool":              proposal.Tool,
		"decision":          p.decision,
		"code":              "policy_denied",
		"axis":              "file",
		"target":            "a.txt",
		"scope":             p.scope,
		"escalation":        false,
		"enforcement":       "full",
		"tiers":             "file=workspace-write network=none process=shared-host",
	}
	res, err := p.js.Record(ctx, p.fence, p.ref, journal.OpKey(fmt.Sprintf("dec-op-%d", n)),
		journal.FactDraft{Kind: journal.FactPolicyDecision, At: p.clock.Now(), Payload: payload})
	if err != nil {
		return nil, err
	}
	if p.afterRecord != nil {
		p.afterRecord()
	}
	if p.decision == "allow" {
		return nil, nil
	}
	return &runflow.ToolRefusal{
		Code: "FORBIDDEN_TOOL", Axis: "policy", Action: proposal.Tool, Target: "a.txt",
		Scope: p.scope, Message: "denied by recorded policy", Hint: "do_not_retry_without_review",
		AuditEventID: res.AuditEventID, Enforcement: "full",
	}, nil
}

type ej2ModelStep struct {
	text   string
	calls  []runflow.ToolCall
	err    error
	onCall func(attempt int)
}

type ej2ScriptModel struct {
	mu    sync.Mutex
	steps []ej2ModelStep
	used  int
	calls atomic.Int64
}

func (m *ej2ScriptModel) ModelIdentity() runflow.ModelIdentity {
	return runflow.ModelIdentity{RequestedModel: "ej2-script-model", Protocol: runflow.ModelProtocolOpenAIChat}
}

func (m *ej2ScriptModel) Generate(ctx context.Context, _ runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	n := int(m.calls.Add(1))
	m.mu.Lock()
	if m.used >= len(m.steps) {
		m.mu.Unlock()
		return runflow.GenerateResult{}, runflow.NewModelFailure("script_exhausted", nil)
	}
	step := m.steps[m.used]
	m.used++
	m.mu.Unlock()
	if step.onCall != nil {
		step.onCall(n)
	}
	if step.text != "" {
		if err := emit(step.text); err != nil {
			return runflow.GenerateResult{Text: step.text}, err
		}
	}
	return runflow.GenerateResult{Text: step.text, ToolCalls: step.calls}, step.err
}

type ej2ToolExecutor struct {
	executed   atomic.Int64
	onExecute  func(tool string) error
	failResult bool
}

// ResolveCapability supplies the fixture identity of the deterministic tool the
// ej2 tests execute, so the real capability gate runs in journal-backed tests.
func (e *ej2ToolExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if tool != "list_files" {
		return contracts.CapabilityToolRef{}, "", false
	}
	return contracts.CapabilityToolRef{ServerID: "builtin", Version: "fixture", ToolName: "list_files", Digest: "sha256:ej2-fixture"},
		"tool:list_files", true
}

// ej2TestAuthorizer is the explicit cross-package test fake of the read-side
// authority contract. Production NewService still requires the real gate.
type ej2TestAuthorizer struct{}

func (ej2TestAuthorizer) Authorize(_ context.Context, _ contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	return contracts.AuthorizationDecision{
		Allowed: true, Reason: contracts.AuthorizationReasonAllowed,
		GrantID: "ej2-fixture-grant", ReleaseID: "ej2-fixture-release", ReviewID: "ej2-fixture-review",
		ObservedAt: time.Now().UTC(), Ref: ref, SubKey: subKey,
	}, nil
}

var ej2TestCaller = contracts.TrustedCaller{Subject: "service:pgstore-test", Roles: []string{"agent-runtime"}}

func (e *ej2ToolExecutor) Lookup(tool string) (int, bool) { return 1, tool == "list_files" }
func (e *ej2ToolExecutor) Validate(string, json.RawMessage) bool {
	return true
}
func (e *ej2ToolExecutor) Execute(tool string, _ json.RawMessage) runflow.ToolExecution {
	e.executed.Add(1)
	if e.onExecute != nil {
		if err := e.onExecute(tool); err != nil {
			return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "read_failed", ErrorMessage: "injected"}
		}
	}
	if e.failResult {
		return runflow.ToolExecution{Tool: tool, ToolVersion: 1, ErrorCode: "read_failed", ErrorMessage: "failed"}
	}
	return runflow.ToolExecution{Tool: tool, ToolVersion: 1, OK: true, Output: json.RawMessage(`{"files":["a.txt"]}`)}
}

func ej2Permit(scope string) *runflow.ToolPermit {
	return &runflow.ToolPermit{Scope: sessioninput.Scope(scope), Version: 1, RootRef: "root",
		Tools: []string{"list_files"}}
}

func ej2NewService(t *testing.T, js *JournalStore, p *Pool, fence journal.OwnerFence,
	model runflow.Model, toolExec runflow.ToolExecutor, policy runflow.ToolPolicy,
) *runflow.Service {
	t.Helper()
	cfg := runflow.Config{
		Journal: js, Fence: fence, Reader: p.NewStore(), Model: model,
	}
	if toolExec != nil {
		cfg.ToolExecutor = toolExec
		cfg.ToolPermit = ej2Permit(fence.Scope)
		cfg.Capability = ej2TestAuthorizer{}
		cfg.CapabilityCaller = ej2TestCaller
	}
	if policy != nil {
		cfg.ToolPolicy = policy
	}
	svc, err := runflow.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// TestJournalPGAdmissionFailClosed proves the D6/I6 fail-closed admission
// semantics on the journal-backed M1/M2 execution path:
//
//   - a model-dispatch intent commit failure means the model is not called;
//   - a tool-execution intent commit failure means the tool is not executed;
//   - a policy.decision commit failure (allow, deny and suspend alike) means
//     the decision does not take effect, the run is fatal (never completed),
//     and allow only executes after the decision fact committed;
//   - a terminal commit failure leaves the stream non-terminal and the next
//     fenced owner recovers it as unknown, never completed;
//   - once the database recovers, the next run proceeds normally.
func TestJournalPGAdmissionFailClosed(t *testing.T) {
	p, js, clock, fence, scope := ej2Setup(t)
	faults := ej2InstallFaults(t, p)
	ctx := context.Background()
	sv := sessioninput.Scope(scope)

	t.Run("model_dispatch_intent_commit_failure", func(t *testing.T) {
		faults.clear()
		faults.arm(string(journal.FactModelDispatched), "")
		session := ej2SeedSession(t, p, scope)
		model := &ej2ScriptModel{steps: []ej2ModelStep{{text: "answer"}}}
		svc := ej2NewService(t, js, p, fence, model, nil, nil)
		input := ej2AdmittedInput(t, sv, session, "input-dispatch-fail")
		started, err := svc.StartTurn(ctx, sv, session, "turn-dispatch-fail", input)
		if err != nil {
			t.Fatalf("StartTurn: %v", err)
		}
		view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
		if view.Turn.State == runflow.StateCompleted {
			t.Fatal("run completed although the model dispatch intent was not committed")
		}
		if model.calls.Load() != 0 {
			t.Fatalf("model calls = %d; want 0 (uncommitted dispatch intent must not dispatch)", model.calls.Load())
		}
		events, err := svc.OpenStream(ctx, sv, started.Turn.RunID, 0, false)
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		var types []string
		for _, ev := range events.Events {
			types = append(types, string(ev.Type))
		}
		if !containsText(strings.Join(types, ","), string(runflow.EventTurnFailed)) {
			t.Fatalf("event types = %v; want a failed terminal event", types)
		}
		faults.clear()
	})

	t.Run("tool_intent_commit_failure_then_recovery", func(t *testing.T) {
		faults.clear()
		faults.arm(string(journal.FactToolCallIntent), "")
		session := ej2SeedSession(t, p, scope)
		model := &ej2ScriptModel{steps: []ej2ModelStep{
			{calls: []runflow.ToolCall{{ToolCallID: "call-1", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}}},
			{text: "done"},
		}}
		exec := &ej2ToolExecutor{}
		svc := ej2NewService(t, js, p, fence, model, exec, nil)
		started, err := svc.StartTurn(ctx, sv, session, "turn-tool-fail", ej2AdmittedInput(t, sv, session, "input-tool-fail"))
		if err != nil {
			t.Fatalf("StartTurn: %v", err)
		}
		view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
		if view.Turn.State == runflow.StateCompleted {
			t.Fatal("run completed although the tool intent was not committed")
		}
		if got := exec.executed.Load(); got != 0 {
			t.Fatalf("tool executed %d times; want 0 (uncommitted tool intent must not execute)", got)
		}
		if got := model.calls.Load(); got != 1 {
			t.Fatalf("model calls = %d; want 1 (only the proposal round)", got)
		}
		faults.clear()

		// After the database recovers, the same scenario commits the intent and
		// executes the tool exactly once.
		recoveredSession := ej2SeedSession(t, p, scope)
		recoveredModel := &ej2ScriptModel{steps: []ej2ModelStep{
			{calls: []runflow.ToolCall{{ToolCallID: "call-2", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}}},
			{text: "done after recovery"},
		}}
		recoveredExec := &ej2ToolExecutor{}
		recoveredSvc := ej2NewService(t, js, p, fence, recoveredModel, recoveredExec, nil)
		started2, err := recoveredSvc.StartTurn(ctx, sv, recoveredSession,
			"turn-tool-recovered", ej2AdmittedInput(t, sv, recoveredSession, "input-tool-recovered"))
		if err != nil {
			t.Fatalf("StartTurn after recovery: %v", err)
		}
		view2 := ej2WaitTerminal(t, recoveredSvc, sv, started2.Turn.RunID)
		if view2.Turn.State != runflow.StateCompleted {
			t.Fatalf("state after recovery = %s; want completed", view2.Turn.State)
		}
		if got := recoveredExec.executed.Load(); got != 1 {
			t.Fatalf("tool executed %d times after recovery; want 1", got)
		}
	})

	t.Run("policy_decision_commit_failure_is_fatal_for_allow", func(t *testing.T) {
		faults.clear()
		faults.arm(string(journal.FactPolicyDecision), "allow")
		session := ej2SeedSession(t, p, scope)
		opened, err := js.OpenCase(ctx, journal.CaseSpec{Fence: fence, Scope: scope, ExternalKey: "case-allow-fail-" + ej1UUID(t)})
		if err != nil {
			t.Fatalf("OpenCase: %v", err)
		}
		policy := &ej2Policy{decision: "allow", scope: scope, js: js, fence: fence,
			ref: journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}, clock: clock}
		model := &ej2ScriptModel{steps: []ej2ModelStep{
			{calls: []runflow.ToolCall{{ToolCallID: "call-allow", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}}},
			{text: "must not be reached"},
		}}
		exec := &ej2ToolExecutor{}
		svc := ej2NewService(t, js, p, fence, model, exec, policy)
		started, err := svc.StartTurn(ctx, sv, session, "turn-allow-fail", ej2AdmittedInput(t, sv, session, "input-allow-fail"))
		if err != nil {
			t.Fatalf("StartTurn: %v", err)
		}
		view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
		if view.Turn.State == runflow.StateCompleted {
			t.Fatal("run completed although the allow policy decision was not committed")
		}
		if got := exec.executed.Load(); got != 0 {
			t.Fatalf("tool executed %d times; want 0 (allow must not take effect without its committed decision fact)", got)
		}
		if got := policy.calls.Load(); got != 1 {
			t.Fatalf("policy decisions = %d; want 1", got)
		}
		caseRef := journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}
		if facts := ej2Facts(t, js, caseRef); len(facts) != 0 {
			t.Fatalf("failed decision left %d policy facts; want 0 (zero partial write)", len(facts))
		}
		events, err := svc.OpenStream(ctx, sv, started.Turn.RunID, 0, false)
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		last := events.Events[len(events.Events)-1]
		if last.Type != runflow.EventTurnFailed || !strings.Contains(string(last.Payload), "policy_decision_unrecorded") {
			t.Fatalf("terminal event = %s %s; want turn.failed with policy_decision_unrecorded", last.Type, last.Payload)
		}
		faults.clear()
	})

	t.Run("policy_decision_commit_failure_is_fatal_for_deny_and_suspend", func(t *testing.T) {
		for _, decision := range []string{"deny", "suspend"} {
			t.Run(decision, func(t *testing.T) {
				faults.clear()
				faults.arm(string(journal.FactPolicyDecision), decision)
				session := ej2SeedSession(t, p, scope)
				opened, err := js.OpenCase(ctx, journal.CaseSpec{Fence: fence, Scope: scope,
					ExternalKey: "case-" + decision + "-fail-" + ej1UUID(t)})
				if err != nil {
					t.Fatalf("OpenCase: %v", err)
				}
				policy := &ej2Policy{decision: decision, scope: scope, js: js, fence: fence,
					ref: journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}, clock: clock}
				model := &ej2ScriptModel{steps: []ej2ModelStep{
					{calls: []runflow.ToolCall{{ToolCallID: "call-" + decision, Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}}},
					{text: "must not be reached"},
				}}
				exec := &ej2ToolExecutor{}
				svc := ej2NewService(t, js, p, fence, model, exec, policy)
				started, err := svc.StartTurn(ctx, sv, session, "turn-"+decision+"-fail",
					ej2AdmittedInput(t, sv, session, "input-"+decision+"-fail"))
				if err != nil {
					t.Fatalf("StartTurn: %v", err)
				}
				view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
				if view.Turn.State == runflow.StateCompleted {
					t.Fatalf("run completed although the %s decision was not committed", decision)
				}
				if got := exec.executed.Load(); got != 0 {
					t.Fatalf("tool executed %d times; want 0", got)
				}
				if got := model.calls.Load(); got != 1 {
					t.Fatalf("model calls = %d; want 1 (no second round after an unrecorded refusal)", got)
				}
				if facts := ej2Facts(t, js, journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}); len(facts) != 0 {
					t.Fatalf("failed %s decision left %d facts; want 0", decision, len(facts))
				}
				events, err := svc.OpenStream(ctx, sv, started.Turn.RunID, 0, false)
				if err != nil {
					t.Fatalf("OpenStream: %v", err)
				}
				last := events.Events[len(events.Events)-1]
				if last.Type != runflow.EventTurnFailed || !strings.Contains(string(last.Payload), "policy_decision_unrecorded") {
					t.Fatalf("terminal event = %s %s; want turn.failed with policy_decision_unrecorded", last.Type, last.Payload)
				}
				faults.clear()
			})
		}
	})

	t.Run("allow_executes_only_after_recorded_decision", func(t *testing.T) {
		faults.clear()
		session := ej2SeedSession(t, p, scope)
		opened, err := js.OpenCase(ctx, journal.CaseSpec{Fence: fence, Scope: scope, ExternalKey: "case-allow-ok-" + ej1UUID(t)})
		if err != nil {
			t.Fatalf("OpenCase: %v", err)
		}
		policy := &ej2Policy{decision: "allow", scope: scope, js: js, fence: fence,
			ref: journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}, clock: clock}
		exec := &ej2ToolExecutor{}
		committedAtExecution := atomic.Bool{}
		exec.onExecute = func(string) error {
			// The policy decision fact must already be committed (visible from a
			// separate pool connection) when the tool executes.
			var count int
			if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM agent.journal_facts f
				JOIN agent.journal_streams s ON s.stream_id = f.stream_id
				WHERE s.kind = 'case' AND s.scope = $1 AND f.kind = 'policy.decision'`, scope).Scan(&count); err != nil {
				return err
			}
			if count == 0 {
				return errors.New("tool executed before the policy decision fact committed")
			}
			committedAtExecution.Store(true)
			return nil
		}
		model := &ej2ScriptModel{steps: []ej2ModelStep{
			{calls: []runflow.ToolCall{{ToolCallID: "call-ok", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}}},
			{text: "completed after recorded allow"},
		}}
		svc := ej2NewService(t, js, p, fence, model, exec, policy)
		started, err := svc.StartTurn(ctx, sv, session, "turn-allow-ok", ej2AdmittedInput(t, sv, session, "input-allow-ok"))
		if err != nil {
			t.Fatalf("StartTurn: %v", err)
		}
		view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
		if view.Turn.State != runflow.StateCompleted {
			t.Fatalf("state = %s; want completed after the allow decision committed", view.Turn.State)
		}
		if got := exec.executed.Load(); got != 1 {
			t.Fatalf("tool executed %d times; want 1", got)
		}
		if !committedAtExecution.Load() {
			t.Fatal("the tool did not observe its committed allow decision before execution")
		}
		facts := ej2Facts(t, js, journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID})
		if len(facts) != 1 || facts[0].Kind != journal.FactPolicyDecision {
			t.Fatalf("case facts = %+v; want one policy.decision", facts)
		}
		var payload map[string]any
		if err := json.Unmarshal(facts[0].Payload, &payload); err != nil {
			t.Fatal(err)
		}
		auditID, _ := payload["audit_event_id"].(string)
		if auditID == "" {
			t.Fatal("committed decision fact carries no audit_event_id")
		}
		outbox := allOutboxRows(t, p, opened.Stream.TraceID)
		if len(outbox) != 1 || outbox[0].SignalID != auditID {
			t.Fatalf("outbox = %+v; want one row with signal id %s", outbox, auditID)
		}
	})

	t.Run("deny_and_suspend_recorded_before_refusal", func(t *testing.T) {
		for _, decision := range []string{"deny", "suspend"} {
			t.Run(decision, func(t *testing.T) {
				faults.clear()
				session := ej2SeedSession(t, p, scope)
				opened, err := js.OpenCase(ctx, journal.CaseSpec{Fence: fence, Scope: scope,
					ExternalKey: "case-" + decision + "-ok-" + ej1UUID(t)})
				if err != nil {
					t.Fatalf("OpenCase: %v", err)
				}
				policy := &ej2Policy{decision: decision, scope: scope, js: js, fence: fence,
					ref: journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}, clock: clock}
				exec := &ej2ToolExecutor{}
				model := &ej2ScriptModel{steps: []ej2ModelStep{
					{calls: []runflow.ToolCall{{ToolCallID: "call-" + decision + "-ok", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}}},
					{text: "completed after recorded refusal"},
				}}
				svc := ej2NewService(t, js, p, fence, model, exec, policy)
				started, err := svc.StartTurn(ctx, sv, session, "turn-"+decision+"-ok",
					ej2AdmittedInput(t, sv, session, "input-"+decision+"-ok"))
				if err != nil {
					t.Fatalf("StartTurn: %v", err)
				}
				view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
				if view.Turn.State != runflow.StateCompleted {
					t.Fatalf("state = %s; want completed (the refusal itself is recorded)", view.Turn.State)
				}
				if got := exec.executed.Load(); got != 0 {
					t.Fatalf("tool executed %d times; want 0", got)
				}
				facts := ej2Facts(t, js, journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID})
				if len(facts) != 1 {
					t.Fatalf("case facts = %d; want 1 committed %s decision", len(facts), decision)
				}
				var payload map[string]any
				if err := json.Unmarshal(facts[0].Payload, &payload); err != nil {
					t.Fatal(err)
				}
				auditID, _ := payload["audit_event_id"].(string)
				var settled string
				for _, fact := range ej2Facts(t, js, ej2RunRefByID(t, p, string(started.Turn.RunID))) {
					if fact.Kind == journal.FactToolCallSettled {
						settled = string(fact.Payload)
					}
				}
				if auditID == "" || !strings.Contains(settled, auditID) {
					t.Fatalf("settled tool record %s does not carry the committed decision audit id %q", settled, auditID)
				}
				var settledDoc struct {
					ToolDisposition string `json:"tool_disposition"`
					Result          struct {
						Error struct {
							Code string `json:"code"`
						} `json:"error"`
					} `json:"result"`
				}
				if err := json.Unmarshal([]byte(settled), &settledDoc); err != nil {
					t.Fatalf("decode settled tool record: %v", err)
				}
				if settledDoc.Result.Error.Code != "FORBIDDEN_TOOL" || settledDoc.ToolDisposition != "denied" {
					t.Fatalf("settled tool record = %s; want a recorded FORBIDDEN_TOOL denial", settled)
				}
			})
		}
	})

	t.Run("terminal_commit_failure_stays_non_terminal_and_fenced_recovery_marks_unknown", func(t *testing.T) {
		faults.clear()
		faultsBefore := faults.hits()
		session := ej2SeedSession(t, p, scope)
		faults.arm(string(journal.FactRunFailed), "")
		model := &ej2ScriptModel{steps: []ej2ModelStep{{err: runflow.NewModelFailure("provider_error", nil)}}}
		svc := ej2NewService(t, js, p, fence, model, nil, nil)
		started, err := svc.StartTurn(ctx, sv, session, "turn-terminal-fail", ej2AdmittedInput(t, sv, session, "input-terminal-fail"))
		if err != nil {
			t.Fatalf("StartTurn: %v", err)
		}
		// The run must stay non-terminal because the failure's terminal
		// run.failed commit is refused while the fault is armed. Wait for the
		// trigger's refusal witness (not merely for an early streaming view):
		// clearing the fault before the terminal write is attempted would let
		// the run finish failed and make RecoverOpen find nothing.
		deadline := time.Now().Add(5 * time.Second)
		for faults.hits() <= faultsBefore {
			if time.Now().After(deadline) {
				t.Fatalf("run.failed insert was never attempted/refused (fault hits %d -> %d)", faultsBefore, faults.hits())
			}
			view, err := svc.GetRun(ctx, sv, started.Turn.RunID)
			if err != nil {
				t.Fatalf("GetRun: %v", err)
			}
			if view.Turn.State == runflow.StateFailed || view.Turn.State == runflow.StateCompleted {
				t.Fatalf("terminal state %s persisted although run.failed insert was refused", view.Turn.State)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if view, err := svc.GetRun(ctx, sv, started.Turn.RunID); err != nil || view.Turn.State.Terminal() {
			t.Fatalf("run after refused run.failed = %+v, %v; want still non-terminal", view.Turn, err)
		}
		faults.clear()
		// Release the old owner, acquire the next epoch and recover.
		if err := js.Close(); err != nil {
			t.Fatalf("close old owner: %v", err)
		}
		js2 := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond),
			WithOutboxBackoff(func(int) time.Duration { return 0 }), WithLegacyMirror(),
			WithProjector(realAuditProjector(p)))
		t.Cleanup(func() { _ = js2.Close() })
		fence2 := mustAcquire(t, js2, scope)
		if fence2.Epoch <= fence.Epoch {
			t.Fatalf("new owner epoch = %d; want > %d", fence2.Epoch, fence.Epoch)
		}
		recovered, err := js2.RecoverOpen(ctx, fence2, clock.Now())
		if err != nil || recovered != 1 {
			t.Fatalf("RecoverOpen = %d, %v; want 1, nil", recovered, err)
		}
		svc2 := ej2NewService(t, js2, p, fence2, &ej2ScriptModel{}, nil, nil)
		view := ej2WaitState(t, svc2, sv, started.Turn.RunID, runflow.StateUnknown)
		if view.Turn.State != runflow.StateUnknown {
			t.Fatalf("recovered state = %s; want unknown", view.Turn.State)
		}
	})
}

// TestJournalPGStopDuringTurnStartWindow is the deterministic regression for a
// Stop accepted between execute's entry check and message.started: the stream
// is already stopping, message.started is refused from that state, and the run
// must finish as stopped (never remain stuck non-terminal, never fail).
func TestJournalPGStopDuringTurnStartWindow(t *testing.T) {
	p, js, _, fence, scope := ej2Setup(t)
	ctx := context.Background()
	sv := sessioninput.Scope(scope)
	session := ej2SeedSession(t, p, scope)
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	gatedNow := func() time.Time {
		if calls.Add(1) == 2 {
			close(entered)
			<-release
		}
		return time.Now().UTC()
	}
	model := &ej2ScriptModel{steps: []ej2ModelStep{{text: "must not be called"}}}
	svc, err := runflow.NewService(runflow.Config{
		Journal: js, Fence: fence, Reader: p.NewStore(), Model: model, Now: gatedNow,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	started, err := svc.StartTurn(ctx, sv, session, "turn-stop-window",
		ej2AdmittedInput(t, sv, session, "input-stop-window"))
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("execute did not reach the turn-start window")
	}
	receipt, err := svc.Stop(ctx, sv, started.Turn.RunID, "stop-window")
	if err != nil || receipt.Outcome != runflow.StopRequested {
		t.Fatalf("Stop in turn-start window = %+v, %v; want stop-requested", receipt, err)
	}
	close(release)
	view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
	if view.Turn.State != runflow.StateStopped {
		t.Fatalf("state = %s; want stopped (Stop in turn-start window must close as stopped)", view.Turn.State)
	}
	if model.calls.Load() != 0 {
		t.Fatalf("model calls = %d; want 0", model.calls.Load())
	}
	stream, err := svc.OpenStream(ctx, sv, started.Turn.RunID, 0, false)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	var types []string
	for _, ev := range stream.Events {
		types = append(types, string(ev.Type))
	}
	if len(types) != 3 || types[0] != string(runflow.EventTurnStarted) ||
		types[1] != string(runflow.EventTurnStopping) || types[2] != string(runflow.EventTurnStopped) {
		t.Fatalf("events = %v; want [turn.started turn.stopping turn.stopped]", types)
	}
	var payload map[string]any
	if err := json.Unmarshal(stream.Events[len(stream.Events)-1].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["outcome"] != "stopped" || payload["reason"] != "stopped" {
		t.Fatalf("turn.stopped payload = %s; want outcome stopped reason stopped", stream.Events[len(stream.Events)-1].Payload)
	}
}

// TestJournalPGPolicyFatalBeatsStop proves D6 priority: when a recorded policy
// decision cannot be committed, a Stop accepted concurrently must not turn the
// fatal failure into stopped (nor completed).
func TestJournalPGPolicyFatalBeatsStop(t *testing.T) {
	p, js, clock, fence, scope := ej2Setup(t)
	faults := ej2InstallFaults(t, p)
	faults.arm(string(journal.FactPolicyDecision), "allow")
	t.Cleanup(faults.clear)
	ctx := context.Background()
	sv := sessioninput.Scope(scope)
	session := ej2SeedSession(t, p, scope)
	opened, err := js.OpenCase(ctx, journal.CaseSpec{Fence: fence, Scope: scope, ExternalKey: "case-fatal-stop-" + ej1UUID(t)})
	if err != nil {
		t.Fatalf("OpenCase: %v", err)
	}
	policy := &ej2Policy{decision: "allow", scope: scope, js: js, fence: fence,
		ref: journal.StreamRef{Kind: journal.KindCase, ID: opened.Stream.ID}, clock: clock,
		blockStarted: make(chan struct{}), blockRelease: make(chan struct{})}
	model := &ej2ScriptModel{steps: []ej2ModelStep{
		{calls: []runflow.ToolCall{{ToolCallID: "call-fatal-stop", Tool: "list_files", Arguments: json.RawMessage(`{"path":"."}`)}}},
		{text: "must not be reached"},
	}}
	exec := &ej2ToolExecutor{}
	svc := ej2NewService(t, js, p, fence, model, exec, policy)
	started, err := svc.StartTurn(ctx, sv, session, "turn-fatal-stop",
		ej2AdmittedInput(t, sv, session, "input-fatal-stop"))
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	select {
	case <-policy.blockStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("policy decision was not reached")
	}
	receipt, err := svc.Stop(ctx, sv, started.Turn.RunID, "stop-during-policy")
	if err != nil || receipt.Outcome != runflow.StopRequested {
		t.Fatalf("Stop during policy decision = %+v, %v; want stop-requested", receipt, err)
	}
	close(policy.blockRelease)
	view := ej2WaitTerminal(t, svc, sv, started.Turn.RunID)
	if view.Turn.State != runflow.StateFailed {
		t.Fatalf("state = %s; want failed (policy fatal must not be washed into stopped/completed)", view.Turn.State)
	}
	if exec.executed.Load() != 0 {
		t.Fatalf("tool executed %d times; want 0", exec.executed.Load())
	}
	if model.calls.Load() != 1 {
		t.Fatalf("model calls = %d; want 1", model.calls.Load())
	}
	stream, err := svc.OpenStream(ctx, sv, started.Turn.RunID, 0, false)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	last := stream.Events[len(stream.Events)-1]
	if last.Type != runflow.EventTurnFailed || !strings.Contains(string(last.Payload), "policy_decision_unrecorded") {
		t.Fatalf("terminal event = %s %s; want turn.failed policy_decision_unrecorded", last.Type, last.Payload)
	}
}

// TestJournalPGFinishUnknownContract pins the D10/errata adapter contract for
// the existing M1 ErrModelUnknown → turn.unknown outcome: only the current
// fence owner may close its own active streaming/stopping stream as unknown;
// turn-started is refused, terminal streams can never be overwritten, old-epoch
// streams are ErrFenced, and the public Finish still refuses unknown.
func TestJournalPGFinishUnknownContract(t *testing.T) {
	p, js, clock := ej1Setup(t)
	ctx := context.Background()
	scope := ej1Scope(t)
	fence := mustAcquire(t, js, scope)
	at := clock.Now()
	startStream := func() journal.StreamRef {
		stream := mustStart(t, js, newStartSpec(scope, fence, at))
		return journal.StreamRef{Kind: journal.KindRun, ID: stream.ID}
	}
	unknownOut := func(op string) journal.Outcome {
		return journal.Outcome{Terminal: journal.TerminalUnknown, Reason: "model_unknown", Summary: "", OpKey: journal.OpKey(op)}
	}
	countFacts := func(ref journal.StreamRef) int {
		return countJournalRows(t, p, `SELECT count(*) FROM agent.journal_facts WHERE stream_id = $1::uuid`, ref.ID)
	}

	// (a) turn-started is not an active model-uncertain stream: refused, zero writes.
	turnStarted := startStream()
	before := countFacts(turnStarted)
	if _, err := js.FinishUnknown(ctx, fence, turnStarted, unknownOut("u-turn-started")); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("FinishUnknown(turn-started) = %v; want ErrInvalid", err)
	}
	if countFacts(turnStarted) != before {
		t.Fatalf("refused FinishUnknown(turn-started) appended facts: %d -> %d", before, countFacts(turnStarted))
	}
	// The public Finish still refuses unknown for an active stream.
	mustStreaming(t, js, fence, turnStarted, at)
	if _, err := js.Finish(ctx, fence, turnStarted, unknownOut("u-public-finish")); !errors.Is(err, journal.ErrInvalid) {
		t.Fatalf("public Finish(unknown) = %v; want ErrInvalid", err)
	}
	// (b) current fence closes its own active streaming stream as unknown.
	fin, err := js.FinishUnknown(ctx, fence, turnStarted, unknownOut("u-streaming"))
	if err != nil || fin.State != journal.StateUnknown {
		t.Fatalf("FinishUnknown(streaming) = %+v, %v; want unknown terminal", fin, err)
	}
	view, err := js.Get(ctx, turnStarted)
	if err != nil || view.State != journal.StateUnknown || view.TerminalSeq == 0 {
		t.Fatalf("stream after FinishUnknown = %+v, %v; want unknown terminal", view, err)
	}
	facts, err := js.Facts(ctx, turnStarted, 0)
	if err != nil {
		t.Fatal(err)
	}
	last := facts[len(facts)-1]
	if last.Kind != journal.FactRunUnknown || last.Seq != view.TerminalSeq {
		t.Fatalf("terminal fact = seq %d kind %s; want run.unknown at terminal_seq %d", last.Seq, last.Kind, view.TerminalSeq)
	}
	var payload map[string]any
	if err := json.Unmarshal(last.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["reason"] != "model_unknown" {
		t.Fatalf("run.unknown reason = %v; want model_unknown", payload["reason"])
	}
	// Terminal streams are never reopened or rewritten by another FinishUnknown.
	afterUnknown := countFacts(turnStarted)
	if _, err := js.FinishUnknown(ctx, fence, turnStarted, unknownOut("u-after-terminal")); !errors.Is(err, journal.ErrAlreadyTerminal) {
		t.Fatalf("FinishUnknown(terminal unknown) = %v; want ErrAlreadyTerminal", err)
	}
	if countFacts(turnStarted) != afterUnknown {
		t.Fatalf("FinishUnknown on terminal stream appended facts: %d -> %d", afterUnknown, countFacts(turnStarted))
	}
	// (c) a completed stream cannot be overwritten by FinishUnknown.
	completed := startStream()
	mustStreaming(t, js, fence, completed, at)
	if _, err := js.Finish(ctx, fence, completed, journal.Outcome{
		Terminal: journal.TerminalCompleted, Reason: "completed", Summary: "done", OpKey: "fin-completed",
	}); err != nil {
		t.Fatalf("Finish(completed): %v", err)
	}
	beforeCompleted := countFacts(completed)
	if _, err := js.FinishUnknown(ctx, fence, completed, unknownOut("u-overwrite-completed")); !errors.Is(err, journal.ErrAlreadyTerminal) {
		t.Fatalf("FinishUnknown(completed) = %v; want ErrAlreadyTerminal", err)
	}
	if countFacts(completed) != beforeCompleted {
		t.Fatalf("FinishUnknown(completed) appended facts: %d -> %d", beforeCompleted, countFacts(completed))
	}
	view, _ = js.Get(ctx, completed)
	if view.State != journal.StateCompleted {
		t.Fatalf("completed stream state = %s; want completed unchanged", view.State)
	}
	// (d) a stopping stream may be closed as unknown by the current fence.
	stopping := startStream()
	mustStreaming(t, js, fence, stopping, at)
	if _, err := js.RequestStop(ctx, fence, stopping, "stop-stopping"); err != nil {
		t.Fatalf("RequestStop: %v", err)
	}
	if fin, err := js.FinishUnknown(ctx, fence, stopping, unknownOut("u-stopping")); err != nil || fin.State != journal.StateUnknown {
		t.Fatalf("FinishUnknown(stopping) = %+v, %v; want unknown", fin, err)
	}
	// (e) an old-epoch stream cannot be closed by the new owner's FinishUnknown.
	oldEpoch := startStream()
	mustStreaming(t, js, fence, oldEpoch, at)
	if err := js.Close(); err != nil {
		t.Fatalf("close old owner: %v", err)
	}
	js2 := NewJournal(p, WithJournalClock(clock.Now), WithOwnerHealthInterval(20*time.Millisecond),
		WithOutboxBackoff(func(int) time.Duration { return 0 }))
	t.Cleanup(func() { _ = js2.Close() })
	fence2 := mustAcquire(t, js2, scope)
	if fence2.Epoch <= fence.Epoch {
		t.Fatalf("new owner epoch = %d; want > %d", fence2.Epoch, fence.Epoch)
	}
	beforeOld := countFacts(oldEpoch)
	if _, err := js2.FinishUnknown(ctx, fence2, oldEpoch, unknownOut("u-old-epoch")); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("FinishUnknown(old epoch, new owner) = %v; want ErrFenced", err)
	}
	if countFacts(oldEpoch) != beforeOld {
		t.Fatalf("fenced FinishUnknown appended facts: %d -> %d", beforeOld, countFacts(oldEpoch))
	}
	view, _ = js2.Get(ctx, oldEpoch)
	if view.State != journal.StateStreaming || view.TerminalSeq != 0 {
		t.Fatalf("old-epoch stream after refused FinishUnknown = %+v; want still streaming", view)
	}
	// The old-epoch stream is recovered only through the fenced RecoverOpen path.
	recovered, err := js2.RecoverOpen(ctx, fence2, clock.Now())
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverOpen = %d, %v; want 1 old-epoch stream recovered", recovered, err)
	}
	view, _ = js2.Get(ctx, oldEpoch)
	if view.State != journal.StateUnknown {
		t.Fatalf("old-epoch stream after RecoverOpen = %s; want unknown", view.State)
	}
	// And an old-epoch terminal stream is not writable by the new owner either.
	if _, err := js2.FinishUnknown(ctx, fence2, turnStarted, unknownOut("u-old-terminal")); !errors.Is(err, journal.ErrFenced) {
		t.Fatalf("FinishUnknown(old-epoch terminal) = %v; want ErrFenced", err)
	}
}
