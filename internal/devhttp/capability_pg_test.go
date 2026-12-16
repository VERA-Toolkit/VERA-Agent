// SPDX-License-Identifier: Apache-2.0

package devhttp

// CA-4 acceptance evidence over real PostgreSQL, the real devhttp M3 host, the
// real compiled builtin tools and real temporary git worktrees. Each test
// creates its own throwaway PostgreSQL database from VERA_TEST_PG_DSN, migrates
// the capability schema there and drops it afterwards; the shared agent test
// database is never mutated. Without VERA_TEST_PG_DSN the tests SKIP
// explicitly (never pass).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/VERA-Toolkit/VERA-Agent/internal/capabilitybuiltin"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const capPGRuntimeCallerSubject = "service:devhttp-capability-test"

func capabilityPGRuntimeCaller() contracts.TrustedCaller {
	return contracts.TrustedCaller{Subject: capPGRuntimeCallerSubject, Roles: []string{"agent-runtime"}}
}

func randomCapDBSuffix(t *testing.T) string {
	t.Helper()
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("random suffix: %v", err)
	}
	return hex.EncodeToString(raw[:])
}

// capabilityTestPGDSN creates a throwaway database from VERA_TEST_PG_DSN and
// returns its DSN after migrating the independent capability schema. It skips
// explicitly without a DSN and drops the database on cleanup.
func capabilityTestPGDSN(t *testing.T) string {
	return capabilityTestPGDSNWithAgentSchema(t, false)
}

// capabilityJournalTestDSN additionally prepares the agent schema so the same
// throwaway database can host both the capability authority and the journal.
func capabilityJournalTestDSN(t *testing.T) string {
	return capabilityTestPGDSNWithAgentSchema(t, true)
}

func capabilityTestPGDSNWithAgentSchema(t *testing.T, withAgentSchema bool) string {
	t.Helper()
	admin := strings.TrimSpace(os.Getenv("VERA_TEST_PG_DSN"))
	if admin == "" {
		t.Skip("VERA_TEST_PG_DSN is not set; real PostgreSQL capability acceptance is skipped explicitly")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	parsed, err := url.Parse(admin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		t.Fatalf("VERA_TEST_PG_DSN must be a PostgreSQL URL: %v", err)
	}
	cfg, err := pgx.ParseConfig(admin)
	if err != nil {
		t.Fatalf("parse VERA_TEST_PG_DSN: %v", err)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect admin PostgreSQL: %v", err)
	}
	name := "vera_cap_" + randomCapDBSuffix(t)
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("create throwaway capability database: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		adminConn, err := pgx.ConnectConfig(dropCtx, cfg)
		if err == nil {
			_, _ = adminConn.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
			_ = adminConn.Close(dropCtx)
		}
		_ = conn.Close(dropCtx)
	})
	testURL := *parsed
	testURL.Path = "/" + name
	dsn := testURL.String()
	if _, err := capability.Migrate(ctx, dsn); err != nil {
		t.Fatalf("migrate capability schema in throwaway database: %v", err)
	}
	if withAgentSchema {
		pool, err := pgstore.NewPool(dsn)
		if err != nil {
			t.Fatalf("pgstore.NewPool: %v", err)
		}
		if err := pool.Connect(ctx); err != nil {
			pool.Close()
			t.Fatalf("pgstore.Connect: %v", err)
		}
		if err := pool.Migrate(ctx); err != nil {
			pool.Close()
			t.Fatalf("pgstore.Migrate: %v", err)
		}
		pool.Close()
	}
	return dsn
}

func openCapabilityPGStore(t *testing.T, dsn string) *capability.Store {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := capability.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("capability.Open: %v", err)
	}
	t.Cleanup(store.Close)
	return store
}

func registerCapBuiltinReleases(t *testing.T, store capability.Authority) map[string]capabilitybuiltin.Manifest {
	t.Helper()
	ctx := context.Background()
	actor := capability.TrustedActor{Subject: "test-cap-registrar", Roles: []string{"capability-registrar"}}
	out := make(map[string]capabilitybuiltin.Manifest)
	for _, manifest := range capabilitybuiltin.Compiled().Manifests() {
		if _, err := store.RegisterRelease(ctx, actor, capability.RegisterReleaseCommand{
			ReleaseID: manifest.ReleaseID,
			Manifest: capability.ReleaseManifest{
				Ref: manifest.Ref, ReleaseDigest: manifest.ReleaseDigest,
				CapabilityType: manifest.CapabilityType, CapabilityID: manifest.CapabilityID,
				SourceKind: manifest.SourceKind, Owner: manifest.Owner, DisplayAlias: manifest.DisplayAlias,
			},
		}); err != nil {
			t.Fatalf("RegisterRelease(%s): %v", manifest.Ref.ToolName, err)
		}
		out[manifest.Ref.ToolName] = manifest
	}
	return out
}

func recordCapReview(t *testing.T, store capability.Authority, manifest capabilitybuiltin.Manifest, reviewID string, verdict capability.ReviewVerdict, supersedes *contracts.ReviewID) {
	t.Helper()
	actor := capability.TrustedActor{Subject: "test-cap-reviewer", Roles: []string{"capability-reviewer"}}
	if _, err := store.RecordReview(context.Background(), actor, capability.RecordReviewCommand{
		ReviewID: contracts.ReviewID(reviewID), ReleaseID: manifest.ReleaseID,
		ReleaseDigest: manifest.ReleaseDigest, ToolDigest: manifest.Ref.Digest,
		Verdict: verdict, RuleVersion: "cap-pg-test/v1", EvidenceDigest: "sha256:cap-pg-test-evidence",
		SupersedesReviewID: supersedes,
	}); err != nil {
		t.Fatalf("RecordReview(%s,%s): %v", manifest.Ref.ToolName, reviewID, err)
	}
}

func grantCapBuiltin(t *testing.T, store capability.Authority, manifest capabilitybuiltin.Manifest, grantID, scope string) {
	t.Helper()
	actor := capability.TrustedActor{Subject: "test-cap-grantor", Roles: []string{"capability-grantor"}}
	if _, err := store.Grant(context.Background(), actor, capability.GrantCommand{
		GrantID: contracts.GrantID(grantID), SubjectKind: capability.SubjectActor,
		Subject: capPGRuntimeCallerSubject, Scope: scope, Ref: manifest.Ref, SubKey: manifest.SubKey,
	}); err != nil {
		t.Fatalf("Grant(%s,%s): %v", manifest.Ref.ToolName, grantID, err)
	}
}

func revokeCapGrant(t *testing.T, store capability.Authority, revocationID, grantID string) {
	t.Helper()
	actor := capability.TrustedActor{Subject: "test-cap-revoker", Roles: []string{"capability-revoker"}}
	if _, err := store.RevokeGrant(context.Background(), actor, capability.RevokeGrantCommand{
		RevocationID: contracts.RevocationID(revocationID), GrantID: contracts.GrantID(grantID), Reason: "revoked by acceptance test",
	}); err != nil {
		t.Fatalf("RevokeGrant(%s): %v", grantID, err)
	}
}

func revokeCapRelease(t *testing.T, store capability.Authority, revocationID string, releaseID contracts.ReleaseID) {
	t.Helper()
	actor := capability.TrustedActor{Subject: "test-cap-revoker", Roles: []string{"capability-revoker"}}
	if _, err := store.RevokeRelease(context.Background(), actor, capability.RevokeReleaseCommand{
		RevocationID: contracts.RevocationID(revocationID), ReleaseID: releaseID, Reason: "revoked by acceptance test",
	}); err != nil {
		t.Fatalf("RevokeRelease(%s): %v", releaseID, err)
	}
}

// newCapabilityM3Env is newM3RunTestEnvWithReviewer with the injected authority
// and access file passed explicitly (real PostgreSQL store in the CA-4 tests).
func newCapabilityM3Env(t *testing.T, model runflow.Model, authorizer contracts.CapabilityAuthorizer,
	caller contracts.TrustedCaller, audit execpolicy.AuditSink, accessPath string) *m3TestEnv {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	verifier := m3verify.New(nil)
	reviewer := m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept)
	cfg := validConfig(t, &fakeGate{}, accessPath)
	cfg.M3 = &M3HostConfig{
		Host: host, TargetRepo: repo, Verifier: verifier,
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:       reviewer, RunModel: model,
		Capability: authorizer, CapabilityCaller: caller,
		Audit: audit,
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return &m3TestEnv{handler: handler, repo: repo, baseline: baseline, base: base, verifier: verifier}
}

func capabilityM3Worktree(t *testing.T, env *m3TestEnv, taskID string) string {
	t.Helper()
	entries, err := os.ReadDir(env.base)
	if err != nil {
		t.Fatalf("read worktree base: %v", err)
	}
	prefix := "m3-" + taskID + "-"
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), prefix) {
			return filepath.Join(env.base, entry.Name())
		}
	}
	t.Fatalf("no worktree for task %q in %v", taskID, entries)
	return ""
}

// capabilityToolRecords returns call_id -> raw tool_call.settled payload read
// back from the run's SSE event stream.
func capabilityToolRecords(t *testing.T, env *m3TestEnv, taskID, runID string) map[string]map[string]any {
	t.Helper()
	rec := do(t, env.handler, http.MethodGet, "/m3/tasks/"+taskID+"/runs/"+runID+"/events", "")
	events := readRecordedSSE(t, rec)
	return toolSettledByCallID(t, events)
}

func capabilityBlockOf(t *testing.T, records map[string]map[string]any, callID string) map[string]any {
	t.Helper()
	record, ok := records[callID]
	if !ok {
		t.Fatalf("no settled record for %s in %v", callID, records)
	}
	block, ok := record["capability"].(map[string]any)
	if !ok {
		t.Fatalf("record %s has no capability block: %v", callID, record)
	}
	return block
}

func assertNoCapabilityIDs(t *testing.T, block map[string]any, context string) {
	t.Helper()
	for _, key := range []string{"grant_id", "release_id", "review_id"} {
		if value, present := block[key]; present && value != "" {
			t.Fatalf("%s fabricated/retained matched %s=%v: %v", context, key, value, block)
		}
	}
}

// assertDeterminedIDs checks the deny-evidence rule: only objects the authority
// actually determined before the failing step may be present; unmatched IDs
// stay absent (never fabricated). Release is determined for every found release;
// the effective review is determined after the review check; a revoked grant is
// determined for grant_revoked.
func assertDeterminedIDs(t *testing.T, block map[string]any, context string, wantRelease, wantReview, wantGrant bool) {
	t.Helper()
	for _, tc := range []struct {
		key  string
		want bool
	}{
		{"release_id", wantRelease}, {"review_id", wantReview}, {"grant_id", wantGrant},
	} {
		value, _ := block[tc.key].(string)
		if tc.want && value == "" {
			t.Fatalf("%s: determined %s is missing from deny evidence: %v", context, tc.key, block)
		}
		if !tc.want && value != "" {
			t.Fatalf("%s: unmatched %s=%q was fabricated in deny evidence: %v", context, tc.key, value, block)
		}
	}
}

// capModelSwitch is the run model installed on a governed M3 host fixture. A
// task-bound run host captures one Model at open, so each test turn installs
// its own deterministic fake model through this switch before opening a task.
type capModelSwitch struct {
	mu    sync.Mutex
	inner runflow.Model
}

func (m *capModelSwitch) Set(model runflow.Model) {
	m.mu.Lock()
	m.inner = model
	m.mu.Unlock()
}

func (m *capModelSwitch) ModelIdentity() runflow.ModelIdentity {
	return runflow.ModelIdentity{RequestedModel: "capability-test-model", Protocol: runflow.ModelProtocolOpenAIChat}
}

func (m *capModelSwitch) Generate(ctx context.Context, req runflow.GenerateRequest, emit func(string) error) (runflow.GenerateResult, error) {
	m.mu.Lock()
	inner := m.inner
	m.mu.Unlock()
	if inner == nil {
		return runflow.GenerateResult{}, os.ErrClosed
	}
	return inner.Generate(ctx, req, emit)
}

type capTraceAuthorizer struct {
	inner contracts.CapabilityAuthorizer
	mu    sync.Mutex
	log   []string
}

func (a *capTraceAuthorizer) Authorize(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	decision, err := a.inner.Authorize(ctx, caller, ref, subKey)
	a.mu.Lock()
	a.log = append(a.log, caller.Subject+"|"+caller.Scope+"|"+ref.ToolName+"|"+ref.Digest+"|"+subKey+" => "+string(decision.Reason)+" err="+errString(err))
	a.mu.Unlock()
	return decision, err
}

func (a *capTraceAuthorizer) snapshot() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.log...)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// runCapTurn installs the turn's fake model and runs one proposed tool round.
func runCapTurn(t *testing.T, env *m3TestEnv, sw *capModelSwitch, model *e2eModel, taskID string, writeSet []string) ([]runflow.ToolCallResult, string) {
	t.Helper()
	sw.Set(model)
	return runPolicyCallsWithRun(t, env, model, taskID, writeSet)
}

// TestCapabilityM3RuntimeRealPGAllowDenyRevoke is the CA-4 real chain: real
// devhttp handler, real temporary git worktrees, real compiled read/write tools,
// real capability Store on real PostgreSQL, governed runflow config and a fake
// model. It covers review missing, grant missing, grant allow (read + write),
// grant revoke (zero execution), and authority persistence across close/reopen.
func TestCapabilityM3RuntimeRealPGAllowDenyRevoke(t *testing.T) {
	dsn := capabilityTestPGDSN(t)
	store := openCapabilityPGStore(t, dsn)
	manifests := registerCapBuiltinReleases(t, store)
	readManifest := manifests["read_file"]
	createManifest := manifests["create_file"]
	scope := string(testScope)
	audit := newRecordingPolicyAudit()
	sw := &capModelSwitch{}
	env := newCapabilityM3Env(t, sw, store, capabilityPGRuntimeCaller(), audit,
		writeAccessFile(t, testScope, time.Now().Add(time.Hour)))

	readCall := func(t *testing.T) runflow.ToolCall {
		return m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"})
	}

	// 1) Release registered, no review: denied before policy, no execution.
	model := m3RunToolModel(t, []runflow.ToolCall{readCall(t)}, "done")
	results, runID := runCapTurn(t, env, sw, model, "task-no-review", []string{"readme.txt"})
	if len(results) != 1 || results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied ||
		results[0].Error == nil || results[0].Error.Code != runflow.ToolReasonCapabilityDenied || results[0].Output != nil {
		t.Fatalf("no-review result = %+v; want capability_denied without output", results)
	}
	records := capabilityToolRecords(t, env, "task-no-review", runID)
	block := capabilityBlockOf(t, records, "call-read")
	if block["allowed"] != false || block["reason"] != "capability_review_missing" || block["sub_key"] != "tool:read_file" {
		t.Fatalf("no-review capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "no-review", true, false, false)
	if ref, _ := block["ref"].(map[string]any); ref == nil || ref["digest"] != readManifest.Ref.Digest || ref["tool_name"] != "read_file" {
		t.Fatalf("no-review capability ref = %v; want exact builtin ref", block["ref"])
	}
	if decisions := tierDecisions(audit.snapshot()); len(decisions) != 0 {
		t.Fatalf("authority denial produced %d policy decision(s): %+v", len(decisions), decisions)
	}

	// 2) Approved review, no grant: still denied, now grant_missing, no policy.
	recordCapReview(t, store, readManifest, "review-read-1", capability.VerdictApproved, nil)
	model = m3RunToolModel(t, []runflow.ToolCall{readCall(t)}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-no-grant", []string{"readme.txt"})
	if results[0].Reason != runflow.ToolReasonCapabilityDenied || results[0].Error == nil || results[0].Error.Code != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("no-grant result = %+v; want capability_denied", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-no-grant", runID), "call-read")
	if block["allowed"] != false || block["reason"] != "capability_grant_missing" {
		t.Fatalf("no-grant capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "no-grant", true, true, false)
	if decisions := tierDecisions(audit.snapshot()); len(decisions) != 0 {
		t.Fatalf("grant_missing denial produced %d policy decision(s)", len(decisions))
	}

	// 3) Grant read_file: allowed, executed once, policy allow recorded once,
	// allow evidence carries matched IDs and the model result does not leak them.
	grantCapBuiltin(t, store, readManifest, "grant-read-1", scope)
	model = m3RunToolModel(t, []runflow.ToolCall{readCall(t)}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-read-allow", []string{"readme.txt"})
	if len(results) != 1 || results[0].ToolDisposition != runflow.ToolExecuted || results[0].Reason != "" || results[0].Output == nil {
		t.Fatalf("read allow result = %+v; want executed output", results)
	}
	if !strings.Contains(string(results[0].Output), "readme") {
		t.Fatalf("read allow output = %s; want the real readme.txt content", results[0].Output)
	}
	records = capabilityToolRecords(t, env, "task-read-allow", runID)
	block = capabilityBlockOf(t, records, "call-read")
	if block["allowed"] != true || block["reason"] != "allowed" || block["grant_id"] != "grant-read-1" ||
		block["release_id"] != string(readManifest.ReleaseID) || block["review_id"] != "review-read-1" {
		t.Fatalf("allow capability block = %v", block)
	}
	if record := records["call-read"]; record["tool_disposition"] != string(runflow.ToolExecuted) {
		t.Fatalf("allow record disposition = %v; want executed", record["tool_disposition"])
	}
	decisions := tierDecisions(audit.snapshot())
	if len(decisions) != 1 || decisions[0].Decision != execpolicy.DecisionAllow {
		t.Fatalf("policy decisions after one allowed call = %+v; want one allow", decisions)
	}
	resultJSON, _ := json.Marshal(results[0])
	for _, secret := range []string{"grant-read-1", "review-read-1", string(readManifest.ReleaseID)} {
		if strings.Contains(string(resultJSON), secret) {
			t.Fatalf("model-visible allow result leaked %q: %s", secret, resultJSON)
		}
	}

	// 4) create_file has an approved review but no grant (and a valid write set):
	// denied grant_missing, zero execution (file absent), no new policy decision.
	recordCapReview(t, store, createManifest, "review-create-1", capability.VerdictApproved, nil)
	model = m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create-denied", "create_file", map[string]string{"path": "artifact-denied.txt", "content": "denied\n", "expected_version": "absent"}),
	}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-write-denied", []string{"artifact-denied.txt"})
	if results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("write deny result = %+v; want capability_denied", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-write-denied", runID), "call-create-denied")
	if block["reason"] != "capability_grant_missing" {
		t.Fatalf("write deny capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "write-deny", true, true, false)
	worktree := capabilityM3Worktree(t, env, "task-write-denied")
	if _, err := os.Stat(filepath.Join(worktree, "artifact-denied.txt")); !os.IsNotExist(err) {
		t.Fatalf("denied create_file wrote the file (stat err=%v)", err)
	}
	if decisions := tierDecisions(audit.snapshot()); len(decisions) != 1 {
		t.Fatalf("write denial produced a policy decision: %d decisions", len(decisions))
	}

	// 5) Grant create_file: the real write executes and the file carries bytes.
	grantCapBuiltin(t, store, createManifest, "grant-create-1", scope)
	model = m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create-allow", "create_file", map[string]string{"path": "artifact-allowed.txt", "content": "allowed\n", "expected_version": "absent"}),
	}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-write-allow", []string{"artifact-allowed.txt"})
	if results[0].ToolDisposition != runflow.ToolExecuted || results[0].Output == nil {
		t.Fatalf("write allow result = %+v; want executed", results[0])
	}
	worktree = capabilityM3Worktree(t, env, "task-write-allow")
	if content, err := os.ReadFile(filepath.Join(worktree, "artifact-allowed.txt")); err != nil || string(content) != "allowed\n" {
		t.Fatalf("allowed create_file content = %q, %v; want allowed\\n", content, err)
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-write-allow", runID), "call-create-allow")
	if block["allowed"] != true || block["grant_id"] != "grant-create-1" || block["review_id"] != "review-create-1" ||
		block["release_id"] != string(createManifest.ReleaseID) || block["reason"] != "allowed" {
		t.Fatalf("write allow capability block = %v", block)
	}

	// 5b) patch_file is also covered through the real worktree and authority:
	// reviewed but ungranted is denied with the file unchanged; after an explicit
	// grant the real patch executes and the file carries the new bytes.
	patchManifest := manifests["patch_file"]
	sum := sha256.Sum256([]byte("hello\n"))
	helloToken := "sha256:" + hex.EncodeToString(sum[:])
	recordCapReview(t, store, patchManifest, "review-patch-1", capability.VerdictApproved, nil)
	patchCall := func(t *testing.T, id string) runflow.ToolCall {
		return m3ToolCall(t, id, "patch_file", map[string]string{
			"path": "readme.txt", "expected_version": helloToken, "old": "hello", "new": "patched",
		})
	}
	model = m3RunToolModel(t, []runflow.ToolCall{patchCall(t, "call-patch-denied")}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-patch-denied", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("patch deny result = %+v; want capability_denied", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-patch-denied", runID), "call-patch-denied")
	if block["allowed"] != false || block["reason"] != "capability_grant_missing" {
		t.Fatalf("patch deny capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "patch-deny", true, true, false)
	worktree = capabilityM3Worktree(t, env, "task-patch-denied")
	if content, err := os.ReadFile(filepath.Join(worktree, "readme.txt")); err != nil || string(content) != "hello\n" {
		t.Fatalf("denied patch_file changed the file: %q, %v", content, err)
	}
	grantCapBuiltin(t, store, patchManifest, "grant-patch-1", scope)
	model = m3RunToolModel(t, []runflow.ToolCall{patchCall(t, "call-patch-allow")}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-patch-allow", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolExecuted || results[0].Output == nil {
		t.Fatalf("patch allow result = %+v; want executed", results[0])
	}
	worktree = capabilityM3Worktree(t, env, "task-patch-allow")
	if content, err := os.ReadFile(filepath.Join(worktree, "readme.txt")); err != nil || string(content) != "patched\n" {
		t.Fatalf("allowed patch_file content = %q, %v; want patched\\n", content, err)
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-patch-allow", runID), "call-patch-allow")
	if block["allowed"] != true || block["grant_id"] != "grant-patch-1" || block["review_id"] != "review-patch-1" ||
		block["release_id"] != string(patchManifest.ReleaseID) || block["reason"] != "allowed" {
		t.Fatalf("patch allow capability block = %v", block)
	}

	// 6) Revoke the create_file grant: the next dispatch is denied with
	// grant_revoked and performs zero execution (no file appears).
	revokeCapGrant(t, store, "revocation-grant-create-1", "grant-create-1")
	model = m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create-revoked", "create_file", map[string]string{"path": "artifact-revoked.txt", "content": "revoked\n", "expected_version": "absent"}),
	}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-write-revoked", []string{"artifact-revoked.txt"})
	if results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied ||
		results[0].Error == nil || results[0].Error.Code != runflow.ToolReasonCapabilityDenied || results[0].Output != nil {
		t.Fatalf("revoked create result = %+v; want capability_denied without output", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-write-revoked", runID), "call-create-revoked")
	if block["allowed"] != false || block["reason"] != "capability_grant_revoked" {
		t.Fatalf("revoked capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "revoked", true, true, true)
	worktree = capabilityM3Worktree(t, env, "task-write-revoked")
	if _, err := os.Stat(filepath.Join(worktree, "artifact-revoked.txt")); !os.IsNotExist(err) {
		t.Fatalf("revoked create_file executed (stat err=%v)", err)
	}

	// 7) Restart: close the store and reopen a fresh Store/handler over the same
	// database. The revoked grant stays revoked (deny, zero execution) and the
	// remaining read grant stays allowed (still governed after restart).
	store.Close()
	reopened := openCapabilityPGStore(t, dsn)
	env2 := newCapabilityM3Env(t, sw, reopened, capabilityPGRuntimeCaller(), newRecordingPolicyAudit(),
		writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	model = m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create-still-revoked", "create_file", map[string]string{"path": "artifact-still-revoked.txt", "content": "no\n", "expected_version": "absent"}),
	}, "done")
	results, runID = runCapTurn(t, env2, sw, model, "task-restart-revoked", []string{"artifact-still-revoked.txt"})
	if results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("post-restart revoked result = %+v; want capability_denied", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env2, "task-restart-revoked", runID), "call-create-still-revoked")
	if block["reason"] != "capability_grant_revoked" {
		t.Fatalf("post-restart revoked capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "post-restart revoked", true, true, true)
	worktree = capabilityM3Worktree(t, env2, "task-restart-revoked")
	if _, err := os.Stat(filepath.Join(worktree, "artifact-still-revoked.txt")); !os.IsNotExist(err) {
		t.Fatalf("post-restart revoked create_file executed (stat err=%v)", err)
	}
	model = m3RunToolModel(t, []runflow.ToolCall{readCall(t)}, "done")
	results, runID = runCapTurn(t, env2, sw, model, "task-restart-read-allowed", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolExecuted || results[0].Output == nil {
		t.Fatalf("post-restart read result = %+v; want still allowed after restart", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env2, "task-restart-read-allowed", runID), "call-read")
	if block["allowed"] != true || block["grant_id"] != "grant-read-1" {
		t.Fatalf("post-restart read capability block = %v", block)
	}
}

// TestCapabilityM3RuntimeRealPGReviewAndReleaseLifecycle covers appended
// rejected review (latest seq wins), a later approved review superseding it, and
// release revocation persisting across close/reopen.
func TestCapabilityM3RuntimeRealPGReviewAndReleaseLifecycle(t *testing.T) {
	dsn := capabilityTestPGDSN(t)
	store := openCapabilityPGStore(t, dsn)
	manifests := registerCapBuiltinReleases(t, store)
	readManifest := manifests["read_file"]
	scope := string(testScope)
	audit := newRecordingPolicyAudit()
	sw := &capModelSwitch{}
	env := newCapabilityM3Env(t, sw, store, capabilityPGRuntimeCaller(), audit,
		writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	readCall := m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"})

	recordCapReview(t, store, readManifest, "review-1", capability.VerdictApproved, nil)
	grantCapBuiltin(t, store, readManifest, "grant-1", scope)

	// Baseline allowed.
	model := m3RunToolModel(t, []runflow.ToolCall{readCall}, "done")
	results, _ := runCapTurn(t, env, sw, model, "task-approved-1", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolExecuted {
		t.Fatalf("initial approved read = %+v; want executed", results[0])
	}

	// Append rejected as the latest review_seq (reviewed_at does not matter):
	// no execution, no new policy decision.
	decisionsBefore := len(tierDecisions(audit.snapshot()))
	recordCapReview(t, store, readManifest, "review-2-rejected", capability.VerdictRejected, nil)
	model = m3RunToolModel(t, []runflow.ToolCall{readCall}, "done")
	results, runID := runCapTurn(t, env, sw, model, "task-rejected", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("rejected review read = %+v; want capability_denied", results[0])
	}
	block := capabilityBlockOf(t, capabilityToolRecords(t, env, "task-rejected", runID), "call-read")
	if block["allowed"] != false || block["reason"] != "capability_review_rejected" {
		t.Fatalf("rejected review capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "rejected review", true, true, false)
	if decisions := tierDecisions(audit.snapshot()); len(decisions) != decisionsBefore {
		t.Fatalf("rejected-review denial produced a policy decision: before=%d after=%d", decisionsBefore, len(decisions))
	}

	// Append a new approved review: allowed again.
	prev := contracts.ReviewID("review-2-rejected")
	recordCapReview(t, store, readManifest, "review-3-approved", capability.VerdictApproved, &prev)
	model = m3RunToolModel(t, []runflow.ToolCall{readCall}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-approved-3", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolExecuted {
		t.Fatalf("re-approved read = %+v; want executed", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-approved-3", runID), "call-read")
	if block["allowed"] != true || block["review_id"] != "review-3-approved" || block["grant_id"] != "grant-1" {
		t.Fatalf("re-approved capability block = %v", block)
	}

	// Revoke the Release: every Grant under it is blocked; no execution.
	revokeCapRelease(t, store, "revocation-release-read-1", readManifest.ReleaseID)
	model = m3RunToolModel(t, []runflow.ToolCall{readCall}, "done")
	results, runID = runCapTurn(t, env, sw, model, "task-release-revoked", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("release-revoked read = %+v; want capability_denied", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env, "task-release-revoked", runID), "call-read")
	if block["allowed"] != false || block["reason"] != "capability_release_revoked" {
		t.Fatalf("release-revoked capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "release-revoked", true, false, false)

	// A fresh Grant after release revocation does not bypass the Release revoke.
	grantCapBuiltin(t, store, readManifest, "grant-2-after-release-revoke", scope)
	store.Close()
	reopened := openCapabilityPGStore(t, dsn)
	env2 := newCapabilityM3Env(t, sw, reopened, capabilityPGRuntimeCaller(), newRecordingPolicyAudit(),
		writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	model = m3RunToolModel(t, []runflow.ToolCall{readCall}, "done")
	results, runID = runCapTurn(t, env2, sw, model, "task-release-revoked-restart", []string{"readme.txt"})
	if results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("post-restart release-revoked read = %+v; want capability_denied", results[0])
	}
	block = capabilityBlockOf(t, capabilityToolRecords(t, env2, "task-release-revoked-restart", runID), "call-read")
	if block["reason"] != "capability_release_revoked" {
		t.Fatalf("post-restart release-revoked capability block = %v", block)
	}
	assertDeterminedIDs(t, block, "post-restart release-revoked", true, false, false)
}

// settleRevokingAuthorizer wraps the real PostgreSQL authority. On the second
// authorization of the target tool (the action-admission check that follows a
// successful precheck) it commits a real grant revocation, then delegates the
// decision to the real authority. This makes the precheck -> revoke -> settle
// window deterministic without faking the authority decision.
type settleRevokingAuthorizer struct {
	inner    capability.Authority
	tool     string
	grantID  contracts.GrantID
	revoker  capability.TrustedActor
	revokeID contracts.RevocationID
	mu       sync.Mutex
	seen     int
	revoked  bool
}

func (a *settleRevokingAuthorizer) Authorize(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityToolRef, subKey string) (contracts.AuthorizationDecision, error) {
	shouldRevoke := false
	a.mu.Lock()
	if ref.ToolName == a.tool {
		a.seen++
		if a.seen == 2 && !a.revoked {
			a.revoked = true
			shouldRevoke = true
		}
	}
	a.mu.Unlock()
	if shouldRevoke {
		if _, err := a.inner.RevokeGrant(ctx, a.revoker, capability.RevokeGrantCommand{
			RevocationID: a.revokeID, GrantID: a.grantID, Reason: "revoked between precheck and action admission",
		}); err != nil {
			return contracts.AuthorizationDecision{}, err
		}
	}
	return a.inner.Authorize(ctx, caller, ref, subKey)
}

// TestCapabilityM3RuntimeRealPGRevokeBeforeSettle proves the action-admission
// re-authorization: the precheck passes under a real grant, the grant is
// revoked before the action-admission check, the settle check denies with
// capability_grant_revoked and the create_file executes zero times.
func TestCapabilityM3RuntimeRealPGRevokeBeforeSettle(t *testing.T) {
	dsn := capabilityTestPGDSN(t)
	store := openCapabilityPGStore(t, dsn)
	manifests := registerCapBuiltinReleases(t, store)
	createManifest := manifests["create_file"]
	scope := string(testScope)
	recordCapReview(t, store, createManifest, "review-create-1", capability.VerdictApproved, nil)
	grantCapBuiltin(t, store, createManifest, "grant-create-settle", scope)

	auth := &settleRevokingAuthorizer{
		inner: store, tool: "create_file", grantID: "grant-create-settle",
		revoker:  capability.TrustedActor{Subject: "test-cap-revoker", Roles: []string{"capability-revoker"}},
		revokeID: "revocation-settle-1",
	}
	audit := newRecordingPolicyAudit()
	sw := &capModelSwitch{}
	env := newCapabilityM3Env(t, sw, auth, capabilityPGRuntimeCaller(), audit,
		writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	model := m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create", "create_file", map[string]string{"path": "settle-race.txt", "content": "never\n", "expected_version": "absent"}),
	}, "done")
	results, runID := runCapTurn(t, env, sw, model, "task-settle-revoke", []string{"settle-race.txt"})
	if len(results) != 1 || results[0].ToolDisposition != runflow.ToolDenied || results[0].Reason != runflow.ToolReasonCapabilityDenied ||
		results[0].Error == nil || results[0].Error.Code != runflow.ToolReasonCapabilityDenied || results[0].Output != nil {
		t.Fatalf("settle-revoke result = %+v; want capability_denied without output", results)
	}
	records := capabilityToolRecords(t, env, "task-settle-revoke", runID)
	record := records["call-create"]
	if record["tool_disposition"] != string(runflow.ToolDenied) || record["reason"] != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("settle-revoke record = %v; want denied capability_denied", record)
	}
	block := capabilityBlockOf(t, records, "call-create")
	if block["allowed"] != false || block["reason"] != "capability_grant_revoked" {
		t.Fatalf("settle-revoke capability block = %v; want grant_revoked", block)
	}
	assertDeterminedIDs(t, block, "settle-revoke", true, true, true)
	worktree := capabilityM3Worktree(t, env, "task-settle-revoke")
	if _, err := os.Stat(filepath.Join(worktree, "settle-race.txt")); !os.IsNotExist(err) {
		t.Fatalf("settle-denied create_file executed (stat err=%v)", err)
	}
	if auth.seen != 2 || !auth.revoked {
		t.Fatalf("authorize seen=%d revoked=%t; want exactly precheck + settle with revoke on settle", auth.seen, auth.revoked)
	}
	// The precheck did reach the policy face (authority allowed there), so one
	// policy allow decision is expected; the settle refusal added none.
	decisions := tierDecisions(audit.snapshot())
	if len(decisions) != 1 || decisions[0].Decision != execpolicy.DecisionAllow {
		t.Fatalf("policy decisions = %+v; want the one precheck allow only", decisions)
	}
	// Direct authority read-back confirms the durable revoked state.
	directCaller := capabilityPGRuntimeCaller()
	directCaller.Scope = scope
	decision, err := store.Authorize(context.Background(), directCaller, createManifest.Ref, createManifest.SubKey)
	if err != nil {
		t.Fatalf("store.Authorize after settle revoke: %v", err)
	}
	if decision.Allowed || decision.Reason != contracts.AuthorizationReasonGrantRevoked {
		t.Fatalf("authority decision after revoke = %+v; want grant_revoked", decision)
	}
}

// TestM3DirectRouteScopeAndDisabled covers the HTTP direct-write route (B2/C9):
// scope mismatch is refused before any body handling/execution even with a valid
// scope-B grant in the real authority; capability mode disables the route
// unconditionally (zero execution); the legacy route keeps the scope precheck.
func TestM3DirectRouteScopeAndDisabled(t *testing.T) {
	dsn := capabilityTestPGDSN(t)
	store := openCapabilityPGStore(t, dsn)
	manifests := registerCapBuiltinReleases(t, store)
	createManifest := manifests["create_file"]
	otherScope := "dev:scope-b"

	// A valid scope-B grant exists in the authority.
	recordCapReview(t, store, createManifest, "review-create-direct", capability.VerdictApproved, nil)
	actor := capability.TrustedActor{Subject: "test-cap-grantor", Roles: []string{"capability-grantor"}}
	if _, err := store.Grant(context.Background(), actor, capability.GrantCommand{
		GrantID: "grant-create-scope-b", SubjectKind: capability.SubjectActor,
		Subject: capPGRuntimeCallerSubject, Scope: otherScope, Ref: createManifest.Ref, SubKey: createManifest.SubKey,
	}); err != nil {
		t.Fatalf("grant scope-B: %v", err)
	}
	scopeBCaller := contracts.TrustedCaller{Subject: capPGRuntimeCallerSubject, Roles: []string{"agent-runtime"}, Scope: otherScope}
	allowB, err := store.Authorize(context.Background(), scopeBCaller, createManifest.Ref, createManifest.SubKey)
	if err != nil || !allowB.Allowed {
		t.Fatalf("scope-B grant not valid in authority: %+v, %v", allowB, err)
	}

	// Capability mode: same-scope credential still gets the route disabled.
	accessPath := writeAccessFile(t, testScope, time.Now().Add(time.Hour))
	env := newCapabilityM3Env(t, nil, store, capabilityPGRuntimeCaller(), newRecordingPolicyAudit(), accessPath)
	m3HostOpen(t, env.handler, "", "task-direct-cap", env.baseline, []string{"direct-cap.txt"})
	body := `{"path":"direct-cap.txt","content":"cap\n","expected_version":"absent"}`
	assertRefused(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-direct-cap/tools/create_file", body),
		http.StatusForbidden, "denied", "direct_tool_route_disabled")
	if _, err := os.Stat(filepath.Join(capabilityM3Worktree(t, env, "task-direct-cap"), "direct-cap.txt")); !os.IsNotExist(err) {
		t.Fatalf("capability-mode direct route executed a write (stat err=%v)", err)
	}
	// Switch the access file to scope B (the scope with a valid grant): the task
	// belongs to scope A, so the direct route refuses before execution.
	writeAccessFileAt(t, accessPath, sessioninput.Scope(otherScope))
	assertRefused(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-direct-cap/tools/create_file", body),
		http.StatusForbidden, "denied", "scope_mismatch")
	if _, err := os.Stat(filepath.Join(capabilityM3Worktree(t, env, "task-direct-cap"), "direct-cap.txt")); !os.IsNotExist(err) {
		t.Fatalf("scope-mismatched capability-mode direct route executed a write (stat err=%v)", err)
	}

	// Legacy test construction (no capability authorizer injected): the
	// unconditional scope precheck still refuses scope B credentials for a scope
	// A task with zero execution; matching scope remains the old ungoverned
	// legacy path and is explicitly not acceptance evidence.
	legacyAccess := writeAccessFile(t, testScope, time.Now().Add(time.Hour))
	legacyEnv := newLegacyM3DirectEnv(t, legacyAccess)
	m3HostOpen(t, legacyEnv.handler, "", "task-direct-legacy", legacyEnv.baseline, []string{"direct-legacy.txt"})
	legacyBody := `{"path":"direct-legacy.txt","content":"legacy\n","expected_version":"absent"}`
	writeAccessFileAt(t, legacyAccess, sessioninput.Scope(otherScope))
	assertRefused(t, do(t, legacyEnv.handler, http.MethodPost, "/m3/tasks/task-direct-legacy/tools/create_file", legacyBody),
		http.StatusForbidden, "denied", "scope_mismatch")
	if _, err := os.Stat(filepath.Join(capabilityM3Worktree(t, legacyEnv, "task-direct-legacy"), "direct-legacy.txt")); !os.IsNotExist(err) {
		t.Fatalf("legacy scope-mismatch direct route executed a write (stat err=%v)", err)
	}
	// Restore the matching scope: the legacy route executes (legacy-only residual,
	// not governed evidence).
	writeAccessFileAt(t, legacyAccess, testScope)
	rec := do(t, legacyEnv.handler, http.MethodPost, "/m3/tasks/task-direct-legacy/tools/create_file", legacyBody)
	assertStatus(t, rec, http.StatusOK)
	if _, err := os.Stat(filepath.Join(capabilityM3Worktree(t, legacyEnv, "task-direct-legacy"), "direct-legacy.txt")); err != nil {
		t.Fatalf("legacy matching-scope direct route did not execute: %v", err)
	}
}

// writeAccessFileAt rewrites the access file in place (the host re-reads it on
// every request).
func writeAccessFileAt(t *testing.T, path string, scope sessioninput.Scope) {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"subject": "dev:local", "scope": string(scope),
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal access file: %v", err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("rewrite access file %s: %v", path, err)
	}
}

// newLegacyM3DirectEnv builds a legacy M3 host with no run model and no
// capability authorizer, over a mutable caller-owned access file. This is the
// only legacy test construction shape; production code never builds it.
func newLegacyM3DirectEnv(t *testing.T, accessPath string) *m3TestEnv {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	verifier := m3verify.New(nil)
	cfg := validConfig(t, &fakeGate{}, accessPath)
	cfg.M3 = &M3HostConfig{
		Host: host, TargetRepo: repo, Verifier: verifier,
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:       m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept),
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return &m3TestEnv{handler: handler, repo: repo, baseline: baseline, base: base, verifier: verifier}
}

// TestCapabilityM2RunServiceRealPG drives the M2 runflow service (real compiled
// read-only tool table, real temporary workspace, real capability Store on real
// PostgreSQL, fake model): no grant -> denied, zero tool execution; grant ->
// executed once with real content; revoke -> denied again with zero execution.
func TestCapabilityM2RunServiceRealPG(t *testing.T) {
	dsn := capabilityTestPGDSN(t)
	store := openCapabilityPGStore(t, dsn)
	manifests := registerCapBuiltinReleases(t, store)
	readManifest := manifests["read_file"]
	scope := string(testScope)

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "m2.txt"), []byte("m2 real file content\n"), 0o600); err != nil {
		t.Fatalf("write workspace file: %v", err)
	}
	rootHandle, err := tools.NewRoot(root)
	if err != nil {
		t.Fatalf("tools.NewRoot: %v", err)
	}
	table, err := tools.New(rootHandle)
	if err != nil {
		t.Fatalf("tools.New: %v", err)
	}
	executor := runflow.NewToolsExecutorWithResolver(table, capabilitybuiltin.Compiled())
	permit := &runflow.ToolPermit{
		Scope: testScope, Version: 1, RootRef: "m2-cap-root",
		Tools: []string{"list_files", "read_file", "search_text"},
	}

	runM2 := func(t *testing.T, opSuffix string) (runflow.ToolCallResult, *atomic.Int64, *atomic.Int64) {
		t.Helper()
		modelCalls := &atomic.Int64{}
		toolCalls := &atomic.Int64{}
		model := newE2EModel(e2eToolStep(e2eReadCall("call-m2", "m2.txt")), e2eTextStep("answer"))
		trace := &capTraceAuthorizer{inner: store}
		svc, err := runflow.NewService(runflow.Config{
			Store: runflow.NewMemoryStore(), Model: model,
			Counters:         runflow.Counters{ModelCalls: modelCalls, ToolCalls: toolCalls},
			ToolExecutor:     executor,
			ToolPermit:       permit,
			Capability:       trace,
			CapabilityCaller: capabilityPGRuntimeCaller(),
		})
		if err != nil {
			t.Fatalf("runflow.NewService: %v", err)
		}
		defer svc.Close()
		content, err := sessioninput.BodyContent("read the file")
		if err != nil {
			t.Fatalf("BodyContent: %v", err)
		}
		started, err := svc.StartTurn(context.Background(), testScope, testSession, "request-cap-"+opSuffix, runflow.AdmittedInput{
			OperationID: "input-cap-" + opSuffix, Scope: testScope, Session: testSession, Content: content,
		})
		if err != nil {
			t.Fatalf("StartTurn: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			view, err := svc.GetRun(context.Background(), testScope, started.Turn.RunID)
			if err != nil {
				t.Fatalf("GetRun: %v", err)
			}
			if view.Turn.State == runflow.StateCompleted {
				break
			}
			if view.Turn.State != runflow.StateTurnStarted && view.Turn.State != runflow.StateStreaming && view.Turn.State != runflow.StateStopping {
				t.Fatalf("M2 turn ended in %s; want completed", view.Turn.State)
			}
			if time.Now().After(deadline) {
				t.Fatal("M2 turn did not complete in time")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if model.callCount() < 2 || len(model.request(1).ToolBatches) == 0 || len(model.request(1).ToolBatches[0].Results) == 0 {
			t.Fatalf("model did not receive the paired tool result (calls=%d)", model.callCount())
		}
		result := model.request(1).ToolBatches[0].Results[0]
		if result.ToolDisposition != runflow.ToolExecuted {
			t.Logf("capability trace: %+v", trace.snapshot())
		}
		return result, modelCalls, toolCalls
	}

	// No grant yet (release not even reviewed): denied before any execution.
	result, _, _ := runM2(t, "nogrant")
	if result.ToolDisposition != runflow.ToolDenied || result.Reason != runflow.ToolReasonCapabilityDenied ||
		result.Error == nil || result.Error.Code != runflow.ToolReasonCapabilityDenied || result.Output != nil {
		t.Fatalf("no-grant M2 result = %+v; want capability_denied", result)
	}
	recordCapReview(t, store, readManifest, "review-m2-read", capability.VerdictApproved, nil)
	grantCapBuiltin(t, store, readManifest, "grant-m2-read", scope)
	directCaller := capabilityPGRuntimeCaller()
	directCaller.Scope = scope
	if decision, err := store.Authorize(context.Background(), directCaller, readManifest.Ref, readManifest.SubKey); err != nil || !decision.Allowed {
		t.Fatalf("direct authority decision after M2 grant = %+v, %v; want allowed", decision, err)
	}
	result, modelCalls, toolCalls := runM2(t, "allowed")
	if result.ToolDisposition != runflow.ToolExecuted || result.Output == nil || !strings.Contains(string(result.Output), "m2 real file content") {
		t.Fatalf("allowed M2 result = %+v (error=%+v); want executed read_file output", result, result.Error)
	}
	if modelCalls.Load() != 2 || toolCalls.Load() != 1 {
		t.Fatalf("allowed M2 counters model=%d tool=%d; want 2/1", modelCalls.Load(), toolCalls.Load())
	}

	revokeCapGrant(t, store, "revocation-grant-m2-read", "grant-m2-read")
	result, _, toolCalls2 := runM2(t, "revoked")
	if result.ToolDisposition != runflow.ToolDenied || result.Reason != runflow.ToolReasonCapabilityDenied || result.Output != nil {
		t.Fatalf("revoked M2 result = %+v; want capability_denied without output", result)
	}
	if toolCalls2.Load() != 0 {
		t.Fatalf("revoked M2 tool executions = %d; want 0", toolCalls2.Load())
	}
}
