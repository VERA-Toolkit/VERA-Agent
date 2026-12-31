// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// These tests are an explicitly local, synthetic-identity integration proof of
// the durable release authority. PostgreSQL is an isolated throwaway container
// supplied through VERA_TEST_PG_DSN; the review actor is a non-human test
// double, verification results are synthetic documents persisted through the
// real ControlledChange store, and the build records bind tiny local test probe
// binaries. Nothing here is a human approval, a production credential or a real
// release.

const durableTestActor = "test-double:non-human-durable-fixture"

type durableClock struct {
	mu  sync.Mutex
	now time.Time
}

func newDURABLEClock() *durableClock {
	return &durableClock{now: time.Now().UTC().Truncate(time.Second)}
}

func (c *durableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(time.Millisecond)
	return c.now
}

type durableHandle struct{ taskID string }

func (h *durableHandle) HandleTaskID() string { return h.taskID }

// durableWorkspace is a process-local workspace double. Its candidate map is
// mutable so one test can make a newer verification bind a different candidate
// inside the same durable task generation.
type durableWorkspace struct {
	mu         sync.Mutex
	tasks      map[string]bool
	candidates map[string]*m3workspace.Candidate
}

func newDURABLEWorkspace() *durableWorkspace {
	return &durableWorkspace{tasks: map[string]bool{}, candidates: map[string]*m3workspace.Candidate{}}
}

func (w *durableWorkspace) OpenTask(_ context.Context, spec controlledchange.TaskSpec) (controlledchange.WorkspaceHandle, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tasks[spec.TaskID] {
		return nil, fmt.Errorf("workspace double: task %q already open", spec.TaskID)
	}
	w.tasks[spec.TaskID] = true
	return &durableHandle{taskID: spec.TaskID}, nil
}

func (w *durableWorkspace) CloseTask(_ context.Context, taskID string, _ controlledchange.WorkspaceHandle) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.tasks, taskID)
	return nil
}

func (w *durableWorkspace) Candidate(_ context.Context, taskID string) (*m3workspace.Candidate, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.tasks[taskID] {
		return nil, m3workspace.ErrTaskClosed
	}
	candidate := w.candidates[taskID]
	if candidate == nil {
		return nil, m3workspace.ErrCandidateInvalid
	}
	return candidate, nil
}

func (w *durableWorkspace) setCandidate(taskID string, candidate *m3workspace.Candidate) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.candidates[taskID] = candidate
}

type durablePrechecker struct{}

func (durablePrechecker) Precheck(_ context.Context, taskID string, candidate *m3workspace.Candidate) (*m3precheck.Result, error) {
	key := m3workspace.CandidateKey{}
	if candidate != nil {
		key = candidate.Key()
	}
	return &m3precheck.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key,
		Outcome: m3precheck.OutcomePassed, EvaluatedAt: "2026-12-27T09:00:00Z",
		ResultSHA256: "sha256:" + strings.Repeat("11", 32),
	}, nil
}

// durableVerifier is the injected synthetic fixed-verification double. Its result
// is recorded through the real ControlledChange service/store path.
type durableVerifier struct {
	mu           sync.Mutex
	outcome      m3verify.Outcome
	stillCurrent bool
}

func (v *durableVerifier) set(outcome m3verify.Outcome, stillCurrent bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.outcome = outcome
	v.stillCurrent = stillCurrent
}

func (v *durableVerifier) Verify(_ context.Context, taskID string, candidate *m3workspace.Candidate, attemptID, _ string) (*m3verify.Result, error) {
	v.mu.Lock()
	outcome, stillCurrent := v.outcome, v.stillCurrent
	v.mu.Unlock()
	var key m3workspace.CandidateKey
	if candidate != nil {
		key = candidate.Key()
	}
	result := durableSyntheticResult(taskID, key, attemptID, outcome, stillCurrent)
	return &result, nil
}

func (v *durableVerifier) Unresolved(string) []m3verify.Unresolved { return nil }

func durableSyntheticResult(taskID string, key m3workspace.CandidateKey, attemptID string, outcome m3verify.Outcome, stillCurrent bool) m3verify.Result {
	termination := &m3verify.Termination{
		Kind: "job_object", JobCreated: true, KillOnClose: true, Terminated: true,
		ZeroObserved: true, ReleaseAttempted: true, Released: true,
	}
	result := m3verify.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key, AttemptID: attemptID,
		Outcome: outcome, CandidateStillCurrent: stillCurrent,
		StartedAt: "2026-12-27T09:00:00Z", FinishedAt: "2026-12-27T09:00:01Z",
		Entries: []m3verify.EntryResult{{
			Name: "synthetic-unit", Kind: "go_test", Status: m3verify.EntryPassed,
			StartedAt: "2026-12-27T09:00:00Z", FinishedAt: "2026-12-27T09:00:01Z",
			Termination: termination,
		}},
		Unresolved: []string{},
	}
	// Canonicalise the document digest exactly as m3verify.JSON does.
	raw, err := result.JSON()
	if err != nil {
		panic(err)
	}
	var checked m3verify.Result
	if err := json.Unmarshal(raw, &checked); err != nil {
		panic(err)
	}
	return checked
}

type durableEnv struct {
	t        *testing.T
	ctx      context.Context
	dsn      string
	scope    sessioninput.Scope
	pool     *pgstore.Pool
	js       *pgstore.JournalStore
	svc      *controlledchange.Service
	ws       *durableWorkspace
	verifier *durableVerifier
	clock    *durableClock
	closed   bool
}

func newDURABLEEnv(t *testing.T) *durableEnv {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("VERA_TEST_PG_DSN"))
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL durable release integration): VERA_TEST_PG_DSN is not set; durable authority behavior is NOT verified by this run")
	}
	env := &durableEnv{
		t: t, ctx: context.Background(), dsn: dsn,
		scope: sessioninput.Scope("durable-" + strings.ToLower(t.Name()) + "-" + durableRandHex(4)),
		ws:    newDURABLEWorkspace(), verifier: &durableVerifier{outcome: m3verify.OutcomePassed, stillCurrent: true}, clock: newDURABLEClock(),
	}
	env.connectPool()
	env.openController()
	t.Cleanup(func() { env.shutdown() })
	return env
}

func (e *durableEnv) connectPool() {
	e.t.Helper()
	pool, err := pgstore.NewPool(e.dsn)
	if err != nil {
		e.t.Fatalf("pgstore.NewPool: %v", err)
	}
	ctx, cancel := context.WithTimeout(e.ctx, 25*time.Second)
	defer cancel()
	if err := pool.Connect(ctx); err != nil {
		e.t.Fatalf("pgstore Connect: %v", err)
	}
	if err := pool.Migrate(ctx); err != nil {
		pool.Close()
		e.t.Fatalf("pgstore Migrate: %v", err)
	}
	if err := pool.Check(ctx); err != nil {
		pool.Close()
		e.t.Fatalf("pgstore Check: %v", err)
	}
	durableEnsureSignalPartition(e.t, pool, time.Now())
	e.pool = pool
	e.closed = false
}

func (e *durableEnv) openController() {
	e.t.Helper()
	js := pgstore.NewJournal(e.pool, pgstore.WithJournalClock(e.clock.Now), pgstore.WithOwnerHealthInterval(20*time.Millisecond), pgstore.WithOutboxBackoff(func(int) time.Duration { return 50 * time.Millisecond }))
	fence, err := js.AcquireOwner(e.ctx, string(e.scope))
	if err != nil {
		_ = js.Close()
		e.t.Fatalf("AcquireOwner: %v", err)
	}
	cs, err := pgstore.NewChangeStore(e.pool, js, fence)
	if err != nil {
		_ = js.Close()
		e.t.Fatalf("NewChangeStore: %v", err)
	}
	cs.WithClock(e.clock.Now)
	svc, err := controlledchange.NewService(controlledchange.Config{
		Store: cs, Workspace: e.ws, Prechecker: durablePrechecker{}, Verifier: e.verifier,
		Reviews: e.pool.NewStore(), VerifyManifest: m3verify.Manifest{}, Now: e.clock.Now,
	})
	if err != nil {
		_ = js.Close()
		e.t.Fatalf("controlledchange.NewService: %v", err)
	}
	e.js, e.svc = js, svc
}

// closeController models the writer process exiting: only durable rows remain.
func (e *durableEnv) closeController() {
	if e.js != nil {
		_ = e.js.Close()
		e.js = nil
	}
	e.svc = nil
}

func (e *durableEnv) closePool() {
	if e.pool != nil {
		e.pool.Close()
		e.pool = nil
	}
	e.closed = true
}

// restart reopens both the writer controller and the pool from scratch. The
// workspace double stays as host process state; no service cache survives.
func (e *durableEnv) restart() {
	e.t.Helper()
	e.closeController()
	e.closePool()
	e.connectPool()
	e.openController()
}

func (e *durableEnv) shutdown() {
	e.closeController()
	if e.pool != nil {
		e.pool.Close()
		e.pool = nil
	}
}

func (e *durableEnv) signalPartition() {
	// already created in connectPool for the current month
}

func durableEnsureSignalPartition(t *testing.T, pool *pgstore.Pool, at time.Time) {
	t.Helper()
	u := at.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	name := fmt.Sprintf("signal_log_%04d_%02d", start.Year(), int(start.Month()))
	ddl := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS signal.%s PARTITION OF signal.signal_log FOR VALUES FROM ('%s') TO ('%s')`,
		name, start.Format(time.RFC3339), end.Format(time.RFC3339))
	tx, err := pool.Begin(context.Background())
	if err != nil {
		t.Fatalf("begin partition DDL: %v", err)
	}
	if _, err := tx.Exec(context.Background(), ddl); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatalf("create signal partition: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit signal partition DDL: %v", err)
	}
}

func durableRandHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

func durableSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type durableCandidate struct {
	taskID       string
	candidate    *m3workspace.Candidate
	key          m3workspace.CandidateKey
	manifestPath string
	recordDir    string
	recordPath   string
	record       releaseartifact.BuildRecord
	probePath    string
	rev          string
	tree         string
}

func durableMakeCandidate(t *testing.T, dir, label, rev, tree string) durableCandidate {
	t.Helper()
	taskID := "task-durable-" + label + "-" + durableRandHex(4)
	diffSeed := "durable synthetic diff for " + label + "\n"
	diffSum := sha256.Sum256([]byte(diffSeed))
	manifest := m3workspace.CandidateManifest{
		SchemaVersion: 1, TaskID: taskID, RepoRef: "vera-durable-local-fixture",
		BaselineCommit: rev, SingleRepo: true, GitlinkBumpIncluded: false,
		WriteSetDigest: "sha256:" + strings.Repeat("ab", 32),
		WriteSetAllow:  []string{"internal/**"}, DefaultExcluded: []string{"build/**"},
		Files:      []m3workspace.CandidateFile{{Path: "internal/x.go", Status: "modified", Version: "sha256:" + strings.Repeat("cd", 32)}},
		DiffSHA256: hex.EncodeToString(diffSum[:]), DiffBytes: len(diffSeed),
	}
	canonical, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	candidate := &m3workspace.Candidate{
		TaskID: taskID, BaselineCommit: rev, RepoRef: manifest.RepoRef,
		Files: manifest.Files, Diff: diffSeed, DiffSHA256: manifest.DiffSHA256, ManifestJSON: canonical,
	}
	key := candidate.Key()
	manifestPath := filepath.Join(dir, label+"-manifest.json")
	if err := os.WriteFile(manifestPath, canonical, 0o600); err != nil {
		t.Fatal(err)
	}
	probePath := durableBuildProbe(t, rev, tree, label)
	recordDir := filepath.Join(dir, label+"-records")
	if err := os.MkdirAll(recordDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(probePath)
	if err != nil {
		t.Fatal(err)
	}
	record := releaseartifact.BuildRecord{
		SchemaVersion: 1, CandidateManifestSHA256: key.ManifestSHA256,
		SourceRevision: rev, SourceTreeSHA256: tree, GoVersion: runtime.Version(),
		BinarySHA256: durableSHA(data), BinaryBytes: int64(len(data)),
	}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	recordPath := filepath.Join(recordDir, buildartifact.RecordFileName)
	if err := os.WriteFile(recordPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return durableCandidate{
		taskID: taskID, candidate: candidate, key: key, manifestPath: manifestPath,
		recordDir: recordDir, recordPath: recordPath, record: record, probePath: probePath, rev: rev, tree: tree,
	}
}

func durableModuleRoot(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(cwd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root %s: %v", root, err)
	}
	return root
}

func durableGoBinary(t *testing.T) string {
	t.Helper()
	name := "go"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidate := filepath.Join(runtime.GOROOT(), "bin", name)
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}
	path, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("Go toolchain not found: %v", err)
	}
	return path
}

func durableBuildProbe(t *testing.T, rev, tree, label string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "probe-"+label+".exe")
	cmd := exec.Command(durableGoBinary(t), "build", "-o", out,
		"-ldflags", "-X main.sourceRevision="+rev+" -X main.sourceTreeSHA256="+tree,
		"./internal/releaseartifact/testdata/probe")
	cmd.Dir = durableModuleRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build release probe: %v\n%s", err, combined)
	}
	return out
}

func durableOpenTask(t *testing.T, env *durableEnv, cand durableCandidate) {
	t.Helper()
	env.ws.setCandidate(cand.taskID, cand.candidate)
	if _, err := env.svc.Open(env.ctx, controlledchange.OpenRequest{
		TaskID: cand.taskID, Scope: env.scope, TargetRepo: t.TempDir(),
		BaselineCommit: cand.candidate.BaselineCommit,
		WriteSet:       m3workspace.WriteSet{Allow: []string{"internal/**"}},
		Tiers:          execpolicy.TaskContractTiers().String(), TraceID: durableUUID(t),
	}); err != nil {
		t.Fatalf("controlledchange.Open(%s): %v", cand.taskID, err)
	}
}

func durableUUID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func durablePrecheckAndVerify(t *testing.T, env *durableEnv, taskID, attemptID string, outcome m3verify.Outcome, stillCurrent bool) {
	t.Helper()
	if _, err := env.svc.Precheck(env.ctx, taskID); err != nil {
		t.Fatalf("Precheck(%s): %v", taskID, err)
	}
	env.verifier.set(outcome, stillCurrent)
	result, err := env.svc.Verify(env.ctx, taskID, attemptID, "durable-test-host")
	if err != nil {
		t.Fatalf("Verify(%s, %s): %v", taskID, attemptID, err)
	}
	if result == nil || result.ResultSHA256 == "" || result.Outcome != outcome {
		t.Fatalf("Verify(%s, %s) = %+v; want recorded outcome %s", taskID, attemptID, result, outcome)
	}
}

func durableAccept(t *testing.T, env *durableEnv, cand durableCandidate, operationID string) {
	t.Helper()
	result, err := env.svc.Decide(env.ctx, controlledchange.DecideRequest{
		Scope: env.scope, OperationID: operationID, CandidateManifest: cand.candidate.ManifestJSON,
		Decision: m3review.DecisionAccept, Reason: "synthetic non-human durable test acceptance; not a real review",
		Actor: durableTestActor,
	})
	if err != nil {
		t.Fatalf("Decide accept(%s): %v", cand.taskID, err)
	}
	if !result.Bound || result.EvidenceSource != "module" {
		t.Fatalf("Decide accept(%s) = %+v; want module-bound durable binding", cand.taskID, result)
	}
}

func durableReject(t *testing.T, env *durableEnv, cand durableCandidate, operationID string) {
	t.Helper()
	if _, err := env.svc.Decide(env.ctx, controlledchange.DecideRequest{
		Scope: env.scope, OperationID: operationID, CandidateManifest: cand.candidate.ManifestJSON,
		Decision: m3review.DecisionReject, Reason: "synthetic non-human durable test rejection",
		Actor: durableTestActor,
	}); err != nil {
		t.Fatalf("Decide reject(%s): %v", cand.taskID, err)
	}
}

func durableSeedApproved(t *testing.T, env *durableEnv, cand durableCandidate) {
	t.Helper()
	durableOpenTask(t, env, cand)
	durablePrecheckAndVerify(t, env, cand.taskID, "attempt-"+cand.taskID+"-pass", m3verify.OutcomePassed, true)
	durableAccept(t, env, cand, "op-accept-"+cand.taskID)
}

// durableReleaseEnv builds the explicit local test-fixture opt-in and its
// fixture sources. The opt-in is required; without it the CLI ignores every
// fixture variable and keeps the default no-authority refusal.
func durableReleaseEnv(dsn string, scope sessioninput.Scope, records ...string) map[string]string {
	return map[string]string{
		envTestFixtureAuthority: "1",
		envTestFixtureScope:     string(scope),
		envTestFixturePGDSN:     dsn,
		envTestFixtureRecords:   strings.Join(records, string(os.PathListSeparator)),
	}
}

func durableRunCLI(t *testing.T, vars map[string]string, args ...string) (int, string, string) {
	t.Helper()
	stdout := captureReleaseStream(t, &os.Stdout)
	stderr := captureReleaseStream(t, &os.Stderr)
	code := runMain(context.Background(), args, func(key string) string { return vars[key] })
	return code, stdout(), stderr()
}

func durableSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		out["<missing>"] = ""
		return out
	}
	if err != nil {
		t.Fatalf("snapshot lstat %s: %v", root, err)
	}
	if !info.IsDir() {
		out["<not-dir>"] = ""
		return out
	}
	err = filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			out["dir:"+rel] = ""
			return nil
		}
		if !info.Mode().IsRegular() {
			out["other:"+rel] = ""
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out["file:"+rel] = durableSHA(data)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot walk %s: %v", root, err)
	}
	return out
}

func durableRequireSameSnapshot(t *testing.T, label string, before, after map[string]string) {
	t.Helper()
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("%s changed the release root\nbefore=%v\nafter=%v", label, before, after)
	}
}

func durableRequireRefusal(t *testing.T, code int, stdout, stderr, wantSubstr string, before, after map[string]string, label string) {
	t.Helper()
	if code != 1 {
		t.Fatalf("%s exit=%d; want 1 (stdout=%q stderr=%q)", label, code, stdout, stderr)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Fatalf("%s stdout=%q; want empty on refusal", label, stdout)
	}
	if !strings.Contains(stderr, wantSubstr) {
		t.Fatalf("%s stderr=%q; want substring %q", label, stderr, wantSubstr)
	}
	durableRequireSameSnapshot(t, label, before, after)
	t.Logf("DURABLE_REFUSAL %s exit=%d stderr=%q root_unchanged=true", label, code, strings.TrimSpace(stderr))
}

func TestDurableAuthorityReleaseChainSurvivesRestartAndRefusesStaleEvidence(t *testing.T) {
	env := newDURABLEEnv(t)
	dir := t.TempDir()
	revA, treeA := strings.Repeat("1", 40), strings.Repeat("a", 64)
	revB, treeB := strings.Repeat("2", 40), strings.Repeat("b", 64)
	candA := durableMakeCandidate(t, dir, "a", revA, treeA)
	candB := durableMakeCandidate(t, dir, "b", revB, treeB)
	durableSeedApproved(t, env, candA)
	durableSeedApproved(t, env, candB)

	// Writer/auditor restart: close the journal owner and the pool, then reopen
	// a fresh pool/service that must replay committed durable facts.
	env.restart()
	for _, taskID := range []string{candA.taskID, candB.taskID} {
		if _, err := env.svc.Get(env.ctx, taskID); err != nil {
			t.Fatalf("Get(%s) after restart: %v", taskID, err)
		}
	}

	vars := durableReleaseEnv(env.dsn, env.scope, candA.recordDir, candB.recordDir)
	root := t.TempDir()

	code, out, errOut := durableRunCLI(t, vars, "verify", "-root", root, "-manifest", candA.manifestPath, "-artifact", candA.probePath)
	if code != 0 || !strings.Contains(out, candA.key.ManifestSHA256) {
		t.Fatalf("CLI verify A = (%d, %q, %q); want durable verify success", code, out, errOut)
	}
	t.Logf("DURABLE_STEP verify A exit=0")
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", root, "-manifest", candA.manifestPath, "-artifact", candA.probePath)
	if code != 0 || !strings.Contains(out, `"created": true`) {
		t.Fatalf("CLI stage A = (%d, %q, %q); want created", code, out, errOut)
	}
	t.Logf("DURABLE_STEP stage A exit=0 created=true")
	code, out, errOut = durableRunCLI(t, vars, "activate", "-root", root, "-manifest", candA.manifestPath)
	if code != 0 {
		t.Fatalf("CLI activate A = (%d, %q, %q); want success", code, out, errOut)
	}
	t.Logf("DURABLE_STEP activate A exit=0")
	if state, err := releaseartifact.ReadState(root); err != nil || state.Active == nil || state.Active.CandidateManifestSHA256 != candA.key.ManifestSHA256 {
		t.Fatalf("state after activate A = %+v, %v", state, err)
	}
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", root, "-manifest", candB.manifestPath, "-artifact", candB.probePath)
	if code != 0 || !strings.Contains(out, `"created": true`) {
		t.Fatalf("CLI stage B = (%d, %q, %q); want created", code, out, errOut)
	}
	t.Logf("DURABLE_STEP stage B exit=0 created=true")

	// After B is staged, record a newer failed verification for B. Activate
	// must reread the newest durable record, refuse, and leave root unchanged.
	durablePrecheckAndVerify(t, env, candB.taskID, "attempt-"+candB.taskID+"-fail-after-stage", m3verify.OutcomeFailed, true)
	before := durableSnapshot(t, root)
	code, out, errOut = durableRunCLI(t, vars, "activate", "-root", root, "-manifest", candB.manifestPath)
	durableRequireRefusal(t, code, out, errOut, "trusted fixed verification has not passed", before, durableSnapshot(t, root), "activate B after newer failure")
	state, err := releaseartifact.ReadState(root)
	if err != nil || state.Active == nil || state.Active.CandidateManifestSHA256 != candA.key.ManifestSHA256 {
		t.Fatalf("active changed on refused activate B: %+v, %v", state, err)
	}

	// A newer pass restores normal activation of the same immutable slot.
	durablePrecheckAndVerify(t, env, candB.taskID, "attempt-"+candB.taskID+"-pass-again", m3verify.OutcomePassed, true)
	code, out, errOut = durableRunCLI(t, vars, "activate", "-root", root, "-manifest", candB.manifestPath)
	if code != 0 {
		t.Fatalf("CLI activate B after restored pass = (%d, %q, %q)", code, out, errOut)
	}
	t.Logf("DURABLE_STEP activate B after restored pass exit=0")
	state, err = releaseartifact.ReadState(root)
	if err != nil || state.Active == nil || state.Active.CandidateManifestSHA256 != candB.key.ManifestSHA256 || state.Previous == nil || state.Previous.CandidateManifestSHA256 != candA.key.ManifestSHA256 {
		t.Fatalf("state after activate B = %+v, %v; want B active, A previous", state, err)
	}

	// B is active and its durable evidence later fails again. Emergency
	// rollback to the recorded previous known-good A must still work, and a
	// later direct attempt to activate the failed B must refuse.
	durablePrecheckAndVerify(t, env, candB.taskID, "attempt-"+candB.taskID+"-fail-while-active", m3verify.OutcomeFailed, true)
	code, out, errOut = durableRunCLI(t, vars, "rollback", "-root", root)
	if code != 0 {
		t.Fatalf("CLI rollback while active B evidence failed = (%d, %q, %q); want known-good rollback preserved", code, out, errOut)
	}
	t.Logf("DURABLE_STEP rollback with active B evidence failed exit=0")
	state, err = releaseartifact.ReadState(root)
	if err != nil || state.Active == nil || state.Active.CandidateManifestSHA256 != candA.key.ManifestSHA256 {
		t.Fatalf("state after rollback = %+v, %v; want A active", state, err)
	}
	before = durableSnapshot(t, root)
	code, out, errOut = durableRunCLI(t, vars, "activate", "-root", root, "-manifest", candB.manifestPath)
	durableRequireRefusal(t, code, out, errOut, "trusted fixed verification has not passed", before, durableSnapshot(t, root), "activate failed B after rollback")

	// Independent read path: fresh ReadState + executing the active slot binary
	// reports the recorded identity for A.
	state, err = releaseartifact.ReadState(root)
	if err != nil || state.Active == nil || state.Active.CandidateManifestSHA256 != candA.key.ManifestSHA256 {
		t.Fatalf("final state = %+v, %v; want active A", state, err)
	}
	activePath := releaseartifact.SlotArtifactPath(root, state.Active.SlotID)
	probeOut, err := exec.Command(activePath, "-version").CombinedOutput()
	if err != nil || !strings.Contains(string(probeOut), "source_tree_sha256="+treeA+"\n") || !strings.Contains(string(probeOut), "source_revision="+revA+"\n") {
		t.Fatalf("active slot -version = %q, %v; want A identity", probeOut, err)
	}
	t.Logf("DURABLE_STEP active slot -version matched A identity; restart replay and normal read ok")
}

func TestDurableAuthorityRefusesInvalidRecordsMisbindingAndZeroChange(t *testing.T) {
	env := newDURABLEEnv(t)
	dir := t.TempDir()

	// C1: no durable review decision at all (verification pass exists).
	revC, treeC := strings.Repeat("3", 40), strings.Repeat("c", 64)
	candC := durableMakeCandidate(t, dir, "c", revC, treeC)
	durableOpenTask(t, env, candC)
	durablePrecheckAndVerify(t, env, candC.taskID, "attempt-c-pass", m3verify.OutcomePassed, true)
	vars := durableReleaseEnv(env.dsn, env.scope, candC.recordDir)
	root := t.TempDir()
	before := durableSnapshot(t, root)
	code, out, errOut := durableRunCLI(t, vars, "stage", "-root", root, "-manifest", candC.manifestPath, "-artifact", candC.probePath)
	durableRequireRefusal(t, code, out, errOut, "trusted review decision is not an accepted binding", before, durableSnapshot(t, root), "stage without review decision")

	// D: accepted + older pass, then a newer failure for the same candidate.
	// The durable evidence chain keeps the older pass, but Stage must use the
	// newest verification record and refuse.
	revD, treeD := strings.Repeat("4", 40), strings.Repeat("d", 64)
	candD := durableMakeCandidate(t, dir, "d", revD, treeD)
	durableSeedApproved(t, env, candD)
	durablePrecheckAndVerify(t, env, candD.taskID, "attempt-d-newer-failure", m3verify.OutcomeFailed, true)
	records, err := env.svc.EvidenceRecords(env.ctx, candD.taskID)
	if err != nil {
		t.Fatalf("EvidenceRecords(D): %v", err)
	}
	var outcomes []string
	for _, record := range records {
		if record.Kind != controlledchange.EvidenceVerification {
			continue
		}
		var result m3verify.Result
		if err := json.Unmarshal(record.Document, &result); err != nil {
			t.Fatalf("decode D evidence: %v", err)
		}
		outcomes = append(outcomes, string(result.Outcome))
	}
	if len(outcomes) < 2 || outcomes[len(outcomes)-1] != string(m3verify.OutcomeFailed) {
		t.Fatalf("D durable verification outcomes = %v; want an older pass followed by latest failed", outcomes)
	}
	rootD := t.TempDir()
	vars = durableReleaseEnv(env.dsn, env.scope, candD.recordDir)
	before = durableSnapshot(t, rootD)
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", rootD, "-manifest", candD.manifestPath, "-artifact", candD.probePath)
	durableRequireRefusal(t, code, out, errOut, "trusted fixed verification has not passed", before, durableSnapshot(t, rootD), "stage with older pass then newer failure")

	// E: accepted decision followed by a newer reject decision. The review
	// store's newest-by-candidate lookup must refuse even though accept remains.
	revE, treeE := strings.Repeat("5", 40), strings.Repeat("e", 64)
	candE := durableMakeCandidate(t, dir, "e", revE, treeE)
	durableSeedApproved(t, env, candE)
	durableReject(t, env, candE, "op-reject-"+candE.taskID)
	rootE := t.TempDir()
	vars = durableReleaseEnv(env.dsn, env.scope, candE.recordDir)
	before = durableSnapshot(t, rootE)
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", rootE, "-manifest", candE.manifestPath, "-artifact", candE.probePath)
	durableRequireRefusal(t, code, out, errOut, "trusted review decision is not an accepted binding", before, durableSnapshot(t, rootE), "stage after newer reject decision")

	// F: accepted review bound to F, then the newest verification is bound to a
	// different candidate (same task generation) -> drift refusal.
	revF, treeF := strings.Repeat("6", 40), strings.Repeat("f", 64)
	candF := durableMakeCandidate(t, dir, "f", revF, treeF)
	durableSeedApproved(t, env, candF)
	otherF := durableMakeCandidate(t, dir, "f-other", strings.Repeat("7", 40), strings.Repeat("0", 64))
	env.ws.setCandidate(candF.taskID, otherF.candidate)
	durablePrecheckAndVerify(t, env, candF.taskID, "attempt-f-other-candidate-pass", m3verify.OutcomePassed, true)
	rootF := t.TempDir()
	vars = durableReleaseEnv(env.dsn, env.scope, candF.recordDir, otherF.recordDir)
	before = durableSnapshot(t, rootF)
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", rootF, "-manifest", candF.manifestPath, "-artifact", candF.probePath)
	durableRequireRefusal(t, code, out, errOut, "does not bind the supplied candidate", before, durableSnapshot(t, rootF), "stage with newest verification bound to another candidate")

	// G: outcome passed but candidate no longer current -> refuse.
	revG, treeG := strings.Repeat("8", 40), strings.Repeat("9", 64)
	candG := durableMakeCandidate(t, dir, "g", revG, treeG)
	durableOpenTask(t, env, candG)
	durablePrecheckAndVerify(t, env, candG.taskID, "attempt-g-stale-pass", m3verify.OutcomePassed, false)
	durableAccept(t, env, candG, "op-accept-"+candG.taskID)
	rootG := t.TempDir()
	vars = durableReleaseEnv(env.dsn, env.scope, candG.recordDir)
	before = durableSnapshot(t, rootG)
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", rootG, "-manifest", candG.manifestPath, "-artifact", candG.probePath)
	durableRequireRefusal(t, code, out, errOut, "trusted fixed verification has not passed", before, durableSnapshot(t, rootG), "stage with passed outcome but not current")

	// H: wrong trusted scope cannot read the decision. Correct scope then works,
	// proving the authority is scope-bound and the refusal was not a dead entry.
	revH, treeH := strings.Repeat("a", 40), strings.Repeat("0", 64)
	candH := durableMakeCandidate(t, dir, "h", revH, treeH)
	durableSeedApproved(t, env, candH)
	rootH := t.TempDir()
	wrongVars := durableReleaseEnv(env.dsn, sessioninput.Scope(string(env.scope)+"-other"), candH.recordDir)
	before = durableSnapshot(t, rootH)
	code, out, errOut = durableRunCLI(t, wrongVars, "stage", "-root", rootH, "-manifest", candH.manifestPath, "-artifact", candH.probePath)
	durableRequireRefusal(t, code, out, errOut, "trusted review decision is not an accepted binding", before, durableSnapshot(t, rootH), "stage under wrong trusted scope")
	vars = durableReleaseEnv(env.dsn, env.scope, candH.recordDir)
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", rootH, "-manifest", candH.manifestPath, "-artifact", candH.probePath)
	if code != 0 || !strings.Contains(out, `"created": true`) {
		t.Fatalf("stage H under correct scope = (%d, %q, %q); want success after wrong-scope refusal", code, out, errOut)
	}
	t.Logf("DURABLE_STEP stage H under correct scope exit=0 after wrong-scope refusal")

	// I: delete the durable module binding while leaving the accepted review
	// decision row intact -> fail closed and zero root change.
	revI, treeI := strings.Repeat("b", 40), strings.Repeat("1", 64)
	candI := durableMakeCandidate(t, dir, "i", revI, treeI)
	durableSeedApproved(t, env, candI)
	decision, found, err := env.pool.NewStore().LatestDecisionByCandidate(env.ctx, env.scope, candI.taskID, candI.key.ManifestSHA256)
	if err != nil || !found {
		t.Fatalf("read I decision: found=%v err=%v", found, err)
	}
	tx, err := env.pool.Begin(env.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(env.ctx, `DELETE FROM agent.cc_review_bindings WHERE decision_id = $1::uuid AND scope = $2`, decision.DecisionID, string(env.scope)); err != nil {
		_ = tx.Rollback(env.ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(env.ctx); err != nil {
		t.Fatal(err)
	}
	rootI := t.TempDir()
	vars = durableReleaseEnv(env.dsn, env.scope, candI.recordDir)
	before = durableSnapshot(t, rootI)
	code, out, errOut = durableRunCLI(t, vars, "stage", "-root", rootI, "-manifest", candI.manifestPath, "-artifact", candI.probePath)
	durableRequireRefusal(t, code, out, errOut, "trusted review decision is not an accepted binding", before, durableSnapshot(t, rootI), "stage without durable module binding")
}

// TestDurableAuthorityRedBaselineProbe compares the unmodified baseline CLI binary
// with the final CLI binary against the same already-persisted durable
// records. The baseline ignores the durable configuration and refuses; the
// final binary reads the same records and stages successfully.
func TestDurableAuthorityRedBaselineProbe(t *testing.T) {
	baselineBin := strings.TrimSpace(os.Getenv("DURABLE_BASELINE_BIN"))
	if baselineBin == "" {
		t.Skip("DURABLE_BASELINE_BIN not set; red-baseline durable probe not requested")
	}
	if info, err := os.Stat(baselineBin); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("DURABLE_BASELINE_BIN is not a regular file: %v", err)
	}
	env := newDURABLEEnv(t)
	dir := t.TempDir()
	cand := durableMakeCandidate(t, dir, "redgreen", strings.Repeat("c", 40), strings.Repeat("2", 64))
	durableSeedApproved(t, env, cand)
	env.shutdown() // no writer, pool or in-memory fixture state survives

	vars := durableReleaseEnv(env.dsn, env.scope, cand.recordDir)
	var envList []string
	for _, key := range []string{envTestFixtureAuthority, envTestFixtureScope, envTestFixturePGDSN, envTestFixtureRecords} {
		envList = append(envList, key+"="+vars[key])
	}

	baselineRoot := t.TempDir()
	baselineCmd := exec.Command(baselineBin, "stage", "-root", baselineRoot, "-manifest", cand.manifestPath, "-artifact", cand.probePath)
	baselineCmd.Env = append(os.Environ(), envList...)
	var baseOut, baseErr strings.Builder
	baselineCmd.Stdout, baselineCmd.Stderr = &baseOut, &baseErr
	baseRunErr := baselineCmd.Run()
	baseCode := 0
	if baseRunErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(baseRunErr, &exitErr) {
			t.Fatalf("baseline binary run: %v", baseRunErr)
		}
		baseCode = exitErr.ExitCode()
	}
	if baseCode != 1 || strings.TrimSpace(baseOut.String()) != "" || !strings.Contains(baseErr.String(), "no trusted review authority configured") {
		t.Fatalf("baseline durable stage = (%d, %q, %q); want red: exit 1, no trusted review authority configured", baseCode, baseOut.String(), baseErr.String())
	}
	if entries, err := os.ReadDir(baselineRoot); err != nil || len(entries) != 0 {
		t.Fatalf("baseline refusal touched root: entries=%v err=%v", entries, err)
	}

	// Build the final CLI binary from the same module tree and run the same
	// durable scenario against a fresh root.
	finalBin := filepath.Join(t.TempDir(), "vera-release-durable.exe")
	build := exec.Command(durableGoBinary(t), "build", "-o", finalBin, "./cmd/vera-release")
	build.Dir = durableModuleRoot(t)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if combined, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build final vera-release: %v\n%s", err, combined)
	}
	finalRoot := t.TempDir()
	finalCmd := exec.Command(finalBin, "stage", "-root", finalRoot, "-manifest", cand.manifestPath, "-artifact", cand.probePath)
	finalCmd.Env = append(os.Environ(), envList...)
	var finalOut, finalErr strings.Builder
	finalCmd.Stdout, finalCmd.Stderr = &finalOut, &finalErr
	if err := finalCmd.Run(); err != nil {
		t.Fatalf("final durable stage = %v; stderr=%q stdout=%q", err, finalErr.String(), finalOut.String())
	}
	if !strings.Contains(finalOut.String(), `"created": true`) {
		t.Fatalf("final durable stage stdout=%q; want created", finalOut.String())
	}
	slots, err := os.ReadDir(filepath.Join(finalRoot, releaseartifact.SlotsDirName))
	if err != nil || len(slots) == 0 {
		t.Fatalf("final durable stage left no slot: entries=%v err=%v", slots, err)
	}
	t.Logf("RED_BASELINE exit=%d stderr=%q root_entries=0; GREEN_FINAL created=true slots=%d", baseCode, strings.TrimSpace(baseErr.String()), len(slots))
}
