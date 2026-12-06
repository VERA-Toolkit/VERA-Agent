// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// fakeReviewEntry is one stored decision together with the access scope it was
// written under.
type fakeReviewEntry struct {
	scope  sessioninput.Scope
	record m3review.Record
}

// fakeReviewStore is an in-memory m3review.Store that records every call so the
// handler tests can prove what was and was not touched.
type fakeReviewStore struct {
	mu          sync.Mutex
	entries     map[string]fakeReviewEntry
	creates     int
	latestCalls int
	listCalls   int

	// Injected failures exercise the handler's error branches.
	createErr error
	latestErr error
	listErr   error
}

func newFakeReviewStore() *fakeReviewStore {
	return &fakeReviewStore{entries: make(map[string]fakeReviewEntry)}
}

func reviewOperationKey(scope sessioninput.Scope, operationID string) string {
	return string(scope) + "|" + operationID
}

func (f *fakeReviewStore) CreateDecision(_ context.Context, scope sessioninput.Scope, record m3review.Record) (m3review.Record, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	if f.createErr != nil {
		return m3review.Record{}, false, f.createErr
	}
	key := reviewOperationKey(scope, record.OperationID)
	if existing, ok := f.entries[key]; ok {
		if existing.record.RequestSHA256 != record.RequestSHA256 {
			return m3review.Record{}, false, m3review.ErrConflict
		}
		return existing.record, true, nil
	}
	f.entries[key] = fakeReviewEntry{scope: scope, record: record}
	return record, false, nil
}

func (f *fakeReviewStore) LatestDecisionByCandidate(_ context.Context, scope sessioninput.Scope, taskID, manifestSHA256 string) (m3review.Record, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.latestCalls++
	if f.latestErr != nil {
		return m3review.Record{}, false, f.latestErr
	}
	var newest m3review.Record
	found := false
	for _, entry := range f.entries {
		if entry.scope != scope || entry.record.Candidate.TaskID != taskID || entry.record.Candidate.ManifestSHA256 != manifestSHA256 {
			continue
		}
		if !found || reviewDecidedAt(entry.record).After(reviewDecidedAt(newest)) {
			newest = entry.record
			found = true
		}
	}
	return newest, found, nil
}

func (f *fakeReviewStore) ListDecisionsByTask(_ context.Context, scope sessioninput.Scope, taskID string, limit int) ([]m3review.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	if f.listErr != nil {
		return nil, f.listErr
	}
	records := make([]m3review.Record, 0)
	for _, entry := range f.entries {
		if entry.scope != scope || entry.record.Candidate.TaskID != taskID {
			continue
		}
		records = append(records, entry.record)
	}
	sort.Slice(records, func(i, j int) bool {
		return reviewDecidedAt(records[i]).After(reviewDecidedAt(records[j]))
	})
	bounded, err := m3review.NormalizeListLimit(limit)
	if err != nil {
		return nil, err
	}
	if len(records) > bounded {
		records = records[:bounded]
	}
	return records, nil
}

func reviewDecidedAt(record m3review.Record) time.Time {
	parsed, err := time.Parse(time.RFC3339Nano, record.DecidedAt)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// reviewHandler builds a handler with the review seam injected.
func reviewHandler(t *testing.T, reviews m3review.Store) http.Handler {
	t.Helper()
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Reviews = reviews
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return handler
}

// reviewManifest builds one canonical candidate manifest document.
func reviewManifest(t *testing.T, taskID, diffSeed string) []byte {
	t.Helper()
	manifest := m3workspace.CandidateManifest{
		SchemaVersion:       1,
		TaskID:              taskID,
		RepoRef:             "vera-agent",
		BaselineCommit:      "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
		SingleRepo:          true,
		GitlinkBumpIncluded: false,
		WriteSetDigest:      "sha256:abababababababababababababababababababababababababababababababab",
		WriteSetAllow:       []string{"internal/**"},
		DefaultExcluded:     []string{"build/**"},
		Files: []m3workspace.CandidateFile{{
			Path:    "internal/x.go",
			Status:  "modified",
			Version: "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
		}},
		DiffSHA256: diffDigest(diffSeed),
		DiffBytes:  len(diffSeed),
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal candidate manifest: %v", err)
	}
	return raw
}

func reviewKey(t *testing.T, raw []byte) m3workspace.CandidateKey {
	t.Helper()
	var manifest m3workspace.CandidateManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode candidate manifest: %v", err)
	}
	candidate := m3workspace.Candidate{
		TaskID:         manifest.TaskID,
		BaselineCommit: manifest.BaselineCommit,
		RepoRef:        manifest.RepoRef,
		DiffSHA256:     manifest.DiffSHA256,
		ManifestJSON:   raw,
	}
	return candidate.Key()
}

func diffDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func fiveEvidenceJSON() []map[string]string {
	return []map[string]string{
		{"kind": string(m3review.EvidenceCandidateBaselineDiff), "ref": "candidate:manifest", "content": "candidate baseline and diff"},
		{"kind": string(m3review.EvidencePrecheck), "ref": "precheck:result", "content": "precheck clear"},
		{"kind": string(m3review.EvidenceVerification), "ref": "verification:run", "content": "verification steps passed"},
		{"kind": string(m3review.EvidenceUnknownCleanupCost), "ref": "unresolved:registry", "content": "no unknown responsibility"},
		{"kind": string(m3review.EvidenceLimitsUncovered), "ref": "limits:uncovered", "content": "limits enforced, nothing uncovered"},
	}
}

func reviewCreateBody(t *testing.T, payload map[string]any) string {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return string(body)
}

func acceptPayload(t *testing.T, operationID, taskID, diffSeed string) map[string]any {
	t.Helper()
	return map[string]any{
		"operation_id":       operationID,
		"candidate_manifest": json.RawMessage(reviewManifest(t, taskID, diffSeed)),
		"evidence":           fiveEvidenceJSON(),
		"decision":           "accept",
		"reason":             "reviewed the five mandatory evidence classes",
	}
}

func TestCreateAcceptDecisionThenReadBack(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	raw := reviewManifest(t, "task-1", "diff-one")
	key := reviewKey(t, raw)

	rec := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, map[string]any{
		"operation_id":       "op-1",
		"candidate_manifest": json.RawMessage(raw),
		"evidence":           fiveEvidenceJSON(),
		"decision":           "accept",
		"reason":             "reviewed",
	}))
	assertStatus(t, rec, 201)
	created := decodeBody(t, rec)
	if created["outcome"] != "created" {
		t.Fatalf("outcome = %v; want created", created["outcome"])
	}
	decision := object(t, created, "decision")
	if decision["actor"] != "dev:local" {
		t.Fatalf("actor = %v; want the trusted access-file subject", decision["actor"])
	}
	if decision["decision"] != "accept" {
		t.Fatalf("decision = %v; want accept", decision["decision"])
	}
	candidate := object(t, decision, "candidate")
	if candidate["manifest_sha256"] != key.ManifestSHA256 {
		t.Fatalf("candidate manifest hash = %v; want %s", candidate["manifest_sha256"], key.ManifestSHA256)
	}
	decisionID, _ := decision["decision_id"].(string)
	if decisionID == "" {
		t.Fatal("created decision has no decision_id")
	}

	// Read by candidate (task plus manifest digest) returns the exact decision.
	read := do(t, handler, "GET", "/review-decisions?task_id=task-1&manifest_sha256="+key.ManifestSHA256, "")
	assertStatus(t, read, 200)
	found := decodeBody(t, read)
	if found["outcome"] != "found" {
		t.Fatalf("read outcome = %v; want found", found["outcome"])
	}
	if got := object(t, found, "decision")["decision_id"]; got != decisionID {
		t.Fatalf("read decision_id = %v; want %s", got, decisionID)
	}

	// Read by task/run returns the bounded history.
	list := do(t, handler, "GET", "/review-decisions?task_id=task-1", "")
	assertStatus(t, list, 200)
	listed := decodeBody(t, list)
	if listed["outcome"] != "listed" {
		t.Fatalf("list outcome = %v; want listed", listed["outcome"])
	}
	items, ok := listed["decisions"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("decisions = %v; want exactly 1", listed["decisions"])
	}
	row, ok := items[0].(map[string]any)
	if !ok {
		t.Fatalf("list row = %v; want an object", items[0])
	}
	if _, ok := row["candidate_manifest"]; ok {
		t.Fatalf("list row carries the full candidate manifest: %v", row)
	}
	if _, ok := row["evidence"]; ok {
		t.Fatalf("list row carries the evidence content: %v", row)
	}
	if got := object(t, row, "candidate")["manifest_sha256"]; got != key.ManifestSHA256 {
		t.Fatalf("list row candidate manifest hash = %v; want %s", got, key.ManifestSHA256)
	}
	if got := row["evidence_count"]; got != float64(5) {
		t.Fatalf("list row evidence_count = %v; want 5", got)
	}
	if got := row["decision_id"]; got != decisionID {
		t.Fatalf("list row decision_id = %v; want %s", got, decisionID)
	}
}

func TestAcceptRequiresFiveEvidenceClasses(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	evidence := fiveEvidenceJSON()[:4]
	rec := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, map[string]any{
		"operation_id":       "op-1",
		"candidate_manifest": json.RawMessage(reviewManifest(t, "task-1", "diff-one")),
		"evidence":           evidence,
		"decision":           "accept",
	}))
	assertRefused(t, rec, 400, "invalid", "invalid_review_decision")
	if reviews.creates != 0 {
		t.Fatalf("store creates = %d; want 0 for a refused decision", reviews.creates)
	}
}

func TestRejectDecisionNeedsNoEvidenceButNeedsReason(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	raw := reviewManifest(t, "task-1", "diff-one")
	base := map[string]any{
		"operation_id":       "op-reject",
		"candidate_manifest": json.RawMessage(raw),
		"decision":           "reject",
	}
	refused := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, base))
	assertRefused(t, refused, 400, "invalid", "invalid_review_decision")

	base["reason"] = "the diff exceeds the declared write set"
	created := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, base))
	assertStatus(t, created, 201)
	if got := object(t, decodeBody(t, created), "decision")["decision"]; got != "reject" {
		t.Fatalf("decision = %v; want reject", got)
	}
}

func TestDecisionReplayAndOperationConflict(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	payload := acceptPayload(t, "op-1", "task-1", "diff-one")
	first := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, first, 201)
	firstID := object(t, decodeBody(t, first), "decision")["decision_id"]

	replay := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, replay, 200)
	replayed := decodeBody(t, replay)
	if replayed["outcome"] != "replayed" {
		t.Fatalf("outcome = %v; want replayed", replayed["outcome"])
	}
	if got := object(t, replayed, "decision")["decision_id"]; got != firstID {
		t.Fatalf("replayed decision_id = %v; want %v", got, firstID)
	}

	conflictPayload := acceptPayload(t, "op-1", "task-1", "diff-one")
	conflictPayload["reason"] = "a different reason"
	conflict := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, conflictPayload))
	assertRefused(t, conflict, 409, "conflict", "operation_mismatch")
}

func TestChangedCandidateReadsAsGap(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	raw := reviewManifest(t, "task-1", "diff-one")
	oldKey := reviewKey(t, raw)
	created := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, map[string]any{
		"operation_id":       "op-1",
		"candidate_manifest": json.RawMessage(raw),
		"evidence":           fiveEvidenceJSON(),
		"decision":           "accept",
	}))
	assertStatus(t, created, 201)

	changedKey := reviewKey(t, reviewManifest(t, "task-1", "diff-two"))
	if changedKey.ManifestSHA256 == oldKey.ManifestSHA256 {
		t.Fatal("fixture candidates are not distinct")
	}
	changed := do(t, handler, "GET", "/review-decisions?task_id=task-1&manifest_sha256="+changedKey.ManifestSHA256, "")
	assertStatus(t, changed, 200)
	if got := decodeBody(t, changed)["outcome"]; got != "gap" {
		t.Fatalf("changed candidate read outcome = %v; want gap (the old decision must not be returned)", got)
	}

	unchanged := do(t, handler, "GET", "/review-decisions?task_id=task-1&manifest_sha256="+oldKey.ManifestSHA256, "")
	assertStatus(t, unchanged, 200)
	if got := decodeBody(t, unchanged)["outcome"]; got != "found" {
		t.Fatalf("unchanged candidate read outcome = %v; want found", got)
	}
}

func TestReviewRoutesCallNoModelOrTool(t *testing.T) {
	reviews := newFakeReviewStore()
	gate := &fakeGate{}
	cfg := validConfig(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Reviews = reviews
	modelCalls := new(atomic.Int64)
	toolCalls := new(atomic.Int64)
	modelCalls.Store(7)
	toolCalls.Store(3)
	cfg.Counters = Counters{ModelCalls: modelCalls, ToolCalls: toolCalls}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	payload := acceptPayload(t, "op-1", "task-1", "diff-one")
	assertStatus(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, payload)), 201)
	key := reviewKey(t, reviewManifest(t, "task-1", "diff-one"))
	assertStatus(t, do(t, handler, "GET", "/review-decisions?task_id=task-1&manifest_sha256="+key.ManifestSHA256, ""), 200)
	assertStatus(t, do(t, handler, "GET", "/review-decisions?task_id=task-1", ""), 200)

	health := decodeBody(t, do(t, handler, "GET", "/health", ""))
	if health["model_calls"] != float64(7) || health["tool_calls"] != float64(3) {
		t.Fatalf("counters after review calls = (%v,%v); want (7,3): reading a decision must not call a model or tool",
			health["model_calls"], health["tool_calls"])
	}
	if gate.calls != 0 {
		t.Fatalf("session-input gate calls = %d; want 0", gate.calls)
	}
	if reviews.creates != 1 || reviews.latestCalls != 1 || reviews.listCalls != 1 {
		t.Fatalf("store calls = create:%d latest:%d list:%d; want exactly one of each",
			reviews.creates, reviews.latestCalls, reviews.listCalls)
	}
}

func TestReviewRoutesRequireAccessAndTrustedActor(t *testing.T) {
	reviews := newFakeReviewStore()
	handler := reviewHandler(t, reviews)
	body := reviewCreateBody(t, acceptPayload(t, "op-1", "task-1", "diff-one"))

	withoutInstance := do(t, handler, "POST", "/review-decisions", body, withoutInstance)
	assertRefused(t, withoutInstance, 403, "denied", "instance_mismatch")

	overrideActor := acceptPayload(t, "op-2", "task-1", "diff-one")
	overrideActor["actor"] = "attacker"
	assertRefused(t, do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, overrideActor)), 400, "invalid", "unknown_field")

	// A scope cannot come from the request; the trusted access file is the only
	// source.
	assertRefused(t, do(t, handler, "GET", "/review-decisions?task_id=task-1&scope=other", ""), 400, "invalid", "unknown_field")

	if reviews.creates != 0 {
		t.Fatalf("store creates = %d; want 0 after refused requests", reviews.creates)
	}
}

func TestReviewRouteWithoutStoreIsUnavailable(t *testing.T) {
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	rec := do(t, handler, "POST", "/review-decisions", reviewCreateBody(t, acceptPayload(t, "op-1", "task-1", "diff-one")))
	assertStatus(t, rec, 503)
	if got := decodeBody(t, rec)["outcome"]; got != "unknown" {
		t.Fatalf("outcome = %v; want unknown/storage", got)
	}
}
