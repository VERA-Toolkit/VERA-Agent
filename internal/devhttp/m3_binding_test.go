// SPDX-License-Identifier: Apache-2.0

package devhttp

// Wire-level proof that the M3 review decision path goes through the
// ControlledChange module: an acceptance on an open task binds the module's own
// five-class evidence packet for the exact candidate, ignores no proof, refuses
// forged caller evidence, and refuses a changed (stale) candidate.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

func newM3BindingTestEnv(t *testing.T) (http.Handler, *fakeReviewStore, string, string) {
	t.Helper()
	repo, baseline := m3TestRepo(t)
	base := t.TempDir()
	host, err := m3workspace.NewHost(base)
	if err != nil {
		t.Fatalf("m3workspace.NewHost: %v", err)
	}
	reviews := newFakeReviewStore()
	cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Reviews = reviews
	cfg.M3 = &M3HostConfig{
		Host:           host,
		TargetRepo:     repo,
		Verifier:       m3verify.New(nil),
		VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
		Reviewer:       m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept),
	}
	handler, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return handler, reviews, baseline, base
}

// m3EvidenceManifest extracts the candidate manifest carried by the live
// evidence read.
func m3EvidenceManifest(t *testing.T, handler http.Handler, taskID string) (json.RawMessage, string) {
	t.Helper()
	rec := do(t, handler, http.MethodGet, "/m3/tasks/"+taskID+"/evidence", "")
	assertStatus(t, rec, http.StatusOK)
	body := decodeBody(t, rec)
	classes := m3DecodeEvidenceClasses(t, body)
	content := object(t, m3EvidenceClassOf(t, classes, m3reviewKindCandidate), "content")
	manifest := object(t, content, "manifest")
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal evidence manifest: %v", err)
	}
	key := object(t, body, "candidate")
	return raw, m3StringField(t, key, "manifest_sha256")
}

func TestM3ReviewDecisionBindsModuleEvidence(t *testing.T) {
	handler, reviews, baseline, _ := newM3BindingTestEnv(t)
	m3HostOpen(t, handler, "", "task-bind", baseline, []string{"readme.txt", "artifact.txt"})
	if ok := m3HostToolCall(t, handler, "", "task-bind", m3workspace.ToolCreateFile, map[string]string{
		"path": "artifact.txt", "content": "artifact\n", "expected_version": "absent",
	})["ok"]; ok != true {
		t.Fatal("create artifact.txt failed")
	}
	if rec := do(t, handler, http.MethodPost, "/m3/tasks/task-bind/precheck", "{}"); rec.Code != http.StatusOK {
		t.Fatalf("precheck status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(t, handler, http.MethodPost, "/m3/tasks/task-bind/verify", m3HostVerifyBody(t, "attempt-1", "agent-host")); rec.Code != http.StatusOK {
		t.Fatalf("verify status = %d; body=%s", rec.Code, rec.Body.String())
	}
	manifest, manifestSHA := m3EvidenceManifest(t, handler, "task-bind")
	payload := map[string]any{
		"operation_id":       "op-bind-1",
		"candidate_manifest": json.RawMessage(manifest),
		"decision":           "accept",
		"reason":             "reviewed the module evidence",
	}
	created := do(t, handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, created, http.StatusCreated)
	createdBody := decodeBody(t, created)
	if createdBody["bound"] != true || createdBody["evidence_source"] != "module" {
		t.Fatalf("created decision binding = bound %v evidence_source %v; want true/module",
			createdBody["bound"], createdBody["evidence_source"])
	}
	decision := object(t, createdBody, "decision")
	if got := object(t, decision, "candidate")["manifest_sha256"]; got != manifestSHA {
		t.Fatalf("decision candidate = %v; want %s", got, manifestSHA)
	}
	evidence, ok := decision["evidence"].([]any)
	if !ok || len(evidence) != 5 {
		t.Fatalf("bound evidence = %v; want five classes", decision["evidence"])
	}
	for _, raw := range evidence {
		ref := raw.(map[string]any)
		if !strings.HasPrefix(ref["ref"].(string), "controlledchange/evidence/task-bind/") ||
			!strings.Contains(ref["content"].(string), `"evidence_sha256":"sha256:`) {
			t.Fatalf("bound evidence ref = %v", ref)
		}
	}
	replay := do(t, handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, replay, http.StatusOK)
	if got := decodeBody(t, replay)["outcome"]; got != "replayed" {
		t.Fatalf("replay outcome = %v; want replayed", got)
	}
	readBack := do(t, handler, http.MethodGet, "/review-decisions?task_id=task-bind&manifest_sha256="+manifestSHA, "")
	assertStatus(t, readBack, http.StatusOK)
	readBody := decodeBody(t, readBack)
	if readBody["outcome"] != "found" || readBody["bound"] != true || readBody["evidence_source"] != "module" {
		t.Fatalf("GET by candidate provenance = outcome %v bound %v source %v; want found/true/module",
			readBody["outcome"], readBody["bound"], readBody["evidence_source"])
	}
	history := do(t, handler, http.MethodGet, "/review-decisions?task_id=task-bind", "")
	assertStatus(t, history, http.StatusOK)
	rows := m3SliceField(t, decodeBody(t, history), "decisions")
	if len(rows) != 1 {
		t.Fatalf("history rows = %d; want 1", len(rows))
	}
	row := rows[0].(map[string]any)
	if row["bound"] != true || row["evidence_source"] != "module" {
		t.Fatalf("GET history provenance = bound %v source %v; want true/module", row["bound"], row["evidence_source"])
	}
	// Advance evidence after the decision is bound: the same operation id retry
	// (evidence omitted) must replay the original bound decision, not refuse.
	if rec := do(t, handler, http.MethodPost, "/m3/tasks/task-bind/precheck", "{}"); rec.Code != http.StatusOK {
		t.Fatalf("second precheck status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(t, handler, http.MethodPost, "/m3/tasks/task-bind/verify", m3HostVerifyBody(t, "attempt-2", "agent-host")); rec.Code != http.StatusOK {
		t.Fatalf("second verify status = %d; body=%s", rec.Code, rec.Body.String())
	}
	advancedReplay := do(t, handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, payload))
	assertStatus(t, advancedReplay, http.StatusOK)
	advancedBody := decodeBody(t, advancedReplay)
	advancedDecision := object(t, advancedBody, "decision")
	if advancedBody["outcome"] != "replayed" || advancedBody["bound"] != true ||
		advancedBody["evidence_source"] != "module" ||
		advancedDecision["decision_id"] != decision["decision_id"] {
		t.Fatalf("advanced-evidence replay = outcome %v bound %v source %v decision_id %v; want replayed/true/module/%v",
			advancedBody["outcome"], advancedBody["bound"], advancedBody["evidence_source"],
			advancedDecision["decision_id"], decision["decision_id"])
	}
	forged := map[string]any{
		"operation_id":       "op-bind-forged",
		"candidate_manifest": json.RawMessage(manifest),
		"evidence":           fiveEvidenceJSON(),
		"decision":           "accept",
		"reason":             "forged evidence",
	}
	createsBefore := reviews.creates
	assertRefused(t, do(t, handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, forged)),
		http.StatusConflict, "conflict", "evidence_not_current")
	if reviews.creates != createsBefore {
		t.Fatalf("forged evidence reached the review store")
	}
	if ok := m3HostToolCall(t, handler, "", "task-bind", m3workspace.ToolPatchFile, map[string]string{
		"path": "readme.txt", "old": "hello", "new": "goodbye", "expected_version": m3TestVersion(t, "hello\n"),
	})["ok"]; ok != true {
		t.Fatal("patch readme.txt failed")
	}
	changedManifest, _ := m3EvidenceManifest(t, handler, "task-bind")
	stale := map[string]any{
		"operation_id":       "op-bind-stale",
		"candidate_manifest": json.RawMessage(changedManifest),
		"decision":           "accept",
		"reason":             "changed candidate",
	}
	assertRefused(t, do(t, handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, stale)),
		http.StatusConflict, "conflict", "evidence_not_current")
	legacy := map[string]any{
		"operation_id":       "op-legacy-m3-enabled",
		"candidate_manifest": json.RawMessage(reviewManifest(t, "legacy-task", "legacy diff")),
		"evidence":           fiveEvidenceJSON(),
		"decision":           "accept",
		"reason":             "free-standing legacy review",
	}
	legacyRec := do(t, handler, http.MethodPost, "/review-decisions", reviewCreateBody(t, legacy))
	assertStatus(t, legacyRec, http.StatusCreated)
	legacyBody := decodeBody(t, legacyRec)
	if legacyBody["bound"] != false || legacyBody["evidence_source"] != "caller" {
		t.Fatalf("legacy decision binding = bound %v evidence_source %v; want false/caller",
			legacyBody["bound"], legacyBody["evidence_source"])
	}
	legacyDecision := object(t, legacyBody, "decision")
	legacySHA := m3StringField(t, object(t, legacyDecision, "candidate"), "manifest_sha256")
	legacyRead := do(t, handler, http.MethodGet, "/review-decisions?task_id=legacy-task&manifest_sha256="+legacySHA, "")
	assertStatus(t, legacyRead, http.StatusOK)
	legacyReadBody := decodeBody(t, legacyRead)
	if legacyReadBody["bound"] != false || legacyReadBody["evidence_source"] != "caller" {
		t.Fatalf("legacy GET provenance = bound %v source %v; want false/caller",
			legacyReadBody["bound"], legacyReadBody["evidence_source"])
	}
	legacyHistory := do(t, handler, http.MethodGet, "/review-decisions?task_id=legacy-task", "")
	assertStatus(t, legacyHistory, http.StatusOK)
	legacyRows := m3SliceField(t, decodeBody(t, legacyHistory), "decisions")
	if len(legacyRows) != 1 || legacyRows[0].(map[string]any)["bound"] != false ||
		legacyRows[0].(map[string]any)["evidence_source"] != "caller" {
		t.Fatalf("legacy history provenance = %v; want one row bound=false source=caller", legacyRows)
	}
}
