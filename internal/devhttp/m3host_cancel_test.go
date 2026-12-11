// SPDX-License-Identifier: Apache-2.0

package devhttp

// Wire tests for the cancellation classification of the M3 candidate read
// (#418). The live candidate is read with the request context, so a client that
// disconnects mid-read cancels the Git commands. That is a request cancellation,
// not host storage infrastructure: the verify route must record the cancelled
// attempt so the evidence read is readable, and the storage branch must stay
// reserved for a real infrastructure failure.

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
)

// withCancelledRequestContext cancels the request context before the handler
// runs. The candidate read then fails deterministically before any Git child can
// complete or any verification attempt can be accepted, which is exactly the
// client-cancel window of #418 without racing a real connection close.
func withCancelledRequestContext() requestOption {
	return func(r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		*r = *r.WithContext(ctx)
	}
}

// TestM3HostVerifyCandidateReadCancellation pins that a cancelled candidate read
// is never reported as 503 unknown/storage: the verify route answers the explicit
// cancellation surface, records a readable not_run attempt, and the evidence read
// shows that attempt instead of the previous attempt's result.
func TestM3HostVerifyCandidateReadCancellation(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-cancel", env.baseline, []string{"readme.txt"})

	// The same candidate-read window exists on the read-only candidate route; the
	// cancellation classification is shared, so pin it there as well.
	assertRefused(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-cancel/candidate", "", withCancelledRequestContext()),
		499, "cancelled", "request_cancelled")

	// Record one successful attempt first, so the evidence read can prove the
	// cancelled attempt does not leave this older result as the latest fact.
	previousRec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-cancel/verify", m3HostVerifyBody(t, "attempt-ok", "agent-host"))
	assertStatus(t, previousRec, http.StatusOK)
	previousSHA := m3StringField(t, object(t, decodeBody(t, previousRec), "result"), "result_sha256")

	cancelRec := do(t, env.handler, http.MethodPost, "/m3/tasks/task-cancel/verify", m3HostVerifyBody(t, "attempt-cancel", "agent-host"), withCancelledRequestContext())
	assertRefused(t, cancelRec, 499, "cancelled", "request_cancelled")

	evidenceRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-cancel/evidence", "")
	assertStatus(t, evidenceRec, http.StatusOK)
	classes := m3DecodeEvidenceClasses(t, decodeBody(t, evidenceRec))
	class := m3EvidenceClassOf(t, classes, m3reviewKindVerification)
	if class["status"] != m3EvidenceUnknown {
		t.Fatalf("verification evidence status = %v; want unknown for an unbound cancelled attempt", class["status"])
	}
	content := object(t, class, "content")
	if attempt := m3StringField(t, content, "attempt_id"); attempt != "attempt-cancel" {
		t.Fatalf("recorded attempt = %q; want the cancelled attempt-cancel, not the previous attempt", attempt)
	}
	if outcome := m3StringField(t, content, "outcome"); outcome != string(m3verify.OutcomeNotRun) {
		t.Fatalf("recorded outcome = %q; want %q", outcome, m3verify.OutcomeNotRun)
	}
	if content["candidate_still_current"] != false {
		t.Fatalf("candidate_still_current = %v; want false", content["candidate_still_current"])
	}
	if entries := m3SliceField(t, content, "entries"); len(entries) != 0 {
		t.Fatalf("recorded entries = %v; want none (no entry ran)", entries)
	}
	if !m3ContainsString(m3SliceField(t, content, "reasons"), "cancelled_before_candidate") {
		t.Fatalf("recorded reasons = %v; want cancelled_before_candidate", content["reasons"])
	}
	// The cancelled attempt carries no candidate binding: a key is never
	// fabricated for an attempt that could not read a candidate.
	candidate := object(t, content, "candidate")
	if sha := m3StringField(t, candidate, "manifest_sha256"); sha != "" {
		t.Fatalf("cancelled attempt recorded a fabricated candidate binding: manifest_sha256=%q", sha)
	}
	digest := m3StringField(t, class, "digest")
	if digest != m3StringField(t, content, "result_sha256") {
		t.Fatalf("evidence digest = %q; want the recorded result digest %q", digest, content["result_sha256"])
	}
	if digest == previousSHA {
		t.Fatalf("evidence digest still reports the previous successful attempt %s", previousSHA)
	}
}

// TestM3HostVerifyCandidateReadStorageFailureStaysStorage pins the other half of
// the classification: a real infrastructure failure of the candidate read is
// still 503 unknown/storage and records no verification attempt.
func TestM3HostVerifyCandidateReadStorageFailureStaysStorage(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	m3HostOpen(t, env.handler, "", "task-storage", env.baseline, []string{"readme.txt"})

	// Break the worktree plumbing: the candidate read now fails for a host
	// infrastructure reason unrelated to the request context.
	entries, err := os.ReadDir(env.base)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("worktree base entries = %v, err = %v; want one worktree directory", entries, err)
	}
	if err := os.Remove(filepath.Join(env.base, entries[0].Name(), ".git")); err != nil {
		t.Fatalf("break the worktree git link: %v", err)
	}

	assertUnknown(t, do(t, env.handler, http.MethodPost, "/m3/tasks/task-storage/verify", m3HostVerifyBody(t, "attempt-storage", "agent-host")),
		http.StatusServiceUnavailable, "storage")

	// A storage failure is not a recorded attempt: the verification class stays
	// missing instead of claiming a not_run attempt.
	evidenceRec := do(t, env.handler, http.MethodGet, "/m3/tasks/task-storage/evidence", "")
	assertStatus(t, evidenceRec, http.StatusOK)
	classes := m3DecodeEvidenceClasses(t, decodeBody(t, evidenceRec))
	if status := m3EvidenceClassOf(t, classes, m3reviewKindVerification)["status"]; status != m3EvidenceMissing {
		t.Fatalf("verification evidence status = %v; want missing (no attempt recorded on a storage failure)", status)
	}
}

// m3ContainsString reports whether values contains want.
func m3ContainsString(values []any, want string) bool {
	for _, value := range values {
		if text, ok := value.(string); ok && text == want {
			return true
		}
	}
	return false
}
