// SPDX-License-Identifier: Apache-2.0

package devhttp

// P0-1 regression coverage: the real ExecutionJournal-backed M3 chain combined
// with the real PostgreSQL capability authority. The settled fact carries the
// optional capability block as a fact-plane key and must pass journal payload
// normalization (it is not an AuditSpec/signal_log key).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// TestCapabilityJournalPGM3RealAuthority runs a real journal-backed M3 task
// with real PostgreSQL capability authority: read_file and create_file are
// reviewed and granted, the tool round executes, the run completes and the
// persisted tool_call.settled facts carry the capability evidence block.
func TestCapabilityJournalPGM3RealAuthority(t *testing.T) {
	dsn := capabilityJournalTestDSN(t)
	scope := sessioninput.Scope(fmt.Sprintf("cap-journal-%d", time.Now().UnixNano()))
	store := openCapabilityPGStore(t, dsn)
	manifests := registerCapBuiltinReleases(t, store)
	recordCapReview(t, store, manifests["read_file"], "review-j-read-1", capability.VerdictApproved, nil)
	recordCapReview(t, store, manifests["create_file"], "review-j-create-1", capability.VerdictApproved, nil)
	grantCapBuiltin(t, store, manifests["read_file"], "grant-j-read-1", string(scope))
	grantCapBuiltin(t, store, manifests["create_file"], "grant-j-create-1", string(scope))

	calls := []runflow.ToolCall{
		m3ToolCall(t, "call-read", "read_file", map[string]string{"path": "readme.txt"}),
		m3ToolCall(t, "call-create", "create_file", map[string]string{
			"path": "artifact.txt", "content": "journaled\n", "expected_version": "absent",
		}),
	}
	model := m3RunToolModel(t, calls, "edited")
	pg := newM3JournalPGEnvWith(t, model, nil, m3precheck.VerdictAccept, dsn, store, capabilityPGRuntimeCaller(), scope)
	taskID := fmt.Sprintf("cap-journal-chain-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, []string{"readme.txt", "artifact.txt"})
	started := m3RunStart(t, pg.env.handler, taskID, "turn-1", "edit the artifact")
	runID := runIDOf(t, started)
	awaiting := waitM3RunGate(t, pg.env.handler, taskID, runID)
	if got := m3StringField(t, awaiting, "state"); got != "completed" {
		t.Fatalf("journal+capability run state = %q; want completed: %v", got, awaiting)
	}
	gate := m3GateOf(t, awaiting)
	if got := m3StringField(t, gate, "status"); got != m3GateAwaitingReview {
		t.Fatalf("journal+capability gate status = %q; want %q: %v", got, m3GateAwaitingReview, gate)
	}

	// The model received two executed synthetic results (no unknown-key replay
	// failure / no tool_record_storage fatal).
	if model.callCount() < 2 || len(model.request(1).ToolBatches) == 0 || len(model.request(1).ToolBatches[0].Results) != 2 {
		t.Fatalf("journal+capability model tool batches = %d calls, request1 batches=%d", model.callCount(), len(model.request(1).ToolBatches))
	}
	for _, result := range model.request(1).ToolBatches[0].Results {
		if result.ToolDisposition != runflow.ToolExecuted || result.Output == nil {
			t.Fatalf("journal+capability tool result = %+v; want executed", result)
		}
	}
	worktree := capabilityM3Worktree(t, pg.env, taskID)
	if content, err := os.ReadFile(filepath.Join(worktree, "artifact.txt")); err != nil || string(content) != "journaled\n" {
		t.Fatalf("journal+capability created file = %q, %v; want journaled\\n", content, err)
	}

	// Read the committed journal facts back from PostgreSQL: the fact-plane
	// capability key is persisted on both tool_call.settled facts.
	taskStreamID, _, runStreamID, _ := m3PGStreamIDs(t, pg.raw, string(scope))
	_ = taskStreamID
	facts := loadM3PGFacts(t, pg.raw, runStreamID)
	settled := 0
	for _, fact := range facts {
		if fact.Kind != string(journal.FactToolCallSettled) {
			continue
		}
		settled++
		capBlock, ok := fact.Payload["capability"].(map[string]any)
		if !ok {
			t.Fatalf("tool_call.settled fact lacks the capability block: %s", fact.Raw)
		}
		if capBlock["allowed"] != true || capBlock["reason"] != "allowed" {
			t.Fatalf("tool_call.settled capability block = %v; want allowed", capBlock)
		}
		for _, key := range []string{"grant_id", "release_id", "review_id", "sub_key", "observed_at"} {
			if value, _ := capBlock[key].(string); value == "" {
				t.Fatalf("tool_call.settled capability block lacks %s: %v", key, capBlock)
			}
		}
		ref, _ := capBlock["ref"].(map[string]any)
		if ref == nil || ref["tool_name"] == "" || ref["digest"] == "" || ref["server_id"] != "builtin" {
			t.Fatalf("tool_call.settled capability ref = %v", capBlock["ref"])
		}
		// The capability block is fact-plane only: the wire/synthetic result
		// must not leak grant/review IDs and the audit projection must not
		// contain a capability key.
		resultRaw, _ := json.Marshal(fact.Payload["result"])
		if string(resultRaw) != "null" {
			for _, secret := range []string{"grant-j-read-1", "grant-j-create-1", "review-j-read-1", string(manifests["read_file"].ReleaseID)} {
				if json.Valid(resultRaw) && containsBytes(resultRaw, secret) {
					t.Fatalf("journal+capability model result leaked %q: %s", secret, resultRaw)
				}
			}
		}
	}
	if settled != 2 {
		t.Fatalf("journal tool_call.settled facts = %d; want 2 (read_file + create_file): %+v", settled, factKinds(facts))
	}
}

// TestCapabilityJournalPGM3SettleRevokeNoIntent proves on the journal-backed
// path that a grant revoked between precheck and action admission refuses the
// dispatch with capability_grant_revoked and writes NO tool_call.intent fact
// (zero execution / zero intent), while the precheck policy allow fact is kept.
func TestCapabilityJournalPGM3SettleRevokeNoIntent(t *testing.T) {
	dsn := capabilityJournalTestDSN(t)
	scope := sessioninput.Scope(fmt.Sprintf("cap-journal-settle-%d", time.Now().UnixNano()))
	store := openCapabilityPGStore(t, dsn)
	manifests := registerCapBuiltinReleases(t, store)
	createManifest := manifests["create_file"]
	recordCapReview(t, store, createManifest, "review-js-create-1", capability.VerdictApproved, nil)
	grantCapBuiltin(t, store, createManifest, "grant-js-create-1", string(scope))

	auth := &settleRevokingAuthorizer{
		inner: store, tool: "create_file", grantID: "grant-js-create-1",
		revoker:  capability.TrustedActor{Subject: "test-cap-revoker", Roles: []string{"capability-revoker"}},
		revokeID: "revocation-js-settle-1",
	}
	model := m3RunToolModel(t, []runflow.ToolCall{
		m3ToolCall(t, "call-create", "create_file", map[string]string{
			"path": "settle-journal.txt", "content": "never\n", "expected_version": "absent",
		}),
	}, "done")
	pg := newM3JournalPGEnvWith(t, model, nil, m3precheck.VerdictAccept, dsn, auth, capabilityPGRuntimeCaller(), scope)
	taskID := fmt.Sprintf("cap-journal-settle-%x", time.Now().UnixNano())
	m3HostOpen(t, pg.env.handler, "", taskID, pg.env.baseline, []string{"settle-journal.txt"})
	started := m3RunStart(t, pg.env.handler, taskID, "turn-1", "try to create")
	runID := runIDOf(t, started)
	waitM3RunGate(t, pg.env.handler, taskID, runID)

	if auth.seen != 2 || !auth.revoked {
		t.Fatalf("authorize seen=%d revoked=%t; want exactly precheck + settle with revoke on settle", auth.seen, auth.revoked)
	}
	if model.callCount() < 2 || len(model.request(1).ToolBatches) == 0 || len(model.request(1).ToolBatches[0].Results) == 0 {
		t.Fatalf("model did not receive the paired synthetic result (calls=%d)", model.callCount())
	}
	result := model.request(1).ToolBatches[0].Results[0]
	if result.ToolDisposition != runflow.ToolDenied || result.Reason != runflow.ToolReasonCapabilityDenied ||
		result.Output != nil || result.Error == nil || result.Error.Code != runflow.ToolReasonCapabilityDenied {
		t.Fatalf("settle-revoke synthetic result = %+v; want capability_denied without output", result)
	}
	worktree := capabilityM3Worktree(t, pg.env, taskID)
	if _, err := os.Stat(filepath.Join(worktree, "settle-journal.txt")); !os.IsNotExist(err) {
		t.Fatalf("settle-revoked create_file executed (stat err=%v)", err)
	}

	taskStreamID, _, runStreamID, _ := m3PGStreamIDs(t, pg.raw, string(scope))
	facts := loadM3PGFacts(t, pg.raw, runStreamID)
	intents, settled := 0, 0
	for _, fact := range facts {
		switch fact.Kind {
		case string(journal.FactToolCallIntent):
			intents++
		case string(journal.FactToolCallSettled):
			settled++
			if fact.Payload["tool_disposition"] != string(runflow.ToolDenied) || fact.Payload["reason"] != runflow.ToolReasonCapabilityDenied {
				t.Fatalf("settle-revoke settled fact = %s; want denied capability_denied", fact.Raw)
			}
			capBlock, ok := fact.Payload["capability"].(map[string]any)
			if !ok || capBlock["allowed"] != false || capBlock["reason"] != "capability_grant_revoked" {
				t.Fatalf("settle-revoke settled capability = %v; want grant_revoked", fact.Payload["capability"])
			}
		}
	}
	if intents != 0 {
		t.Fatalf("settle-revoked dispatch wrote %d tool_call.intent fact(s); want 0: %+v", intents, factKinds(facts))
	}
	if settled != 1 {
		t.Fatalf("journal tool_call.settled facts = %d; want 1: %+v", settled, factKinds(facts))
	}
	// policy.decision facts are committed on the task case stream by the
	// journal-backed policy adapter; the precheck allow remains a fact even
	// though the action admission capability refusal prevents execution.
	policyAllows := 0
	taskFacts := loadM3PGFacts(t, pg.raw, taskStreamID)
	for _, fact := range taskFacts {
		if fact.Kind == string(journal.FactPolicyDecision) && fact.Payload["decision"] == "allow" {
			policyAllows++
		}
	}
	if policyAllows != 1 {
		t.Fatalf("journal policy.decision allow facts = %d; want the precheck allow only: %+v", policyAllows, factKinds(facts))
	}
	// The durable authority read-back agrees the grant is revoked.
	direct := capabilityPGRuntimeCaller()
	direct.Scope = string(scope)
	decision, err := store.Authorize(context.Background(), direct, createManifest.Ref, createManifest.SubKey)
	if err != nil || decision.Allowed || decision.Reason != contracts.AuthorizationReasonGrantRevoked {
		t.Fatalf("authority after journal settle revoke = %+v, %v; want grant_revoked", decision, err)
	}
}

func containsBytes(haystack []byte, needle string) bool {
	return bytes.Contains(haystack, []byte(needle))
}

func factKinds(facts []m3PGFact) []string {
	out := make([]string, len(facts))
	for i, fact := range facts {
		out[i] = fact.Kind
	}
	return out
}
