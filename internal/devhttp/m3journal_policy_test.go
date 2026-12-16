// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// TestM3JournalPolicyDecideFailsClosedOnRecordedError proves P1a: the plain
// runflow.ToolPolicy Decide fallback of the journal policy must never swallow a
// DecideRecorded error and return nil (= allow). With no journal configured the
// decision cannot be committed, so Decide returns an explicit valid
// POLICY_UNAVAILABLE refusal.
func TestM3JournalPolicyDecideFailsClosedOnRecordedError(t *testing.T) {
	policy := newM3JournalToolPolicy(
		execpolicy.DefaultTiers(),
		m3WriteContract{set: m3workspace.WriteSet{Allow: []string{"**"}}},
		"m3-task/task-fail-closed", nil, []string{"read_file"}, nil,
		nil, journal.OwnerFence{}, nil,
	)
	proposal := runflow.ToolProposal{Tool: "read_file", Arguments: json.RawMessage(`{"path":"readme.txt"}`)}
	if refusal, err := policy.DecideRecorded(context.Background(), proposal); err == nil || refusal != nil {
		t.Fatalf("DecideRecorded without journal = (%v, %v); want (nil, error)", refusal, err)
	}
	refusal := policy.Decide(context.Background(), proposal)
	if refusal == nil {
		t.Fatal("Decide returned nil (allow) after DecideRecorded failed; must fail closed")
	}
	if refusal.Code != "POLICY_UNAVAILABLE" || refusal.Axis != "policy" || !refusal.Valid() {
		t.Fatalf("fail-closed refusal = %+v; want a valid POLICY_UNAVAILABLE refusal on the policy axis", refusal)
	}
	if refusal.Action != "read_file" || refusal.Scope != "m3-task/task-fail-closed" {
		t.Fatalf("refusal action/scope = %q/%q; want the proposal tool and task scope", refusal.Action, refusal.Scope)
	}
}
