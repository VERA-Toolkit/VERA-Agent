// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

func testDiagnostic(path string, length int64, shaByte string) ModelDiagnostic {
	return ModelDiagnostic{Path: path, Length: length, SHA256: strings.Repeat(shaByte, 64)}
}

func TestModelErrorCarriesBoundedDiagnosticsWithoutLeakingCause(t *testing.T) {
	diagnostics := []ModelDiagnostic{testDiagnostic("$.choices[0].message.server_tool_calls", 12, "a")}
	cause := errors.New("SECRET_SENTINEL provider detail")
	input := append([]ModelDiagnostic(nil), diagnostics...)
	err := NewModelFailureWithDiagnostics("unsupported_response_field", cause, input)
	input[0].Path = "$.mutated"

	if got := ModelErrorReason(err); got != "unsupported_response_field" {
		t.Fatalf("reason = %q; want unsupported_response_field", got)
	}
	if !errors.Is(err, ErrModelFailure) || errors.Is(err, ErrModelUnknown) {
		t.Fatalf("failure classification changed: %v", err)
	}
	if !errors.Is(err, cause) {
		t.Fatal("cause chain lost")
	}
	if err.Error() != "unsupported_response_field" {
		t.Fatalf("Error() = %q; want only the bounded reason", err.Error())
	}
	var me *ModelError
	if !errors.As(err, &me) {
		t.Fatal("errors.As(*ModelError) failed")
	}
	if got := ModelErrorDiagnostics(err); !reflect.DeepEqual(got, diagnostics) {
		t.Fatalf("diagnostics = %+v; want %+v", got, diagnostics)
	}
	detached := me.Diagnostics()
	detached[0].Path = "$.changed"
	if got := me.Diagnostics(); !reflect.DeepEqual(got, diagnostics) {
		t.Fatalf("Diagnostics() exposed internal storage: %+v", got)
	}
	wrapped := fmt.Errorf("outer: %w", err)
	if got := ModelErrorDiagnostics(wrapped); !reflect.DeepEqual(got, diagnostics) {
		t.Fatalf("wrapped diagnostics = %+v; want %+v", got, diagnostics)
	}
	encoded, marshalErr := json.Marshal(diagnostics[0])
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	wantJSON := `{"path":"$.choices[0].message.server_tool_calls","length":12,"sha256":"` + strings.Repeat("a", 64) + `"}`
	if string(encoded) != wantJSON {
		t.Fatalf("diagnostic JSON = %s; want %s", encoded, wantJSON)
	}
	for _, forbidden := range []string{"SECRET_SENTINEL", "provider detail", "$.choices", strings.Repeat("a", 64)} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("Error() leaked %q: %v", forbidden, err)
		}
	}
	plain := NewModelFailure("provider_error", cause)
	if plain.Error() != "provider_error" || len(ModelErrorDiagnostics(plain)) != 0 {
		t.Fatalf("plain NewModelFailure changed: %v %+v", plain, ModelErrorDiagnostics(plain))
	}
	unknown := NewModelUnknown("stream_lost", cause)
	if unknown.Error() != "stream_lost" || len(ModelErrorDiagnostics(unknown)) != 0 ||
		!errors.Is(unknown, ErrModelUnknown) || ModelErrorReason(unknown) != "stream_lost" {
		t.Fatalf("NewModelUnknown behavior changed: %v", unknown)
	}
	if got := ModelErrorReason(NewModelFailureWithDiagnostics("BAD REASON", nil, diagnostics)); got != "model_failure" {
		t.Fatalf("sanitized reason = %q; want model_failure", got)
	}
}

func modelRepliedFactForRun(t *testing.T, mj *memoryJournal, runID RunID) journal.Fact {
	t.Helper()
	for _, fact := range mj.factsForRun(t, runID) {
		if fact.Kind == journal.FactModelReplied {
			return fact
		}
	}
	t.Fatalf("run %s has no model.replied fact", runID)
	return journal.Fact{}
}

func decodeFactPayload(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode fact payload: %v", err)
	}
	return payload
}

func TestRecordReplyPersistsBoundedDiagnosticsOnFactPlane(t *testing.T) {
	path := "$.choices[0].message.server_tool_calls"
	sha := strings.Repeat("c", 64)
	diagnostics := []ModelDiagnostic{{Path: path, Length: 12, SHA256: sha}}
	model := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
		return GenerateResult{}, NewModelFailureWithDiagnostics(
			"unsupported_response_field", errors.New("SECRET_SENTINEL"), diagnostics)
	})
	h := newJournalThinkingHarness(t, model, ThinkingSnapshot{}, false)
	turn := h.harness.start(t, testSession, "request-1", "input-1")
	if view := h.harness.waitTerminal(t, turn.RunID); view.Turn.State != StateFailed {
		t.Fatalf("turn state = %s; want failed", view.Turn.State)
	}
	fact := modelRepliedFactForRun(t, h.journal, turn.RunID)
	payload := decodeFactPayload(t, fact.Payload)
	if payload["status"] != SignalStatusFailed || payload["reason"] != "unsupported_response_field" {
		t.Fatalf("model.replied = %v; want failed/unsupported_response_field", payload)
	}
	entries, ok := payload["diagnostics"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("model.replied diagnostics = %v; want one entry", payload["diagnostics"])
	}
	entry, ok := entries[0].(map[string]any)
	if !ok || len(entry) != 3 {
		t.Fatalf("diagnostic entry = %v; want exactly path/length/sha256", entries[0])
	}
	if entry["path"] != path || entry["length"] != float64(12) || entry["sha256"] != sha {
		t.Fatalf("diagnostic entry = %v; want path/length/sha256 metadata", entry)
	}
	if strings.Contains(string(fact.Payload), "SECRET_SENTINEL") {
		t.Fatalf("model.replied fact leaked the internal cause: %s", fact.Payload)
	}
	validated, err := journal.PrepareFacts(journal.KindRun, []journal.FactDraft{{
		Kind: journal.FactModelReplied, At: time.Now().UTC(), Payload: fact.Payload,
	}})
	if err != nil {
		t.Fatalf("PrepareFacts(recorded reply): %v", err)
	}
	_, auditPayload, err := validated[0].AuditProjection("")
	if err != nil {
		t.Fatalf("AuditProjection: %v", err)
	}
	for _, forbidden := range []string{"diagnostics", path, sha, "SECRET_SENTINEL"} {
		if strings.Contains(string(auditPayload), forbidden) {
			t.Fatalf("audit projection leaked %q: %s", forbidden, auditPayload)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
	if err != nil {
		t.Fatalf("ReadModelHistory: %v", err)
	}
	if len(history.Rounds) != 1 {
		t.Fatalf("history rounds = %d; want 1", len(history.Rounds))
	}
	round := history.Rounds[0]
	if round.Status != SignalStatusFailed || round.Reason != "unsupported_response_field" ||
		round.HistoryStatus != HistoryStatusIncomplete || !reflect.DeepEqual(round.Diagnostics, diagnostics) {
		t.Fatalf("history round = %+v; want failed round with bounded diagnostics", round)
	}
}

func TestRecordReplyOmitsDiagnosticsWithoutValidatedFailure(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantState State
	}{
		{"failure-without-diagnostics", NewModelFailure("provider_error", errors.New("SECRET_SENTINEL")), StateFailed},
		{"unknown-outcome", NewModelUnknown("stream_lost", errors.New("SECRET_SENTINEL")), StateUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			model := newScriptedModel(func(GenerateRequest, func(string) error) (GenerateResult, error) {
				return GenerateResult{}, tc.err
			})
			h := newJournalThinkingHarness(t, model, ThinkingSnapshot{}, false)
			turn := h.harness.start(t, testSession, "request-1", "input-1")
			if view := h.harness.waitTerminal(t, turn.RunID); view.Turn.State != tc.wantState {
				t.Fatalf("turn state = %s; want %s", view.Turn.State, tc.wantState)
			}
			fact := modelRepliedFactForRun(t, h.journal, turn.RunID)
			payload := decodeFactPayload(t, fact.Payload)
			if _, present := payload["diagnostics"]; present {
				t.Fatalf("model.replied carried diagnostics without a validated failure: %s", fact.Payload)
			}
			if strings.Contains(string(fact.Payload), "SECRET_SENTINEL") {
				t.Fatalf("model.replied fact leaked the internal cause: %s", fact.Payload)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			history, err := h.svc.ReadModelHistory(ctx, testScope, turn.RunID)
			if err != nil {
				t.Fatalf("ReadModelHistory: %v", err)
			}
			if len(history.Rounds) != 1 || len(history.Rounds[0].Diagnostics) != 0 {
				t.Fatalf("history rounds = %+v; want one round without diagnostics", history.Rounds)
			}
		})
	}
}

func diagnosticsHistoryFacts(t *testing.T, diagnostics any, include bool) (journal.StreamView, []journal.Fact) {
	t.Helper()
	binding := ModelBinding{
		RequestedModel: "fixture-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingDisabled, ToolDefinitionsDigest: ToolDefinitionsDigest(nil),
		PromptVersion: ModelPromptVersionV1,
	}
	stream := journal.StreamView{
		ID: "stream-diag", Kind: journal.KindRun, Scope: string(testScope),
		RunID: "00000000-0000-4000-8000-000000000301", TurnID: "00000000-0000-4000-8000-000000000302",
		MessageID: "00000000-0000-4000-8000-000000000303",
	}
	payload := map[string]any{
		"history_schema": ModelHistorySchemaV1, "history_status": HistoryStatusIncomplete,
		"message_id": string(stream.MessageID), "round": 0, "attempt": 1, "duration_ms": 1,
		"status": SignalStatusFailed, "reason": "unsupported_response_field",
		"content": "", "finish_reason": "", "binding": binding,
		"reasoning_state": ReasoningStateDisabled, "usage_status": string(UsageStatusUnsettled),
	}
	if include {
		payload["diagnostics"] = diagnostics
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return stream, []journal.Fact{{Seq: 1, Kind: journal.FactModelReplied, Payload: raw}}
}

func TestBuildModelHistoryParsesOptionalDiagnostics(t *testing.T) {
	diagnostics := []ModelDiagnostic{testDiagnostic("$.future_field", 3, "d")}
	stream, facts := diagnosticsHistoryFacts(t, diagnostics, true)
	history, err := BuildModelHistory(stream, facts)
	if err != nil {
		t.Fatalf("BuildModelHistory(diagnostics): %v", err)
	}
	if len(history.Rounds) != 1 || !reflect.DeepEqual(history.Rounds[0].Diagnostics, diagnostics) ||
		history.Rounds[0].Status != SignalStatusFailed || history.Rounds[0].Reason != "unsupported_response_field" {
		t.Fatalf("history = %+v; want failed round with diagnostics", history.Rounds)
	}
	for _, tc := range []struct {
		name    string
		diag    any
		include bool
	}{
		{"legacy-missing", nil, false},
		{"empty-array", []ModelDiagnostic{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream, facts := diagnosticsHistoryFacts(t, tc.diag, tc.include)
			got, err := BuildModelHistory(stream, facts)
			if err != nil {
				t.Fatalf("BuildModelHistory(%s): %v", tc.name, err)
			}
			if len(got.Rounds) != 1 || len(got.Rounds[0].Diagnostics) != 0 {
				t.Fatalf("rounds = %+v; want one round without diagnostics", got.Rounds)
			}
		})
	}
	legacyStream := stream
	legacyFacts := []journal.Fact{{
		Seq: 1, Kind: journal.FactModelReplied,
		Payload: json.RawMessage(`{"attempt":1,"status":"failed","reason":"provider_error"}`),
	}}
	legacy, err := BuildModelHistory(legacyStream, legacyFacts)
	if err != nil || len(legacy.Rounds) != 1 || !legacy.Rounds[0].Legacy || len(legacy.Rounds[0].Diagnostics) != 0 {
		t.Fatalf("legacy history = %+v, %v; want legacy round without diagnostics", legacy, err)
	}
}

func TestBuildModelHistoryRejectsMalformedDiagnostics(t *testing.T) {
	sha := strings.Repeat("a", 64)
	base := func() map[string]any { return map[string]any{"path": "$.x", "length": 1, "sha256": sha} }
	tooMany := make([]any, 0, 17)
	for i := 0; i < 17; i++ {
		tooMany = append(tooMany, base())
	}
	withUnknown := base()
	withUnknown["raw_value"] = "SECRET_SENTINEL"
	missingLength := map[string]any{"path": "$.x", "sha256": sha}
	cases := []struct {
		name string
		diag any
	}{
		{"explicit-null", nil},
		{"not-array", base()},
		{"over-bound", tooMany},
		{"non-object-item", []any{"SECRET_SENTINEL"}},
		{"unknown-nested-field", []any{withUnknown}},
		{"missing-length", []any{missingLength}},
		{"empty-path", []any{map[string]any{"path": "", "length": 1, "sha256": sha}}},
		{"path-too-long", []any{map[string]any{"path": strings.Repeat("$", 257), "length": 1, "sha256": sha}}},
		{"negative-length", []any{map[string]any{"path": "$.x", "length": -1, "sha256": sha}}},
		{"fractional-length", []any{map[string]any{"path": "$.x", "length": 1.5, "sha256": sha}}},
		{"bad-sha-length", []any{map[string]any{"path": "$.x", "length": 1, "sha256": strings.Repeat("a", 63)}}},
		{"bad-sha-uppercase", []any{map[string]any{"path": "$.x", "length": 1, "sha256": strings.Repeat("A", 64)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream, facts := diagnosticsHistoryFacts(t, tc.diag, true)
			_, err := BuildModelHistory(stream, facts)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("BuildModelHistory(%s) = %v; want ErrInvalid", tc.name, err)
			}
			if !strings.Contains(err.Error(), "diagnostics") {
				t.Fatalf("BuildModelHistory(%s) error = %v; want a diagnostics error", tc.name, err)
			}
			if strings.Contains(err.Error(), "SECRET_SENTINEL") {
				t.Fatalf("BuildModelHistory(%s) echoed raw diagnostic value: %v", tc.name, err)
			}
		})
	}
}

func TestFailedContinueStrictReadsOptionalDiagnostics(t *testing.T) {
	chain := newCFChain(t)
	diagnostics := []ModelDiagnostic{testDiagnostic("$.future_field", 3, "e")}
	seg, err := chain.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
		p := cfFindPayload(*d, journal.FactModelReplied, true)
		p["diagnostics"] = diagnostics
	})
	if err != nil {
		t.Fatalf("failed fixture with diagnostics: %v", err)
	}
	if len(seg.history.Rounds) != 1 || !reflect.DeepEqual(seg.history.Rounds[0].Diagnostics, diagnostics) {
		t.Fatalf("fixture history rounds = %+v; want diagnostics", seg.history.Rounds)
	}
	var raw json.RawMessage
	for _, fact := range seg.facts {
		if fact.Kind == journal.FactModelReplied {
			raw = fact.Payload
		}
	}
	strict, err := decodeStrictFailedReply(raw, 1, retryableFailureProviderTransport, seg, chain.binding)
	if err != nil {
		t.Fatalf("decodeStrictFailedReply(with diagnostics): %v", err)
	}
	if !reflect.DeepEqual(strict, seg.history.Rounds[0]) {
		t.Fatalf("strict failed round = %+v; want reconstructed %+v", strict, seg.history.Rounds[0])
	}
	fake := &cfFakeJournal{chain: chain}
	if _, err := cfContinue(t, chain, fake, 2, seg.view.RunID, "op-diagnostics"); err != nil {
		t.Fatalf("ContinueTurn(with diagnostics on retryable failed round): %v", err)
	}
	if len(fake.startSpecs) != 1 {
		t.Fatalf("successor starts = %d; want 1", len(fake.startSpecs))
	}
}

func TestFailedContinueStrictRejectsMalformedDiagnostics(t *testing.T) {
	chain := newCFChain(t)
	seg, err := chain.addFailed(2, 0, retryableFailureProviderTransport, "", nil)
	if err != nil {
		t.Fatalf("failed fixture: %v", err)
	}
	var raw json.RawMessage
	for _, fact := range seg.facts {
		if fact.Kind == journal.FactModelReplied {
			raw = fact.Payload
		}
	}
	if _, err := decodeStrictFailedReply(raw, 1, retryableFailureProviderTransport, seg, chain.binding); err != nil {
		t.Fatalf("decodeStrictFailedReply(legacy absent diagnostics): %v", err)
	}
	var base map[string]any
	if err := json.Unmarshal(raw, &base); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 64)
	tooMany := make([]any, 0, 17)
	for i := 0; i < 17; i++ {
		tooMany = append(tooMany, map[string]any{"path": "$.x", "length": 1, "sha256": sha})
	}
	cases := []struct {
		name string
		diag any
	}{
		{"null", nil},
		{"not-array", map[string]any{"path": "$.x", "length": 1, "sha256": sha}},
		{"over-bound", tooMany},
		{"unknown-nested-field", []any{map[string]any{"path": "$.x", "length": 1, "sha256": sha, "raw_value": "SECRET_SENTINEL"}}},
		{"missing-length", []any{map[string]any{"path": "$.x", "sha256": sha}}},
		{"uppercase-sha", []any{map[string]any{"path": "$.x", "length": 1, "sha256": strings.Repeat("A", 64)}}},
		{"negative-length", []any{map[string]any{"path": "$.x", "length": -1, "sha256": sha}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := make(map[string]any, len(base)+1)
			for key, value := range base {
				payload[key] = value
			}
			payload["diagnostics"] = tc.diag
			edited, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			_, err = decodeStrictFailedReply(edited, 1, retryableFailureProviderTransport, seg, chain.binding)
			if !errors.Is(err, ErrUncleanCheckpoint) {
				t.Fatalf("decodeStrictFailedReply(%s) = %v; want ErrUncleanCheckpoint", tc.name, err)
			}
			if !strings.Contains(err.Error(), "failed model.replied diagnostics are invalid") {
				t.Fatalf("decodeStrictFailedReply(%s) error = %v; want diagnostics branch", tc.name, err)
			}
			if strings.Contains(err.Error(), "SECRET_SENTINEL") {
				t.Fatalf("decodeStrictFailedReply(%s) echoed raw value: %v", tc.name, err)
			}
		})
	}
}
