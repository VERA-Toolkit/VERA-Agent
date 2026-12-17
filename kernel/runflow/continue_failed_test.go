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

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

type cfDraft struct {
	Kind    journal.FactKind
	Payload any
}

type cfChain struct {
	t             *testing.T
	scope         sessioninput.Scope
	session       sessioninput.SessionRef
	binding       ModelBinding
	streams       map[string]journal.StreamRef
	views         map[string]journal.StreamView
	facts         map[string][]journal.Fact
	segments      []*lineageSegment
	acceptedTotal int
	nextID        int
}

func cfTestBinding() ModelBinding {
	return ModelBinding{
		RequestedModel: "cf-test-model", Protocol: ModelProtocolOpenAIChat,
		ThinkingMode: ThinkingDisabled, ReasoningEffort: "",
		ToolDefinitionsDigest: "sha256:" + strings.Repeat("c", 64),
		PromptVersion:         ModelPromptVersionV1,
	}
}

func newCFChain(t *testing.T) *cfChain {
	t.Helper()
	binding := cfTestBinding()
	if err := binding.Validate(); err != nil {
		t.Fatalf("test binding invalid: %v", err)
	}
	return &cfChain{
		t: t, scope: "scope-cf", session: sessioninput.SessionRef("00000000-0000-4000-8000-000000000001"),
		binding: binding, streams: map[string]journal.StreamRef{}, views: map[string]journal.StreamView{},
		facts: map[string][]journal.Fact{},
	}
}

func cfUUID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func cfInputPayload(t *testing.T, binding ModelBinding) map[string]any {
	t.Helper()
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	return journalInputPayload(content, binding)
}

func (c *cfChain) resumedPayload() map[string]any {
	tip := c.segments[len(c.segments)-1]
	previousReason, err := terminalResumeReason(tip)
	if err != nil {
		c.t.Fatalf("terminalResumeReason(previous): %v", err)
	}
	return map[string]any{
		"from_run_id": tip.view.RunID, "from_stream_id": tip.view.ID,
		"from_terminal_seq": tip.view.TerminalSeq, "from_rounds": c.acceptedTotal,
		"checkpoint_digest": lineageCheckpointDigest(c.segments),
		"binding_digest":    c.binding.Digest(), "root_run_id": c.segments[0].view.RunID,
		"resume_reason": previousReason, "lineage_attempt": len(c.segments) + 1,
	}
}

func cfAppendAccepted(drafts *[]cfDraft, binding ModelBinding, msgID string, streamNo, attempt int, includeSettled, includeBatch bool) {
	callID := fmt.Sprintf("call-%d-%d", streamNo, attempt)
	batchID := fmt.Sprintf("batch-%d-%d", streamNo, attempt)
	*drafts = append(*drafts,
		cfDraft{Kind: journal.FactModelDispatched, Payload: map[string]any{"attempt": attempt, "binding": binding}},
		cfDraft{Kind: journal.FactMessageDelta, Payload: map[string]any{"message_id": msgID, "text": "accepted"}},
		cfDraft{Kind: journal.FactModelReplied, Payload: map[string]any{
			"attempt": attempt, "round": attempt - 1, "duration_ms": 1, "status": SignalStatusReceived,
			"history_schema": ModelHistorySchemaV1, "history_status": HistoryStatusComplete,
			"message_id": msgID, "content": "accepted", "finish_reason": "tool_calls",
			"content_length": len("accepted"), "content_sha256": DigestText("accepted"),
			"binding": binding, "reasoning_state": ReasoningStateDisabled, "usage_status": string(UsageStatusUnknown),
			"tool_calls": []map[string]any{{"tool_call_id": callID, "tool": "read_file", "arguments": `{"path":"readme.txt"}`}},
		}},
		cfDraft{Kind: journal.FactToolCallIntent, Payload: map[string]any{"tool_call_id": callID, "tool": "read_file"}},
	)
	if includeSettled {
		*drafts = append(*drafts, cfDraft{Kind: journal.FactToolCallSettled, Payload: map[string]any{
			"tool_call_id": callID, "batch_id": batchID, "tool": "read_file",
			"result": map[string]any{"tool_call_id": callID, "tool": "read_file", "tool_disposition": "executed", "output": map[string]any{"ok": true}},
		}})
	}
	if includeBatch {
		*drafts = append(*drafts, cfDraft{Kind: journal.FactToolBatchSettled, Payload: map[string]any{
			"batch_id": batchID, "round": attempt, "calls": 1, "executed": 1, "partial": false,
			"dispositions": map[string]any{"executed": 1},
		}})
	}
}

func cfFailedReply(binding ModelBinding, msgID string, streamNo, attempt int, reason, partial string) cfDraft {
	payload := map[string]any{
		"attempt": attempt, "round": attempt - 1, "duration_ms": 1, "status": SignalStatusFailed,
		"reason": reason, "history_schema": ModelHistorySchemaV1, "history_status": HistoryStatusIncomplete,
		"message_id": msgID, "content": partial, "finish_reason": "",
		"binding": binding, "reasoning_state": ReasoningStateDisabled, "usage_status": string(UsageStatusUnsettled),
	}
	if partial != "" {
		payload["content_length"] = len(partial)
		payload["content_sha256"] = DigestText(partial)
	}
	return cfDraft{Kind: journal.FactModelReplied, Payload: payload}
}

// addFailed appends one terminal failed stream with accepted tool rounds then a
// failed attempt tail (optional partial text -> deltas + message.completed).
func (c *cfChain) addFailed(ownerEpoch int64, accepted int, reason, partial string, mutate func(*[]cfDraft, *journal.StreamView)) (*lineageSegment, error) {
	c.nextID++
	n := c.nextID
	runID, streamID, msgID := cfUUID(1000+n), cfUUID(2000+n), cfUUID(3000+n)
	drafts := make([]cfDraft, 0, 16)
	drafts = append(drafts,
		cfDraft{Kind: journal.FactInputAccepted, Payload: cfInputPayload(c.t, c.binding)},
		cfDraft{Kind: journal.FactRunStarted, Payload: map[string]any{}},
	)
	if len(c.segments) > 0 {
		drafts = append(drafts, cfDraft{Kind: journal.FactRunResumed, Payload: c.resumedPayload()})
	}
	drafts = append(drafts, cfDraft{Kind: journal.FactMessageStarted, Payload: map[string]any{"message_id": msgID}})
	acceptedBase := c.acceptedTotal
	for j := 0; j < accepted; j++ {
		cfAppendAccepted(&drafts, c.binding, msgID, n, acceptedBase+j+1, true, true)
	}
	attempt := acceptedBase + accepted + 1
	drafts = append(drafts,
		cfDraft{Kind: journal.FactModelDispatched, Payload: map[string]any{"attempt": attempt, "binding": c.binding}},
	)
	if partial != "" {
		drafts = append(drafts, cfDraft{Kind: journal.FactMessageDelta, Payload: map[string]any{"message_id": msgID, "text": partial}})
	}
	drafts = append(drafts, cfFailedReply(c.binding, msgID, n, attempt, reason, partial))
	if partial != "" {
		drafts = append(drafts, cfDraft{Kind: journal.FactMessageCompleted, Payload: map[string]any{
			"message_id": msgID, "digest": DigestText(partial), "length": len(partial), "text": partial,
		}})
	}
	drafts = append(drafts, cfDraft{Kind: journal.FactRunFailed, Payload: map[string]any{"reason": reason, "summary": ""}})
	view := journal.StreamView{
		ID: streamID, Kind: journal.KindRun, Scope: string(c.scope), SessionID: string(c.session),
		TurnID: cfUUID(4000 + n), RunID: runID, MessageID: msgID,
		State: journal.StateFailed, OwnerEpoch: ownerEpoch,
	}
	if mutate != nil {
		mutate(&drafts, &view)
	}
	return c.commitStream(view, drafts, accepted, streamID)
}

// addInterrupted appends one terminal unknown(interrupted) stream with
// accepted settled tool rounds and no failed attempt tail.
func (c *cfChain) addInterrupted(ownerEpoch int64, accepted int, mutate func(*[]cfDraft, *journal.StreamView)) (*lineageSegment, error) {
	c.nextID++
	n := c.nextID
	runID, streamID, msgID := cfUUID(1000+n), cfUUID(2000+n), cfUUID(3000+n)
	drafts := make([]cfDraft, 0, 16)
	drafts = append(drafts,
		cfDraft{Kind: journal.FactInputAccepted, Payload: cfInputPayload(c.t, c.binding)},
		cfDraft{Kind: journal.FactRunStarted, Payload: map[string]any{}},
	)
	if len(c.segments) > 0 {
		drafts = append(drafts, cfDraft{Kind: journal.FactRunResumed, Payload: c.resumedPayload()})
	}
	drafts = append(drafts, cfDraft{Kind: journal.FactMessageStarted, Payload: map[string]any{"message_id": msgID}})
	acceptedBase := c.acceptedTotal
	for j := 0; j < accepted; j++ {
		cfAppendAccepted(&drafts, c.binding, msgID, n, acceptedBase+j+1, true, true)
	}
	drafts = append(drafts, cfDraft{Kind: journal.FactRunUnknown, Payload: map[string]any{"reason": "interrupted"}})
	view := journal.StreamView{
		ID: streamID, Kind: journal.KindRun, Scope: string(c.scope), SessionID: string(c.session),
		TurnID: cfUUID(4000 + n), RunID: runID, MessageID: msgID,
		State: journal.StateUnknown, OwnerEpoch: ownerEpoch,
	}
	if mutate != nil {
		mutate(&drafts, &view)
	}
	return c.commitStream(view, drafts, accepted, streamID)
}

func (c *cfChain) commitStream(view journal.StreamView, drafts []cfDraft, accepted int, streamID string) (*lineageSegment, error) {
	facts := make([]journal.Fact, 0, len(drafts))
	for i, draft := range drafts {
		payload := draft.Payload
		if payload == nil {
			payload = map[string]any{}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			c.t.Fatalf("marshal fixture fact %s: %v", draft.Kind, err)
		}
		facts = append(facts, journal.Fact{Seq: int64(i + 1), Kind: draft.Kind, Payload: raw, At: time.Unix(1700000000+int64(i), 0).UTC()})
	}
	view.LastSeq = int64(len(facts))
	view.TerminalSeq = int64(len(facts))
	c.streams[view.RunID] = journal.StreamRef{Kind: journal.KindRun, ID: streamID}
	c.views[streamID] = view
	c.facts[streamID] = facts
	segment, err := buildLineageSegment(view, facts)
	if err != nil {
		// Keep the raw view/facts reachable through the fake journal so the
		// test can prove ContinueTurn rejects the malformed stream closed.
		return &lineageSegment{view: view, facts: facts}, err
	}
	c.segments = append(c.segments, segment)
	c.acceptedTotal += accepted
	return segment, nil
}

func (c *cfChain) rootRunID() string {
	if len(c.segments) == 0 {
		c.t.Fatal("chain has no segments")
	}
	return c.segments[0].view.RunID
}

type cfFakeJournal struct {
	journal.Journal
	chain      *cfChain
	startSpecs []journal.StartSpec
}

func (f *cfFakeJournal) RunStream(_ context.Context, scope sessioninput.Scope, runID RunID) (journal.StreamRef, error) {
	ref, ok := f.chain.streams[string(runID)]
	if !ok || string(scope) != string(f.chain.scope) {
		return journal.StreamRef{}, journal.ErrNotFound
	}
	return ref, nil
}

func (f *cfFakeJournal) FinishUnknown(context.Context, journal.OwnerFence, journal.StreamRef, journal.Outcome) (journal.FinishResult, error) {
	return journal.FinishResult{}, nil
}

func (f *cfFakeJournal) Get(_ context.Context, ref journal.StreamRef) (journal.StreamView, error) {
	view, ok := f.chain.views[ref.ID]
	if !ok {
		return journal.StreamView{}, journal.ErrNotFound
	}
	return view, nil
}

func (f *cfFakeJournal) FactsPage(_ context.Context, ref journal.StreamRef, after int64, limit int, maxBytes int64) ([]journal.Fact, bool, error) {
	all := f.chain.facts[ref.ID]
	var remaining []journal.Fact
	for _, fact := range all {
		if fact.Seq > after {
			remaining = append(remaining, fact)
		}
	}
	more := len(remaining) > limit
	if more {
		remaining = remaining[:limit]
	}
	var total int64
	for _, fact := range remaining {
		total += int64(len(fact.Payload))
		if total > maxBytes {
			return nil, false, journal.ErrTooLarge
		}
	}
	return remaining, more, nil
}

func (f *cfFakeJournal) Start(_ context.Context, spec journal.StartSpec) (journal.StartResult, error) {
	if _, err := journal.PrepareStart(spec.First); err != nil {
		return journal.StartResult{}, err
	}
	f.startSpecs = append(f.startSpecs, spec)
	return journal.StartResult{Stream: journal.StreamView{ID: cfUUID(9000), Kind: journal.KindRun, Scope: spec.Scope, RunID: spec.RunID, State: journal.StateTurnStarted, OwnerEpoch: spec.Fence.Epoch}}, nil
}

func cfService(chain *cfChain, fake *cfFakeJournal, fenceEpoch int64) *Service {
	return &Service{
		journal: fake,
		cfg: Config{
			Fence:   journal.OwnerFence{Scope: string(chain.scope), Holder: "cf-owner", Epoch: fenceEpoch},
			TraceID: "trace-cf",
		},
		binding: chain.binding,
		now:     func() time.Time { return time.Unix(1800000000, 0).UTC() },
	}
}

func cfContinue(t *testing.T, chain *cfChain, fake *cfFakeJournal, fenceEpoch int64, fromRunID string, op string) (StartResult, error) {
	t.Helper()
	return cfService(chain, fake, fenceEpoch).ContinueTurn(context.Background(), chain.scope, chain.session, op, "m3-turn/"+op, RunID(fromRunID))
}

func cfFindPayload(drafts []cfDraft, kind journal.FactKind, fromEnd bool) map[string]any {
	if fromEnd {
		for i := len(drafts) - 1; i >= 0; i-- {
			if drafts[i].Kind == kind {
				return drafts[i].Payload.(map[string]any)
			}
		}
		return nil
	}
	for i := 0; i < len(drafts); i++ {
		if drafts[i].Kind == kind {
			return drafts[i].Payload.(map[string]any)
		}
	}
	return nil
}

func cfRemoveKind(drafts *[]cfDraft, kind journal.FactKind) {
	out := (*drafts)[:0]
	for _, d := range *drafts {
		if d.Kind != kind {
			out = append(out, d)
		}
	}
	*drafts = out
}

// cfKindIndex returns the index of the first or last draft of kind, or -1.
func cfKindIndex(drafts []cfDraft, kind journal.FactKind, last bool) int {
	if last {
		for i := len(drafts) - 1; i >= 0; i-- {
			if drafts[i].Kind == kind {
				return i
			}
		}
		return -1
	}
	for i := 0; i < len(drafts); i++ {
		if drafts[i].Kind == kind {
			return i
		}
	}
	return -1
}

// cfInsertAt inserts one draft before index idx without aliasing the backing
// array, so fixtures that keep the final run.failed fact as the last fact keep
// all inserted malformed facts inside the intended prefix or tail.
func cfInsertAt(d *[]cfDraft, idx int, draft cfDraft) {
	old := *d
	out := make([]cfDraft, 0, len(old)+1)
	out = append(out, old[:idx]...)
	out = append(out, draft)
	out = append(out, old[idx:]...)
	*d = out
}

// cfInsertBeforeTerminal inserts a draft immediately before the final terminal
// fact (run.failed/run.unknown) so the fixture never mistakes an appended fact
// for "terminal not last".
func cfInsertBeforeTerminal(d *[]cfDraft, draft cfDraft) {
	last := len(*d) - 1
	if last < 0 || ((*d)[last].Kind != journal.FactRunFailed && (*d)[last].Kind != journal.FactRunUnknown) {
		panic("cfInsertBeforeTerminal: fixture does not end in a terminal fact")
	}
	cfInsertAt(d, last, draft)
}

// cfInsertBeforeKind inserts a draft immediately before the first/last draft of
// kind, failing loudly if the fixture lacks it.
func cfInsertBeforeKind(d *[]cfDraft, kind journal.FactKind, last bool, draft cfDraft) {
	idx := cfKindIndex(*d, kind, last)
	if idx < 0 {
		panic("cfInsertBeforeKind: fixture lacks " + string(kind))
	}
	cfInsertAt(d, idx, draft)
}

func cfErrorClass(t *testing.T, err error, want error) {
	t.Helper()
	if !errors.Is(err, ErrContinueRejected) {
		t.Fatalf("error = %v; want ErrContinueRejected family", err)
	}
	if want != nil && !errors.Is(err, want) {
		t.Fatalf("error = %v; want class %v", err, want)
	}
}

// TestFailedContinueAcceptedPrefixAndLineage proves P1/P3/P4/P5 at the kernel:
// a retryable failed segment with a settled accepted prefix (or zero accepted)
// may be explicitly continued; the successor Start carries the two lineage
// keys, accepted-only round counts, and never copies the failed partial text.
func TestFailedContinueAcceptedPrefixAndLineage(t *testing.T) {
	t.Run("P1 one accepted tool round then transport failure", func(t *testing.T) {
		chain := newCFChain(t)
		seg, err := chain.addFailed(2, 1, retryableFailureProviderTransport, "partial-failed-text", nil)
		if err != nil {
			t.Fatalf("fixture build: %v", err)
		}
		before := append([]journal.Fact(nil), seg.facts...)
		fake := &cfFakeJournal{chain: chain}
		res, err := cfContinue(t, chain, fake, 2, seg.view.RunID, "op-p1")
		if err != nil {
			t.Fatalf("ContinueTurn(P1): %v", err)
		}
		if len(fake.startSpecs) != 1 || res.Turn.RunID == "" {
			t.Fatalf("start specs = %d; want 1 successor", len(fake.startSpecs))
		}
		spec := fake.startSpecs[0]
		if len(spec.First) != 3 || spec.First[0].Kind != journal.FactInputAccepted || spec.First[1].Kind != journal.FactRunStarted || spec.First[2].Kind != journal.FactRunResumed {
			t.Fatalf("successor opening facts = %+v; want input.accepted/run.started/run.resumed", spec.First)
		}
		payload := spec.First[2].Payload.(map[string]any)
		if payload["resume_reason"] != retryableFailureProviderTransport || payload["lineage_attempt"] != 2 {
			t.Fatalf("run.resumed new keys = %v/%v; want provider_transport_error/2", payload["resume_reason"], payload["lineage_attempt"])
		}
		if payload["from_rounds"] != 1 || payload["from_run_id"] != seg.view.RunID || payload["from_stream_id"] != seg.view.ID ||
			payload["from_terminal_seq"] != seg.view.TerminalSeq || payload["root_run_id"] != seg.view.RunID {
			t.Fatalf("run.resumed predecessor fields = %v", payload)
		}
		if spec.Fence.Epoch != 2 || spec.Trace.ID != "trace-cf" {
			t.Fatalf("successor fence/trace = %+v; want current epoch/trace", spec)
		}
		raw, _ := json.Marshal(spec.First)
		if strings.Contains(string(raw), "partial-failed-text") {
			t.Fatalf("successor Start leaks the failed attempt partial text: %s", raw)
		}
		if !reflect.DeepEqual(before, seg.facts) {
			t.Fatal("ContinueTurn mutated the old failed stream facts")
		}
	})
	t.Run("P3 zero accepted with partial delta and completed", func(t *testing.T) {
		chain := newCFChain(t)
		seg, err := chain.addFailed(2, 0, retryableFailureProviderTransport, "partial-zero", nil)
		if err != nil {
			t.Fatalf("fixture build: %v", err)
		}
		fake := &cfFakeJournal{chain: chain}
		if _, err := cfContinue(t, chain, fake, 2, seg.view.RunID, "op-p3"); err != nil {
			t.Fatalf("ContinueTurn(P3): %v", err)
		}
		payload := fake.startSpecs[0].First[2].Payload.(map[string]any)
		if payload["from_rounds"] != 0 || payload["lineage_attempt"] != 2 || payload["resume_reason"] != retryableFailureProviderTransport {
			t.Fatalf("run.resumed = %v; want accepted rounds 0, lineage_attempt 2, transport reason", payload)
		}
		raw, _ := json.Marshal(fake.startSpecs[0])
		if strings.Contains(string(raw), "partial-zero") {
			t.Fatalf("zero-accepted successor Start leaks the failed partial: %s", raw)
		}
	})
	t.Run("P4 mixed interrupted then failed lineage", func(t *testing.T) {
		chain := newCFChain(t)
		root, err := chain.addInterrupted(2, 1, nil)
		if err != nil {
			t.Fatalf("root fixture: %v", err)
		}
		second, err := chain.addFailed(3, 1, retryableFailureProviderTransport, "", nil)
		if err != nil {
			t.Fatalf("failed successor fixture: %v", err)
		}
		secondResumed := second.resumed
		if secondResumed.ResumeReason != resumeReasonInterrupted || secondResumed.LineageAttempt != 2 {
			t.Fatalf("second run.resumed = %+v; want interrupted/2", secondResumed)
		}
		fake := &cfFakeJournal{chain: chain}
		if _, err := cfContinue(t, chain, fake, 3, second.view.RunID, "op-p4"); err != nil {
			t.Fatalf("ContinueTurn(P4): %v", err)
		}
		payload := fake.startSpecs[0].First[2].Payload.(map[string]any)
		if payload["from_rounds"] != 2 || payload["lineage_attempt"] != 3 || payload["root_run_id"] != root.view.RunID ||
			payload["resume_reason"] != retryableFailureProviderTransport || payload["from_run_id"] != second.view.RunID {
			t.Fatalf("mixed lineage run.resumed = %v", payload)
		}
	})
	t.Run("P5 same-epoch failed chain", func(t *testing.T) {
		chain := newCFChain(t)
		root, err := chain.addFailed(3, 0, retryableFailureProviderTransport, "", nil)
		if err != nil {
			t.Fatalf("root fixture: %v", err)
		}
		second, err := chain.addFailed(3, 0, retryableFailureProviderTransport, "", nil)
		if err != nil {
			t.Fatalf("second fixture: %v", err)
		}
		if second.resumed == nil || second.resumed.ResumeReason != retryableFailureProviderTransport || second.resumed.LineageAttempt != 2 {
			t.Fatalf("same-epoch second run.resumed = %+v", second.resumed)
		}
		fake := &cfFakeJournal{chain: chain}
		if _, err := cfContinue(t, chain, fake, 3, second.view.RunID, "op-p5"); err != nil {
			t.Fatalf("ContinueTurn(P5 same epoch): %v", err)
		}
		payload := fake.startSpecs[0].First[2].Payload.(map[string]any)
		if payload["from_rounds"] != 0 || payload["lineage_attempt"] != 3 || payload["root_run_id"] != root.view.RunID {
			t.Fatalf("chained run.resumed = %v", payload)
		}
	})
}

// TestFailedContinueRejections is the kernel refusal matrix (R04/R05/R06/R07/
// R08/R09/R10/R11/R13/R28/R29/R30/R31 and C4/C5 strictness): every arm must
// return a bounded ErrContinueRejected and Start must never be called.
func TestFailedContinueRejections(t *testing.T) {
	chainOn := func(t *testing.T, make func(c *cfChain) (*lineageSegment, error)) (*cfChain, *lineageSegment) {
		t.Helper()
		chain := newCFChain(t)
		seg, err := make(chain)
		if seg == nil {
			t.Fatalf("fixture build returned no segment: %v", err)
		}
		return chain, seg
	}
	cases := []struct {
		name     string
		make     func(t *testing.T) (*cfChain, *lineageSegment)
		want     error
		epoch    int64
		skipErr  bool
		extraErr bool
	}{
		{"R04 decode_error not retryable", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) { return c.addFailed(2, 1, "decode_error", "", nil) })
		}, ErrNotContinuable, 2, false, false},
		{"R04 provider_error not retryable", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) { return c.addFailed(2, 0, "provider_error", "", nil) })
		}, ErrNotContinuable, 2, false, false},
		{"R04 deadline_exceeded not retryable", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) { return c.addFailed(2, 0, "deadline_exceeded", "", nil) })
		}, ErrNotContinuable, 2, false, false},
		{"zero accepted with tool intent", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					// Inside the prefix, after the opening facts and before
					// the failed dispatch D: the zero-accepted branch must
					// reject the stray tool intent.
					cfInsertBeforeKind(d, journal.FactModelDispatched, false,
						cfDraft{Kind: journal.FactToolCallIntent, Payload: map[string]any{"tool_call_id": "orphan"}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R05 failed reply complete", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					p := cfFindPayload(*d, journal.FactModelReplied, true)
					p["history_status"] = HistoryStatusComplete
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R06 dispatch without reply", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfRemoveKind(d, journal.FactModelReplied)
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R07 failed reply with tool_calls", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					p := cfFindPayload(*d, journal.FactModelReplied, true)
					p["tool_calls"] = []map[string]any{{"tool_call_id": "x", "tool": "read_file", "arguments": "{}"}}
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R08 stopping fact", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					// Inside the failed tail (after the failed reply), never
					// after the terminal run.failed fact.
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactRunStopping, Payload: map[string]any{}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 extra context fact in tail", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactContextCompacted, Payload: map[string]any{}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 message.started inside tail", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, v *journal.StreamView) {
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactMessageStarted, Payload: map[string]any{"message_id": v.MessageID}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 extra dispatch before failed reply", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					// A second D immediately before the failed R makes the
					// second D the tail start; the failed D of the real tail
					// then remains in the prefix without a reply and the
					// accepted-prefix dispatch count no longer matches.
					cfInsertBeforeKind(d, journal.FactModelReplied, true,
						cfDraft{Kind: journal.FactModelDispatched, Payload: map[string]any{"attempt": 2, "binding": c.binding}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"prefix extra dispatch before accepted reply", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					// Two consecutive D facts before the accepted reply make
					// the accepted prefix scanner reject the unreplied first D.
					cfInsertBeforeKind(d, journal.FactModelReplied, false,
						cfDraft{Kind: journal.FactModelDispatched, Payload: map[string]any{"attempt": 1, "binding": c.binding}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 extra dispatch after failed reply", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					// A D after R becomes the last D; the resulting tail has
					// no model.replied after it and must be refused.
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactModelDispatched, Payload: map[string]any{"attempt": 2, "binding": c.binding}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 run.failed not last", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					*d = append(*d, cfDraft{Kind: journal.FactMessageDelta, Payload: map[string]any{"text": "after terminal"}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 missing history_schema legacy", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailedRaw(2, 0, func(d *[]cfDraft) {
					delete(cfFindPayload(*d, journal.FactModelReplied, true), "history_schema")
				})
			})
		}, ErrLegacyHistoryUnavailable, 2, true, false},
		{"R29 missing history_status", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactModelReplied, true), "history_status")
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 status received", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["status"] = SignalStatusReceived
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 reason mismatch with run.failed", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["reason"] = "decode_error"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 unknown field", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["extra_key"] = "x"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 wrong message_id", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["message_id"] = cfUUID(7777)
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 finish_reason stop", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["finish_reason"] = "stop"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 tool_calls null wrong type", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["tool_calls"] = nil
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 usage_status invalid", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["usage_status"] = "bogus"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 unsettled usage inconsistent", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["usage"] = map[string]any{"total_tokens": 5}
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 reported without usage", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["usage_status"] = string(UsageStatusReported)
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 binding mismatch", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					other := cfTestBinding()
					other.ReasoningEffort = ""
					other.ThinkingMode = ThinkingEnabled
					other.ReasoningEffort = ReasoningEffortHigh
					cfFindPayload(*d, journal.FactModelReplied, true)["binding"] = other
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 D missing binding", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactModelDispatched, true), "binding")
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 D unknown field", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelDispatched, true)["extra"] = "x"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 message.delta after failed reply", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactMessageDelta, Payload: map[string]any{"text": "after reply"}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 two message.completed after failed reply", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "partial-body", func(d *[]cfDraft, _ *journal.StreamView) {
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactMessageCompleted, Payload: map[string]any{
						"message_id": "m", "digest": DigestText("partial-body"), "length": len("partial-body"), "text": "partial-body",
					}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 message.completed before failed reply", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfInsertBeforeKind(d, journal.FactModelReplied, true,
						cfDraft{Kind: journal.FactMessageCompleted, Payload: map[string]any{"message_id": "m", "digest": "d", "length": 0, "text": ""}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 tool intent in failed tail", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactToolCallIntent, Payload: map[string]any{"tool_call_id": "tail-intent"}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 tool settled in failed tail", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactToolCallSettled, Payload: map[string]any{
						"tool_call_id": "tail-settled", "batch_id": "tail-batch",
					}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R28 tool batch in failed tail", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfInsertBeforeTerminal(d, cfDraft{Kind: journal.FactToolBatchSettled, Payload: map[string]any{
						"batch_id": "tail-batch", "round": 1, "calls": 1, "executed": 1,
					}})
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 missing content", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactModelReplied, true), "content")
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 missing duration_ms", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactModelReplied, true), "duration_ms")
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 missing finish_reason", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactModelReplied, true), "finish_reason")
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 missing reason", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactModelReplied, true), "reason")
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 content_length missing for partial content", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "partial-content", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactModelReplied, true), "content_length")
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 content_length mismatch", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "partial-content", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["content_length"] = 999
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 content_sha256 mismatch", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "partial-content", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["content_sha256"] = "sha256:" + strings.Repeat("0", 64)
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 content metadata without content", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["content_length"] = 5
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 attempt wrong type", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["attempt"] = "one"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 round wrong type", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["round"] = "zero"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 content_length wrong type", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "partial-content", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["content_length"] = "partial-content"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 tool_calls wrong type object", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, true)["tool_calls"] = map[string]any{"tool": "read_file"}
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 reported usage null object", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					p := cfFindPayload(*d, journal.FactModelReplied, true)
					p["usage_status"] = string(UsageStatusReported)
					p["usage"] = nil
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 D attempt wrong type", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelDispatched, true)["attempt"] = "one"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R29 D binding wrong type", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelDispatched, true)["binding"] = "oops"
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R30 accepted round stop final", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					p := cfFindPayload(*d, journal.FactModelReplied, false)
					delete(p, "tool_calls")
					p["finish_reason"] = "stop"
					cfRemoveKind(d, journal.FactToolCallSettled)
					cfRemoveKind(d, journal.FactToolBatchSettled)
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R30 accepted round history_status incomplete", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactModelReplied, false)["history_status"] = HistoryStatusIncomplete
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R30 accepted intent without settled", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfRemoveKind(d, journal.FactToolCallSettled)
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R30 accepted missing batch settled", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfRemoveKind(d, journal.FactToolBatchSettled)
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R30 accepted attempt nonconsecutive", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					p := cfFindPayload(*d, journal.FactModelReplied, false)
					p["attempt"] = 5
					p["round"] = 4
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R30 duplicate batch id across rounds", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 2, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					// Make the second accepted round's settled result and batch
					// claim the first round's batch id.
					firstBatch := fmt.Sprintf("batch-%d-1", c.lastStreamNo())
					for _, draft := range *d {
						if draft.Kind == journal.FactToolCallSettled {
							p := draft.Payload.(map[string]any)
							if p["tool_call_id"] == "call-"+fmt.Sprint(c.lastStreamNo())+"-2" {
								p["batch_id"] = firstBatch
							}
						}
						if draft.Kind == journal.FactToolBatchSettled {
							p := draft.Payload.(map[string]any)
							if p["round"] == 2 {
								p["batch_id"] = firstBatch
							}
						}
					}
				})
			})
		}, ErrUncleanCheckpoint, 2, false, false},
		{"R10 legacy input missing binding", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					delete(cfFindPayload(*d, journal.FactInputAccepted, false), "binding_digest")
				})
			})
		}, ErrLegacyHistoryUnavailable, 2, false, false},
		{"R13 wrong resume_reason on link", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				if _, err := c.addFailed(2, 0, retryableFailureProviderTransport, "", nil); err != nil {
					return nil, err
				}
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactRunResumed, false)["resume_reason"] = resumeReasonInterrupted
				})
			})
		}, ErrLineageMismatch, 2, true, false},
		{"R13 wrong lineage_attempt on link", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				if _, err := c.addFailed(2, 0, retryableFailureProviderTransport, "", nil); err != nil {
					return nil, err
				}
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactRunResumed, false)["lineage_attempt"] = 9
				})
			})
		}, ErrLineageMismatch, 2, true, false},
		{"R13 wrong checkpoint digest", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				if _, err := c.addFailed(2, 0, retryableFailureProviderTransport, "", nil); err != nil {
					return nil, err
				}
				return c.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactRunResumed, false)["checkpoint_digest"] = "sha256:" + strings.Repeat("d", 64)
				})
			})
		}, ErrLineageMismatch, 2, true, false},
		{"R13 wrong from_rounds", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				if _, err := c.addFailed(2, 1, retryableFailureProviderTransport, "", nil); err != nil {
					return nil, err
				}
				return c.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					cfFindPayload(*d, journal.FactRunResumed, false)["from_rounds"] = 0
				})
			})
		}, ErrLineageMismatch, 2, true, false},
		{"P11 same-epoch unknown interrupted rejected", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) { return c.addInterrupted(2, 1, nil) })
		}, ErrNotContinuable, 2, false, false},
		{"R02 completed state rejected", func(t *testing.T) (*cfChain, *lineageSegment) {
			return chainOn(t, func(c *cfChain) (*lineageSegment, error) {
				return c.addInterrupted(1, 0, func(d *[]cfDraft, v *journal.StreamView) {
					*d = (*d)[:len(*d)-1]
					v.State = journal.StateCompleted
					*d = append(*d, cfDraft{Kind: journal.FactRunCompleted, Payload: map[string]any{}})
				})
			})
		}, ErrNotContinuable, 2, false, false},
	}
	// Every arm pins the concrete error branch it is supposed to reach, so a
	// future refactor cannot pass the table by rejecting earlier for an
	// unrelated reason (for example "terminal not last").
	wantTexts := map[string]string{
		"R04 decode_error not retryable":                 "run.failed reason is not in the retryable allowlist",
		"R04 provider_error not retryable":               "run.failed reason is not in the retryable allowlist",
		"R04 deadline_exceeded not retryable":            "run.failed reason is not in the retryable allowlist",
		"zero accepted with tool intent":                 "zero accepted rounds carry model or tool facts",
		"R05 failed reply complete":                      "failed stream controlled history is malformed",
		"R06 dispatch without reply":                     "failed tail has model.dispatched without model.replied",
		"R07 failed reply with tool_calls":               "failed model.replied carries tool calls",
		"R08 stopping fact":                              "predecessor recorded run.stopping",
		"R28 extra context fact in tail":                 "failed tail carries forbidden fact kind context.compacted",
		"R28 message.started inside tail":                "failed tail carries forbidden fact kind message.started",
		"R28 extra dispatch before failed reply":         "accepted prefix dispatch/batch facts do not match its rounds",
		"prefix extra dispatch before accepted reply":    "model dispatch has no committed reply",
		"R28 extra dispatch after failed reply":          "failed tail has model.dispatched without model.replied",
		"R28 run.failed not last":                        "predecessor does not end in its terminal run.failed fact",
		"R29 missing history_schema legacy":              "legacy or unavailable model history",
		"R29 missing history_status":                     "failed model.replied is missing history_status",
		"R29 status received":                            "failed model.replied status is not failed",
		"R29 reason mismatch with run.failed":            "failed model.replied reason does not match the retryable terminal reason",
		"R29 unknown field":                              "failed stream controlled history is malformed",
		"R29 wrong message_id":                           "failed stream controlled history is malformed",
		"R29 finish_reason stop":                         "failed model.replied finish_reason is not empty",
		"R29 tool_calls null wrong type":                 "failed model.replied tool_calls is not an array",
		"R29 usage_status invalid":                       "failed stream controlled history is malformed",
		"R29 unsettled usage inconsistent":               "failed stream controlled history is malformed",
		"R29 reported without usage":                     "failed stream controlled history is malformed",
		"R29 binding mismatch":                           "failed stream controlled history is malformed",
		"R29 D missing binding":                          "model.dispatched has no explicit binding",
		"R29 D unknown field":                            "failed stream controlled history is malformed",
		"R28 message.delta after failed reply":           "failed tail carries message.delta after model.replied",
		"R28 two message.completed after failed reply":   "failed tail carries an extra or misplaced message.completed",
		"R28 message.completed before failed reply":      "failed tail carries an extra or misplaced message.completed",
		"R28 tool intent in failed tail":                 "failed tail carries forbidden fact kind tool_call.intent",
		"R28 tool settled in failed tail":                "failed stream controlled history is malformed",
		"R28 tool batch in failed tail":                  "failed stream controlled history is malformed",
		"R29 missing content":                            "failed model.replied is missing content",
		"R29 missing duration_ms":                        "failed model.replied is missing duration_ms",
		"R29 missing finish_reason":                      "failed model.replied is missing finish_reason",
		"R29 missing reason":                             "failed model.replied is missing reason",
		"R29 content_length missing for partial content": "failed model.replied content metadata is missing",
		"R29 content_length mismatch":                    "failed model.replied content metadata does not match its content",
		"R29 content_sha256 mismatch":                    "failed model.replied content metadata does not match its content",
		"R29 content metadata without content":           "failed model.replied carries content metadata without content",
		"R29 attempt wrong type":                         "failed stream controlled history is malformed",
		"R29 round wrong type":                           "failed stream controlled history is malformed",
		"R29 content_length wrong type":                  "failed stream controlled history is malformed",
		"R29 tool_calls wrong type object":               "failed stream controlled history is malformed",
		"R29 reported usage null object":                 "failed stream controlled history is malformed",
		"R29 D attempt wrong type":                       "failed stream controlled history is malformed",
		"R29 D binding wrong type":                       "failed stream controlled history is malformed",
		"R30 accepted round stop final":                  "accepted prefix dispatch/batch facts do not match its rounds",
		"R30 accepted round history_status incomplete":   "accepted round 0 is not a complete received reply",
		"R30 accepted intent without settled":            "failed stream controlled history is malformed",
		"R30 accepted missing batch settled":             "failed stream controlled history is malformed",
		"R30 accepted attempt nonconsecutive":            "failed stream controlled history is malformed",
		"R30 duplicate batch id across rounds":           "failed stream controlled history is malformed",
		"R10 legacy input missing binding":               "input.accepted predates the controlled input binding",
		"R13 wrong resume_reason on link":                "run.resumed resume_reason does not match the predecessor terminal",
		"R13 wrong lineage_attempt on link":              "run.resumed lineage_attempt does not match its lineage position",
		"R13 wrong checkpoint digest":                    "run.resumed checkpoint digest does not match the recomputed predecessor prefix",
		"R13 wrong from_rounds":                          "run.resumed does not match the immediately preceding stream",
		"P11 same-epoch unknown interrupted rejected":    "predecessor stream is not from an older owner epoch",
		"R02 completed state rejected":                   "predecessor state is completed, not terminal unknown",
	}
	if len(wantTexts) != len(cases) {
		t.Fatalf("wantTexts entries = %d; cases = %d (every arm must pin its target branch text)", len(wantTexts), len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain, seg := tc.make(t)
			fake := &cfFakeJournal{chain: chain}
			_, err := cfContinue(t, chain, fake, tc.epoch, seg.view.RunID, "op-reject")
			if err == nil {
				t.Fatalf("ContinueTurn accepted %s; want bounded rejection", tc.name)
			}
			cfErrorClass(t, err, tc.want)
			wantText, ok := wantTexts[tc.name]
			if !ok || wantText == "" {
				t.Fatalf("arm %q has no pinned error-text assertion", tc.name)
			}
			if !strings.Contains(err.Error(), wantText) {
				t.Fatalf("arm %q rejected with %q; want target branch text %q", tc.name, err.Error(), wantText)
			}
			if len(fake.startSpecs) != 0 {
				t.Fatalf("rejected continue still called journal.Start (%d specs)", len(fake.startSpecs))
			}
		})
	}
}

// addFailedRaw mirrors addFailed without the partial-text option for tests that
// need the fixture builder itself to accept a legacy/malformed reply (the
// fixture builder records the raw facts even when BuildModelHistory rejects).
func (c *cfChain) addFailedRaw(ownerEpoch int64, accepted int, mutate func(*[]cfDraft)) (*lineageSegment, error) {
	c.nextID++
	n := c.nextID
	runID, streamID, msgID := cfUUID(1000+n), cfUUID(2000+n), cfUUID(3000+n)
	drafts := make([]cfDraft, 0, 16)
	drafts = append(drafts,
		cfDraft{Kind: journal.FactInputAccepted, Payload: cfInputPayload(c.t, c.binding)},
		cfDraft{Kind: journal.FactRunStarted, Payload: map[string]any{}},
	)
	if len(c.segments) > 0 {
		drafts = append(drafts, cfDraft{Kind: journal.FactRunResumed, Payload: c.resumedPayload()})
	}
	drafts = append(drafts, cfDraft{Kind: journal.FactMessageStarted, Payload: map[string]any{"message_id": msgID}})
	acceptedBase := c.acceptedTotal
	for j := 0; j < accepted; j++ {
		cfAppendAccepted(&drafts, c.binding, msgID, n, acceptedBase+j+1, true, true)
	}
	attempt := acceptedBase + accepted + 1
	drafts = append(drafts,
		cfDraft{Kind: journal.FactModelDispatched, Payload: map[string]any{"attempt": attempt, "binding": c.binding}},
		cfFailedReply(c.binding, msgID, n, attempt, retryableFailureProviderTransport, ""),
		cfDraft{Kind: journal.FactRunFailed, Payload: map[string]any{"reason": retryableFailureProviderTransport, "summary": ""}},
	)
	view := journal.StreamView{
		ID: streamID, Kind: journal.KindRun, Scope: string(c.scope), SessionID: string(c.session),
		TurnID: cfUUID(4000 + n), RunID: runID, MessageID: msgID,
		State: journal.StateFailed, OwnerEpoch: ownerEpoch,
	}
	if mutate != nil {
		mutate(&drafts)
	}
	facts := make([]journal.Fact, 0, len(drafts))
	for i, draft := range drafts {
		raw, err := json.Marshal(draft.Payload)
		if err != nil {
			c.t.Fatalf("marshal: %v", err)
		}
		facts = append(facts, journal.Fact{Seq: int64(i + 1), Kind: draft.Kind, Payload: raw, At: time.Unix(1700000000+int64(i), 0).UTC()})
	}
	view.LastSeq, view.TerminalSeq = int64(len(facts)), int64(len(facts))
	c.streams[view.RunID] = journal.StreamRef{Kind: journal.KindRun, ID: streamID}
	c.views[streamID] = view
	c.facts[streamID] = facts
	// Persist a minimal segment even when buildLineageSegment fails: the
	// test's ContinueTurn reads raw facts through the fake journal.
	seg, err := buildLineageSegment(view, facts)
	if err != nil {
		return &lineageSegment{view: view, facts: facts}, err
	}
	c.segments = append(c.segments, seg)
	c.acceptedTotal += accepted
	return seg, nil
}

func (c *cfChain) lastStreamNo() int { return c.nextID }

// TestFailedContinueDepthBounds proves C12/MF-2 write-before depth checks:
// 15 streams may continue into the 16th (lineage_attempt=16), 16 streams are
// refused with history_bounds_exceeded before any Start call, and a 17-stream
// fixture is refused during the bounded lineage read.
func TestFailedContinueDepthBounds(t *testing.T) {
	buildChain := func(t *testing.T, n int) (*cfChain, *lineageSegment) {
		t.Helper()
		chain := newCFChain(t)
		var last *lineageSegment
		var err error
		for i := 0; i < n; i++ {
			if i == 0 {
				last, err = chain.addFailed(2, 0, retryableFailureProviderTransport, "", nil)
			} else {
				last, err = chain.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
					if i == 16 { // the 17th stream: legacy-shaped attempt makes the bounded read the refusal point
						delete(cfFindPayload(*d, journal.FactRunResumed, false), "lineage_attempt")
					}
				})
			}
			if err != nil {
				t.Fatalf("fixture segment %d: %v", i+1, err)
			}
		}
		return chain, last
	}
	t.Run("15 streams allows 16th", func(t *testing.T) {
		chain, last := buildChain(t, 15)
		fake := &cfFakeJournal{chain: chain}
		if _, err := cfContinue(t, chain, fake, 2, last.view.RunID, "op-depth-15"); err != nil {
			t.Fatalf("ContinueTurn(15 streams): %v", err)
		}
		if len(fake.startSpecs) != 1 {
			t.Fatalf("Start calls = %d; want 1 (16th stream)", len(fake.startSpecs))
		}
		payload := fake.startSpecs[0].First[2].Payload.(map[string]any)
		if payload["lineage_attempt"] != 16 {
			t.Fatalf("lineage_attempt = %v; want 16", payload["lineage_attempt"])
		}
	})
	t.Run("16 streams refuses 17th with zero write", func(t *testing.T) {
		chain, last := buildChain(t, 16)
		fake := &cfFakeJournal{chain: chain}
		_, err := cfContinue(t, chain, fake, 2, last.view.RunID, "op-depth-16")
		cfErrorClass(t, err, ErrRecoveryBound)
		if len(fake.startSpecs) != 0 {
			t.Fatalf("16-stream continue wrote a successor Start (%d specs); want zero-write refusal", len(fake.startSpecs))
		}
	})
	t.Run("17 streams refused during bounded read", func(t *testing.T) {
		chain, last := buildChain(t, 17)
		fake := &cfFakeJournal{chain: chain}
		_, err := cfContinue(t, chain, fake, 2, last.view.RunID, "op-depth-17")
		cfErrorClass(t, err, ErrRecoveryBound)
		if len(fake.startSpecs) != 0 {
			t.Fatalf("17-stream fixture wrote a successor Start (%d specs); want zero-write refusal", len(fake.startSpecs))
		}
	})
}

// TestFailedContinueReplayAndInvalidIdentity checks the replay lookup and the
// request validation still run before any failed-continue write: an operation
// id reused for a different predecessor/predecessor mismatch conflicts instead
// of creating another successor.
func TestFailedContinueRejectsInvalidIdentity(t *testing.T) {
	chain := newCFChain(t)
	seg, err := chain.addFailed(2, 0, retryableFailureProviderTransport, "", nil)
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	fake := &cfFakeJournal{chain: chain}
	svc := cfService(chain, fake, 2)
	ctx := context.Background()
	if _, err := svc.ContinueTurn(ctx, chain.scope, chain.session, "", "m3-turn/x", RunID(seg.view.RunID)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty request op error = %v; want ErrInvalid", err)
	}
	if _, err := svc.ContinueTurn(ctx, "other-scope", chain.session, "op", "m3-turn/op", RunID(seg.view.RunID)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong scope error = %v; want ErrInvalid fence scope", err)
	}
	if _, err := svc.ContinueTurn(ctx, chain.scope, chain.session, "op", "m3-turn/op", RunID(cfUUID(8888))); !errors.Is(err, ErrContinueRejected) {
		t.Fatalf("missing predecessor error = %v; want ErrContinueRejected", err)
	}
	if len(fake.startSpecs) != 0 {
		t.Fatalf("invalid identity wrote Start (%d)", len(fake.startSpecs))
	}
}

// TestRetryableFailureAllowlistClosed pins DR-01: the only retryable failed
// reason is the exact structured provider_transport_error code. Every other
// failure class (including provider_error, decode_error, deadline_exceeded,
// stream_truncated, canceled, aborted, ...) is refused not_continuable with
// zero Start writes.
func TestRetryableFailureAllowlistClosed(t *testing.T) {
	if len(retryableRunFailures) != 1 || !retryableRunFailures[retryableFailureProviderTransport] {
		t.Fatalf("retryable allowlist = %v; want exactly {provider_transport_error}", retryableRunFailures)
	}
	nonRetryable := []string{
		"provider_error", "decode_error", "unsupported_response_field", "internal_error",
		"deadline_exceeded", "stream_truncated", "stream_incomplete", "canceled",
		"request_canceled", "aborted", "insufficient_system_resource", "reasoning_history_unavailable",
		"model_binding_mismatch", "protocol_error", "router_unavailable", "storage_error",
		"stream_lost", "model_dispatch_unrecorded", "model_unknown", "tool_intent_unrecorded",
		"policy_decision_unrecorded", "model_failure", "provider_transport_error_x",
		"PROVIDER_TRANSPORT_ERROR", "provider_transport", "transport_error",
	}
	for _, reason := range nonRetryable {
		chain := newCFChain(t)
		seg, err := chain.addFailed(2, 0, reason, "", nil)
		if err != nil {
			t.Fatalf("fixture reason=%q build: %v", reason, err)
		}
		fake := &cfFakeJournal{chain: chain}
		_, err = cfContinue(t, chain, fake, 2, seg.view.RunID, "op-"+reason)
		cfErrorClass(t, err, ErrNotContinuable)
		if len(fake.startSpecs) != 0 {
			t.Fatalf("reason=%q produced a successor Start", reason)
		}
	}
	chain := newCFChain(t)
	seg, err := chain.addFailed(2, 0, "", "", nil)
	if err != nil {
		t.Fatalf("empty-reason fixture: %v", err)
	}
	fake := &cfFakeJournal{chain: chain}
	_, err = cfContinue(t, chain, fake, 2, seg.view.RunID, "op-empty")
	cfErrorClass(t, err, ErrUncleanCheckpoint)
	if len(fake.startSpecs) != 0 {
		t.Fatal("empty run.failed reason produced a successor Start")
	}
}

// TestFailedContinuePreservesReportedUsage proves a failed attempt whose
// provider already reported usage keeps that usage_status/usage untouched
// while remaining explicitly continuable; nothing is zero-filled or merged.
func TestFailedContinuePreservesReportedUsage(t *testing.T) {
	chain := newCFChain(t)
	seg, err := chain.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
		p := cfFindPayload(*d, journal.FactModelReplied, true)
		p["usage_status"] = string(UsageStatusReported)
		p["usage"] = map[string]any{"total_tokens": 5}
	})
	if err != nil {
		t.Fatalf("reported-usage failed fixture: %v", err)
	}
	before := append([]journal.Fact(nil), seg.facts...)
	fake := &cfFakeJournal{chain: chain}
	if _, err := cfContinue(t, chain, fake, 2, seg.view.RunID, "op-reported-usage"); err != nil {
		t.Fatalf("ContinueTurn(reported usage failed): %v", err)
	}
	if len(fake.startSpecs) != 1 {
		t.Fatalf("Start calls = %d; want 1", len(fake.startSpecs))
	}
	if !reflect.DeepEqual(before, seg.facts) {
		t.Fatal("ContinueTurn changed the old reported usage facts")
	}
	var failedReply map[string]any
	repliesSeen := 0
	for _, fact := range seg.facts {
		if fact.Kind == journal.FactModelReplied {
			repliesSeen++
			if err := json.Unmarshal(fact.Payload, &failedReply); err != nil {
				t.Fatalf("decode failed reply: %v", err)
			}
		}
	}
	if repliesSeen != 1 {
		t.Fatalf("failed stream model.replied facts = %d; want exactly 1", repliesSeen)
	}
	if failedReply["usage_status"] != string(UsageStatusReported) {
		t.Fatalf("failed reply usage_status = %v; want reported", failedReply["usage_status"])
	}
	usage, ok := failedReply["usage"].(map[string]any)
	if !ok || usage == nil {
		t.Fatalf("failed reply has no usage object: %v", failedReply)
	}
	if usage["total_tokens"] != float64(5) {
		t.Fatalf("failed reply usage.total_tokens = %v; want 5 (reported usage preserved, not zero-filled or merged)", usage["total_tokens"])
	}
	if _, hasPrompt := usage["prompt_tokens"]; hasPrompt {
		t.Fatalf("failed reply usage gained unreported prompt_tokens: %v", usage)
	}
	raw, _ := json.Marshal(fake.startSpecs[0].First)
	if strings.Contains(string(raw), "total_tokens") {
		t.Fatalf("successor Start copied the failed attempt usage: %s", raw)
	}
}

// TestFailedContinueRejectsRepeatedBatchAcrossSegments proves accepted batch
// ids are unique across the whole lineage, not only within a stream: a second
// segment reusing the first segment's batch id is refused with zero writes.
func TestFailedContinueRejectsRepeatedBatchAcrossSegments(t *testing.T) {
	chain := newCFChain(t)
	if _, err := chain.addFailed(2, 1, retryableFailureProviderTransport, "", nil); err != nil {
		t.Fatalf("root fixture: %v", err)
	}
	second, err := chain.addFailed(2, 1, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
		for _, draft := range *d {
			switch draft.Kind {
			case journal.FactToolCallSettled:
				p := draft.Payload.(map[string]any)
				if p["batch_id"] == "batch-2-2" {
					p["batch_id"] = "batch-1-1"
				}
			case journal.FactToolBatchSettled:
				p := draft.Payload.(map[string]any)
				if p["batch_id"] == "batch-2-2" {
					p["batch_id"] = "batch-1-1"
				}
			}
		}
	})
	if err != nil {
		t.Fatalf("second segment fixture: %v", err)
	}
	fake := &cfFakeJournal{chain: chain}
	_, err = cfContinue(t, chain, fake, 2, second.view.RunID, "op-dup-batch")
	cfErrorClass(t, err, ErrUncleanCheckpoint)
	if len(fake.startSpecs) != 0 {
		t.Fatal("repeated batch id across segments produced a successor Start")
	}
}

// TestFailedContinueLegacyResumedKeysCompatibility proves old run.resumed
// facts missing resume_reason/lineage_attempt are interpreted as interrupted
// and by position: an interrupted lineage with legacy-shaped links continues,
// while the new successor always writes both keys; a failed predecessor with
// a legacy missing-key link is refused history_corrupt.
func TestFailedContinueLegacyResumedKeysCompatibility(t *testing.T) {
	t.Run("legacy interrupted link accepted by position", func(t *testing.T) {
		chain := newCFChain(t)
		if _, err := chain.addInterrupted(1, 1, nil); err != nil {
			t.Fatalf("root interrupted fixture: %v", err)
		}
		second, err := chain.addInterrupted(2, 1, func(d *[]cfDraft, _ *journal.StreamView) {
			p := cfFindPayload(*d, journal.FactRunResumed, false)
			delete(p, "resume_reason")
			delete(p, "lineage_attempt")
		})
		if err != nil {
			t.Fatalf("second legacy interrupted fixture: %v", err)
		}
		fake := &cfFakeJournal{chain: chain}
		if _, err := cfContinue(t, chain, fake, 3, second.view.RunID, "op-legacy-interrupted"); err != nil {
			t.Fatalf("ContinueTurn(legacy interrupted links): %v", err)
		}
		payload := fake.startSpecs[0].First[2].Payload.(map[string]any)
		if payload["resume_reason"] != resumeReasonInterrupted || payload["lineage_attempt"] != 3 || payload["from_rounds"] != 2 {
			t.Fatalf("new successor legacy-compat payload = %v; want interrupted/3/from_rounds 2", payload)
		}
	})
	t.Run("legacy missing-key link to failed predecessor refused", func(t *testing.T) {
		chain := newCFChain(t)
		if _, err := chain.addFailed(2, 0, retryableFailureProviderTransport, "", nil); err != nil {
			t.Fatalf("root failed fixture: %v", err)
		}
		second, err := chain.addFailed(2, 0, retryableFailureProviderTransport, "", func(d *[]cfDraft, _ *journal.StreamView) {
			p := cfFindPayload(*d, journal.FactRunResumed, false)
			delete(p, "resume_reason")
			delete(p, "lineage_attempt")
		})
		if err != nil {
			t.Fatalf("second legacy-shaped fixture: %v", err)
		}
		fake := &cfFakeJournal{chain: chain}
		_, err = cfContinue(t, chain, fake, 2, second.view.RunID, "op-legacy-failed-link")
		cfErrorClass(t, err, ErrLineageMismatch)
		if len(fake.startSpecs) != 0 {
			t.Fatal("legacy missing-key link to failed predecessor produced a Start")
		}
	})
	t.Run("verifySuccessorLineage legacy missing keys by position", func(t *testing.T) {
		chain := newCFChain(t)
		root, err := chain.addInterrupted(1, 0, nil)
		if err != nil {
			t.Fatalf("root fixture: %v", err)
		}
		resumed := &runResumedPayload{
			FromRunID: root.view.RunID, FromStreamID: root.view.ID,
			FromTerminalSeq: root.view.TerminalSeq, FromRounds: 0,
			CheckpointDigest: lineageCheckpointDigest(chain.segments),
			BindingDigest:    chain.binding.Digest(), RootRunID: root.view.RunID,
		}
		if err := verifySuccessorLineage(resumed, chain.segments, "hello", "hello", 0, chain.binding.Digest()); err != nil {
			t.Fatalf("legacy interrupted successor verification = %v; want nil", err)
		}
		resumed.LineageAttempt = 5
		if err := verifySuccessorLineage(resumed, chain.segments, "hello", "hello", 0, chain.binding.Digest()); !errors.Is(err, ErrLineageMismatch) {
			t.Fatalf("wrong lineage_attempt verification = %v; want ErrLineageMismatch", err)
		}
	})
}

// TestLocateFailedTailRejectsForbiddenKinds drives the failed-tail whitelist
// directly so side facts that BuildModelHistory would otherwise reject earlier
// still reach and pin the tail default branch with its exact bounded text.
func TestLocateFailedTailRejectsForbiddenKinds(t *testing.T) {
	d := func() cfDraft {
		return cfDraft{Kind: journal.FactModelDispatched, Payload: map[string]any{"attempt": 1}}
	}
	r := func() cfDraft {
		return cfDraft{Kind: journal.FactModelReplied, Payload: map[string]any{"status": "failed"}}
	}
	term := cfDraft{Kind: journal.FactRunFailed, Payload: map[string]any{"reason": retryableFailureProviderTransport}}
	build := func(drafts ...cfDraft) []journal.Fact {
		facts := make([]journal.Fact, 0, len(drafts))
		for i, draft := range drafts {
			raw, _ := json.Marshal(draft.Payload)
			facts = append(facts, journal.Fact{Seq: int64(i + 1), Kind: draft.Kind, Payload: raw})
		}
		return facts
	}
	cases := []struct {
		name  string
		facts []journal.Fact
		want  string
	}{
		{"tool_call.intent in failed tail", build(d(), r(), cfDraft{Kind: journal.FactToolCallIntent, Payload: map[string]any{}}, term),
			"failed tail carries forbidden fact kind tool_call.intent"},
		{"tool_call.settled in failed tail", build(d(), r(), cfDraft{Kind: journal.FactToolCallSettled, Payload: map[string]any{}}, term),
			"failed tail carries forbidden fact kind tool_call.settled"},
		{"tool_batch.settled in failed tail", build(d(), r(), cfDraft{Kind: journal.FactToolBatchSettled, Payload: map[string]any{}}, term),
			"failed tail carries forbidden fact kind tool_batch.settled"},
		{"context.compacted in failed tail", build(d(), r(), cfDraft{Kind: journal.FactContextCompacted, Payload: map[string]any{}}, term),
			"failed tail carries forbidden fact kind context.compacted"},
		{"message.started in failed tail", build(d(), r(), cfDraft{Kind: journal.FactMessageStarted, Payload: map[string]any{}}, term),
			"failed tail carries forbidden fact kind message.started"},
		{"message.delta after failed reply", build(d(), r(), cfDraft{Kind: journal.FactMessageDelta, Payload: map[string]any{"text": "late"}}, term),
			"failed tail carries message.delta after model.replied"},
		{"second message.completed after failed reply", build(d(), r(), cfDraft{Kind: journal.FactMessageCompleted, Payload: map[string]any{}}, cfDraft{Kind: journal.FactMessageCompleted, Payload: map[string]any{}}, term),
			"failed tail carries an extra or misplaced message.completed"},
		{"message.completed before failed reply", build(d(), cfDraft{Kind: journal.FactMessageCompleted, Payload: map[string]any{}}, r(), term),
			"failed tail carries an extra or misplaced message.completed"},
		{"extra dispatch after failed reply leaves no reply", build(d(), r(), d(), term),
			"failed tail has model.dispatched without model.replied"},
		{"dispatch without reply", build(d(), term),
			"failed tail has model.dispatched without model.replied"},
		{"extra failed reply", build(d(), r(), r(), term),
			"failed tail carries an extra or misplaced model.replied"},
		{"run.failed not last", build(d(), r(), term, cfDraft{Kind: journal.FactMessageDelta, Payload: map[string]any{}}),
			"run.failed is not the last fact"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := locateFailedTail(tc.facts)
			cfErrorClass(t, err, ErrUncleanCheckpoint)
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("locateFailedTail(%s) = %q; want branch text %q", tc.name, err.Error(), tc.want)
			}
		})
	}
}

// TestFailedAcceptedPrefixZeroRejectsToolFacts drives validateFailedAcceptedPrefix
// directly for a zero-accepted failed run: any model dispatch/reply or tool
// intent/settled/batch fact inside the prefix must hit the zero-accepted
// rejection branch (not be mistaken for a clean zero-round interrupted
// checkpoint). Facts after R are kept out: the final failed tail itself is
// validated by validateFailedCheckpoint.
func TestFailedAcceptedPrefixZeroRejectsToolFacts(t *testing.T) {
	binding := cfTestBinding()
	segment := &lineageSegment{
		view:    journal.StreamView{ID: "stream-z", Kind: journal.KindRun, Scope: "scope-cf", RunID: "run-z", MessageID: "msg-z", State: journal.StateFailed},
		history: ModelHistory{Binding: binding, BindingPresent: true},
		binding: binding,
	}
	cases := []struct {
		name   string
		prefix []journal.Fact
		want   string
	}{
		{"tool_call.intent", withFacts(cpFact(0, journal.FactToolCallIntent, `{"tool_call_id":"c-zero"}`)), "zero accepted rounds carry model or tool facts"},
		{"tool_call.settled", withFacts(cpFact(0, journal.FactToolCallSettled, `{"tool_call_id":"c-zero","batch_id":"b-zero"}`)), "zero accepted rounds carry model or tool facts"},
		{"tool_batch.settled", withFacts(cpFact(0, journal.FactToolBatchSettled, `{"batch_id":"b-zero","round":1,"calls":1,"executed":1}`)), "zero accepted rounds carry model or tool facts"},
		{"model.dispatched", withFacts(cpFact(0, journal.FactModelDispatched, `{"attempt":1,"binding":{}}`)), "zero accepted rounds carry model or tool facts"},
		{"model.dispatched+replied", withFacts(cpFact(0, journal.FactModelDispatched, `{"attempt":1,"binding":{}}`), cpFact(0, journal.FactModelReplied, `{"status":"failed"}`)), "zero accepted rounds carry model or tool facts"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := validateFailedAcceptedPrefix(segment, tc.prefix, nil, 0, binding)
			cfErrorClass(t, err, ErrUncleanCheckpoint)
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateFailedAcceptedPrefix(%s) = %q; want zero-accepted branch %q", tc.name, err.Error(), tc.want)
			}
		})
	}
}

// TestValidateAcceptedPrefixRoundsTargetBranches drives the accepted-round
// validator directly for branches that cannot be produced end-to-end because
// BuildModelHistory/scan reject the same malformed fixture earlier: a stop
// final round, a non-consecutive attempt/round, and a non-complete received
// reply must all hit their specific clean-prefix refusal lines.
func TestValidateAcceptedPrefixRoundsTargetBranches(t *testing.T) {
	binding := cfTestBinding()
	segment := &lineageSegment{
		view:    journal.StreamView{ID: "stream-a", Kind: journal.KindRun, Scope: "scope-cf", RunID: "run-a", MessageID: "msg-a", State: journal.StateFailed},
		history: ModelHistory{Binding: binding, BindingPresent: true},
		binding: binding,
	}
	scan := &checkpointScan{}
	cases := []struct {
		name  string
		round ModelRound
		want  string
	}{
		{"stop final accepted round",
			ModelRound{Attempt: 1, Round: 0, Status: SignalStatusReceived, HistoryStatus: HistoryStatusComplete, Reason: "", FinishReason: "stop"},
			"accepted round 0 is not a tool-call continuation round"},
		{"non-consecutive attempt/round",
			ModelRound{Attempt: 3, Round: 2, Status: SignalStatusReceived, HistoryStatus: HistoryStatusComplete, Reason: "", FinishReason: "tool_calls"},
			"accepted round 0 attempt/round is not consecutive"},
		{"incomplete accepted round",
			ModelRound{Attempt: 1, Round: 0, Status: SignalStatusReceived, HistoryStatus: HistoryStatusIncomplete, Reason: "", FinishReason: "tool_calls"},
			"accepted round 0 is not a complete received reply"},
		{"accepted round with non-empty reason",
			ModelRound{Attempt: 1, Round: 0, Status: SignalStatusReceived, HistoryStatus: HistoryStatusComplete, Reason: "provider_error", FinishReason: "tool_calls"},
			"accepted round 0 is not a complete received reply"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := validateAcceptedPrefixRounds(segment, nil, []ModelRound{tc.round}, scan, 0, binding)
			cfErrorClass(t, err, ErrUncleanCheckpoint)
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateAcceptedPrefixRounds(%s) = %q; want branch text %q", tc.name, err.Error(), tc.want)
			}
		})
	}
}
