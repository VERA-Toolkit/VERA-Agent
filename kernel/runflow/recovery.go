// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// Recovery bounds: the lineage walk and fact scan are bounded so a corrupt or
// hostile journal cannot make ContinueTurn read without limit.
const (
	maxLineageDepth  = 16
	maxLineageFacts  = 4096
	maxLineageRounds = 256
	maxLineageBytes  = 32 << 20
)

// boundedFactReader is the optional bounded read seam of the journal adapter.
// FactsPage returns at most limit facts after after and refuses (with
// journal.ErrTooLarge) a page whose payload bytes exceed maxBytes before any
// oversized payload is transferred. ContinueTurn fails closed when the
// journal adapter does not expose it: lineage reads are never an unbounded
// Facts(…, 0) scan.
type boundedFactReader interface {
	FactsPage(ctx context.Context, stream journal.StreamRef, after int64, limit int, maxBytes int64) ([]journal.Fact, bool, error)
}

func (s *Service) boundedFacts() (boundedFactReader, error) {
	reader, ok := s.journal.(boundedFactReader)
	if !ok {
		return nil, continueError(ErrRecoveryBound, "journal adapter does not support bounded fact reads")
	}
	return reader, nil
}

// readFactsPage maps the bounded reader's limit refusal onto ErrRecoveryBound.
func (s *Service) readFactsPage(ctx context.Context, ref journal.StreamRef, after int64, limit int, maxBytes int64) ([]journal.Fact, bool, error) {
	reader, err := s.boundedFacts()
	if err != nil {
		return nil, false, err
	}
	facts, more, err := reader.FactsPage(ctx, ref, after, limit, maxBytes)
	if err != nil {
		if errors.Is(err, journal.ErrTooLarge) {
			return nil, false, continueError(ErrRecoveryBound, "journal fact read exceeded the byte bound")
		}
		return nil, false, mapJournalError(err)
	}
	return facts, more, nil
}

// readStreamFactsBounded pages a whole stream while charging every page against
// the caller's shared fact and payload-byte budgets. No more than the remaining
// budget is ever requested from the adapter.
func (s *Service) readStreamFactsBounded(ctx context.Context, ref journal.StreamRef, factsBudget *int, bytesBudget *int64) ([]journal.Fact, error) {
	var out []journal.Fact
	var after int64
	for {
		if *factsBudget <= 0 || *bytesBudget <= 0 {
			return nil, continueError(ErrRecoveryBound, "run lineage exceeds the fact or byte bound")
		}
		limit := *factsBudget
		if limit > 128 {
			limit = 128
		}
		facts, more, err := s.readFactsPage(ctx, ref, after, limit, *bytesBudget)
		if err != nil {
			return nil, err
		}
		for _, fact := range facts {
			evidenceBytes := 0
			if len(fact.Evidence) > 0 {
				if raw, merr := json.Marshal(fact.Evidence); merr == nil {
					evidenceBytes = len(raw)
				}
			}
			// Charge payload and evidence bytes with the same accounting the
			// PostgreSQL FactsPage metadata check applies.
			*bytesBudget -= int64(len(fact.Payload) + evidenceBytes)
			*factsBudget--
			if *bytesBudget < 0 || *factsBudget < 0 {
				return nil, continueError(ErrRecoveryBound, "run lineage exceeds the fact or byte bound")
			}
		}
		out = append(out, facts...)
		if !more {
			return out, nil
		}
		if len(facts) == 0 {
			return nil, continueError(ErrRecoveryBound, "bounded fact reader made no progress")
		}
		after = facts[len(facts)-1].Seq
	}
}

// ContinueTurn rejection classes. Every refusal wraps ErrContinueRejected and
// one of the specific sentinels so callers classify with errors.Is.
var (
	ErrContinueRejected         = errors.New("runflow: run cannot be continued")
	ErrNotContinuable           = fmt.Errorf("%w: predecessor is not a recovered interrupted run", ErrContinueRejected)
	ErrUncleanCheckpoint        = fmt.Errorf("%w: predecessor is not at a clean checkpoint", ErrContinueRejected)
	ErrBindingMismatch          = fmt.Errorf("%w: run binding does not match the current host", ErrContinueRejected)
	ErrLegacyHistoryUnavailable = fmt.Errorf("%w: legacy or unusable controlled history", ErrContinueRejected)
	ErrLineageMismatch          = fmt.Errorf("%w: run lineage does not match committed facts", ErrContinueRejected)
	ErrRecoveryBound            = fmt.Errorf("%w: lineage bounds exceeded", ErrContinueRejected)
)

func continueError(class error, format string, args ...any) error {
	return fmt.Errorf("%w: %w: %s", ErrContinueRejected, class, fmt.Sprintf(format, args...))
}

// runResumedPayload is the committed run.resumed lineage fact.
type runResumedPayload struct {
	FromRunID        string `json:"from_run_id"`
	FromStreamID     string `json:"from_stream_id"`
	FromTerminalSeq  int64  `json:"from_terminal_seq"`
	FromRounds       int    `json:"from_rounds"`
	CheckpointDigest string `json:"checkpoint_digest"`
	BindingDigest    string `json:"binding_digest"`
	RootRunID        string `json:"root_run_id,omitempty"`
	// ResumeReason classifies the predecessor terminal this edge continues:
	// "interrupted" for the original C4 recovery and the closed retryable
	// failure reason for an explicit failed continue. Legacy facts missing the
	// key are interpreted as interrupted.
	ResumeReason string `json:"resume_reason,omitempty"`
	// LineageAttempt is the 1-based stream sequence within the logical run
	// lineage (root=1, successor=prefix streams+1). It is deliberately NOT
	// model.replied.attempt (the round index inside one stream). Legacy facts
	// missing the key are interpreted by position.
	LineageAttempt int `json:"lineage_attempt,omitempty"`
}

// lineageSegment is the pure-read projection of one predecessor run stream.
type lineageSegment struct {
	view        journal.StreamView
	facts       []journal.Fact
	history     ModelHistory
	resumed     *runResumedPayload
	text        string
	binding     ModelBinding
	inputSHA    string
	factsDigest string
}

// inputAcceptPayload is the decoded controlled input.accepted fact-plane
// payload. Pointer fields distinguish a missing legacy key from a present
// empty value (for example the empty reasoning_effort of a disabled run).
type inputAcceptPayload struct {
	Kind            *string `json:"kind"`
	Text            *string `json:"text"`
	HistorySchema   *string `json:"history_schema"`
	Model           *string `json:"model"`
	ProtocolVersion *string `json:"protocol_version"`
	ThinkingMode    *string `json:"thinking_mode"`
	ReasoningEffort *string `json:"reasoning_effort"`
	ToolDefsDigest  *string `json:"tool_defs_digest"`
	PromptVersion   *string `json:"prompt_version"`
	BindingDigest   *string `json:"binding_digest"`
}

// decodeControlledInput reads the persisted input text and binding of one run.
// A fact written before the controlled keys existed fails closed as legacy.
func decodeControlledInput(payload json.RawMessage) (string, ModelBinding, error) {
	var raw inputAcceptPayload
	if err := json.Unmarshal(payload, &raw); err != nil {
		return "", ModelBinding{}, continueError(ErrLineageMismatch, "input.accepted payload is malformed")
	}
	if raw.HistorySchema == nil || *raw.HistorySchema != ModelHistorySchemaV1 || !inputControlledPresent(raw) {
		return "", ModelBinding{}, continueError(ErrLegacyHistoryUnavailable, "input.accepted predates the controlled input binding")
	}
	if raw.Kind == nil || *raw.Kind != "body" || raw.Text == nil {
		return "", ModelBinding{}, continueError(ErrLegacyHistoryUnavailable, "input.accepted carries no admitted body text")
	}
	binding := ModelBinding{
		RequestedModel: *raw.Model, Protocol: *raw.ProtocolVersion,
		ThinkingMode: ThinkingMode(*raw.ThinkingMode), ReasoningEffort: ReasoningEffort(*raw.ReasoningEffort),
		ToolDefinitionsDigest: *raw.ToolDefsDigest, PromptVersion: *raw.PromptVersion,
	}
	if err := binding.Validate(); err != nil {
		return "", ModelBinding{}, continueError(ErrLineageMismatch, "persisted input binding is invalid: %v", err)
	}
	if binding.Digest() != *raw.BindingDigest {
		return "", ModelBinding{}, continueError(ErrLineageMismatch, "persisted input binding digest does not match")
	}
	return *raw.Text, binding, nil
}

// inputControlledPresent reports whether every controlled input binding key is
// present on the decoded payload.
func inputControlledPresent(raw inputAcceptPayload) bool {
	return raw.Text != nil && raw.Model != nil && raw.ProtocolVersion != nil &&
		raw.ThinkingMode != nil && raw.ReasoningEffort != nil && raw.ToolDefsDigest != nil &&
		raw.PromptVersion != nil && raw.BindingDigest != nil
}

// parseRunResumed extracts the optional run.resumed Start fact. It is only
// legal as the third opening fact, after input.accepted and run.started.
func parseRunResumed(facts []journal.Fact) (*runResumedPayload, error) {
	for i, fact := range facts {
		if fact.Kind != journal.FactRunResumed {
			continue
		}
		if i != 2 {
			return nil, continueError(ErrLineageMismatch, "run.resumed is not the third opening fact")
		}
		var payload runResumedPayload
		if err := json.Unmarshal(fact.Payload, &payload); err != nil {
			return nil, continueError(ErrLineageMismatch, "run.resumed payload is malformed")
		}
		if payload.FromRunID == "" || payload.FromStreamID == "" || payload.FromTerminalSeq < 1 ||
			payload.FromRounds < 0 || payload.CheckpointDigest == "" || payload.BindingDigest == "" {
			return nil, continueError(ErrLineageMismatch, "run.resumed payload is incomplete")
		}
		if payload.ResumeReason != "" && payload.ResumeReason != resumeReasonInterrupted && !isRetryableRunFailure(payload.ResumeReason) {
			return nil, continueError(ErrLineageMismatch, "run.resumed resume_reason is not a closed interrupt or retryable failure reason")
		}
		if payload.LineageAttempt < 0 || payload.LineageAttempt > maxLineageDepth {
			return nil, continueError(ErrRecoveryBound, "run.resumed lineage_attempt is out of bounds")
		}
		return &payload, nil
	}
	return nil, nil
}

// buildLineageSegment projects one predecessor stream from its committed facts.
func buildLineageSegment(view journal.StreamView, facts []journal.Fact) (*lineageSegment, error) {
	if len(facts) < 2 || facts[0].Kind != journal.FactInputAccepted || facts[1].Kind != journal.FactRunStarted {
		return nil, continueError(ErrLineageMismatch, "run stream does not open with input.accepted and run.started")
	}
	if len(facts) > maxLineageFacts {
		return nil, continueError(ErrRecoveryBound, "run stream has too many facts")
	}
	text, binding, err := decodeControlledInput(facts[0].Payload)
	if err != nil {
		return nil, err
	}
	history, err := BuildModelHistory(view, facts)
	if err != nil {
		if errors.Is(err, ErrModelHistoryUnavailable) || errors.Is(err, ErrInvalid) {
			if view.State == journal.StateFailed {
				// A failed stream's malformed controlled history is not a
				// clean checkpoint (R05/R29/R30): refuse it with the closed
				// unclean-checkpoint class before any retry eligibility runs.
				return nil, continueError(ErrUncleanCheckpoint, "failed stream controlled history is malformed: %v", err)
			}
			return nil, continueError(ErrLineageMismatch, "model history is invalid: %v", err)
		}
		return nil, err
	}
	if history.Legacy {
		if !(len(history.Rounds) == 0 && zeroRoundPreDispatch(facts)) {
			return nil, continueError(ErrLegacyHistoryUnavailable, "run stream has legacy or unavailable model history")
		}
		history.Legacy = false
	}
	for _, round := range history.Rounds {
		if round.Legacy {
			return nil, continueError(ErrLegacyHistoryUnavailable, "model round predates the controlled history schema")
		}
	}
	if history.BindingPresent && history.Binding != binding {
		return nil, continueError(ErrBindingMismatch, "model round binding differs from the input binding")
	}
	resumed, err := parseRunResumed(facts)
	if err != nil {
		return nil, err
	}
	factsDigest, err := lineageFactsDigest(facts)
	if err != nil {
		return nil, continueError(ErrLineageMismatch, "committed facts cannot be canonicalized: %v", err)
	}
	return &lineageSegment{
		view: view, facts: facts, history: history, resumed: resumed, text: text, binding: binding,
		inputSHA: sha256Digest([]byte(text)), factsDigest: factsDigest,
	}, nil
}

// zeroRoundPreDispatch reports whether a zero-round stream only carries the
// opening facts and an optional message.started before its terminal unknown:
// a crash before any model.dispatched is a legal clean pre-dispatch boundary.
func zeroRoundPreDispatch(facts []journal.Fact) bool {
	for i, fact := range facts {
		switch fact.Kind {
		case journal.FactInputAccepted, journal.FactRunStarted, journal.FactRunResumed:
		case journal.FactMessageStarted:
		case journal.FactRunUnknown:
			if i != len(facts)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// loadLineage resolves the predecessor chain of fromRunID by committed facts,
// following each successor's run.resumed back to its root. It is a pure read.
func (s *Service) loadLineage(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, fromRunID RunID) ([]*lineageSegment, error) {
	ref, err := s.journal.RunStream(ctx, scope, fromRunID)
	if err != nil {
		if errors.Is(err, journal.ErrNotFound) {
			return nil, continueError(ErrNotContinuable, "predecessor run does not exist")
		}
		return nil, mapJournalError(err)
	}
	seen := make(map[string]bool)
	var reversed []*lineageSegment
	factsBudget, bytesBudget := maxLineageFacts, int64(maxLineageBytes)
	for depth := 0; ; depth++ {
		if depth >= maxLineageDepth {
			return nil, continueError(ErrRecoveryBound, "run lineage exceeds the depth bound")
		}
		view, err := s.journal.Get(ctx, ref)
		if err != nil {
			if errors.Is(err, journal.ErrNotFound) {
				return nil, continueError(ErrLineageMismatch, "lineage stream does not exist")
			}
			return nil, mapJournalError(err)
		}
		if view.Kind != journal.KindRun || view.Scope != string(scope) {
			return nil, continueError(ErrLineageMismatch, "lineage stream is not a run of the trusted scope")
		}
		if view.SessionID != string(session) {
			return nil, continueError(ErrLineageMismatch, "lineage stream belongs to another session")
		}
		if seen[view.ID] {
			return nil, continueError(ErrLineageMismatch, "run lineage contains a cycle")
		}
		seen[view.ID] = true
		facts, err := s.readStreamFactsBounded(ctx, ref, &factsBudget, &bytesBudget)
		if err != nil {
			return nil, err
		}
		segment, err := buildLineageSegment(view, facts)
		if err != nil {
			return nil, err
		}
		reversed = append(reversed, segment)
		if segment.resumed == nil {
			break
		}
		ref = journal.StreamRef{Kind: journal.KindRun, ID: segment.resumed.FromStreamID}
	}
	segments := make([]*lineageSegment, len(reversed))
	for i := range reversed {
		segments[len(reversed)-1-i] = reversed[i]
	}
	return segments, nil
}

// sha256Digest returns the "sha256:<hex>" digest of b.
func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// canonicalJSONBytes decodes one JSON value preserving numbers and re-encodes
// it canonically (map keys sorted by encoding/json).
func canonicalJSONBytes(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

type lineageDigestFact struct {
	Seq     int64  `json:"seq"`
	Kind    string `json:"kind"`
	At      string `json:"at"`
	Payload string `json:"payload"`
}

// lineageFactsDigest is the stable sha256 of one stream's committed facts.
func lineageFactsDigest(facts []journal.Fact) (string, error) {
	entries := make([]lineageDigestFact, 0, len(facts))
	for _, fact := range facts {
		payload, err := canonicalJSONBytes(fact.Payload)
		if err != nil {
			return "", err
		}
		entries = append(entries, lineageDigestFact{
			Seq: fact.Seq, Kind: string(fact.Kind),
			At: fact.At.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"), Payload: string(payload),
		})
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return "", err
	}
	return sha256Digest(raw), nil
}

type lineageCheckpointStream struct {
	StreamID    string `json:"stream_id"`
	RunID       string `json:"run_id"`
	LastSeq     int64  `json:"last_seq"`
	TerminalSeq int64  `json:"terminal_seq"`
	Rounds      int    `json:"rounds"`
	FactsSHA256 string `json:"facts_sha256"`
}

type lineageCheckpointDocument struct {
	Version        string                    `json:"version"`
	InputSHA256    string                    `json:"input_sha256"`
	BindingDigest  string                    `json:"binding_digest"`
	Rounds         int                       `json:"rounds"`
	TipRunID       string                    `json:"tip_run_id"`
	TipStreamID    string                    `json:"tip_stream_id"`
	TipTerminalSeq int64                     `json:"tip_terminal_seq"`
	Streams        []lineageCheckpointStream `json:"streams"`
}

// lineageCheckpointDigest pins the complete committed history prefix of segs
// (root..tip): every stream's facts digest, identity and terminal sequence, the
// admitted input digest, the binding digest and the accumulated round count.
func lineageCheckpointDigest(segments []*lineageSegment) string {
	if len(segments) == 0 {
		return ""
	}
	doc := lineageCheckpointDocument{
		Version: "vera.run-checkpoint/v1", InputSHA256: segments[0].inputSHA,
		BindingDigest: segments[0].binding.Digest(),
		Streams:       make([]lineageCheckpointStream, 0, len(segments)),
	}
	for _, segment := range segments {
		doc.Rounds += len(segment.history.Rounds)
		doc.Streams = append(doc.Streams, lineageCheckpointStream{
			StreamID: segment.view.ID, RunID: segment.view.RunID,
			LastSeq: segment.view.LastSeq, TerminalSeq: segment.view.TerminalSeq,
			Rounds: len(segment.history.Rounds), FactsSHA256: segment.factsDigest,
		})
	}
	tip := segments[len(segments)-1]
	doc.TipRunID, doc.TipStreamID, doc.TipTerminalSeq = tip.view.RunID, tip.view.ID, tip.view.TerminalSeq
	raw, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	return sha256Digest(raw)
}
