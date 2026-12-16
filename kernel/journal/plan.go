// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// AuditMeta is the fixed audit envelope of one projected fact.
type AuditMeta struct {
	Event       string
	Status      string
	Topic       string
	Source      string
	Destination string
	Priority    string
}

// ValidatedFact is one caller fact after closed-registry validation. Payload is
// the detached, normalized fact-plane object before journal injection.
type ValidatedFact struct {
	Kind     FactKind
	At       time.Time
	Payload  map[string]any
	Evidence []EvidenceRef
	Spec     FactSpec
}

// IsAudited reports whether the fact has an audit projection.
func (f ValidatedFact) IsAudited() bool { return f.Spec.Audit != nil }

// InjectsAuditEventID reports whether the journal must generate and inject an
// audit_event_id for this fact.
func (f ValidatedFact) InjectsAuditEventID() bool { return f.Spec.InjectAuditEventID }

// FinalFactPayload returns the exact committed fact-plane JSON: the normalized
// caller payload plus the journal-injected audit_event_id when required.
func (f ValidatedFact) FinalFactPayload(auditEventID string) ([]byte, error) {
	copied := make(map[string]any, len(f.Payload)+1)
	for key, value := range f.Payload {
		copied[key] = value
	}
	if f.Spec.InjectAuditEventID {
		if auditEventID == "" {
			return nil, fmt.Errorf("%w: fact %s requires an injected audit_event_id", ErrInvalid, f.Kind)
		}
		copied["audit_event_id"] = auditEventID
	}
	return canonicalJSON(copied)
}

// AuditProjection returns the fixed audit envelope and canonical projection
// payload bytes for a validated fact.
func (f ValidatedFact) AuditProjection(auditEventID string) (AuditMeta, []byte, error) {
	meta, payload, err := buildAuditPayload(f, auditEventID)
	if err != nil {
		return AuditMeta{}, nil, err
	}
	encoded, err := canonicalJSON(payload)
	if err != nil {
		return AuditMeta{}, nil, fmt.Errorf("%w: encode audit payload for %s: %w", ErrInvalid, f.Kind, err)
	}
	return meta, encoded, nil
}

// PrepareFacts validates a Record/OpenCase/AppendCaseTx fact list. Terminal
// facts and more than one InjectAuditEventID fact are refused.
func PrepareFacts(streamKind StreamKind, facts []FactDraft) ([]ValidatedFact, error) {
	return prepareFacts(streamKind, facts, false, false)
}

// ValidateStoredFact validates one fact reconstructed from stored or legacy
// data against the closed registry: kind, non-zero timestamp, fact-plane
// payload key set (including forbidden credential-shaped keys and structured
// semantics) and evidence refs. Terminal and start-only kinds are accepted
// because the caller is replaying stored history; state transitions remain the
// journal write contract's responsibility.
func ValidateStoredFact(kind FactKind, at time.Time, payload any, evidence []EvidenceRef) error {
	spec, ok := factRegistry[kind]
	if !ok {
		return fmt.Errorf("%w: unknown fact kind %q", ErrInvalid, kind)
	}
	_, err := prepareOne(spec.CountsAs, FactDraft{Kind: kind, At: at, Payload: payload, Evidence: evidence}, true, true)
	return err
}

func prepareFacts(streamKind StreamKind, facts []FactDraft, allowTerminal, allowStartOnly bool) ([]ValidatedFact, error) {
	if len(facts) == 0 {
		return nil, fmt.Errorf("%w: at least one fact is required", ErrInvalid)
	}
	out := make([]ValidatedFact, 0, len(facts))
	injected := 0
	for i, draft := range facts {
		fact, err := prepareOne(streamKind, draft, allowTerminal, allowStartOnly)
		if err != nil {
			return nil, fmt.Errorf("%w (fact %d)", err, i)
		}
		if fact.Spec.InjectAuditEventID {
			injected++
			if injected > 1 {
				return nil, fmt.Errorf("%w: at most one InjectAuditEventID fact is allowed per call", ErrInvalid)
			}
		}
		out = append(out, fact)
	}
	return out, nil
}

func prepareOne(streamKind StreamKind, draft FactDraft, allowTerminal, allowStartOnly bool) (ValidatedFact, error) {
	spec, ok := factRegistry[draft.Kind]
	if !ok {
		return ValidatedFact{}, fmt.Errorf("%w: unknown fact kind %q", ErrInvalid, draft.Kind)
	}
	if spec.CountsAs != streamKind {
		return ValidatedFact{}, fmt.Errorf("%w: fact %s does not belong to a %s stream", ErrInvalid, draft.Kind, streamKind)
	}
	if IsTerminalFact(draft.Kind) && !allowTerminal {
		return ValidatedFact{}, fmt.Errorf("%w: terminal fact %s is only allowed through Finish", ErrInvalid, draft.Kind)
	}
	if spec.StartOnly && !allowStartOnly {
		return ValidatedFact{}, fmt.Errorf("%w: fact %s is only allowed in StartSpec.First", ErrInvalid, draft.Kind)
	}
	if draft.At.IsZero() {
		return ValidatedFact{}, fmt.Errorf("%w: fact %s requires a non-zero at timestamp", ErrInvalid, draft.Kind)
	}
	payload, err := normalizePayload(draft.Kind, spec, draft.Payload)
	if err != nil {
		return ValidatedFact{}, err
	}
	evidence, err := validateEvidence(draft.Kind, spec, draft.Evidence)
	if err != nil {
		return ValidatedFact{}, err
	}
	return ValidatedFact{
		Kind: draft.Kind, At: draft.At, Payload: payload, Evidence: evidence, Spec: spec,
	}, nil
}

// PrepareStart validates the first facts of a run Start. input.accepted and
// run.started are both required and no state-changing fact may open a stream.
func PrepareStart(facts []FactDraft) ([]ValidatedFact, error) {
	validated, err := prepareFacts(KindRun, facts, false, true)
	if err != nil {
		return nil, err
	}
	inputIndex, startedIndex, inputCount, startedCount := -1, -1, 0, 0
	resumedIndex, resumedCount := -1, 0
	for i, fact := range validated {
		switch fact.Kind {
		case FactInputAccepted:
			inputCount++
			if inputIndex < 0 {
				inputIndex = i
			}
		case FactRunStarted:
			startedCount++
			if startedIndex < 0 {
				startedIndex = i
			}
		case FactRunResumed:
			resumedCount++
			if resumedIndex < 0 {
				resumedIndex = i
			}
		}
		if fact.Spec.ToState != "" {
			return nil, fmt.Errorf("%w: fact %s cannot be a Start fact", ErrInvalid, fact.Kind)
		}
		if _, err := ApplyFactState(KindRun, StateTurnStarted, fact); err != nil {
			return nil, err
		}
	}
	if inputCount != 1 || startedCount != 1 {
		return nil, fmt.Errorf("%w: Start requires exactly one input.accepted and one run.started", ErrInvalid)
	}
	if inputIndex > startedIndex {
		return nil, fmt.Errorf("%w: Start requires input.accepted before run.started", ErrInvalid)
	}
	if resumedCount > 1 {
		return nil, fmt.Errorf("%w: Start allows at most one run.resumed", ErrInvalid)
	}
	if resumedCount == 1 && resumedIndex < startedIndex {
		return nil, fmt.Errorf("%w: Start requires run.resumed after run.started", ErrInvalid)
	}
	return validated, nil
}

// PrepareCase validates the optional first facts of an OpenCase call.
func PrepareCase(facts []FactDraft) ([]ValidatedFact, error) {
	if len(facts) == 0 {
		return nil, nil
	}
	return PrepareFacts(KindCase, facts)
}

// PrepareOutcome builds the terminal fact for a Finish call. Unknown is
// reserved for the fenced recovery path (allowUnknown only inside the journal).
func PrepareOutcome(out Outcome, at time.Time, allowUnknown bool) (ValidatedFact, error) {
	kind, err := TerminalFactKind(out.Terminal)
	if err != nil {
		return ValidatedFact{}, err
	}
	if kind == FactRunUnknown && !allowUnknown {
		return ValidatedFact{}, fmt.Errorf("%w: unknown is only committed by fenced RecoverOpen", ErrInvalid)
	}
	payload := map[string]any{"reason": out.Reason, "summary": out.Summary}
	facts, err := prepareFacts(KindRun, []FactDraft{{
		Kind: kind, At: at, Payload: payload, Evidence: out.Evidence,
	}}, true, false)
	if err != nil {
		return ValidatedFact{}, err
	}
	return facts[0], nil
}

// PrepareUnknown builds the system run.unknown fact for RecoverOpen.
func PrepareUnknown(at time.Time) (ValidatedFact, error) {
	return PrepareOutcome(Outcome{
		Terminal: TerminalUnknown, Reason: "interrupted", Summary: "", OpKey: "system:recover-unknown",
	}, at, true)
}

// decodeJSONValue decodes exactly one JSON value using json.Number.
func decodeJSONValue(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return value, nil
}

// canonicalJSON renders v as canonical JSON: object keys sorted (encoding/json
// map ordering), numbers preserved as json.Number, no insignificant whitespace.
func canonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	generic, err := decodeJSONValue(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}

// CanonicalPayload normalizes committed jsonb payload text to the canonical
// byte form used at commit and projection time.
func CanonicalPayload(raw []byte) ([]byte, error) {
	value, err := decodeJSONValue(raw)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("journal: audit payload must be a JSON object")
	}
	return json.Marshal(object)
}

// sha256Hex returns the lowercase hex sha256 of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type digestFact struct {
	Kind     FactKind        `json:"kind"`
	At       string          `json:"at"`
	Payload  json.RawMessage `json:"payload"`
	Evidence []EvidenceRef   `json:"evidence,omitempty"`
}

func digestFacts(facts []ValidatedFact) ([]digestFact, error) {
	out := make([]digestFact, 0, len(facts))
	for _, fact := range facts {
		payload, err := canonicalJSON(fact.Payload)
		if err != nil {
			return nil, err
		}
		out = append(out, digestFact{
			Kind: fact.Kind, At: fact.At.UTC().Format(time.RFC3339Nano),
			Payload: payload, Evidence: fact.Evidence,
		})
	}
	return out, nil
}

func digestDescriptor(v any) string {
	raw, err := canonicalJSON(v)
	if err != nil {
		// All descriptor values are built from validated JSON values; an error
		// here is a programming error and yields a deterministic fallback.
		return sha256Hex([]byte(fmt.Sprintf("%v", v)))
	}
	return sha256Hex(raw)
}

// DigestRecord is the canonical request digest for a Record or AppendCaseTx.
func DigestRecord(facts []ValidatedFact) string {
	digests, err := digestFacts(facts)
	if err != nil {
		return digestDescriptor(facts)
	}
	return digestDescriptor(struct {
		Kind  string       `json:"kind"`
		Facts []digestFact `json:"facts"`
	}{Kind: "record", Facts: digests})
}

// DigestFinish is the canonical request digest for Finish. The journal clock
// and OpKey are deliberately excluded so an idempotent retry stays stable.
func DigestFinish(out Outcome) string {
	return digestDescriptor(struct {
		Kind     string        `json:"kind"`
		Terminal string        `json:"terminal"`
		Reason   string        `json:"reason"`
		Summary  string        `json:"summary"`
		Evidence []EvidenceRef `json:"evidence,omitempty"`
	}{Kind: "finish", Terminal: out.Terminal, Reason: out.Reason, Summary: out.Summary, Evidence: out.Evidence})
}

// DigestStop is the canonical request digest for RequestStop.
func DigestStop(operationID string) string {
	return digestDescriptor(struct {
		Kind        string `json:"kind"`
		OperationID string `json:"operation_id"`
	}{Kind: "stop", OperationID: operationID})
}

// DigestStart is the canonical request digest for Start.
func DigestStart(spec StartSpec, facts []ValidatedFact) string {
	digests, err := digestFacts(facts)
	if err != nil {
		return digestDescriptor(spec)
	}
	return digestDescriptor(struct {
		Kind               string       `json:"kind"`
		Scope              string       `json:"scope"`
		SessionID          string       `json:"session_id"`
		TurnID             string       `json:"turn_id"`
		RunID              string       `json:"run_id"`
		MessageID          string       `json:"message_id"`
		RequestOperationID string       `json:"request_operation_id"`
		InputOperationID   string       `json:"input_operation_id"`
		TraceID            string       `json:"trace_id,omitempty"`
		ParentSignalID     string       `json:"parent_signal_id,omitempty"`
		Facts              []digestFact `json:"facts"`
	}{
		Kind: "start", Scope: spec.Scope, SessionID: spec.SessionID, TurnID: spec.TurnID,
		RunID: spec.RunID, MessageID: spec.MessageID,
		RequestOperationID: spec.RequestOperationID, InputOperationID: spec.InputOperationID,
		TraceID: spec.Trace.ID, ParentSignalID: spec.Trace.ParentSignalID, Facts: digests,
	})
}

// DigestOpenCase is the canonical request digest for OpenCase.
func DigestOpenCase(spec CaseSpec, facts []ValidatedFact) string {
	digests, err := digestFacts(facts)
	if err != nil {
		return digestDescriptor(spec)
	}
	return digestDescriptor(struct {
		Kind           string       `json:"kind"`
		Scope          string       `json:"scope"`
		ExternalKey    string       `json:"external_key"`
		TraceID        string       `json:"trace_id,omitempty"`
		ParentSignalID string       `json:"parent_signal_id,omitempty"`
		Facts          []digestFact `json:"facts"`
	}{
		Kind: "open_case", Scope: spec.Scope, ExternalKey: spec.ExternalKey,
		TraceID: spec.Trace.ID, ParentSignalID: spec.Trace.ParentSignalID, Facts: digests,
	})
}
