// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// FactSpec declares one closed-registry fact kind: which stream it belongs to,
// the states it may be appended in, the state it moves to (empty means it is
// not a transition), its fact-plane payload keys, evidence requirement and the
// audit projection mapping.
type FactSpec struct {
	CountsAs    StreamKind
	WireVisible bool
	// WireEvent is the contracts-owned run event wire spelling when this fact
	// has a run-event read-face representation (empty for audit-only/case facts).
	WireEvent contracts.EventType
	// StartOnly facts may only be submitted in StartSpec.First. Record,
	// OpenCase and AppendCaseTx refuse them, so the two opening facts can
	// never be replayed into an already-open stream.
	StartOnly          bool
	FromStates         []State
	ToState            State
	RequiresEvidence   bool
	FactKeys           []string
	InjectAuditEventID bool
	Audit              *AuditSpec
}

// AuditSpec maps one fact kind onto its persisted audit projection. Event,
// Status, Topic, Source and Destination are the fixed envelope values; a
// variable status kind leaves Status empty and expects a "status" key in the
// fact payload (policy.decision derives it from "decision"). Keys is the closed
// set of every projected payload key, including "event", "status" and, when
// injected, "audit_event_id". Builder output never contains a key outside Keys.
type AuditSpec struct {
	Event       string
	Status      string
	Topic       string
	Source      string
	Destination string
	Keys        []string
}

const (
	auditPriority = "P1"
	projectorKind = "signal_log"
)

// runTransitions is the single run state transition table.
var runTransitions = map[State][]State{
	StateTurnStarted: {StateStreaming, StateStopping, StateFailed, StateUnknown},
	StateStreaming:   {StateStopping, StateCompleted, StateFailed, StateUnknown},
	StateStopping:    {StateCompleted, StateStopped, StateFailed, StateUnknown},
}

var factRegistry = map[FactKind]FactSpec{
	FactInputAccepted: {
		CountsAs: KindRun, WireVisible: false, StartOnly: true,
		FactKeys: []string{
			"kind", "content_length", "content_sha256",
			// Controlled input binding and text (C4). Fact-plane only: the
			// AuditSpec.Keys below is unchanged, so the admitted text and the
			// model/protocol/thinking/tool binding never reach signal_log,
			// run_events or the client wire.
			"text", "history_schema", "model", "protocol_version", "thinking_mode",
			"reasoning_effort", "tool_defs_digest", "prompt_version", "binding_digest",
		},
		Audit: &AuditSpec{
			Event: "client_input_accepted", Status: "accepted", Topic: "input",
			Source: "client", Destination: "vera-agent",
			Keys: []string{"event", "status", "kind", "content_length"},
		},
	},
	FactRunResumed: {
		CountsAs: KindRun, WireVisible: false, StartOnly: true,
		FromStates: []State{StateTurnStarted},
		FactKeys: []string{
			"from_run_id", "from_stream_id", "from_terminal_seq", "from_rounds",
			"checkpoint_digest", "binding_digest", "root_run_id",
			// Optional lineage-edge classification (SL2-a explicit continue):
			// the normalized predecessor terminal reason and the 1-based stream
			// sequence in the logical run lineage. Legacy facts without either
			// key remain valid and are interpreted as interrupted / by position.
			"resume_reason", "lineage_attempt",
		},
		// Lineage is fact-plane only: no audit projection and no wire event.
		Audit: nil,
	},
	FactRunStarted: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventTurnStarted, StartOnly: true,
		Audit: &AuditSpec{
			Event: "turn_started", Status: "started", Topic: "turn",
			Source: "vera-agent", Destination: "vera-agent",
			Keys: []string{"event", "status"},
		},
	},
	FactMessageStarted: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventMessageStarted,
		FromStates: []State{StateTurnStarted}, ToState: StateStreaming,
		FactKeys: []string{"message_id"},
	},
	FactMessageDelta: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventMessageDelta,
		FromStates: []State{StateStreaming, StateStopping},
		FactKeys:   []string{"message_id", "text"},
		// S5: message deltas are never projected; body text stays on the fact plane.
		Audit: nil,
	},
	FactMessageCompleted: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventMessageCompleted,
		FromStates: []State{StateStreaming, StateStopping},
		FactKeys:   []string{"message_id", "digest", "length", "text"},
		Audit: &AuditSpec{
			Event: "message_completed", Status: "completed", Topic: "turn",
			Source: "vera-agent", Destination: "vera-agent",
			Keys: []string{"event", "status", "content_length", "content_sha256"},
		},
	},
	FactModelDispatched: {
		CountsAs: KindRun, WireVisible: false,
		FromStates: []State{StateTurnStarted, StateStreaming},
		// binding is the immutable run model binding (requested model,
		// protocol, thinking mode/effort, host tool-definition digest). It is
		// fact-plane only and never projected into AuditSpec/signal_log.
		FactKeys: []string{"attempt", "binding"},
		Audit: &AuditSpec{
			Event: "router_dispatch", Status: "dispatched", Topic: "model",
			Source: "vera-agent", Destination: "vera-router",
			Keys: []string{"event", "status", "attempt"},
		},
	},
	FactModelReplied: {
		CountsAs: KindRun, WireVisible: false,
		FromStates: []State{StateTurnStarted, StateStreaming, StateStopping},
		FactKeys: []string{
			"status", "reason", "attempt", "duration_ms", "content_length", "content_sha256",
			// Controlled per-round model history (C1/C4/C9). These keys stay
			// on the non-wire fact plane: AuditSpec.Keys below is unchanged
			// and selects only bounded metadata, so reasoning/content/tool
			// arguments never reach signal_log, run_events or Client payloads.
			"history_schema", "message_id", "round", "content", "finish_reason",
			"history_status",
			"tool_calls", "reasoning_content", "reasoning_state", "reasoning_provenance",
			"usage_status", "usage", "binding", "served_model", "system_fingerprint",
			// Optional bounded unknown-response-field diagnostics on a
			// failed/interrupted round: metadata only (path/length/sha256).
			// Fact-plane only: AuditSpec.Keys below is unchanged, so diagnostics
			// never reach signal_log, run_events or Client payloads.
			"diagnostics",
		},
		Audit: &AuditSpec{
			Event: "provider_reply", Status: "", Topic: "model",
			Source: "vera-router", Destination: "vera-agent",
			Keys: []string{
				"event", "status", "attempt", "duration_ms", "reason",
				"content_length", "content_sha256",
			},
		},
	},
	FactToolCallIntent: {
		CountsAs: KindRun, WireVisible: false,
		FromStates: []State{StateStreaming, StateStopping},
		FactKeys: []string{
			"tool_call_id", "tool", "tool_version", "fingerprint",
			"proposal_version", "permit_version",
		},
	},
	FactToolCallSettled: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventToolCallSettled,
		FromStates: []State{StateStreaming, StateStopping},
		FactKeys: []string{
			"tool_call_id", "tool", "tool_version", "fingerprint", "proposal_version",
			"permit_version", "tool_disposition", "reason", "output_ref", "output_bytes",
			"batch_id", "partial", "result",
			// Fact-plane capability evidence (optional; never projected into
			// AuditSpec/signal_log). It binds the settled call to the exact
			// capability identity and decision without changing the wire event.
			"capability",
		},
	},
	FactToolBatchSettled: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventToolBatchSettled,
		FromStates: []State{StateStreaming, StateStopping},
		FactKeys:   []string{"batch_id", "round", "calls", "executed", "partial", "dispositions"},
	},
	FactContextCompacted: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventContextCompacted,
		FromStates: []State{StateStreaming, StateStopping},
		FactKeys: []string{
			"session_id", "turn_id", "kind", "duration_ms", "content_length", "content_sha256",
			"model", "prompt_tokens", "completion_tokens", "total_tokens", "segment",
			// Wire read-face payload carried by the same fact (the audit
			// projection only selects the bounded metadata keys above).
			"outcome", "prefix_hash", "snapshot_bytes",
		},
		Audit: &AuditSpec{
			Event: "context_compacted", Status: "completed", Topic: "context",
			Source: "vera-agent", Destination: "vera-agent",
			Keys: []string{
				"event", "status", "session_id", "turn_id", "kind", "duration_ms",
				"content_length", "content_sha256", "model",
				"prompt_tokens", "completion_tokens", "total_tokens",
			},
		},
	},
	FactContextCompactionFailed: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventContextCompactionFailed,
		FromStates: []State{StateStreaming, StateStopping},
		FactKeys:   []string{"session_id", "turn_id", "reason", "duration_ms", "outcome"},
		Audit: &AuditSpec{
			Event: "context_compaction_failed", Status: "failed", Topic: "context",
			Source: "vera-agent", Destination: "vera-agent",
			Keys: []string{
				"event", "status", "reason", "session_id", "turn_id", "duration_ms",
			},
		},
	},
	FactRunStopping: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventTurnStopping,
		FromStates: []State{StateTurnStarted, StateStreaming}, ToState: StateStopping,
		Audit: &AuditSpec{
			Event: "turn_stopping", Status: "stopping", Topic: "turn",
			Source: "vera-agent", Destination: "vera-agent",
			Keys: []string{"event", "status"},
		},
	},
	FactRunCompleted: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventTurnCompleted,
		FromStates: []State{StateStreaming, StateStopping}, ToState: StateCompleted,
		FactKeys: []string{"reason", "summary"},
		Audit: &AuditSpec{
			Event: "turn_completed", Status: "completed", Topic: "turn",
			Source: "vera-agent", Destination: "vera-client",
			Keys: []string{"event", "status", "reason"},
		},
	},
	FactRunStopped: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventTurnStopped,
		FromStates: []State{StateStopping}, ToState: StateStopped,
		FactKeys: []string{"reason", "summary"},
		Audit: &AuditSpec{
			Event: "turn_interrupted", Status: "interrupted", Topic: "turn",
			Source: "vera-agent", Destination: "vera-client",
			Keys: []string{"event", "status", "reason"},
		},
	},
	FactRunFailed: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventTurnFailed,
		FromStates: []State{StateTurnStarted, StateStreaming, StateStopping}, ToState: StateFailed,
		FactKeys: []string{"reason", "summary"},
		Audit: &AuditSpec{
			Event: "turn_failed", Status: "failed", Topic: "turn",
			Source: "vera-agent", Destination: "vera-client",
			Keys: []string{"event", "status", "reason"},
		},
	},
	FactRunUnknown: {
		CountsAs: KindRun, WireVisible: true, WireEvent: contracts.EventTurnUnknown,
		FromStates: []State{StateTurnStarted, StateStreaming, StateStopping}, ToState: StateUnknown,
		FactKeys: []string{"reason", "summary"},
		Audit: &AuditSpec{
			Event: "turn_unknown", Status: "unknown", Topic: "turn",
			Source: "vera-agent", Destination: "vera-client",
			Keys: []string{"event", "status", "reason"},
		},
	},
	FactPolicyDecision: {
		CountsAs: KindCase, WireVisible: false,
		FactKeys: []string{
			"decision_id", "capability_ref", "capability_digest", "tool", "decision",
			"code", "axis", "target", "scope", "escalation", "enforcement", "tiers",
		},
		InjectAuditEventID: true,
		Audit: &AuditSpec{
			Event: "execution_policy_decision", Status: "", Topic: "execution-policy",
			Source: "vera-agent", Destination: "vera-agent",
			Keys: []string{
				"event", "status", "decision", "code", "axis", "tool", "target", "scope",
				"audit_event_id", "escalation", "enforcement", "tiers",
			},
		},
	},
	FactPolicyTierDeclared: {
		CountsAs: KindCase, WireVisible: false,
		FactKeys:           []string{"scope", "tiers"},
		InjectAuditEventID: true,
		Audit: &AuditSpec{
			Event: "execution_policy_tier_declared", Status: "declared",
			Topic: "execution-policy", Source: "vera-agent", Destination: "vera-agent",
			Keys: []string{"event", "status", "scope", "audit_event_id", "tiers"},
		},
	},
	// ControlledChange task lifecycle (EJ-3). These facts are the durable
	// authority of the M3 case stream; the task/gate/evidence/review tables are
	// same-transaction domain projections of the same transaction.
	FactTaskOpened: {
		CountsAs: KindCase, WireVisible: false,
		FactKeys: []string{
			"schema_version", "task_id", "generation", "scope", "target_repo", "repo_ref",
			"baseline_commit", "write_set", "write_set_digest", "tiers", "state",
			"opened_at", "closed_at", "latest_run_id", "latest_operation_id", "gate",
			"trace_id",
			// Optional persisted worktree locator and synthetic run session (C4).
			// Old task.opened payloads lack them and read as empty (unavailable).
			"worktree_dir", "run_session_id",
		},
	},
	FactTaskClosed: {
		CountsAs: KindCase, WireVisible: false,
		FactKeys: []string{"task_id", "generation", "closed_at", "reason"},
	},
	FactGateTransitioned: {
		CountsAs: KindCase, WireVisible: false,
		FactKeys: []string{"task_id", "generation", "run_id", "operation_id", "gate", "at"},
	},
	FactEvidenceRecorded: {
		CountsAs: KindCase, WireVisible: false,
		RequiresEvidence: true,
		FactKeys: []string{
			"task_id", "generation", "sequence", "kind", "digest", "record_sha256",
			"recorded_at",
		},
	},
	FactReviewDecided: {
		CountsAs: KindCase, WireVisible: false,
		RequiresEvidence: true,
		FactKeys: []string{
			"schema_version", "task_id", "generation", "operation_id", "decision_id",
			"candidate", "decision", "record_sha256", "evidence_sha256", "evidence_refs",
			"bound", "recorded_at",
		},
	},
}

// Spec returns the registry declaration for kind.
func Spec(kind FactKind) (FactSpec, bool) {
	spec, ok := factRegistry[kind]
	return spec, ok
}

// FactKinds returns every registered fact kind in stable sorted order.
func FactKinds() []FactKind {
	kinds := make([]FactKind, 0, len(factRegistry))
	for kind := range factRegistry {
		kinds = append(kinds, kind)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	return kinds
}

// IsTerminalFact reports whether kind is one of the four run terminal facts.
func IsTerminalFact(kind FactKind) bool {
	switch kind {
	case FactRunCompleted, FactRunStopped, FactRunFailed, FactRunUnknown:
		return true
	default:
		return false
	}
}

// TerminalFactKind maps an Outcome terminal state to its fact kind.
func TerminalFactKind(terminal string) (FactKind, error) {
	switch terminal {
	case TerminalCompleted:
		return FactRunCompleted, nil
	case TerminalStopped:
		return FactRunStopped, nil
	case TerminalFailed:
		return FactRunFailed, nil
	case TerminalUnknown:
		return FactRunUnknown, nil
	default:
		return "", fmt.Errorf("%w: unknown terminal outcome %q", ErrInvalid, terminal)
	}
}

// TerminalStateOf maps a terminal fact kind to its state.
func TerminalStateOf(kind FactKind) (State, bool) {
	switch kind {
	case FactRunCompleted:
		return StateCompleted, true
	case FactRunStopped:
		return StateStopped, true
	case FactRunFailed:
		return StateFailed, true
	case FactRunUnknown:
		return StateUnknown, true
	default:
		return "", false
	}
}

// transitionAllowed reports whether from may legally move to to.
func transitionAllowed(from, to State) bool {
	for _, next := range runTransitions[from] {
		if next == to {
			return true
		}
	}
	return false
}

// stateFromAllowed reports whether current is permitted by the spec's
// FromStates (an empty list means any active run state).
func stateFromAllowed(spec FactSpec, current State) bool {
	if len(spec.FromStates) == 0 {
		return current.Active()
	}
	for _, from := range spec.FromStates {
		if from == current {
			return true
		}
	}
	return false
}

// ApplyFactState validates one fact against the stream kind and current state
// and returns the resulting state.
func ApplyFactState(streamKind StreamKind, current State, fact ValidatedFact) (State, error) {
	spec := fact.Spec
	if spec.CountsAs != streamKind {
		return current, fmt.Errorf("%w: fact %s does not belong to a %s stream", ErrInvalid, fact.Kind, streamKind)
	}
	if streamKind == KindCase {
		if spec.ToState != "" {
			return current, fmt.Errorf("%w: case fact %s cannot transition state", ErrInvalid, fact.Kind)
		}
		return current, nil
	}
	if current.Terminal() {
		return current, ErrAlreadyTerminal
	}
	if IsTerminalFact(fact.Kind) {
		return current, fmt.Errorf("%w: terminal fact %s requires Finish", ErrInvalid, fact.Kind)
	}
	if !stateFromAllowed(spec, current) {
		return current, fmt.Errorf("%w: fact %s is not allowed in state %s", ErrInvalid, fact.Kind, current)
	}
	if spec.ToState == "" {
		return current, nil
	}
	if spec.ToState == current || !transitionAllowed(current, spec.ToState) {
		return current, fmt.Errorf("%w: transition %s -> %s (%s) is not allowed", ErrInvalid, current, spec.ToState, fact.Kind)
	}
	return spec.ToState, nil
}

// ValidateFinishState checks whether current may move to the terminal fact kind.
func ValidateFinishState(current State, kind FactKind) error {
	spec, ok := factRegistry[kind]
	if !ok || !IsTerminalFact(kind) {
		return fmt.Errorf("%w: %s is not a terminal fact", ErrInvalid, kind)
	}
	if !current.Active() {
		return ErrAlreadyTerminal
	}
	if !stateFromAllowed(spec, current) || !transitionAllowed(current, spec.ToState) {
		return fmt.Errorf("%w: cannot finish from state %s with %s", ErrInvalid, current, kind)
	}
	return nil
}

// forbiddenFactKeys are credential-shaped fact-plane keys that are refused
// everywhere, independent of the per-kind closed key set.
var forbiddenFactKeys = map[string]bool{
	"password": true, "passwd": true, "secret": true, "api_key": true, "apikey": true,
	"authorization": true, "credential": true, "credentials": true, "private_key": true,
	"client_secret": true, "api_secret": true, "access_token": true, "refresh_token": true,
	"bearer_token": true,
}

// isForbiddenFactKey reports whether a fact-plane key may never be submitted.
func isForbiddenFactKey(key string) bool {
	lower := strings.ToLower(key)
	if forbiddenFactKeys[lower] {
		return true
	}
	return strings.Contains(lower, "password") || strings.Contains(lower, "secret")
}

// normalizePayload validates the fact-plane payload of kind and returns a
// detached JSON object with normalized numbers. Caller-supplied audit_event_id
// is refused when non-empty and otherwise dropped.
func normalizePayload(kind FactKind, spec FactSpec, raw any) (map[string]any, error) {
	if raw == nil {
		return map[string]any{}, nil
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: fact %s payload is not JSON encodable: %w", ErrInvalid, kind, err)
	}
	decoded, err := decodeJSONValue(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: fact %s payload is not valid JSON: %w", ErrInvalid, kind, err)
	}
	object, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: fact %s payload must be a JSON object", ErrInvalid, kind)
	}
	allowed := make(map[string]bool, len(spec.FactKeys))
	for _, key := range spec.FactKeys {
		allowed[key] = true
	}
	for key, value := range object {
		if key == "audit_event_id" {
			if value != nil && value != "" {
				return nil, fmt.Errorf("%w: fact %s payload must not carry audit_event_id", ErrInvalid, kind)
			}
			delete(object, key)
			continue
		}
		if isForbiddenFactKey(key) {
			return nil, fmt.Errorf("%w: fact %s payload key %q is a forbidden credential-shaped key", ErrInvalid, kind, key)
		}
		if !allowed[key] {
			return nil, fmt.Errorf("%w: fact %s payload key %q is not in the fact-plane key set", ErrInvalid, kind, key)
		}
	}
	if err := scanForbiddenKeys(object); err != nil {
		return nil, fmt.Errorf("%w: fact %s payload: %w", ErrInvalid, kind, err)
	}
	if err := validateFactSemantics(kind, object); err != nil {
		return nil, err
	}
	return object, nil
}

// validateFactSemantics applies the contracts-owned structured fact checks
// that cannot be expressed by the flat key set alone.
func validateFactSemantics(kind FactKind, payload map[string]any) error {
	switch kind {
	case FactRunResumed:
		return validateRunResumedSemantics(payload)
	case FactModelReplied:
		return validateModelRepliedDiagnostics(payload)
	case FactPolicyDecision:
	default:
		return nil
	}
	rawRef, ok := payload["capability_ref"]
	if !ok {
		return fmt.Errorf("%w: policy.decision requires capability_ref", ErrInvalid)
	}
	encoded, err := json.Marshal(rawRef)
	if err != nil {
		return fmt.Errorf("%w: capability_ref is not JSON encodable: %v", ErrInvalid, err)
	}
	var ref contracts.CapabilityToolRef
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ref); err != nil {
		return fmt.Errorf("%w: capability_ref does not match contracts.CapabilityToolRef: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: capability_ref has trailing data", ErrInvalid)
	}
	if err := ref.Validate(); err != nil {
		return fmt.Errorf("%w: capability_ref: %v", ErrInvalid, err)
	}
	digest, _ := payload["capability_digest"].(string)
	if digest == "" || digest != ref.Digest {
		return fmt.Errorf("%w: capability_digest must equal capability_ref.digest", ErrInvalid)
	}
	if rawTool, present := payload["tool"]; present {
		tool, ok := rawTool.(string)
		if !ok || tool != ref.ToolName {
			return fmt.Errorf("%w: tool must equal capability_ref.tool_name", ErrInvalid)
		}
	}
	if decision, _ := payload["decision"].(string); decision == "" {
		return fmt.Errorf("%w: policy.decision requires a non-empty decision", ErrInvalid)
	}
	return nil
}

const (
	maxModelRepliedDiagnostics    = 16
	maxModelRepliedDiagnosticPath = 256
	modelRepliedDiagnosticSHA256  = 64
)

// validateModelRepliedDiagnostics enforces the optional bounded shape of the
// response-field diagnostics carried by model.replied. The key is absent on
// legacy facts and on every failure without validated diagnostics; when
// present it must be an array of exactly {path,length,sha256} objects inside
// the same bounds the adapter validates. Raw field values are never allowed.
func validateModelRepliedDiagnostics(payload map[string]any) error {
	raw, present := payload["diagnostics"]
	if !present {
		return nil
	}
	diagnostics, ok := raw.([]any)
	if !ok {
		return fmt.Errorf("%w: model.replied diagnostics must be an array", ErrInvalid)
	}
	if len(diagnostics) > maxModelRepliedDiagnostics {
		return fmt.Errorf("%w: model.replied diagnostics count %d exceeds the bound", ErrInvalid, len(diagnostics))
	}
	for i, item := range diagnostics {
		if err := validateModelRepliedDiagnostic(item); err != nil {
			return fmt.Errorf("%w: model.replied diagnostics[%d] %v", ErrInvalid, i, err)
		}
	}
	return nil
}

func validateModelRepliedDiagnostic(item any) error {
	object, ok := item.(map[string]any)
	if !ok {
		return errors.New("must be an object")
	}
	if len(object) != 3 {
		return errors.New("must carry exactly path, length and sha256")
	}
	path, ok := object["path"].(string)
	if !ok || path == "" || len(path) > maxModelRepliedDiagnosticPath {
		return errors.New("has an invalid path")
	}
	if _, ok := nonNegativeInteger(object["length"]); !ok {
		return errors.New("has an invalid length")
	}
	sha, ok := object["sha256"].(string)
	if !ok || !isLowerHexModelRepliedSHA256(sha) {
		return errors.New("has an invalid sha256")
	}
	return nil
}

func isLowerHexModelRepliedSHA256(value string) bool {
	if len(value) != modelRepliedDiagnosticSHA256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// validateRunResumedSemantics checks the bounded shape of the run.resumed
// lineage fact: UUID identities, non-negative counts and sha256 digests. The
// lineage consistency itself (predecessor stream, checkpoint, binding) is
// verified by runflow from committed facts before any successor is started.
func validateRunResumedSemantics(payload map[string]any) error {
	for _, key := range []string{"from_run_id", "from_stream_id"} {
		value, _ := payload[key].(string)
		if !isCanonicalUUIDText(value) {
			return fmt.Errorf("%w: run.resumed requires a canonical UUID %s", ErrInvalid, key)
		}
	}
	if root, present := payload["root_run_id"]; present {
		text, _ := root.(string)
		if !isCanonicalUUIDText(text) {
			return fmt.Errorf("%w: run.resumed root_run_id must be a canonical UUID when present", ErrInvalid)
		}
	}
	terminalSeq, ok := nonNegativeInteger(payload["from_terminal_seq"])
	if !ok || terminalSeq < 1 {
		return fmt.Errorf("%w: run.resumed requires a positive from_terminal_seq", ErrInvalid)
	}
	if _, ok := nonNegativeInteger(payload["from_rounds"]); !ok {
		return fmt.Errorf("%w: run.resumed requires a non-negative integer from_rounds", ErrInvalid)
	}
	for _, key := range []string{"checkpoint_digest", "binding_digest"} {
		value, _ := payload[key].(string)
		if !isSHA256DigestText(value) {
			return fmt.Errorf("%w: run.resumed requires a sha256 %s", ErrInvalid, key)
		}
	}
	if rawReason, present := payload["resume_reason"]; present {
		reason, _ := rawReason.(string)
		switch reason {
		case "interrupted", "provider_transport_error":
		default:
			return fmt.Errorf("%w: run.resumed resume_reason is not a closed retry/interrupt reason", ErrInvalid)
		}
	}
	if rawAttempt, present := payload["lineage_attempt"]; present {
		attempt, ok := nonNegativeInteger(rawAttempt)
		if !ok || attempt < 1 || attempt > maxRunLineageAttempt {
			return fmt.Errorf("%w: run.resumed lineage_attempt must be an integer in [1,%d]", ErrInvalid, maxRunLineageAttempt)
		}
	}
	return nil
}

// maxRunLineageAttempt mirrors runflow's maxLineageDepth (C12): a logical run
// lineage holds at most 16 streams, root=1. The journal rejects forged values
// outside that bound before they are persisted; runflow additionally checks
// the positional consistency of the written value against the loaded chain.
const maxRunLineageAttempt = 16

// isCanonicalUUIDText reports whether s has the canonical 8-4-4-4-12 lowercase
// hex UUID spelling (the journal validates the same shape at the adapter).
func isCanonicalUUIDText(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// isSHA256DigestText reports whether s is "sha256:" followed by 64 lowercase
// hex characters.
func isSHA256DigestText(s string) bool {
	const prefix = "sha256:"
	if len(s) != len(prefix)+64 || s[:len(prefix)] != prefix {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// nonNegativeInteger reads a JSON number (json.Number or float64) as a
// non-negative integer; fractional or negative values are refused.
func nonNegativeInteger(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		value, err := n.Int64()
		return value, err == nil && value >= 0
	case float64:
		if n < 0 || n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), n >= 0
	case int64:
		return n, n >= 0
	default:
		return 0, false
	}
}

// scanForbiddenKeys recursively refuses credential-shaped keys in nested
// fact-plane values (for example capability_ref or tool result metadata).
func scanForbiddenKeys(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			if isForbiddenFactKey(key) {
				return fmt.Errorf("forbidden credential-shaped key %q", key)
			}
			if err := scanForbiddenKeys(nested); err != nil {
				return err
			}
		}
	case []any:
		for _, nested := range typed {
			if err := scanForbiddenKeys(nested); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateEvidence requires opaque non-empty kind/ref pairs for every supplied
// evidence ref and enforces RequiresEvidence.
func validateEvidence(kind FactKind, spec FactSpec, refs []EvidenceRef) ([]EvidenceRef, error) {
	if spec.RequiresEvidence && len(refs) == 0 {
		return nil, fmt.Errorf("%w: fact %s requires evidence refs", ErrInvalid, kind)
	}
	if len(refs) == 0 {
		return nil, nil
	}
	out := make([]EvidenceRef, 0, len(refs))
	for i, ref := range refs {
		if !ref.Kind.Valid() || strings.TrimSpace(ref.Ref) == "" {
			return nil, fmt.Errorf("%w: fact %s evidence[%d] requires a contracts EvidenceKind and non-empty ref", ErrInvalid, kind, i)
		}
		out = append(out, ref)
	}
	return out, nil
}

// auditStatus derives the projection status: the fixed AuditSpec.Status when
// present, otherwise policy.decision's decision or the payload's status.
func auditStatus(kind FactKind, spec FactSpec, payload map[string]any) (string, error) {
	if spec.Audit == nil {
		return "", fmt.Errorf("%w: fact %s has no audit projection", ErrInvalid, kind)
	}
	if spec.Audit.Status != "" {
		return spec.Audit.Status, nil
	}
	statusKey := "status"
	if kind == FactPolicyDecision {
		statusKey = "decision"
	}
	raw, ok := payload[statusKey]
	if !ok {
		return "", fmt.Errorf("%w: fact %s payload is missing %q for its audit status", ErrInvalid, kind, statusKey)
	}
	status, ok := raw.(string)
	if !ok || status == "" {
		return "", fmt.Errorf("%w: fact %s audit status must be a non-empty string", ErrInvalid, kind)
	}
	return status, nil
}

// auditValue resolves one projected key from the fact-plane payload.
func auditValue(kind FactKind, key string, payload map[string]any) (any, bool) {
	switch key {
	case "content_length":
		if value, ok := payload["content_length"]; ok {
			return value, true
		}
		value, ok := payload["length"]
		return value, ok
	case "content_sha256":
		if value, ok := payload["content_sha256"]; ok {
			return value, true
		}
		value, ok := payload["digest"]
		return value, ok
	case "tool":
		if value, ok := payload["tool"]; ok {
			return value, true
		}
		if ref, ok := payload["capability_ref"].(map[string]any); ok {
			value, ok := ref["tool_name"]
			return value, ok
		}
		return nil, false
	default:
		value, ok := payload[key]
		return value, ok
	}
}

// isAuditScalar reports whether v is a flat scalar allowed in an audit payload.
func isAuditScalar(v any) bool {
	switch v.(type) {
	case nil, string, bool, json.Number, float64, float32,
		int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	default:
		return false
	}
}

// buildAuditPayload constructs the complete flat projection payload for a
// validated fact. When the fact injects audit_event_id the id is required and
// is also placed into the fact-plane payload by FinalFactPayload.
func buildAuditPayload(fact ValidatedFact, auditEventID string) (AuditMeta, map[string]any, error) {
	spec := fact.Spec
	if spec.Audit == nil {
		return AuditMeta{}, nil, fmt.Errorf("%w: fact %s has no audit projection", ErrInvalid, fact.Kind)
	}
	status, err := auditStatus(fact.Kind, spec, fact.Payload)
	if err != nil {
		return AuditMeta{}, nil, err
	}
	if spec.InjectAuditEventID && auditEventID == "" {
		return AuditMeta{}, nil, fmt.Errorf("%w: fact %s requires a journal-generated audit_event_id", ErrInvalid, fact.Kind)
	}
	out := map[string]any{"event": spec.Audit.Event, "status": status}
	for _, key := range spec.Audit.Keys {
		switch key {
		case "event", "status":
			continue
		case "audit_event_id":
			if !spec.InjectAuditEventID || auditEventID == "" {
				return AuditMeta{}, nil, fmt.Errorf("%w: fact %s cannot project audit_event_id", ErrInvalid, fact.Kind)
			}
			out[key] = auditEventID
			continue
		}
		value, ok := auditValue(fact.Kind, key, fact.Payload)
		if !ok {
			continue
		}
		if !isAuditScalar(value) {
			return AuditMeta{}, nil, fmt.Errorf("%w: fact %s audit key %q is not a flat scalar", ErrInvalid, fact.Kind, key)
		}
		out[key] = value
	}
	meta := AuditMeta{
		Event: spec.Audit.Event, Status: status, Topic: spec.Audit.Topic,
		Source: spec.Audit.Source, Destination: spec.Audit.Destination, Priority: auditPriority,
	}
	return meta, out, nil
}
